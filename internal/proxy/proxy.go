package proxy

import (
	"bufio"
	"bytes"
	"crypto/tls"
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/bcode73/SamSec-libraries/internal/scope"
)

// Action is what the interceptor decides to do with a request.
type Action int

const (
	// ActionForward sends the request on, with any edits the interceptor made.
	ActionForward Action = iota
	// ActionDrop abandons the request; the client gets a short error response.
	ActionDrop
)

// Flow is one intercepted request, passed to the interceptor so it can inspect
// and edit the request before it is forwarded. Edits to any field take effect.
type Flow struct {
	Method string
	URL    string
	Header http.Header
	Body   []byte
	Host   string // host:port as seen by the proxy
	AI     *AI    // the AI client, or nil when --ai is off
}

// Interceptor is called for every in-scope request when the proxy runs in
// intercept mode. It may mutate the Flow and returns whether to forward or drop.
type Interceptor interface {
	Intercept(*Flow) Action
}

// Server is the intercepting proxy.
type Server struct {
	CA          *CA
	Hist        *History
	Scope       *scope.Scope // nil means every host is in scope
	Interceptor Interceptor  // nil means passive (record only)
	AI          *AI
	Insecure    bool          // skip upstream TLS verification
	RespCap     int64         // bytes of each response body kept in history
	Logf        func(string, ...any)

	transport   *http.Transport
	interceptMu sync.Mutex // serialize interactive interception
	once        sync.Once
}

var hopByHop = map[string]bool{
	"Connection": true, "Proxy-Connection": true, "Keep-Alive": true,
	"Te": true, "Trailer": true, "Transfer-Encoding": true, "Upgrade": true,
	"Proxy-Authenticate": true, "Proxy-Authorization": true,
}

const forwardBodyCap = 100 << 20 // 100 MiB ceiling on a single body held in memory

func (s *Server) init() {
	s.once.Do(func() {
		if s.RespCap == 0 {
			s.RespCap = 256 << 10
		}
		if s.Logf == nil {
			s.Logf = func(string, ...any) {}
		}
		s.transport = &http.Transport{
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: s.Insecure},
			ForceAttemptHTTP2: true,
			Proxy:             nil,
		}
	})
}

// ListenAndServe starts the proxy on addr (for example ":8080").
func (s *Server) ListenAndServe(addr string) error {
	s.init()
	srv := &http.Server{Addr: addr, Handler: s}
	return srv.ListenAndServe()
}

// ServeHTTP handles both the CONNECT method (HTTPS tunnels) and ordinary
// absolute-URI proxy requests (plain HTTP).
func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.init()
	if r.Method == http.MethodConnect {
		s.handleConnect(w, r)
		return
	}
	body, _ := io.ReadAll(io.LimitReader(r.Body, forwardBodyCap))
	r.Body.Close()
	// A proxied request is normally absolute-form (http://host/path). An
	// origin-form request (just /path) arrives when a client points straight at
	// the proxy; rebuild an absolute URL from the Host header so it can be shown
	// and forwarded.
	absURL := r.URL.String()
	if !r.URL.IsAbs() {
		scheme := "http"
		if r.TLS != nil {
			scheme = "https"
		}
		absURL = scheme + "://" + r.Host + r.URL.RequestURI()
	}
	res := s.process(r.Method, absURL, r.Host, r.Header, body)
	for k, vs := range res.header {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(res.status)
	w.Write(res.body)
}

func (s *Server) handleConnect(w http.ResponseWriter, r *http.Request) {
	host := r.Host
	hj, ok := w.(http.Hijacker)
	if !ok {
		http.Error(w, "hijacking not supported", http.StatusInternalServerError)
		return
	}
	conn, _, err := hj.Hijack()
	if err != nil {
		return
	}
	defer conn.Close()
	if _, err := conn.Write([]byte("HTTP/1.1 200 Connection established\r\n\r\n")); err != nil {
		return
	}
	leaf, err := s.CA.LeafFor(host)
	if err != nil {
		s.Logf("proxy: cert for %s: %v", host, err)
		return
	}
	tlsConn := tls.Server(conn, &tls.Config{Certificates: []tls.Certificate{*leaf}})
	if err := tlsConn.Handshake(); err != nil {
		return
	}
	defer tlsConn.Close()
	s.serveTunnel(tlsConn, host)
}

// serveTunnel reads HTTP/1.1 requests off a terminated TLS connection, one after
// another (keep-alive), forwarding each and writing the response back.
func (s *Server) serveTunnel(conn net.Conn, connectHost string) {
	br := bufio.NewReader(conn)
	for {
		conn.SetReadDeadline(time.Now().Add(5 * time.Minute))
		req, err := http.ReadRequest(br)
		if err != nil {
			return
		}
		body, _ := io.ReadAll(io.LimitReader(req.Body, forwardBodyCap))
		req.Body.Close()
		host := req.Host
		if host == "" {
			host = connectHost
		}
		absURL := "https://" + host + req.URL.RequestURI()
		res := s.process(req.Method, absURL, host, req.Header, body)
		if err := writeRawResponse(conn, res); err != nil {
			return
		}
		if req.Close {
			return
		}
	}
}

type result struct {
	status  int
	header  http.Header
	body    []byte
	dropped bool
}

// process applies scope, interception and forwarding to one request and records
// the transaction. It returns the response to send back to the client.
func (s *Server) process(method, absURL, host string, reqHeader http.Header, reqBody []byte) result {
	start := time.Now()
	bareHost := stripPort(host)
	active := s.Scope == nil || s.Scope.Allowed(bareHost)

	flow := &Flow{
		Method: method,
		URL:    absURL,
		Header: reqHeader.Clone(),
		Body:   reqBody,
		Host:   host,
		AI:     s.AI,
	}

	if active && s.Interceptor != nil {
		s.interceptMu.Lock()
		action := s.Interceptor.Intercept(flow)
		s.interceptMu.Unlock()
		if action == ActionDrop {
			s.record(flow, 0, nil, nil, time.Since(start), true, "dropped")
			return result{status: http.StatusBadGateway, header: http.Header{}, body: []byte("dropped by samsec proxy\n"), dropped: true}
		}
	} else if !active {
		s.Logf("passthrough (out of scope) %s %s", method, absURL)
	}

	out, err := http.NewRequest(flow.Method, flow.URL, bytes.NewReader(flow.Body))
	if err != nil {
		s.Logf("proxy: bad request %s: %v", flow.URL, err)
		return result{status: http.StatusBadGateway, header: http.Header{}, body: []byte("samsec proxy: " + err.Error() + "\n")}
	}
	for k, vs := range flow.Header {
		if hopByHop[http.CanonicalHeaderKey(k)] {
			continue
		}
		for _, v := range vs {
			out.Header.Add(k, v)
		}
	}

	resp, err := s.transport.RoundTrip(out)
	if err != nil {
		s.Logf("proxy: forward %s: %v", flow.URL, err)
		s.record(flow, 0, nil, nil, time.Since(start), flow.Body != nil, "upstream error: "+err.Error())
		return result{status: http.StatusBadGateway, header: http.Header{}, body: []byte("samsec proxy: upstream error: " + err.Error() + "\n")}
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, forwardBodyCap))
	resp.Body.Close()

	s.record(flow, resp.StatusCode, resp.Header, respBody, time.Since(start), flowModified(flow, reqHeader, reqBody, method, absURL), "")
	s.Logf("%d %s %s (%d bytes)", resp.StatusCode, flow.Method, flow.URL, len(respBody))
	return result{status: resp.StatusCode, header: resp.Header, body: respBody}
}

func flowModified(flow *Flow, origHeader http.Header, origBody []byte, origMethod, origURL string) bool {
	return flow.Method != origMethod || flow.URL != origURL || !bytes.Equal(flow.Body, origBody)
}

func (s *Server) record(flow *Flow, status int, respHeader http.Header, respBody []byte, dur time.Duration, modified bool, note string) {
	if s.Hist == nil {
		return
	}
	rb := respBody
	if int64(len(rb)) > s.RespCap {
		rb = rb[:s.RespCap]
	}
	s.Hist.Add(&Txn{
		Time:     time.Now(),
		Method:   flow.Method,
		URL:      flow.URL,
		Host:     flow.Host,
		ReqHdr:   flow.Header,
		ReqBody:  flow.Body,
		Status:   status,
		RespHdr:  respHeader,
		RespBody: rb,
		Modified: modified,
		Note:     note,
		DurMS:    dur.Milliseconds(),
	})
}

func writeRawResponse(w io.Writer, res result) error {
	var b bytes.Buffer
	status := res.status
	if status == 0 {
		status = http.StatusBadGateway
	}
	fmt.Fprintf(&b, "HTTP/1.1 %d %s\r\n", status, http.StatusText(status))
	h := res.header
	if h == nil {
		h = http.Header{}
	}
	for k, vs := range h {
		if hopByHop[http.CanonicalHeaderKey(k)] || http.CanonicalHeaderKey(k) == "Content-Length" {
			continue
		}
		for _, v := range vs {
			fmt.Fprintf(&b, "%s: %s\r\n", k, v)
		}
	}
	fmt.Fprintf(&b, "Content-Length: %d\r\n", len(res.body))
	b.WriteString("Connection: keep-alive\r\n\r\n")
	b.Write(res.body)
	_, err := w.Write(b.Bytes())
	return err
}

// RawRequest renders a Flow as a raw HTTP request string, for display, editing
// and for handing to the AI.
func RawRequest(method, rawURL string, header http.Header, body []byte) string {
	var b strings.Builder
	fmt.Fprintf(&b, "%s %s\n", method, rawURL)
	keys := make([]string, 0, len(header))
	for k := range header {
		keys = append(keys, k)
	}
	for _, k := range keys {
		for _, v := range header[k] {
			fmt.Fprintf(&b, "%s: %s\n", k, v)
		}
	}
	if len(body) > 0 {
		b.WriteString("\n")
		b.Write(body)
	}
	return b.String()
}
