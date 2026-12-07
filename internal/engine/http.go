// Package engine provides the shared networking core used by every samsec
// command: an HTTP client built for reconnaissance and red-team use, with
// upstream proxy support, retries, request pacing, and header and User-Agent
// control for operational security.
package engine

import (
	"context"
	"crypto/tls"
	"fmt"
	"io"
	"math/rand"
	"net"
	"net/http"
	"net/url"
	"strings"
	"time"

	"golang.org/x/net/proxy"
)

// Options configures a Client. The zero value is usable; only Timeout has a
// meaningful default applied in New.
type Options struct {
	Timeout    time.Duration
	Retries    int               // extra attempts after the first on a transport error
	RatePerSec int               // global request cap, 0 disables pacing
	JitterMax  time.Duration     // random delay added before each request, 0 disables
	Proxy      string            // http(s):// or socks5:// upstream, empty for direct
	UserAgents []string          // rotated per request, one default used when empty
	Headers    map[string]string // added to every request
	Insecure   bool              // skip TLS certificate verification
	BodyLimit  int64             // max response bytes read, defaults to 512 KiB
}

// Client is a configured HTTP client shared across goroutines.
type Client struct {
	http      *http.Client
	opts      Options
	rl        *limiter
	userAgent func() string
}

// Response is a reconnaissance-friendly view of an HTTP response. Body is
// already read and capped at Options.BodyLimit.
type Response struct {
	StatusCode int
	Status     string
	Header     http.Header
	Body       []byte
	FinalURL   string
	TLS        *tls.ConnectionState
}

const defaultBodyLimit = 512 << 10

var defaultUA = "Mozilla/5.0 (compatible; samsec/1.0; +https://samsec.com.ng)"

// New builds a Client from opts, wiring up the proxy dialer when one is set.
func New(opts Options) (*Client, error) {
	if opts.Timeout <= 0 {
		opts.Timeout = 10 * time.Second
	}
	if opts.BodyLimit <= 0 {
		opts.BodyLimit = defaultBodyLimit
	}

	transport := &http.Transport{
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: opts.Insecure},
		DisableKeepAlives:   true,
		MaxIdleConnsPerHost: -1,
	}
	if opts.Proxy != "" {
		if err := applyProxy(transport, opts.Proxy); err != nil {
			return nil, err
		}
	}

	c := &Client{
		http: &http.Client{
			Timeout:   opts.Timeout,
			Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		},
		opts:      opts,
		rl:        newLimiter(opts.RatePerSec),
		userAgent: userAgentPicker(opts.UserAgents),
	}
	return c, nil
}

// Close releases the rate limiter's background ticker.
func (c *Client) Close() {
	c.rl.close()
}

// Get issues a GET, honouring pacing, jitter, retries and cancellation.
func (c *Client) Get(ctx context.Context, rawURL string) (*Response, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, rawURL, nil)
	if err != nil {
		return nil, err
	}
	return c.Do(req)
}

// Do sends req with the client's opsec settings and retry policy.
func (c *Client) Do(req *http.Request) (*Response, error) {
	for k, v := range c.opts.Headers {
		req.Header.Set(k, v)
	}
	if req.Header.Get("User-Agent") == "" {
		req.Header.Set("User-Agent", c.userAgent())
	}

	var lastErr error
	for attempt := 0; attempt <= c.opts.Retries; attempt++ {
		if err := req.Context().Err(); err != nil {
			return nil, err
		}
		c.rl.wait()
		c.jitter(req.Context())

		resp, err := c.http.Do(req)
		if err != nil {
			lastErr = err
			backoff(req.Context(), attempt)
			continue
		}
		return c.read(resp)
	}
	return nil, lastErr
}

func (c *Client) read(resp *http.Response) (*Response, error) {
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, c.opts.BodyLimit))
	if err != nil {
		return nil, err
	}
	return &Response{
		StatusCode: resp.StatusCode,
		Status:     resp.Status,
		Header:     resp.Header,
		Body:       body,
		FinalURL:   resp.Request.URL.String(),
		TLS:        resp.TLS,
	}, nil
}

func (c *Client) jitter(ctx context.Context) {
	if c.opts.JitterMax <= 0 {
		return
	}
	d := time.Duration(rand.Int63n(int64(c.opts.JitterMax)))
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

func backoff(ctx context.Context, attempt int) {
	d := time.Duration(1<<attempt) * 250 * time.Millisecond
	select {
	case <-time.After(d):
	case <-ctx.Done():
	}
}

func userAgentPicker(list []string) func() string {
	if len(list) == 0 {
		return func() string { return defaultUA }
	}
	return func() string { return list[rand.Intn(len(list))] }
}

func applyProxy(t *http.Transport, raw string) error {
	u, err := url.Parse(raw)
	if err != nil {
		return fmt.Errorf("invalid proxy %q: %w", raw, err)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https":
		t.Proxy = http.ProxyURL(u)
		return nil
	case "socks5", "socks5h":
		var auth *proxy.Auth
		if u.User != nil {
			pw, _ := u.User.Password()
			auth = &proxy.Auth{User: u.User.Username(), Password: pw}
		}
		dialer, err := proxy.SOCKS5("tcp", u.Host, auth, proxy.Direct)
		if err != nil {
			return fmt.Errorf("socks5 proxy: %w", err)
		}
		t.DialContext = func(ctx context.Context, network, addr string) (net.Conn, error) {
			return dialer.Dial(network, addr)
		}
		return nil
	default:
		return fmt.Errorf("unsupported proxy scheme %q (use http, https or socks5)", u.Scheme)
	}
}
