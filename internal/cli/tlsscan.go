package cli

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"os/signal"
	"sort"
	"sync"
	"syscall"
	"time"

	"github.com/spf13/cobra"
)

var tlsJSON bool

// tlsProbeVersions is ordered oldest to newest so index 0 and 1 are the legacy
// versions we flag as weaknesses.
var tlsProbeVersions = []uint16{
	tls.VersionTLS10,
	tls.VersionTLS11,
	tls.VersionTLS12,
	tls.VersionTLS13,
}

type tlsVersionResult struct {
	Version   string `json:"version"`
	Supported bool   `json:"supported"`
	Cipher    string `json:"cipher,omitempty"`
}

type tlsCertInfo struct {
	Subject     string   `json:"subject"`
	Issuer      string   `json:"issuer"`
	NotBefore   string   `json:"not_before"`
	NotAfter    string   `json:"not_after"`
	ExpiryState string   `json:"expiry_state"`
	SelfSigned  bool     `json:"self_signed"`
	DNSNames    []string `json:"dns_names"`
}

type tlsResult struct {
	Host        string             `json:"host"`
	Versions    []tlsVersionResult `json:"versions"`
	Certificate *tlsCertInfo       `json:"certificate"`
	Weaknesses  []string           `json:"weaknesses"`

	// err is kept out of the JSON shape; it signals a host that never completed
	// any handshake so the human output can report it on stderr.
	err error
}

var tlsCmd = &cobra.Command{
	Use:   "tlsscan <host[:port]>",
	Short: "Inspect a host's TLS posture: versions, cipher, certificate, weaknesses",
	Long: `Deep TLS inspection of one or more hosts.

For each host tlsscan negotiates every TLS version in turn, records the cipher
suite offered, pulls the leaf certificate, and flags common weaknesses such as
legacy protocol support, expired or soon-to-expire certificates, and self-signed
certificates. The default port is 443.

For authorized security testing only. Scan hosts you own or have explicit
written permission to assess.`,
	Args: cobra.MinimumNArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		targets, err := applyScope(args)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return fmt.Errorf("no targets in scope")
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		results := tlsScanHosts(ctx, targets)

		if tlsJSON {
			enc := json.NewEncoder(os.Stdout)
			for i := range results {
				if err := enc.Encode(results[i]); err != nil {
					return err
				}
			}
			return nil
		}

		for i := range results {
			tlsPrintResult(&results[i])
			if i < len(results)-1 {
				fmt.Println()
			}
		}
		return nil
	},
}

// tlsScanHosts runs one host inline and fans out when several are given, bounded
// by the shared --threads worker limit.
func tlsScanHosts(ctx context.Context, hosts []string) []tlsResult {
	if len(hosts) == 1 {
		return []tlsResult{tlsScanHost(ctx, hosts[0])}
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []tlsResult
		sem     = make(chan struct{}, threads)
	)
	for _, h := range hosts {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()
			r := tlsScanHost(ctx, host)
			mu.Lock()
			results = append(results, r)
			mu.Unlock()
		}(h)
	}
	wg.Wait()

	sort.Slice(results, func(i, j int) bool { return results[i].Host < results[j].Host })
	return results
}

// tlsScanHost probes every TLS version, derives the certificate posture from the
// first successful handshake, and collects weaknesses.
func tlsScanHost(ctx context.Context, host string) tlsResult {
	res := tlsResult{Host: host}
	addr := host
	if _, _, err := net.SplitHostPort(host); err != nil {
		addr = net.JoinHostPort(host, "443")
	}

	var (
		leaf     *x509.Certificate
		chainLen int
	)
	for _, v := range tlsProbeVersions {
		if ctx.Err() != nil {
			break
		}
		vr := tlsVersionResult{Version: tlsVersionLabel(v)}
		if state, ok := tlsHandshake(ctx, addr, v); ok {
			vr.Supported = true
			vr.Cipher = tls.CipherSuiteName(state.CipherSuite)
			if leaf == nil && len(state.PeerCertificates) > 0 {
				leaf = state.PeerCertificates[0]
				chainLen = len(state.PeerCertificates)
			}
		}
		res.Versions = append(res.Versions, vr)
	}

	// Legacy protocol weaknesses map to the first two probe slots by construction.
	if len(res.Versions) > 0 && res.Versions[0].Supported {
		res.Weaknesses = append(res.Weaknesses, "TLS 1.0 supported")
	}
	if len(res.Versions) > 1 && res.Versions[1].Supported {
		res.Weaknesses = append(res.Weaknesses, "TLS 1.1 supported")
	}

	if leaf != nil {
		selfSigned := leaf.Issuer.CommonName == leaf.Subject.CommonName || chainLen == 1
		expiry := tlsClassifyExpiry(leaf.NotAfter, time.Now())
		res.Certificate = &tlsCertInfo{
			Subject:     leaf.Subject.CommonName,
			Issuer:      leaf.Issuer.CommonName,
			NotBefore:   leaf.NotBefore.Format(time.RFC3339),
			NotAfter:    leaf.NotAfter.Format(time.RFC3339),
			ExpiryState: expiry,
			SelfSigned:  selfSigned,
			DNSNames:    leaf.DNSNames,
		}
		switch expiry {
		case "expired":
			res.Weaknesses = append(res.Weaknesses, "certificate expired")
		case "expiring":
			res.Weaknesses = append(res.Weaknesses, "certificate expiring within 14 days")
		}
		if selfSigned {
			res.Weaknesses = append(res.Weaknesses, "self-signed certificate")
		}
	} else {
		// No handshake completed at all, so there is nothing to report but a fault.
		res.err = fmt.Errorf("no TLS handshake succeeded")
	}
	return res
}

// tlsHandshake forces a single protocol version and skips verification so the
// handshake completes even when the certificate is invalid, which is the whole
// point of an inspection tool.
func tlsHandshake(ctx context.Context, addr string, version uint16) (tls.ConnectionState, bool) {
	serverName := addr
	if h, _, err := net.SplitHostPort(addr); err == nil {
		serverName = h
	}
	dialer := &net.Dialer{Timeout: time.Duration(optTimeoutSec) * time.Second}
	conn, err := tls.DialWithDialer(dialer, "tcp", addr, &tls.Config{
		MinVersion:         version,
		MaxVersion:         version,
		InsecureSkipVerify: true,
		ServerName:         serverName,
	})
	if err != nil {
		return tls.ConnectionState{}, false
	}
	defer conn.Close()
	return conn.ConnectionState(), true
}

// tlsClassifyExpiry reports whether a certificate is already expired, inside the
// 14 day renewal window, or still comfortably valid.
func tlsClassifyExpiry(notAfter, now time.Time) string {
	switch {
	case notAfter.Before(now):
		return "expired"
	case notAfter.Before(now.Add(14 * 24 * time.Hour)):
		return "expiring"
	default:
		return "valid"
	}
}

// tlsVersionLabel names a protocol version for this command's output. It is kept
// separate from the package's existing tlsVersion helper so neither clashes.
func tlsVersionLabel(v uint16) string {
	return tlsVersion(v)
}

func tlsPrintResult(r *tlsResult) {
	fmt.Printf("host: %s\n", r.Host)
	if r.err != nil {
		fmt.Fprintf(os.Stderr, "  error: %v\n", r.err)
	}

	fmt.Println("versions:")
	for _, v := range r.Versions {
		if v.Supported {
			fmt.Printf("  %-16s yes  %s\n", v.Version, v.Cipher)
		} else {
			fmt.Printf("  %-16s no\n", v.Version)
		}
	}

	fmt.Println("certificate:")
	if c := r.Certificate; c != nil {
		fmt.Printf("  subject:     %s\n", c.Subject)
		fmt.Printf("  issuer:      %s\n", c.Issuer)
		fmt.Printf("  expiry:      %s (%s)\n", c.NotAfter, c.ExpiryState)
		fmt.Printf("  SANs:        %d\n", len(c.DNSNames))
		fmt.Printf("  self-signed: %s\n", tlsYesNo(c.SelfSigned))
	} else {
		fmt.Println("  (none presented)")
	}

	fmt.Println("weaknesses:")
	if len(r.Weaknesses) == 0 {
		fmt.Println("  none")
		return
	}
	for _, w := range r.Weaknesses {
		fmt.Printf("  - %s\n", w)
	}
}

func tlsYesNo(b bool) string {
	if b {
		return "yes"
	}
	return "no"
}

func init() {
	tlsCmd.Flags().BoolVar(&tlsJSON, "json", false, "emit one JSON object per host")
	rootCmd.AddCommand(tlsCmd)
}
