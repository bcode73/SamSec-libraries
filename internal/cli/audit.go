package cli

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

var securityHeaders = []string{
	"Strict-Transport-Security",
	"Content-Security-Policy",
	"X-Frame-Options",
	"X-Content-Type-Options",
	"Referrer-Policy",
	"Permissions-Policy",
}

var auditCmd = &cobra.Command{
	Use:   "audit <url>",
	Short: "Review a site's HTTP security headers and TLS configuration",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		url := args[0]
		if !strings.HasPrefix(url, "http") {
			url = "https://" + url
		}
		client := &http.Client{
			Timeout: 10 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
		resp, err := client.Get(url)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		fmt.Printf("target: %s\nstatus: %s\nserver: %s\n\n", url, resp.Status, resp.Header.Get("Server"))

		fmt.Println("security headers:")
		for _, h := range securityHeaders {
			if v := resp.Header.Get(h); v != "" {
				fmt.Printf("  [ok]   %-28s %s\n", h, truncate(v, 50))
			} else {
				fmt.Printf("  [miss] %-28s (not set)\n", h)
			}
		}

		if resp.TLS != nil {
			fmt.Println("\ntls:")
			fmt.Printf("  version: %s\n", tlsVersion(resp.TLS.Version))
			fmt.Printf("  cipher:  %s\n", tls.CipherSuiteName(resp.TLS.CipherSuite))
			if len(resp.TLS.PeerCertificates) > 0 {
				c := resp.TLS.PeerCertificates[0]
				fmt.Printf("  subject: %s\n", c.Subject.CommonName)
				fmt.Printf("  issuer:  %s\n", c.Issuer.CommonName)
				fmt.Printf("  expires: %s", c.NotAfter.Format("2006-01-02"))
				switch {
				case time.Until(c.NotAfter) < 0:
					fmt.Print("  [expired]")
				case time.Until(c.NotAfter) < 14*24*time.Hour:
					fmt.Print("  [expiring soon]")
				}
				fmt.Println()
			}
		}
		return nil
	},
}

func tlsVersion(v uint16) string {
	switch v {
	case tls.VersionTLS10:
		return "TLS 1.0 (weak)"
	case tls.VersionTLS11:
		return "TLS 1.1 (weak)"
	case tls.VersionTLS12:
		return "TLS 1.2"
	case tls.VersionTLS13:
		return "TLS 1.3"
	}
	return fmt.Sprintf("0x%04x", v)
}

func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n] + "..."
}

func init() {
	rootCmd.AddCommand(auditCmd)
}
