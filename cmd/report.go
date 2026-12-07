package cmd

import (
	"crypto/tls"
	"fmt"
	"net/http"
	"os"
	"sort"
	"strings"
	"time"

	"github.com/spf13/cobra"
)

type severity int

const (
	sevInfo severity = iota
	sevLow
	sevMedium
	sevHigh
	sevCritical
)

func (s severity) String() string {
	switch s {
	case sevCritical:
		return "Critical"
	case sevHigh:
		return "High"
	case sevMedium:
		return "Medium"
	case sevLow:
		return "Low"
	}
	return "Info"
}

// weight is how many points a finding of this severity removes from the
// starting score of 100. Critical issues dominate the grade on purpose.
func (s severity) weight() int {
	switch s {
	case sevCritical:
		return 40
	case sevHigh:
		return 20
	case sevMedium:
		return 10
	case sevLow:
		return 4
	}
	return 0
}

type finding struct {
	Severity severity
	Title    string
	Target   string
	Detail   string
	Fix      string
}

type report struct {
	Domain    string
	Generated time.Time
	Subs      []string
	Findings  []finding
	Score     int
	Grade     string
}

// riskPorts lists services that almost never belong on a public IP. Finding one
// open is treated as a high-severity exposure rather than an informational note.
var riskPorts = map[int]string{
	3306: "MySQL", 5432: "PostgreSQL", 6379: "Redis", 27017: "MongoDB",
	9200: "Elasticsearch", 3389: "RDP", 5900: "VNC", 23: "Telnet", 445: "SMB",
	1433: "MSSQL", 1521: "Oracle",
}

var (
	reportOut string
	reportPDF bool
)

var reportCmd = &cobra.Command{
	Use:   "report <domain>",
	Short: "Generate a graded external posture report",
	Long: `report runs a full external assessment of a domain and writes a single
self-contained HTML report (optionally a PDF). It discovers subdomains, checks
each one for takeover, scans for exposed services, and reviews TLS and HTTP
header hygiene, then grades the result from A to F.

Run this only against domains you own or have written permission to test.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		r := runAssessment(domain)

		out := reportOut
		if out == "" {
			out = fmt.Sprintf("samsec-report-%s.html", strings.ReplaceAll(domain, ".", "_"))
		}
		if err := os.WriteFile(out, []byte(renderReport(r)), 0644); err != nil {
			return err
		}
		fmt.Printf("\nreport written: %s  (grade %s, score %d/100, %d findings)\n",
			out, r.Grade, r.Score, len(r.Findings))

		if reportPDF {
			pdf := strings.TrimSuffix(out, ".html") + ".pdf"
			if err := htmlToPDF(out, pdf); err != nil {
				fmt.Printf("pdf export skipped: %v\n", err)
			} else {
				fmt.Printf("pdf written:    %s\n", pdf)
			}
		}
		return nil
	},
}

func runAssessment(domain string) *report {
	r := &report{Domain: domain, Generated: time.Now()}

	fmt.Println("[1/4] discovering subdomains")
	r.Subs = gatherSubdomains(domain)
	fmt.Printf("      found %d\n", len(r.Subs))

	fmt.Println("[2/4] checking for subdomain takeover")
	for _, t := range checkTakeovers(r.Subs) {
		sev, title := sevHigh, "Possible subdomain takeover (needs review)"
		if t.Confirmed {
			sev, title = sevCritical, "Exploitable subdomain takeover"
		}
		r.Findings = append(r.Findings, finding{
			Severity: sev,
			Title:    title,
			Target:   t.Subdomain,
			Detail:   fmt.Sprintf("Dangling CNAME to %s (%s), which is not currently claimed.", t.CNAME, t.Service),
			Fix:      "Delete the DNS record, or reclaim the resource on " + t.Service + ".",
		})
	}

	fmt.Println("[3/4] scanning for exposed services")
	for _, p := range scanHost(domain, topPorts, 1500*time.Millisecond) {
		svc, risky := riskPorts[p.Port]
		if !risky {
			continue
		}
		r.Findings = append(r.Findings, finding{
			Severity: sevHigh,
			Title:    "Sensitive service exposed",
			Target:   domain,
			Detail:   fmt.Sprintf("%s is reachable on port %d from the public internet.", svc, p.Port),
			Fix:      "Restrict this port with a firewall and reach it over a VPN or allow-list.",
		})
	}

	fmt.Println("[4/4] reviewing TLS and HTTP headers")
	r.Findings = append(r.Findings, auditForReport(domain)...)

	scoreReport(r)
	return r
}

func auditForReport(domain string) []finding {
	var out []finding
	client := &http.Client{
		Timeout: 10 * time.Second,
		CheckRedirect: func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		},
	}
	resp, err := client.Get("https://" + domain)
	if err != nil {
		return out
	}
	defer resp.Body.Close()

	for _, h := range securityHeaders {
		if resp.Header.Get(h) != "" {
			continue
		}
		sev := sevLow
		if h == "Strict-Transport-Security" || h == "Content-Security-Policy" {
			sev = sevMedium
		}
		out = append(out, finding{
			Severity: sev,
			Title:    "Missing security header",
			Target:   domain,
			Detail:   h + " is not set.",
			Fix:      "Add the " + h + " response header.",
		})
	}

	if resp.TLS == nil {
		return out
	}
	if resp.TLS.Version == tls.VersionTLS10 || resp.TLS.Version == tls.VersionTLS11 {
		out = append(out, finding{
			Severity: sevMedium,
			Title:    "Weak TLS version",
			Target:   domain,
			Detail:   "The server negotiated " + tlsVersion(resp.TLS.Version) + ".",
			Fix:      "Disable TLS 1.0 and 1.1 and require TLS 1.2 or higher.",
		})
	}
	if len(resp.TLS.PeerCertificates) > 0 {
		c := resp.TLS.PeerCertificates[0]
		switch {
		case time.Until(c.NotAfter) < 0:
			out = append(out, finding{
				Severity: sevHigh,
				Title:    "Expired TLS certificate",
				Target:   domain,
				Detail:   "The certificate expired on " + c.NotAfter.Format("2006-01-02") + ".",
				Fix:      "Renew the certificate now.",
			})
		case time.Until(c.NotAfter) < 14*24*time.Hour:
			out = append(out, finding{
				Severity: sevMedium,
				Title:    "TLS certificate expiring soon",
				Target:   domain,
				Detail:   "The certificate expires on " + c.NotAfter.Format("2006-01-02") + ".",
				Fix:      "Renew it before expiry to avoid an outage.",
			})
		}
	}
	return out
}

func scoreReport(r *report) {
	score := 100
	for _, f := range r.Findings {
		score -= f.Severity.weight()
	}
	if score < 0 {
		score = 0
	}
	r.Score = score

	sort.SliceStable(r.Findings, func(i, j int) bool {
		return r.Findings[i].Severity > r.Findings[j].Severity
	})

	switch {
	case score >= 90:
		r.Grade = "A"
	case score >= 75:
		r.Grade = "B"
	case score >= 60:
		r.Grade = "C"
	case score >= 40:
		r.Grade = "D"
	default:
		r.Grade = "F"
	}
}

func init() {
	reportCmd.Flags().StringVarP(&reportOut, "out", "o", "", "output HTML path (defaults to samsec-report-<domain>.html)")
	reportCmd.Flags().BoolVar(&reportPDF, "pdf", false, "also export a PDF (needs headless Chromium)")
	rootCmd.AddCommand(reportCmd)
}
