package cli

import (
	"fmt"
	"os"
	"strings"
	"time"

	"github.com/bcode73/SamSec-libraries/internal/engine"
	"github.com/bcode73/SamSec-libraries/internal/scope"
	"github.com/spf13/cobra"
)

var (
	verbose bool
	threads int

	optProxy      string
	optRate       int
	optJitterMS   int
	optTimeoutSec int
	optInsecure   bool
	optRetries    int
	optHeaders    []string
	optUserAgents []string
	optScope      string
)

var rootCmd = &cobra.Command{
	Use:   "samsec",
	Short: "Reconnaissance toolkit for authorized security testing",
	Long: `samsec runs external reconnaissance against a target and turns the
results into something you can act on or hand to a client.

  samsec report    example.com     graded external posture report
  samsec recon     example.com     DNS, subdomains and open ports
  samsec enum      example.com     subdomain enumeration
  samsec probe     example.com     HTTP probe with technology fingerprinting
  samsec fuzz      example.com     content and endpoint discovery
  samsec perms     example.com     DNS permutation with wildcard filtering
  samsec api       example.com     API weakness scan with gated exploitation
  samsec proxy                     intercepting proxy with AI request rewrite
  samsec repeat    --index N       replay and modify a captured request
  samsec ai                        choose an AI provider and save your key
  samsec scan      10.0.0.5        port scan and service fingerprint
  samsec tlsscan   example.com     deep TLS version, cipher and cert review
  samsec audit     example.com     HTTP header and TLS review
  samsec takeover  example.com     subdomain takeover check
  samsec secrets   ./path          find leaked credentials in files
  samsec scope     targets.txt     check targets against an engagement scope

Operational security flags (--proxy, --rate, --jitter, --header, --user-agent)
apply to every command that makes HTTP requests.

Run samsec only against systems you own or have written permission to test.`,
	SilenceUsage: true,
}

func Execute(version string) {
	rootCmd.Version = version
	if err := rootCmd.Execute(); err != nil {
		fmt.Fprintln(os.Stderr, "error:", err)
		os.Exit(1)
	}
}

// engineOptions assembles the shared HTTP engine configuration from the global
// opsec flags.
func engineOptions() (engine.Options, error) {
	headers, err := parseHeaders(optHeaders)
	if err != nil {
		return engine.Options{}, err
	}
	return engine.Options{
		Timeout:    time.Duration(optTimeoutSec) * time.Second,
		Retries:    optRetries,
		RatePerSec: optRate,
		JitterMax:  time.Duration(optJitterMS) * time.Millisecond,
		Proxy:      optProxy,
		UserAgents: optUserAgents,
		Headers:    headers,
		Insecure:   optInsecure,
	}, nil
}

// applyScope filters targets through the scope file named by --scope. With no
// scope file it returns the targets unchanged. Rejected targets are reported on
// stderr so the operator sees what was held back.
func applyScope(targets []string) ([]string, error) {
	if optScope == "" {
		return targets, nil
	}
	sc, err := scope.Load(optScope)
	if err != nil {
		return nil, err
	}
	allowed, rejected := sc.Filter(targets)
	for _, r := range rejected {
		fmt.Fprintf(os.Stderr, "out of scope, skipping: %s\n", r)
	}
	return allowed, nil
}

// noteOr returns the authorization note, or a placeholder when none was given,
// so an audit record is never stamped with an empty attestation.
func noteOr(note string) string {
	if note == "" {
		return "authorized (no note given)"
	}
	return note
}

func parseHeaders(raw []string) (map[string]string, error) {
	if len(raw) == 0 {
		return nil, nil
	}
	headers := make(map[string]string, len(raw))
	for _, h := range raw {
		name, value, ok := strings.Cut(h, ":")
		if !ok {
			return nil, fmt.Errorf("invalid header %q, expected 'Name: value'", h)
		}
		headers[strings.TrimSpace(name)] = strings.TrimSpace(value)
	}
	return headers, nil
}

func init() {
	pf := rootCmd.PersistentFlags()
	pf.BoolVarP(&verbose, "verbose", "v", false, "verbose output")
	pf.IntVarP(&threads, "threads", "t", 100, "number of concurrent workers")

	pf.StringVar(&optProxy, "proxy", "", "upstream proxy, http(s):// or socks5://")
	pf.IntVar(&optRate, "rate", 0, "max HTTP requests per second, 0 for no limit")
	pf.IntVar(&optJitterMS, "jitter", 0, "random delay up to N milliseconds before each request")
	pf.IntVar(&optTimeoutSec, "timeout", 10, "per-request timeout in seconds")
	pf.IntVar(&optRetries, "retries", 1, "retry attempts after a transport error")
	pf.BoolVar(&optInsecure, "insecure", true, "skip TLS certificate verification")
	pf.StringArrayVarP(&optHeaders, "header", "H", nil, "extra request header 'Name: value' (repeatable)")
	pf.StringArrayVar(&optUserAgents, "user-agent", nil, "User-Agent to send, repeat to rotate")
	pf.StringVar(&optScope, "scope", "", "scope file; targets outside it are skipped")
}
