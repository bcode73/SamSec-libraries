package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"
	"time"

	"github.com/bcode73/SamSec-libraries/internal/engine"
	"github.com/spf13/cobra"
)

var (
	apiJSON        bool
	apiAuthorize   string
	apiAllowWrites bool
	apiToken       string
	apiEndpoint    string
	apiID          string
	apiMaxIDs      int
	apiAuditPath   string
)

// apiFinding is one result from the API assessment. Severity is a label so the
// JSON output reads the same as the other commands.
type apiFinding struct {
	Severity string `json:"severity"`
	Check    string `json:"check"`
	Target   string `json:"target"`
	Detail   string `json:"detail"`
}

var apiCmd = &cobra.Command{
	Use:   "api [host...]",
	Short: "Assess an API for common OWASP API Top 10 weaknesses",
	Long: `api inspects an HTTP API and reports its weaknesses. It runs in two modes.

By default it runs only safe, read-only detection: exposed API specifications,
GraphQL introspection, permissive CORS, risky HTTP methods, verbose error
leakage and missing rate-limit controls. Nothing is changed on the target.

Active exploitation is off until you pass --authorize. Use it on its own to
turn active testing on, or give a short note of your authorization (for example
the engagement name and date) with --authorize "SOW-123". That unlocks the
proof checks: object-level authorization (BOLA), function-level authorization
(BFLA), JWT alg:none and weak-secret acceptance, and error-based injection.
Every active request is written to an audit log stamped with that note.

State-changing tests (mass assignment) stay off until you also pass
--allow-writes, because they can modify data on the target. Test records are
marked with "samsec-test" so they are easy to find and remove.

Run this only against APIs you own or have written permission to test.`,
	RunE: func(cmd *cobra.Command, args []string) error {
		targets, err := readTargets(args)
		if err != nil {
			return err
		}
		targets, err = applyScope(targets)
		if err != nil {
			return err
		}
		if len(targets) == 0 {
			return fmt.Errorf("no in-scope targets given on the command line or stdin")
		}

		active := apiAuthorize != ""
		// Writes are the most dangerous mode, so they require an explicit
		// authorization note on top of the write flag itself.
		if apiAllowWrites && !active {
			return fmt.Errorf("--allow-writes requires --authorize with your authorization note")
		}

		opts, err := engineOptions()
		if err != nil {
			return err
		}
		client, err := engine.New(opts)
		if err != nil {
			return err
		}
		defer client.Close()

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		var audit *apiAudit
		if active {
			path := apiAuditPath
			if path == "" {
				path = "samsec-api-audit.jsonl"
			}
			audit, err = apiOpenAudit(path, apiAuthorize)
			if err != nil {
				return err
			}
			defer audit.close()
			fmt.Printf("active testing enabled, authorized by: %q\n", apiAuthorize)
			fmt.Printf("audit log: %s\n", path)
			if apiAllowWrites {
				fmt.Println("write tests enabled: the target may be modified")
			}
			if optScope == "" {
				fmt.Fprintln(os.Stderr, "notice: no --scope set, every given target will be tested actively")
			}
		}

		var findings []apiFinding
		for _, host := range targets {
			base := resolveBase(ctx, client, host)
			if base == "" {
				fmt.Fprintf(os.Stderr, "no HTTP response from %s, skipping\n", host)
				continue
			}
			findings = append(findings, apiDetect(ctx, client, base)...)
			if active {
				findings = append(findings, apiExploit(ctx, client, audit, base, apiAllowWrites)...)
			}
		}

		apiSortFindings(findings)
		return apiEmit(findings)
	},
}

// apiDetect runs the safe, read-only checks against a resolved base URL.
func apiDetect(ctx context.Context, client *engine.Client, base string) []apiFinding {
	var out []apiFinding
	out = append(out, apiCheckSpecs(ctx, client, base)...)
	out = append(out, apiCheckGraphQL(ctx, client, base)...)
	out = append(out, apiCheckCORS(ctx, client, base)...)
	out = append(out, apiCheckMethods(ctx, client, base)...)
	out = append(out, apiCheckErrorLeak(ctx, client, base)...)
	out = append(out, apiCheckRateLimit(ctx, client, base)...)
	return out
}

var apiSpecPaths = []string{
	"/swagger.json", "/openapi.json", "/v3/api-docs", "/swagger/v1/swagger.json",
	"/api-docs", "/.well-known/openapi.json", "/api/swagger.json", "/openapi.yaml",
}

func apiCheckSpecs(ctx context.Context, client *engine.Client, base string) []apiFinding {
	var out []apiFinding
	for _, p := range apiSpecPaths {
		resp, err := client.Get(ctx, base+p)
		if err != nil || resp.StatusCode != http.StatusOK || !apiLooksLikeSpec(resp.Body) {
			continue
		}
		detail := "An API specification is publicly readable at " + base + p + "."
		if n := apiCountEndpoints(resp.Body); n > 0 {
			detail += fmt.Sprintf(" It maps %d endpoints for an attacker.", n)
		}
		out = append(out, apiFinding{sevLow.String(), "Exposed API specification", base + p, detail})
	}
	return out
}

var apiGraphQLPaths = []string{"/graphql", "/api/graphql", "/v1/graphql", "/query"}

func apiCheckGraphQL(ctx context.Context, client *engine.Client, base string) []apiFinding {
	var out []apiFinding
	body := []byte(`{"query":"query{__schema{queryType{name}}}"}`)
	for _, p := range apiGraphQLPaths {
		resp, err := apiSend(ctx, client, nil, "", http.MethodPost, base+p, body,
			map[string]string{"Content-Type": "application/json"})
		if err != nil || resp.StatusCode != http.StatusOK {
			continue
		}
		if bytes.Contains(resp.Body, []byte("__schema")) || bytes.Contains(resp.Body, []byte(`"queryType"`)) {
			out = append(out, apiFinding{sevMedium.String(), "GraphQL introspection enabled", base + p,
				"The schema can be downloaded in full through introspection, which exposes every type, query and mutation."})
		}
	}
	return out
}

func apiCheckCORS(ctx context.Context, client *engine.Client, base string) []apiFinding {
	const testOrigin = "https://samsec-cors-probe.example"
	resp, err := apiSend(ctx, client, nil, "", http.MethodGet, base+"/",
		nil, map[string]string{"Origin": testOrigin})
	if err != nil {
		return nil
	}
	sev, detail := apiCORSVerdict(resp.Header.Get("Access-Control-Allow-Origin"),
		resp.Header.Get("Access-Control-Allow-Credentials"), testOrigin)
	if sev == "" {
		return nil
	}
	return []apiFinding{{sev, "Permissive CORS policy", base, detail}}
}

func apiCheckMethods(ctx context.Context, client *engine.Client, base string) []apiFinding {
	resp, err := apiSend(ctx, client, nil, "", http.MethodOptions, base+"/", nil, nil)
	if err != nil {
		return nil
	}
	allow := strings.ToUpper(resp.Header.Get("Allow") + "," + resp.Header.Get("Access-Control-Allow-Methods"))
	var out []apiFinding
	if strings.Contains(allow, "TRACE") {
		out = append(out, apiFinding{sevMedium.String(), "HTTP TRACE enabled", base,
			"TRACE is advertised, which enables cross-site tracing and can reflect sensitive headers."})
	}
	return out
}

var apiErrorSignatures = []string{
	"Traceback (most recent call last)", "goroutine ", "SQLSTATE", "ORA-",
	"You have an error in your SQL syntax", "Fatal error:", "Warning: ",
	"java.lang.", "at java.", "System.Exception", "org.springframework",
}

func apiCheckErrorLeak(ctx context.Context, client *engine.Client, base string) []apiFinding {
	// A quoted, encoded path tends to trip naive parsers into a stack trace.
	resp, err := client.Get(ctx, base+"/%27%22%3E/samsec-probe")
	if err != nil {
		return nil
	}
	if sig, ok := apiMatchError(resp.Body); ok {
		return []apiFinding{{sevMedium.String(), "Verbose error leakage", base,
			"The server returned an internal error signature (" + sig + "), leaking stack or framework detail."}}
	}
	return nil
}

func apiCheckRateLimit(ctx context.Context, client *engine.Client, base string) []apiFinding {
	resp, err := client.Get(ctx, base+"/")
	if err != nil {
		return nil
	}
	for _, h := range []string{"RateLimit-Limit", "X-RateLimit-Limit", "X-Rate-Limit-Limit", "Retry-After"} {
		if resp.Header.Get(h) != "" {
			return nil
		}
	}
	return []apiFinding{{sevInfo.String(), "No rate limit headers", base,
		"No rate-limit headers were observed, so brute force and scraping may be unthrottled. Confirm server-side limits."}}
}

// apiLooksLikeSpec reports whether a body is an OpenAPI or Swagger document.
func apiLooksLikeSpec(body []byte) bool {
	return bytes.Contains(body, []byte(`"swagger"`)) ||
		bytes.Contains(body, []byte(`"openapi"`)) ||
		bytes.HasPrefix(bytes.TrimSpace(body), []byte("swagger:")) ||
		bytes.HasPrefix(bytes.TrimSpace(body), []byte("openapi:"))
}

// apiCountEndpoints counts the paths in a JSON OpenAPI document, or returns 0
// when the body is not JSON or has no paths object.
func apiCountEndpoints(body []byte) int {
	var doc struct {
		Paths map[string]json.RawMessage `json:"paths"`
	}
	if json.Unmarshal(body, &doc) != nil {
		return 0
	}
	return len(doc.Paths)
}

// apiCORSVerdict classifies a CORS response. It returns an empty severity when
// the policy is safe.
func apiCORSVerdict(acao, acac, testOrigin string) (string, string) {
	creds := strings.EqualFold(strings.TrimSpace(acac), "true")
	switch {
	case acao == testOrigin && creds:
		return sevHigh.String(), "The server reflects an arbitrary Origin and allows credentials, so any site can read authenticated responses."
	case acao == testOrigin:
		return sevMedium.String(), "The server reflects an arbitrary Origin in Access-Control-Allow-Origin, trusting any site."
	case acao == "*" && creds:
		return sevHigh.String(), "Access-Control-Allow-Origin is * together with credentials, an invalid and unsafe combination."
	case acao == "*":
		return sevLow.String(), "Access-Control-Allow-Origin is * so any site can read non-credentialed responses. Confirm this is intended."
	}
	return "", ""
}

// apiMatchError returns the first internal-error signature found in a body.
func apiMatchError(body []byte) (string, bool) {
	for _, sig := range apiErrorSignatures {
		if bytes.Contains(body, []byte(sig)) {
			return sig, true
		}
	}
	return "", false
}

// apiAudit appends one JSON line per active request so an engagement has a
// record of exactly what was sent and when.
type apiAudit struct {
	mu   sync.Mutex
	file *os.File
	note string
}

func apiOpenAudit(path, note string) (*apiAudit, error) {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0644)
	if err != nil {
		return nil, fmt.Errorf("open audit log: %w", err)
	}
	return &apiAudit{file: f, note: note}, nil
}

func (a *apiAudit) log(test, method, url string, status int) {
	if a == nil {
		return
	}
	entry := struct {
		Time          string `json:"time"`
		Authorization string `json:"authorization"`
		Test          string `json:"test"`
		Method        string `json:"method"`
		URL           string `json:"url"`
		Status        int    `json:"status"`
	}{time.Now().UTC().Format(time.RFC3339), a.note, test, method, url, status}

	a.mu.Lock()
	defer a.mu.Unlock()
	line, _ := json.Marshal(entry)
	a.file.Write(append(line, '\n'))
}

func (a *apiAudit) close() {
	if a != nil && a.file != nil {
		a.file.Close()
	}
}

// apiSend issues a request with an arbitrary method, body and headers through
// the shared engine, recording it to the audit log when one is supplied.
func apiSend(ctx context.Context, client *engine.Client, audit *apiAudit, test, method, url string, body []byte, headers map[string]string) (*engine.Response, error) {
	var reader *bytes.Reader
	if len(body) > 0 {
		reader = bytes.NewReader(body)
	}
	var req *http.Request
	var err error
	if reader != nil {
		req, err = http.NewRequestWithContext(ctx, method, url, reader)
	} else {
		req, err = http.NewRequestWithContext(ctx, method, url, nil)
	}
	if err != nil {
		return nil, err
	}
	for k, v := range headers {
		req.Header.Set(k, v)
	}
	resp, err := client.Do(req)
	status := 0
	if resp != nil {
		status = resp.StatusCode
	}
	audit.log(test, method, url, status)
	return resp, err
}

func apiSortFindings(f []apiFinding) {
	sort.SliceStable(f, func(i, j int) bool {
		return parseSeverity(f[i].Severity) > parseSeverity(f[j].Severity)
	})
}

func apiEmit(findings []apiFinding) error {
	if apiJSON {
		enc := json.NewEncoder(os.Stdout)
		for _, f := range findings {
			if err := enc.Encode(f); err != nil {
				return err
			}
		}
		return nil
	}
	if len(findings) == 0 {
		fmt.Println("no issues found")
		return nil
	}
	for _, f := range findings {
		fmt.Printf("[%-8s] %s  %s\n    %s\n", strings.ToLower(f.Severity), f.Check, f.Target, f.Detail)
	}
	return nil
}

func init() {
	apiCmd.Flags().BoolVar(&apiJSON, "json", false, "emit one JSON object per line")
	apiCmd.Flags().StringVar(&apiAuthorize, "authorize", "", "enable active tests; optionally give a note, e.g. --authorize \"SOW-123\"")
	// Allow a bare --authorize to turn active testing on. A value is still
	// accepted (--authorize "note") and recorded in the audit log; without one
	// we record this placeholder so the attestation is never silently empty.
	apiCmd.Flags().Lookup("authorize").NoOptDefVal = "authorized (no note given)"
	apiCmd.Flags().BoolVar(&apiAllowWrites, "allow-writes", false, "enable state-changing tests (needs --authorize)")
	apiCmd.Flags().StringVar(&apiToken, "token", "", "bearer token for authenticated tests")
	apiCmd.Flags().StringVar(&apiEndpoint, "endpoint", "", "endpoint template with {id} for BOLA and injection, e.g. https://t/api/orders/{id}")
	apiCmd.Flags().StringVar(&apiID, "id", "", "a valid object id you are authorized to read, used as the BOLA baseline")
	apiCmd.Flags().IntVar(&apiMaxIDs, "max-ids", 5, "maximum object ids to try during BOLA")
	apiCmd.Flags().StringVar(&apiAuditPath, "audit", "", "audit log path for active requests (default samsec-api-audit.jsonl)")
	rootCmd.AddCommand(apiCmd)
}
