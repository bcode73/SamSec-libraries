package cli

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"sync"
	"syscall"

	"github.com/bcode73/SamSec-libraries/internal/engine"
	"github.com/spf13/cobra"
)

var exposeJSON bool

// exposureCheck probes one path and decides, from the response, whether it
// exposes something it should not. The match function keeps each check specific
// so a custom 404 page does not trigger a false positive.
type exposureCheck struct {
	name     string
	path     string
	severity severity
	detail   string
	match    func(*engine.Response) bool
}

func status200(r *engine.Response) bool { return r.StatusCode == 200 }

func bodyContains(sub string) func(*engine.Response) bool {
	needle := []byte(sub)
	return func(r *engine.Response) bool {
		return r.StatusCode == 200 && bytes.Contains(r.Body, needle)
	}
}

var envLineRe = regexp.MustCompile(`(?m)^[A-Z][A-Z0-9_]+=`)

var exposureChecks = []exposureCheck{
	{"Exposed .git repository", "/.git/config", sevHigh,
		"A readable .git directory lets an attacker reconstruct your source code.",
		bodyContains("[core]")},
	{"Exposed .git HEAD", "/.git/HEAD", sevHigh,
		"The .git directory is served, which can leak the full repository history.",
		bodyContains("ref: refs/")},
	{"Exposed .env file", "/.env", sevCritical,
		"The environment file is public and usually holds database and API credentials.",
		func(r *engine.Response) bool {
			return r.StatusCode == 200 && !bytes.Contains(bytes.ToLower(r.Body), []byte("<html")) && envLineRe.Match(r.Body)
		}},
	{"Exposed phpinfo()", "/phpinfo.php", sevMedium,
		"phpinfo() reveals server paths, modules and configuration useful for attacks.",
		bodyContains("phpinfo()")},
	{"Apache server-status open", "/server-status", sevMedium,
		"mod_status exposes live requests and client addresses to anyone.",
		bodyContains("Apache Server Status")},
	{"Directory listing enabled", "/", sevLow,
		"Automatic directory listing exposes files that were not meant to be browsed.",
		func(r *engine.Response) bool {
			return r.StatusCode == 200 &&
				(bytes.Contains(r.Body, []byte("<title>Index of /")) || bytes.Contains(r.Body, []byte("Directory listing for")))
		}},
	{"Exposed API schema", "/swagger.json", sevLow,
		"A public API schema maps every endpoint and parameter for an attacker.",
		func(r *engine.Response) bool {
			return r.StatusCode == 200 && (bytes.Contains(r.Body, []byte(`"swagger"`)) || bytes.Contains(r.Body, []byte(`"openapi"`)))
		}},
	{"Exposed OpenAPI schema", "/openapi.json", sevLow,
		"A public API schema maps every endpoint and parameter for an attacker.",
		func(r *engine.Response) bool {
			return r.StatusCode == 200 && (bytes.Contains(r.Body, []byte(`"openapi"`)) || bytes.Contains(r.Body, []byte(`"swagger"`)))
		}},
	{"Exposed .DS_Store", "/.DS_Store", sevLow,
		"A .DS_Store file leaks the names of files in the directory.",
		func(r *engine.Response) bool {
			return r.StatusCode == 200 && bytes.HasPrefix(r.Body, []byte{0, 0, 0, 1, 'B', 'u', 'd', '1'})
		}},
	{"Exposed environment backup", "/.env.bak", sevHigh,
		"A backup of the environment file is public and may hold live credentials.",
		func(r *engine.Response) bool { return r.StatusCode == 200 && envLineRe.Match(r.Body) }},
	{"Exposed SQL dump", "/backup.sql", sevHigh,
		"A database dump is downloadable from the web root.",
		func(r *engine.Response) bool {
			return r.StatusCode == 200 && bytes.Contains(bytes.ToUpper(r.Body), []byte("INSERT INTO"))
		}},
	{"Exposed WordPress config backup", "/wp-config.php.bak", sevCritical,
		"A wp-config backup exposes the database password in plain text.",
		bodyContains("DB_PASSWORD")},
}

// exposureFinding is one confirmed exposure on a host.
type exposureFinding struct {
	Severity string `json:"severity"`
	Name     string `json:"name"`
	URL      string `json:"url"`
	Detail   string `json:"detail"`
}

var exposeCmd = &cobra.Command{
	Use:   "expose [host...]",
	Short: "Check hosts for exposed files and common misconfigurations",
	Long: `expose requests a set of sensitive paths (.git, .env, backups, API
schemas, phpinfo and more) and reports only the ones that are genuinely exposed.
Hosts come from the arguments or standard input.`,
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

		var findings []exposureFinding
		for _, host := range targets {
			findings = append(findings, checkExposures(ctx, client, host)...)
		}
		if len(findings) == 0 {
			if !exposeJSON {
				fmt.Println("no exposures found")
			}
			return nil
		}
		if exposeJSON {
			enc := json.NewEncoder(os.Stdout)
			for _, f := range findings {
				_ = enc.Encode(f)
			}
			return nil
		}
		for _, f := range findings {
			fmt.Printf("[%-8s] %s\n    %s\n", strings.ToLower(f.Severity), f.URL, f.Name)
		}
		return nil
	},
}

// checkExposures resolves the working scheme for a host, then runs every check
// against it concurrently.
func checkExposures(ctx context.Context, client *engine.Client, host string) []exposureFinding {
	base := resolveBase(ctx, client, host)
	if base == "" {
		return nil
	}

	var (
		wg       sync.WaitGroup
		mu       sync.Mutex
		findings []exposureFinding
		sem      = make(chan struct{}, threads)
	)
	for _, check := range exposureChecks {
		wg.Add(1)
		sem <- struct{}{}
		go func(c exposureCheck) {
			defer wg.Done()
			defer func() { <-sem }()

			resp, err := client.Get(ctx, base+c.path)
			if err != nil || !c.match(resp) {
				return
			}
			mu.Lock()
			findings = append(findings, exposureFinding{
				Severity: c.severity.String(),
				Name:     c.name,
				URL:      base + c.path,
				Detail:   c.detail,
			})
			mu.Unlock()
		}(check)
	}
	wg.Wait()
	return findings
}

func resolveBase(ctx context.Context, client *engine.Client, host string) string {
	for _, url := range candidateURLs(host) {
		if _, err := client.Get(ctx, url); err == nil {
			return strings.TrimRight(url, "/")
		}
	}
	return ""
}

func init() {
	exposeCmd.Flags().BoolVar(&exposeJSON, "json", false, "emit one JSON object per line")
	rootCmd.AddCommand(exposeCmd)
}
