package cli

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"sort"
	"strconv"
	"strings"
	"sync"
	"syscall"

	"github.com/bcode73/SamSec-libraries/internal/engine"
	"github.com/spf13/cobra"
)

var (
	fuzzJSON         bool
	fuzzWordlistPath string
	fuzzMatch        string
)

// fuzzDefaultMatch covers the status codes that usually indicate a path exists,
// including redirects and auth-gated resources. 404 is deliberately absent.
const fuzzDefaultMatch = "200,201,204,301,302,307,401,403"

// fuzzWordlist is the built-in list of commonly interesting paths. It leans
// toward admin panels, API roots, VCS and config leaks, and status endpoints,
// which are the paths worth knowing about on an unfamiliar web root.
var fuzzWordlist = []string{
	"admin", "administrator", "login", "api", "api/v1", "graphql",
	"config", "config.php", "backup", "backup.zip", ".git/", ".env",
	"dashboard", "wp-admin", "wp-login.php", "phpmyadmin", "server-status",
	"actuator", "actuator/health", "metrics", "robots.txt", "sitemap.xml",
	".well-known/security.txt", "uploads", "upload", "test", "dev", "staging",
	"old", "tmp", "temp", "debug", "console", "swagger", "swagger.json",
	"openapi.json", ".svn/", ".ds_store", "readme", "install", "setup",
	"phpinfo.php", "status", "health", "info", "v1", "v2", "static", "assets",
	"files", "download", "private", "internal", "secret", "data", "db", "sql",
	"logs", "log",
}

// fuzzResult is a single path that matched the configured status set.
type fuzzResult struct {
	URL    string `json:"url"`
	Status int    `json:"status"`
	Length int    `json:"content_length"`
}

var fuzzCmd = &cobra.Command{
	Use:   "fuzz [host...]",
	Short: "Brute-force paths against a web root to find hidden content",
	Long: `fuzz requests a list of paths against each target's web root and reports
the ones that exist. It is built for content and endpoint discovery: admin
panels, API roots, exposed VCS or config files, and status endpoints.

Targets come from the arguments or, when none are given, from standard input,
so fuzz fits into a pipeline:

  samsec enum example.com | samsec fuzz --json | jq .

A path counts as found when its response status is in the match set (default
` + fuzzDefaultMatch + `), which hides 404s and other noise. Replace the built-in
wordlist with --wordlist, one path per line.

Run fuzz only against systems you own or have written permission to test.`,
	RunE: fuzzRun,
}

func fuzzRun(cmd *cobra.Command, args []string) error {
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

	match, err := fuzzParseMatch(fuzzMatch)
	if err != nil {
		return err
	}

	paths := fuzzWordlist
	if fuzzWordlistPath != "" {
		paths, err = fuzzLoadWordlist(fuzzWordlistPath)
		if err != nil {
			return err
		}
		if len(paths) == 0 {
			return fmt.Errorf("wordlist %q is empty", fuzzWordlistPath)
		}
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

	results := fuzzScan(ctx, client, targets, paths, match)
	sort.Slice(results, func(i, j int) bool { return results[i].URL < results[j].URL })

	if fuzzJSON {
		enc := json.NewEncoder(os.Stdout)
		for _, r := range results {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}
	for _, r := range results {
		fmt.Printf("%-6d  %-8d  %s\n", r.Status, r.Length, r.URL)
	}
	return nil
}

// fuzzScan resolves each target to a working base URL, then requests every path
// against those bases concurrently, bounded by the threads global.
func fuzzScan(ctx context.Context, client *engine.Client, targets, paths []string, match map[int]bool) []fuzzResult {
	var bases []string
	for _, t := range targets {
		base := resolveBase(ctx, client, t)
		if base == "" {
			if verbose {
				fmt.Fprintf(os.Stderr, "no working base URL, skipping: %s\n", t)
			}
			continue
		}
		bases = append(bases, base)
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []fuzzResult
		sem     = make(chan struct{}, threads)
	)
	for _, base := range bases {
		for _, path := range paths {
			if ctx.Err() != nil {
				break
			}
			url := base + "/" + path
			wg.Add(1)
			sem <- struct{}{}
			go func(url string) {
				defer wg.Done()
				defer func() { <-sem }()
				resp, err := client.Get(ctx, url)
				if err != nil || !match[resp.StatusCode] {
					return
				}
				mu.Lock()
				results = append(results, fuzzResult{
					URL:    resp.FinalURL,
					Status: resp.StatusCode,
					Length: len(resp.Body),
				})
				mu.Unlock()
			}(url)
		}
	}
	wg.Wait()
	return results
}

// fuzzParseMatch turns a comma-separated list of status codes into a set.
func fuzzParseMatch(raw string) (map[int]bool, error) {
	set := make(map[int]bool)
	for _, field := range strings.Split(raw, ",") {
		field = strings.TrimSpace(field)
		if field == "" {
			continue
		}
		code, err := strconv.Atoi(field)
		if err != nil {
			return nil, fmt.Errorf("invalid status code %q in --match", field)
		}
		set[code] = true
	}
	if len(set) == 0 {
		return nil, fmt.Errorf("--match lists no status codes")
	}
	return set, nil
}

// fuzzLoadWordlist reads a wordlist file into a path slice.
func fuzzLoadWordlist(path string) ([]string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	return fuzzParseWordlist(data), nil
}

// fuzzParseWordlist extracts one path per line, dropping blank lines, comments,
// and any leading slash so paths join cleanly onto a base URL.
func fuzzParseWordlist(data []byte) []string {
	var paths []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		paths = append(paths, strings.TrimPrefix(line, "/"))
	}
	return paths
}

func init() {
	fuzzCmd.Flags().BoolVar(&fuzzJSON, "json", false, "emit one JSON object per line")
	fuzzCmd.Flags().StringVar(&fuzzWordlistPath, "wordlist", "", "path wordlist file, one per line, replaces the built-in list")
	fuzzCmd.Flags().StringVar(&fuzzMatch, "match", fuzzDefaultMatch, "comma-separated status codes that count as found")
	rootCmd.AddCommand(fuzzCmd)
}
