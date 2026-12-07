package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/signal"
	"regexp"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/bcode73/SamSec-libraries/internal/engine"
	"github.com/bcode73/SamSec-libraries/internal/fingerprint"
	"github.com/spf13/cobra"
)

var probeJSON bool

// ProbeResult is the outcome of probing a single host over HTTP(S).
type ProbeResult struct {
	URL    string               `json:"url"`
	Status int                  `json:"status"`
	Title  string               `json:"title,omitempty"`
	Server string               `json:"server,omitempty"`
	Length int                  `json:"content_length"`
	Tech   []fingerprint.Result `json:"tech,omitempty"`
}

var titleRe = regexp.MustCompile(`(?is)<title[^>]*>(.*?)</title>`)

var probeCmd = &cobra.Command{
	Use:   "probe [host...]",
	Short: "Probe hosts over HTTP and fingerprint the technology stack",
	Long: `probe sends an HTTP request to each host and reports the status, page
title, server and detected technologies. Hosts come from the arguments or, when
none are given, from standard input, so probe fits into a pipeline:

  samsec enum example.com | samsec probe --json | jq .

Bare domains and full URLs are both accepted.`,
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

		results := probeHosts(ctx, client, targets)
		sort.Slice(results, func(i, j int) bool { return results[i].URL < results[j].URL })

		if probeJSON {
			enc := json.NewEncoder(os.Stdout)
			for _, r := range results {
				_ = enc.Encode(r)
			}
			return nil
		}
		for _, r := range results {
			fmt.Printf("%-3d  %-45s  %s\n", r.Status, r.URL, techSummary(r))
		}
		return nil
	},
}

// probeHosts probes every target concurrently and returns only the ones that
// answered.
func probeHosts(ctx context.Context, client *engine.Client, targets []string) []ProbeResult {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []ProbeResult
		sem     = make(chan struct{}, threads)
	)
	for _, t := range targets {
		wg.Add(1)
		sem <- struct{}{}
		go func(target string) {
			defer wg.Done()
			defer func() { <-sem }()
			if r, ok := probeHost(ctx, client, target); ok {
				mu.Lock()
				results = append(results, r)
				mu.Unlock()
			}
		}(t)
	}
	wg.Wait()
	return results
}

// probeHost tries HTTPS first, then HTTP, and returns the first response.
func probeHost(ctx context.Context, client *engine.Client, target string) (ProbeResult, bool) {
	for _, url := range candidateURLs(target) {
		resp, err := client.Get(ctx, url)
		if err != nil {
			continue
		}
		return ProbeResult{
			URL:    resp.FinalURL,
			Status: resp.StatusCode,
			Title:  extractTitle(resp.Body),
			Server: resp.Header.Get("Server"),
			Length: len(resp.Body),
			Tech:   fingerprint.Detect(resp.Header, resp.Body),
		}, true
	}
	return ProbeResult{}, false
}

func candidateURLs(target string) []string {
	if strings.HasPrefix(target, "http://") || strings.HasPrefix(target, "https://") {
		return []string{target}
	}
	return []string{"https://" + target, "http://" + target}
}

func extractTitle(body []byte) string {
	m := titleRe.FindSubmatch(body)
	if m == nil {
		return ""
	}
	title := strings.TrimSpace(string(m[1]))
	title = strings.Join(strings.Fields(title), " ")
	if len(title) > 80 {
		title = title[:80] + "..."
	}
	return title
}

func techSummary(r ProbeResult) string {
	parts := make([]string, 0, len(r.Tech)+1)
	if r.Server != "" {
		parts = append(parts, r.Server)
	}
	for _, t := range r.Tech {
		if t.Version != "" {
			parts = append(parts, t.Name+" "+t.Version)
		} else {
			parts = append(parts, t.Name)
		}
	}
	line := strings.Join(parts, ", ")
	if r.Title != "" {
		if line != "" {
			return "[" + r.Title + "] " + line
		}
		return "[" + r.Title + "]"
	}
	return line
}

// readTargets returns args when present, otherwise one host per line from stdin.
func readTargets(args []string) ([]string, error) {
	if len(args) > 0 {
		return args, nil
	}
	info, err := os.Stdin.Stat()
	if err != nil || info.Mode()&os.ModeCharDevice != 0 {
		return nil, nil // nothing piped in
	}
	var targets []string
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		if line := strings.TrimSpace(sc.Text()); line != "" {
			targets = append(targets, line)
		}
	}
	return targets, sc.Err()
}

func init() {
	probeCmd.Flags().BoolVar(&probeJSON, "json", false, "emit one JSON object per line")
	rootCmd.AddCommand(probeCmd)
}
