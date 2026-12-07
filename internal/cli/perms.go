package cli

import (
	"bufio"
	"context"
	"encoding/json"
	"fmt"
	"math/rand"
	"net"
	"os"
	"os/signal"
	"sort"
	"strings"
	"sync"
	"syscall"

	"github.com/spf13/cobra"
)

var (
	permsJSON     bool
	permsWordlist string
)

// permsTokens is the built-in candidate list. It leans on environment,
// infrastructure and tooling names that commonly leak internal hosts so the
// command is useful without an external wordlist.
var permsTokens = []string{
	"dev", "staging", "stage", "test", "qa", "uat", "prod", "api", "api-dev",
	"api-staging", "admin", "app", "apps", "internal", "vpn", "mail", "smtp",
	"git", "gitlab", "portal", "beta", "demo", "cdn", "assets", "auth", "sso",
	"dashboard", "grafana", "kibana", "jenkins", "jira", "confluence", "docs",
	"status", "metrics", "old", "new", "backup", "db", "mysql", "redis",
	"mobile", "m", "web", "www", "ns1", "ns2", "mx", "secure", "static",
	"media", "files", "store", "shop", "blog", "support", "help", "dev2",
	"test2", "v1", "v2",
}

var permsCmd = &cobra.Command{
	Use:   "perms <domain>",
	Short: "Generate and resolve subdomain permutations with wildcard filtering",
	Long: `perms builds subdomain candidates from a built-in token list (optionally
extended with a wordlist), resolves them against DNS concurrently, and prints
the ones that answer. A wildcard DNS record is detected up front so candidates
that only resolve because the zone catches everything are filtered out.

When the domain is already a subdomain (three or more labels) its left-most
label is also permuted onto the parent zone, which surfaces siblings like
api2, api-dev and dev-api next to a known api host.

Run perms only against domains you own or have written authorization to test.`,
	Args: cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := strings.TrimSpace(args[0])
		if domain == "" {
			return fmt.Errorf("empty domain")
		}

		var extra []string
		if permsWordlist != "" {
			w, err := permsLoadWordlist(permsWordlist)
			if err != nil {
				return err
			}
			extra = w
		}

		candidates := permsGenerate(domain, extra)
		candidates, err := applyScope(candidates)
		if err != nil {
			return err
		}
		if len(candidates) == 0 {
			fmt.Println("no candidates to resolve")
			return nil
		}

		ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
		defer stop()

		// A wildcard zone answers for any label, so capture its address set and
		// treat candidates resolving to exactly that set as false positives.
		wildcard := permsWildcardIPs(ctx, domain)
		if verbose && len(wildcard) > 0 {
			fmt.Fprintf(os.Stderr, "wildcard DNS detected: %s\n", strings.Join(wildcard, ", "))
		}

		results := permsResolve(ctx, candidates, wildcard)
		sort.Slice(results, func(i, j int) bool { return results[i].Name < results[j].Name })

		return permsReport(os.Stdout, results)
	},
}

// permsResult is one live candidate and its resolved addresses.
type permsResult struct {
	Name  string   `json:"name"`
	Addrs []string `json:"addrs"`
}

// permsGenerate produces deduplicated, non-empty subdomain candidates for the
// domain. It is pure so it can be exercised without touching DNS: the built-in
// tokens plus any extra tokens become <token>.<domain>, and a domain that is
// already a subdomain additionally contributes left-most-label permutations
// grafted onto its parent zone.
func permsGenerate(domain string, tokens []string) []string {
	domain = strings.Trim(strings.TrimSpace(domain), ".")
	if domain == "" {
		return nil
	}

	var (
		out  []string
		seen = map[string]struct{}{}
	)
	add := func(c string) {
		c = strings.Trim(strings.TrimSpace(c), ".")
		if c == "" || c == domain {
			return
		}
		if _, ok := seen[c]; ok {
			return
		}
		seen[c] = struct{}{}
		out = append(out, c)
	}

	for _, tok := range append(append([]string{}, permsTokens...), tokens...) {
		tok = strings.Trim(strings.TrimSpace(tok), ".")
		if tok == "" {
			continue
		}
		add(tok + "." + domain)
	}

	// For an existing subdomain, permute its left-most label onto the parent so
	// discovering api.example.com also probes api2/api-dev/... .example.com.
	if labels := strings.Split(domain, "."); len(labels) >= 3 {
		leftmost := labels[0]
		parent := strings.Join(labels[1:], ".")
		for _, perm := range []string{
			leftmost + "2",
			leftmost + "-dev",
			leftmost + "-staging",
			"dev-" + leftmost,
		} {
			add(perm + "." + parent)
		}
	}

	return out
}

// permsWildcardIPs resolves a label that should never exist. An answer means
// the zone is a wildcard, and the sorted address set is returned for later
// comparison; anything else yields nil.
func permsWildcardIPs(ctx context.Context, domain string) []string {
	label := fmt.Sprintf("zzqx-%d-nope.%s", rand.Intn(1_000_000), domain)
	addrs, err := permsLookup(ctx, label)
	if err != nil || len(addrs) == 0 {
		return nil
	}
	sort.Strings(addrs)
	return addrs
}

// permsResolve looks up every candidate concurrently, bounded by the threads
// global, dropping ones that fail to resolve or that match the wildcard set.
func permsResolve(ctx context.Context, candidates, wildcard []string) []permsResult {
	workers := threads
	if workers < 1 {
		workers = 1
	}

	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []permsResult
		sem     = make(chan struct{}, workers)
	)

	for _, c := range candidates {
		if ctx.Err() != nil {
			break
		}
		wg.Add(1)
		sem <- struct{}{}
		go func(name string) {
			defer wg.Done()
			defer func() { <-sem }()

			addrs, err := permsLookup(ctx, name)
			if err != nil || len(addrs) == 0 {
				return
			}
			sort.Strings(addrs)
			if permsEqualIPs(addrs, wildcard) {
				return
			}

			mu.Lock()
			results = append(results, permsResult{Name: name, Addrs: addrs})
			mu.Unlock()
			if verbose {
				fmt.Fprintf(os.Stderr, "  [+] %s\n", name)
			}
		}(c)
	}
	wg.Wait()
	return results
}

// permsLookup resolves host while honoring cancellation of ctx.
func permsLookup(ctx context.Context, host string) ([]string, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	return net.LookupHost(host)
}

// permsEqualIPs reports whether two already-sorted address sets are identical.
func permsEqualIPs(a, b []string) bool {
	if len(a) != len(b) || len(a) == 0 {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func permsReport(w *os.File, results []permsResult) error {
	if permsJSON {
		enc := json.NewEncoder(w)
		for _, r := range results {
			if err := enc.Encode(r); err != nil {
				return err
			}
		}
		return nil
	}

	for _, r := range results {
		fmt.Fprintf(w, "%-40s %s\n", r.Name, strings.Join(r.Addrs, ", "))
	}
	fmt.Fprintf(w, "\n%d live subdomains\n", len(results))
	return nil
}

// permsLoadWordlist reads extra tokens, one per line, skipping blanks and
// comment lines so a shared wordlist can carry annotations.
func permsLoadWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var tokens []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		tokens = append(tokens, line)
	}
	return tokens, sc.Err()
}

func init() {
	permsCmd.Flags().BoolVar(&permsJSON, "json", false, "emit one JSON object per line instead of a table")
	permsCmd.Flags().StringVarP(&permsWordlist, "wordlist", "w", "", "path to extra tokens, one per line, # for comments")
	rootCmd.AddCommand(permsCmd)
}
