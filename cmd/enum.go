package cmd

import (
	"bufio"
	"fmt"
	"net"
	"os"
	"sort"
	"sync"

	"github.com/spf13/cobra"
)

var wordlistPath string

// defaultSubs keeps enum working without an external wordlist.
var defaultSubs = []string{
	"www", "mail", "ftp", "localhost", "webmail", "smtp", "pop", "ns1", "ns2",
	"webdisk", "admin", "api", "dev", "staging", "test", "portal", "vpn",
	"m", "blog", "shop", "secure", "cpanel", "whm", "autodiscover", "app",
	"git", "gitlab", "jenkins", "jira", "confluence", "docs", "status",
	"cdn", "assets", "static", "img", "beta", "demo", "support", "help",
}

var enumCmd = &cobra.Command{
	Use:   "enum <domain>",
	Short: "Enumerate subdomains by resolving candidates against DNS",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		words := defaultSubs
		if wordlistPath != "" {
			w, err := loadWordlist(wordlistPath)
			if err != nil {
				return err
			}
			words = w
		}
		fmt.Printf("resolving %d candidates for %s (%d workers)\n", len(words), domain, threads)

		found := enumSubdomains(domain, words)
		if len(found) == 0 {
			fmt.Println("no subdomains resolved")
			return nil
		}
		fmt.Printf("\n%-40s %s\n", "SUBDOMAIN", "ADDRESSES")
		for _, f := range found {
			fmt.Printf("%-40s %s\n", f.Name, f.Addrs)
		}
		fmt.Printf("\n%d live subdomains\n", len(found))
		return nil
	},
}

type subResult struct {
	Name  string
	Addrs string
}

func enumSubdomains(domain string, words []string) []subResult {
	var (
		wg    sync.WaitGroup
		mu    sync.Mutex
		found []subResult
		sem   = make(chan struct{}, threads)
	)
	for _, w := range words {
		wg.Add(1)
		sem <- struct{}{}
		go func(sub string) {
			defer wg.Done()
			defer func() { <-sem }()

			fqdn := sub + "." + domain
			addrs, err := net.LookupHost(fqdn)
			if err != nil || len(addrs) == 0 {
				return
			}
			mu.Lock()
			found = append(found, subResult{Name: fqdn, Addrs: joinAddrs(addrs)})
			mu.Unlock()
			if verbose {
				fmt.Printf("  [+] %s\n", fqdn)
			}
		}(w)
	}
	wg.Wait()
	sort.Slice(found, func(i, j int) bool { return found[i].Name < found[j].Name })
	return found
}

func joinAddrs(addrs []string) string {
	var sb []byte
	for i, a := range addrs {
		if i > 0 {
			sb = append(sb, ',', ' ')
		}
		sb = append(sb, a...)
	}
	return string(sb)
}

func loadWordlist(path string) ([]string, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	var words []string
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		if line := sc.Text(); line != "" {
			words = append(words, line)
		}
	}
	return words, sc.Err()
}

func init() {
	enumCmd.Flags().StringVarP(&wordlistPath, "wordlist", "w", "", "path to a subdomain wordlist, one entry per line")
	rootCmd.AddCommand(enumCmd)
}
