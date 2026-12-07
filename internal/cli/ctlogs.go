package cli

import (
	"encoding/json"
	"fmt"
	"net/http"
	"strings"
	"time"
)

type crtshEntry struct {
	NameValue string `json:"name_value"`
}

// ctLogSubdomains pulls subdomains from crt.sh certificate transparency logs.
// It needs no API key. Any failure returns nil so the caller still has the
// wordlist results to work with.
func ctLogSubdomains(domain string) []string {
	url := fmt.Sprintf("https://crt.sh/?q=%%25.%s&output=json", domain)
	req, _ := http.NewRequest("GET", url, nil)
	req.Header.Set("User-Agent", "samsec-recon")

	client := &http.Client{Timeout: 20 * time.Second}
	resp, err := client.Do(req)
	if err != nil {
		return nil
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return nil
	}

	var entries []crtshEntry
	if err := json.NewDecoder(resp.Body).Decode(&entries); err != nil {
		return nil
	}

	seen := map[string]struct{}{}
	for _, e := range entries {
		for _, name := range strings.Split(e.NameValue, "\n") {
			name = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(name)), "*.")
			if name == "" || strings.ContainsAny(name, " @") {
				continue
			}
			if name == domain || strings.HasSuffix(name, "."+domain) {
				seen[name] = struct{}{}
			}
		}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	return out
}
