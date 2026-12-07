package cli

import (
	"fmt"
	"io"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"

	"github.com/spf13/cobra"
)

// takeoverSig identifies an unclaimed third-party service. A subdomain is
// vulnerable when its CNAME points at one of cnameMatch and the service returns
// fingerprint, the text it serves for a resource that no longer exists.
type takeoverSig struct {
	Service     string
	CNAMEMatch  []string
	Fingerprint string
}

// Drawn from the can-i-take-over-xyz project, limited to the services we see
// dangling most often. Azure has no reliable body fingerprint, so it relies on
// the NXDOMAIN check below instead.
var takeoverSigs = []takeoverSig{
	{"GitHub Pages", []string{"github.io"}, "There isn't a GitHub Pages site here"},
	{"AWS S3", []string{"s3.amazonaws.com", "s3-website"}, "NoSuchBucket"},
	{"Heroku", []string{"herokuapp.com", "herokudns.com"}, "No such app"},
	{"Shopify", []string{"myshopify.com"}, "Sorry, this shop is currently unavailable"},
	{"Fastly", []string{"fastly.net"}, "Fastly error: unknown domain"},
	{"Pantheon", []string{"pantheonsite.io"}, "The gods are wise, but do not know of the site which you seek"},
	{"Tumblr", []string{"domains.tumblr.com"}, "Whatever you were looking for doesn't currently exist at this address"},
	{"WordPress", []string{"wordpress.com"}, "Do you want to register"},
	{"Ghost", []string{"ghost.io"}, "The thing you were looking for is no longer here"},
	{"Surge.sh", []string{"surge.sh"}, "project not found"},
	{"Bitbucket", []string{"bitbucket.io"}, "Repository not found"},
	{"Zendesk", []string{"zendesk.com"}, "Help Center Closed"},
	{"Readme.io", []string{"readme.io"}, "Project doesnt exist"},
	{"Netlify", []string{"netlify.app", "netlify.com"}, "Not Found - Request ID"},
	{"Help Scout", []string{"helpscoutdocs.com"}, "No settings were found for this company"},
	{"Strikingly", []string{"s.strikinglydns.com"}, "page not found"},
	{"Tilda", []string{"tilda.ws"}, "Please renew your subscription"},
	{"Campaign Monitor", []string{"createsend.com"}, "Trying to access your account?"},
	{"Intercom", []string{"custom.intercom.help"}, "Uh oh. That page doesn't exist."},
	{"LaunchRock", []string{"launchrock.com"}, "It looks like you may have taken a wrong turn somewhere"},
	{"Read the Docs", []string{"readthedocs.io"}, "unknown to Read the Docs"},
	{"Thinkific", []string{"thinkific.com"}, "You may have mistyped the address or the page may have moved"},
	{"Wufoo", []string{"wufoo.com"}, "Profile not found"},
	{"Aha", []string{"ideas.aha.io"}, "There is no portal here"},
	{"Agile CRM", []string{"agilecrm.com"}, "Sorry, this page is no longer available"},
	{"Big Cartel", []string{"bigcartel.com"}, "<h1>Oops! We couldn"},
	{"Brightcove", []string{"brightcovegallery.com"}, "<p class=\"bc-gallery-error-code\">Error Code: 404</p>"},
	{"FeedPress", []string{"redirect.feedpress.me"}, "The feed has not been found"},
	{"GetResponse", []string{"gr8.com"}, "With GetResponse Landing Pages, lead generation has never been easier"},
	{"HatenaBlog", []string{"hatenablog.com"}, "404 Blog is not found"},
	{"Helpjuice", []string{"helpjuice.com"}, "We could not find what you're looking for"},
	{"JetBrains", []string{"myjetbrains.com"}, "is not a registered InCloud YouTrack"},
	{"Mashery", []string{"mashery.com"}, "Unrecognized domain"},
	{"Tave", []string{"clientaccess.tave.com"}, "<h1>Error 404: Page Not Found</h1>"},
	{"UptimeRobot", []string{"stats.uptimerobot.com"}, "page not found"},
	{"Azure", []string{"azurewebsites.net", "cloudapp.azure.com", "trafficmanager.net", "blob.core.windows.net"}, ""},
}

type takeoverResult struct {
	Subdomain string
	CNAME     string
	Service   string
	Confirmed bool // true when the fingerprint matched; false means review by hand
}

var takeoverCmd = &cobra.Command{
	Use:   "takeover <domain>",
	Short: "Check subdomains for dangling CNAMEs that allow takeover",
	Args:  cobra.ExactArgs(1),
	RunE: func(cmd *cobra.Command, args []string) error {
		domain := args[0]
		subs := gatherSubdomains(domain)
		fmt.Printf("checking %d subdomains\n\n", len(subs))

		results := checkTakeovers(subs)
		if len(results) == 0 {
			fmt.Println("no takeover candidates found")
			return nil
		}
		for _, r := range results {
			tag := "[review]"
			if r.Confirmed {
				tag = "[vulnerable]"
			}
			fmt.Printf("%-12s %s\n    CNAME -> %s (%s)\n", tag, r.Subdomain, r.CNAME, r.Service)
		}
		return nil
	},
}

func gatherSubdomains(domain string) []string {
	seen := map[string]struct{}{}
	for _, s := range enumSubdomains(domain, defaultSubs) {
		seen[s.Name] = struct{}{}
	}
	for _, s := range ctLogSubdomains(domain) {
		seen[s] = struct{}{}
	}
	out := make([]string, 0, len(seen))
	for s := range seen {
		out = append(out, s)
	}
	return out
}

func checkTakeovers(subs []string) []takeoverResult {
	var (
		wg      sync.WaitGroup
		mu      sync.Mutex
		results []takeoverResult
		sem     = make(chan struct{}, threads)
	)
	for _, sub := range subs {
		wg.Add(1)
		sem <- struct{}{}
		go func(host string) {
			defer wg.Done()
			defer func() { <-sem }()

			cname, err := net.LookupCNAME(host)
			if err != nil || cname == "" {
				return
			}
			cname = strings.TrimSuffix(cname, ".")

			for _, sig := range takeoverSigs {
				if !matchesAny(cname, sig.CNAMEMatch) {
					continue
				}
				_, resolveErr := net.LookupHost(host)
				confirmed := false
				switch {
				case sig.Fingerprint != "":
					confirmed = strings.Contains(fetchBody(host), sig.Fingerprint)
				case resolveErr != nil:
					// A live CNAME that no longer resolves is itself a takeover
					// signal for services we cannot fingerprint by body.
					confirmed = true
				}
				mu.Lock()
				results = append(results, takeoverResult{
					Subdomain: host, CNAME: cname, Service: sig.Service, Confirmed: confirmed,
				})
				mu.Unlock()
				return
			}
		}(sub)
	}
	wg.Wait()
	return results
}

func matchesAny(s string, needles []string) bool {
	for _, n := range needles {
		if strings.Contains(s, n) {
			return true
		}
	}
	return false
}

func fetchBody(host string) string {
	client := &http.Client{Timeout: 8 * time.Second}
	for _, scheme := range []string{"https://", "http://"} {
		resp, err := client.Get(scheme + host)
		if err != nil {
			continue
		}
		body, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
		resp.Body.Close()
		return string(body)
	}
	return ""
}

func init() {
	rootCmd.AddCommand(takeoverCmd)
}
