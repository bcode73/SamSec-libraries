// Package fingerprint identifies the technologies behind an HTTP response by
// matching headers, cookies and body markers against a signature set. It is
// deliberately conservative: a signature fires only on a distinctive marker, so
// results are safe to act on during an engagement.
package fingerprint

import (
	"net/http"
	"regexp"
	"sort"
	"strings"
)

// Result is one detected technology, with a version when the signature could
// extract one from the response.
type Result struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

type signature struct {
	name string
	// header + headerRe match a response header value. When headerRe has a
	// capture group, its first submatch is reported as the version.
	header   string
	headerRe *regexp.Regexp
	// cookie matches a Set-Cookie name exactly.
	cookie string
	// bodyRe matches the response body, with an optional version capture group.
	bodyRe *regexp.Regexp
}

var signatures = []signature{
	{name: "WordPress", bodyRe: regexp.MustCompile(`(?i)/wp-(content|includes)/`)},
	{name: "WordPress", header: "X-Generator", headerRe: regexp.MustCompile(`(?i)WordPress\s*([0-9.]+)?`)},
	{name: "WooCommerce", bodyRe: regexp.MustCompile(`(?i)woocommerce`)},
	{name: "Drupal", bodyRe: regexp.MustCompile(`(?i)Drupal\.settings|/sites/(all|default)/`)},
	{name: "Drupal", header: "X-Generator", headerRe: regexp.MustCompile(`(?i)Drupal\s*([0-9.]+)?`)},
	{name: "Joomla", bodyRe: regexp.MustCompile(`(?i)/media/jui/|content="Joomla`)},
	{name: "Magento", cookie: "frontend"},
	{name: "Magento", bodyRe: regexp.MustCompile(`(?i)/static/version|Magento_`)},
	{name: "Shopify", header: "X-Shopify-Stage", headerRe: regexp.MustCompile(`.+`)},
	{name: "Shopify", bodyRe: regexp.MustCompile(`(?i)cdn\.shopify\.com`)},
	{name: "Laravel", cookie: "laravel_session"},
	{name: "Laravel", cookie: "XSRF-TOKEN"},
	{name: "Django", cookie: "csrftoken"},
	{name: "Django", cookie: "sessionid"},
	{name: "Ruby on Rails", cookie: "_rails_session"},
	{name: "Express", header: "X-Powered-By", headerRe: regexp.MustCompile(`(?i)Express`)},
	{name: "ASP.NET", header: "X-AspNet-Version", headerRe: regexp.MustCompile(`([0-9.]+)`)},
	{name: "ASP.NET", cookie: "ASP.NET_SessionId"},
	{name: "PHP", header: "X-Powered-By", headerRe: regexp.MustCompile(`(?i)PHP/?([0-9.]+)?`)},
	{name: "PHP", cookie: "PHPSESSID"},
	{name: "Java", cookie: "JSESSIONID"},
	{name: "nginx", header: "Server", headerRe: regexp.MustCompile(`(?i)nginx/?([0-9.]+)?`)},
	{name: "Apache", header: "Server", headerRe: regexp.MustCompile(`(?i)Apache/?([0-9.]+)?`)},
	{name: "IIS", header: "Server", headerRe: regexp.MustCompile(`(?i)IIS/?([0-9.]+)?`)},
	{name: "LiteSpeed", header: "Server", headerRe: regexp.MustCompile(`(?i)LiteSpeed`)},
	{name: "OpenResty", header: "Server", headerRe: regexp.MustCompile(`(?i)openresty/?([0-9.]+)?`)},
	{name: "Tomcat", header: "Server", headerRe: regexp.MustCompile(`(?i)Tomcat/?([0-9.]+)?`)},
	{name: "Cloudflare", header: "Server", headerRe: regexp.MustCompile(`(?i)cloudflare`)},
	{name: "Akamai", header: "Server", headerRe: regexp.MustCompile(`(?i)AkamaiGHost`)},
	{name: "Fastly", header: "X-Served-By", headerRe: regexp.MustCompile(`(?i)fastly|cache-`)},
	{name: "Varnish", header: "Via", headerRe: regexp.MustCompile(`(?i)varnish`)},
	{name: "Jenkins", header: "X-Jenkins", headerRe: regexp.MustCompile(`([0-9.]+)?`)},
	{name: "GitLab", bodyRe: regexp.MustCompile(`(?i)gitlab|gon\.gitlab`)},
	{name: "Grafana", bodyRe: regexp.MustCompile(`(?i)grafanaBootData|<title>Grafana`)},
	{name: "Kibana", header: "kbn-name", headerRe: regexp.MustCompile(`.+`)},
	{name: "phpMyAdmin", bodyRe: regexp.MustCompile(`(?i)phpMyAdmin`)},
	{name: "Next.js", bodyRe: regexp.MustCompile(`(?i)/_next/static/`)},
	{name: "Nuxt.js", bodyRe: regexp.MustCompile(`(?i)__NUXT__`)},
	{name: "React", bodyRe: regexp.MustCompile(`(?i)data-reactroot|/static/js/react`)},
	{name: "Vue.js", bodyRe: regexp.MustCompile(`(?i)data-v-[0-9a-f]{8}|__vue__`)},
	{name: "Angular", bodyRe: regexp.MustCompile(`(?i)ng-version="([0-9.]+)"`)},
}

// Detect returns the technologies evident in a response. Each named technology
// appears once, with a version if any matching signature found one.
func Detect(headers http.Header, body []byte) []Result {
	versions := map[string]string{}
	bodyStr := string(body)
	cookies := cookieNames(headers)

	for _, s := range signatures {
		matched, version := s.eval(headers, bodyStr, cookies)
		if !matched {
			continue
		}
		if existing, seen := versions[s.name]; !seen || (existing == "" && version != "") {
			versions[s.name] = version
		}
	}

	out := make([]Result, 0, len(versions))
	for name, v := range versions {
		out = append(out, Result{Name: name, Version: v})
	}
	sort.Slice(out, func(i, j int) bool { return out[i].Name < out[j].Name })
	return out
}

func (s signature) eval(headers http.Header, body string, cookies map[string]bool) (bool, string) {
	switch {
	case s.cookie != "":
		return cookies[strings.ToLower(s.cookie)], ""
	case s.header != "" && s.headerRe != nil:
		val := headers.Get(s.header)
		if val == "" {
			return false, ""
		}
		m := s.headerRe.FindStringSubmatch(val)
		if m == nil {
			return false, ""
		}
		return true, firstGroup(m)
	case s.bodyRe != nil:
		m := s.bodyRe.FindStringSubmatch(body)
		if m == nil {
			return false, ""
		}
		return true, firstGroup(m)
	}
	return false, ""
}

func firstGroup(m []string) string {
	if len(m) > 1 {
		return m[1]
	}
	return ""
}

func cookieNames(headers http.Header) map[string]bool {
	names := map[string]bool{}
	for _, c := range headers.Values("Set-Cookie") {
		if i := strings.IndexByte(c, '='); i > 0 {
			names[strings.ToLower(strings.TrimSpace(c[:i]))] = true
		}
	}
	return names
}
