// Package scope loads an engagement scope file and decides whether a target is
// authorized. Every intrusive samsec command runs targets through a Scope so the
// tool cannot act on anything the operator was not cleared to test.
package scope

import (
	"bufio"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
)

// Scope is an ordered set of include and exclude rules parsed from a scope file.
type Scope struct {
	rules []rule
}

type rule struct {
	raw     string
	exclude bool
	match   func(host string, ip net.IP) bool
}

// Load reads a scope file. Each non-empty, non-comment line is one rule:
//
//	example.com        the domain and all its subdomains
//	*.example.com      subdomains of example.com, but not the apex
//	api.example.com    that host and its subdomains
//	203.0.113.10       a single IP address
//	10.0.0.0/8         a CIDR range
//	!secret.example.com  an exclusion; exclusions always win
//
// Lines starting with '#' are comments.
func Load(path string) (*Scope, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()

	s := &Scope{}
	sc := bufio.NewScanner(f)
	line := 0
	for sc.Scan() {
		line++
		text := strings.TrimSpace(sc.Text())
		if text == "" || strings.HasPrefix(text, "#") {
			continue
		}
		r, err := parseRule(text)
		if err != nil {
			return nil, fmt.Errorf("scope line %d: %w", line, err)
		}
		s.rules = append(s.rules, r)
	}
	if err := sc.Err(); err != nil {
		return nil, err
	}
	if len(s.rules) == 0 {
		return nil, fmt.Errorf("scope file %s has no rules", path)
	}
	return s, nil
}

// Allowed reports whether target is in scope. target may be a bare host, an IP,
// or a URL. A target is allowed when at least one include rule matches and no
// exclude rule matches.
func (s *Scope) Allowed(target string) bool {
	host := normalizeHost(target)
	if host == "" {
		return false
	}
	ip := net.ParseIP(host)

	included := false
	for _, r := range s.rules {
		if !r.match(host, ip) {
			continue
		}
		if r.exclude {
			return false
		}
		included = true
	}
	return included
}

// Filter splits targets into the ones in scope and the ones rejected.
func (s *Scope) Filter(targets []string) (allowed, rejected []string) {
	for _, t := range targets {
		if s.Allowed(t) {
			allowed = append(allowed, t)
		} else {
			rejected = append(rejected, t)
		}
	}
	return allowed, rejected
}

func parseRule(text string) (rule, error) {
	r := rule{raw: text}
	if strings.HasPrefix(text, "!") {
		r.exclude = true
		text = strings.TrimSpace(text[1:])
	}

	switch {
	case strings.Contains(text, "/"):
		_, network, err := net.ParseCIDR(text)
		if err != nil {
			return r, fmt.Errorf("invalid CIDR %q", text)
		}
		r.match = func(_ string, ip net.IP) bool { return ip != nil && network.Contains(ip) }

	case net.ParseIP(text) != nil:
		want := net.ParseIP(text)
		r.match = func(_ string, ip net.IP) bool { return ip != nil && ip.Equal(want) }

	case strings.HasPrefix(text, "*."):
		suffix := strings.ToLower(text[1:]) // ".example.com"
		r.match = func(host string, _ net.IP) bool { return strings.HasSuffix(host, suffix) }

	default:
		domain := strings.ToLower(text)
		r.match = func(host string, _ net.IP) bool {
			return host == domain || strings.HasSuffix(host, "."+domain)
		}
	}
	return r, nil
}

// normalizeHost reduces a bare host, IP or URL to a lowercase hostname with no
// scheme, port or path.
func normalizeHost(target string) string {
	target = strings.TrimSpace(target)
	if target == "" {
		return ""
	}
	if strings.Contains(target, "://") {
		if u, err := url.Parse(target); err == nil && u.Hostname() != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	if h, _, err := net.SplitHostPort(target); err == nil {
		return strings.ToLower(h)
	}
	return strings.ToLower(target)
}
