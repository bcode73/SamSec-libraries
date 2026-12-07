package scope

import (
	"os"
	"path/filepath"
	"testing"
)

func load(t *testing.T, body string) *Scope {
	t.Helper()
	path := filepath.Join(t.TempDir(), "scope.txt")
	if err := os.WriteFile(path, []byte(body), 0644); err != nil {
		t.Fatal(err)
	}
	s, err := Load(path)
	if err != nil {
		t.Fatalf("load: %v", err)
	}
	return s
}

func TestDomainMatchesApexAndSubdomains(t *testing.T) {
	s := load(t, "example.com\n")
	for _, in := range []string{"example.com", "api.example.com", "https://deep.api.example.com/path"} {
		if !s.Allowed(in) {
			t.Errorf("%q should be in scope", in)
		}
	}
	for _, out := range []string{"example.org", "notexample.com", "example.com.evil.com"} {
		if s.Allowed(out) {
			t.Errorf("%q should be out of scope", out)
		}
	}
}

func TestWildcardExcludesApex(t *testing.T) {
	s := load(t, "*.example.com\n")
	if s.Allowed("example.com") {
		t.Error("apex should not match a *. rule")
	}
	if !s.Allowed("api.example.com") {
		t.Error("subdomain should match a *. rule")
	}
}

func TestExclusionWins(t *testing.T) {
	s := load(t, "example.com\n!secret.example.com\n")
	if s.Allowed("secret.example.com") {
		t.Error("excluded host should be rejected even though the domain is in scope")
	}
	if !s.Allowed("www.example.com") {
		t.Error("non-excluded subdomain should still be allowed")
	}
}

func TestIPAndCIDR(t *testing.T) {
	s := load(t, "203.0.113.10\n10.0.0.0/8\n")
	for _, in := range []string{"203.0.113.10", "10.5.5.5", "10.0.0.1:8080"} {
		if !s.Allowed(in) {
			t.Errorf("%q should be in scope", in)
		}
	}
	for _, out := range []string{"203.0.113.11", "192.168.1.1"} {
		if s.Allowed(out) {
			t.Errorf("%q should be out of scope", out)
		}
	}
}

func TestFilterSplits(t *testing.T) {
	s := load(t, "example.com\n")
	allowed, rejected := s.Filter([]string{"api.example.com", "evil.com"})
	if len(allowed) != 1 || allowed[0] != "api.example.com" {
		t.Errorf("unexpected allowed: %v", allowed)
	}
	if len(rejected) != 1 || rejected[0] != "evil.com" {
		t.Errorf("unexpected rejected: %v", rejected)
	}
}

func TestEmptyScopeFileRejected(t *testing.T) {
	path := filepath.Join(t.TempDir(), "empty.txt")
	_ = os.WriteFile(path, []byte("# only a comment\n"), 0644)
	if _, err := Load(path); err == nil {
		t.Error("an empty scope file should be an error")
	}
}
