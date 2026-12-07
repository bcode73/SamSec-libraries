package cli

import (
	"strings"
	"testing"
)

func permsContains(s []string, want string) bool {
	for _, v := range s {
		if v == want {
			return true
		}
	}
	return false
}

func TestPermsGenerateTokenCandidates(t *testing.T) {
	got := permsGenerate("example.com", nil)

	for _, want := range []string{"dev.example.com", "api.example.com", "www.example.com", "api-staging.example.com"} {
		if !permsContains(got, want) {
			t.Errorf("missing expected candidate %q", want)
		}
	}
	if len(got) != len(permsTokens) {
		t.Errorf("expected %d candidates for an apex domain, got %d", len(permsTokens), len(got))
	}
}

func TestPermsGenerateSubdomainPermutations(t *testing.T) {
	got := permsGenerate("api.example.com", nil)

	// Left-most label of an existing subdomain is grafted onto the parent zone.
	for _, want := range []string{
		"api2.example.com",
		"api-dev.example.com",
		"api-staging.example.com",
		"dev-api.example.com",
	} {
		if !permsContains(got, want) {
			t.Errorf("missing left-most-label permutation %q", want)
		}
	}
	// Token candidates still hang off the full subdomain.
	if !permsContains(got, "dev.api.example.com") {
		t.Error("missing token candidate dev.api.example.com")
	}
}

func TestPermsGenerateDedupAndNonEmpty(t *testing.T) {
	// "api" duplicates a built-in token and blanks must be ignored entirely.
	got := permsGenerate("example.com", []string{"api", "api", "", "   ", "corp"})

	seen := map[string]int{}
	for _, c := range got {
		if strings.TrimSpace(c) == "" {
			t.Fatalf("generated an empty candidate")
		}
		seen[c]++
	}
	for c, n := range seen {
		if n > 1 {
			t.Errorf("candidate %q produced %d times, want unique", c, n)
		}
	}
	if !permsContains(got, "corp.example.com") {
		t.Error("extra token corp was not added")
	}
	if n := seen["api.example.com"]; n != 1 {
		t.Errorf("duplicate token api yielded %d candidates, want 1", n)
	}
}

func TestPermsGenerateEmptyDomain(t *testing.T) {
	if got := permsGenerate("   ", nil); got != nil {
		t.Errorf("expected nil for blank domain, got %v", got)
	}
}
