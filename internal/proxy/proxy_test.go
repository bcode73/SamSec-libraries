package proxy

import (
	"crypto/x509"
	"net/http"
	"strings"
	"testing"
)

func TestStripPort(t *testing.T) {
	cases := map[string]string{
		"example.com:443": "example.com",
		"example.com":     "example.com",
		"10.0.0.1:8080":   "10.0.0.1",
	}
	for in, want := range cases {
		if got := stripPort(in); got != want {
			t.Errorf("stripPort(%q) = %q, want %q", in, got, want)
		}
	}
}

func TestParseModified(t *testing.T) {
	good := `{"method":"POST","url":"https://h/a","headers":{"X":"1"},"body":"q=2"}`
	mr, err := parseModified(good)
	if err != nil {
		t.Fatalf("parseModified: %v", err)
	}
	if mr.Method != "POST" || mr.URL != "https://h/a" || mr.Headers["X"] != "1" || mr.Body != "q=2" {
		t.Errorf("parsed wrong: %+v", mr)
	}
}

func TestParseModifiedWithFence(t *testing.T) {
	fenced := "here is the request:\n```json\n{\"method\":\"GET\",\"url\":\"https://h/\"}\n```\n"
	mr, err := parseModified(fenced)
	if err != nil {
		t.Fatalf("parseModified: %v", err)
	}
	if mr.Method != "GET" || mr.URL != "https://h/" {
		t.Errorf("parsed wrong: %+v", mr)
	}
}

func TestParseModifiedRejectsMissingFields(t *testing.T) {
	if _, err := parseModified(`{"headers":{}}`); err == nil {
		t.Error("expected error for missing method and url")
	}
	if _, err := parseModified(`no json here`); err == nil {
		t.Error("expected error when no object present")
	}
}

func TestRawRequest(t *testing.T) {
	h := http.Header{}
	h.Set("Host", "example.com")
	raw := RawRequest("GET", "https://example.com/a", h, nil)
	if !strings.HasPrefix(raw, "GET https://example.com/a\n") {
		t.Errorf("bad request line: %q", raw)
	}
	if !strings.Contains(raw, "Host: example.com") {
		t.Errorf("missing header: %q", raw)
	}
}

func TestCALeafChainsToCA(t *testing.T) {
	ca, _, _, err := newCA()
	if err != nil {
		t.Fatalf("newCA: %v", err)
	}
	leaf, err := ca.LeafFor("example.com:443")
	if err != nil {
		t.Fatalf("LeafFor: %v", err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(ca.cert)
	if _, err := leaf.Leaf.Verify(x509.VerifyOptions{DNSName: "example.com", Roots: roots}); err != nil {
		t.Errorf("leaf does not verify against CA: %v", err)
	}
	// A second call for the same host is cached and returns an equal cert.
	leaf2, _ := ca.LeafFor("example.com")
	if leaf2 != leaf {
		t.Error("expected cached leaf certificate")
	}
}
