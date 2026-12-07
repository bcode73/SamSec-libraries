package cli

import (
	"testing"

	"github.com/bcode73/SamSec-libraries/internal/proxy"
)

func TestParseRawRequestRoundTrip(t *testing.T) {
	h := map[string][]string{"X-Test": {"1"}}
	raw := proxy.RawRequest("POST", "https://example.com/api", h, []byte("a=1&b=2"))

	method, url, header, body, err := parseRawRequest(raw)
	if err != nil {
		t.Fatalf("parseRawRequest: %v", err)
	}
	if method != "POST" {
		t.Errorf("method = %q, want POST", method)
	}
	if url != "https://example.com/api" {
		t.Errorf("url = %q", url)
	}
	if header.Get("X-Test") != "1" {
		t.Errorf("header X-Test = %q", header.Get("X-Test"))
	}
	if string(body) != "a=1&b=2" {
		t.Errorf("body = %q", body)
	}
}

func TestParseRawRequestNoBody(t *testing.T) {
	_, url, _, body, err := parseRawRequest("GET https://h/\nAccept: */*\n")
	if err != nil {
		t.Fatalf("parseRawRequest: %v", err)
	}
	if url != "https://h/" {
		t.Errorf("url = %q", url)
	}
	if len(body) != 0 {
		t.Errorf("expected empty body, got %q", body)
	}
}

func TestParseRawRequestRejectsBadFirstLine(t *testing.T) {
	if _, _, _, _, err := parseRawRequest("GET\n"); err == nil {
		t.Error("expected error for first line without URL")
	}
	if _, _, _, _, err := parseRawRequest(""); err == nil {
		t.Error("expected error for empty input")
	}
}
