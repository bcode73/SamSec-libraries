package fingerprint

import (
	"net/http"
	"testing"
)

func names(results []Result) map[string]string {
	m := map[string]string{}
	for _, r := range results {
		m[r.Name] = r.Version
	}
	return m
}

func TestDetectServerHeaderWithVersion(t *testing.T) {
	h := http.Header{}
	h.Set("Server", "nginx/1.25.3")

	got := names(Detect(h, nil))
	if v, ok := got["nginx"]; !ok {
		t.Fatalf("expected nginx to be detected, got %v", got)
	} else if v != "1.25.3" {
		t.Errorf("expected nginx version 1.25.3, got %q", v)
	}
}

func TestDetectCookieFramework(t *testing.T) {
	h := http.Header{}
	h.Add("Set-Cookie", "laravel_session=abc; path=/; HttpOnly")

	if _, ok := names(Detect(h, nil))["Laravel"]; !ok {
		t.Errorf("expected Laravel from laravel_session cookie")
	}
}

func TestDetectBodyMarker(t *testing.T) {
	body := []byte(`<link rel="stylesheet" href="/wp-content/themes/x/style.css">`)

	if _, ok := names(Detect(http.Header{}, body))["WordPress"]; !ok {
		t.Errorf("expected WordPress from wp-content marker")
	}
}

func TestDetectVersionFromBody(t *testing.T) {
	body := []byte(`<html ng-version="17.0.1">`)

	got := names(Detect(http.Header{}, body))
	if got["Angular"] != "17.0.1" {
		t.Errorf("expected Angular 17.0.1, got %q", got["Angular"])
	}
}

func TestDetectNoFalsePositiveOnEmpty(t *testing.T) {
	if res := Detect(http.Header{}, []byte("plain text, nothing here")); len(res) != 0 {
		t.Errorf("expected no detections, got %v", res)
	}
}

func TestDetectDeduplicates(t *testing.T) {
	h := http.Header{}
	h.Set("X-Generator", "WordPress 6.4")
	body := []byte(`/wp-content/plugins/`)

	count := 0
	for _, r := range Detect(h, body) {
		if r.Name == "WordPress" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("expected WordPress once, got %d", count)
	}
}
