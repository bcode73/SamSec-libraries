package cli

import "testing"

func TestAPILooksLikeSpec(t *testing.T) {
	cases := []struct {
		body string
		want bool
	}{
		{`{"openapi":"3.0.0","paths":{}}`, true},
		{`{"swagger":"2.0"}`, true},
		{"openapi: 3.0.0\npaths: {}", true},
		{`<!doctype html><title>Not found</title>`, false},
		{`{"message":"not here"}`, false},
	}
	for _, c := range cases {
		if got := apiLooksLikeSpec([]byte(c.body)); got != c.want {
			t.Errorf("apiLooksLikeSpec(%q) = %v, want %v", c.body, got, c.want)
		}
	}
}

func TestAPICountEndpoints(t *testing.T) {
	body := `{"openapi":"3.0.0","paths":{"/a":{},"/b":{},"/c":{}}}`
	if n := apiCountEndpoints([]byte(body)); n != 3 {
		t.Errorf("apiCountEndpoints = %d, want 3", n)
	}
	if n := apiCountEndpoints([]byte("not json")); n != 0 {
		t.Errorf("apiCountEndpoints(non-json) = %d, want 0", n)
	}
}

func TestAPICORSVerdict(t *testing.T) {
	const origin = "https://probe.example"
	cases := []struct {
		acao, acac string
		wantSev    string
	}{
		{origin, "true", sevHigh.String()},
		{origin, "", sevMedium.String()},
		{"*", "true", sevHigh.String()},
		{"*", "", sevLow.String()},
		{"https://trusted.example", "", ""},
		{"", "", ""},
	}
	for _, c := range cases {
		got, detail := apiCORSVerdict(c.acao, c.acac, origin)
		if got != c.wantSev {
			t.Errorf("apiCORSVerdict(%q,%q) severity = %q, want %q", c.acao, c.acac, got, c.wantSev)
		}
		if c.wantSev != "" && detail == "" {
			t.Errorf("apiCORSVerdict(%q,%q) returned a severity with no detail", c.acao, c.acac)
		}
	}
}

func TestAPIMatchError(t *testing.T) {
	if _, ok := apiMatchError([]byte("ok response")); ok {
		t.Error("apiMatchError matched a clean body")
	}
	if sig, ok := apiMatchError([]byte("... You have an error in your SQL syntax; ...")); !ok || sig == "" {
		t.Error("apiMatchError missed a SQL error signature")
	}
}

func TestAPIJWTRoundTrip(t *testing.T) {
	// A fixed secret and payload must sign deterministically, and the header
	// and payload must decode back out of the token.
	payload := map[string]any{"sub": "123", "role": "user"}
	token := apiSignHS256(payload, "secret")
	if token != apiSignHS256(payload, "secret") {
		t.Fatal("apiSignHS256 is not deterministic")
	}
	header, decoded, ok := apiDecodeJWT(token)
	if !ok {
		t.Fatal("apiDecodeJWT failed on a token we just signed")
	}
	if header["alg"] != "HS256" {
		t.Errorf("decoded alg = %v, want HS256", header["alg"])
	}
	if decoded["sub"] != "123" || decoded["role"] != "user" {
		t.Errorf("decoded payload = %v, want sub=123 role=user", decoded)
	}
}

func TestAPIForgeNoneJWT(t *testing.T) {
	token := apiForgeNoneJWT(map[string]any{"sub": "1"})
	header, _, ok := apiDecodeJWT(token)
	if !ok {
		t.Fatal("apiForgeNoneJWT produced an undecodable token")
	}
	if header["alg"] != "none" {
		t.Errorf("forged alg = %v, want none", header["alg"])
	}
}

func TestAPIDecodeJWTRejectsGarbage(t *testing.T) {
	if _, _, ok := apiDecodeJWT("not-a-token"); ok {
		t.Error("apiDecodeJWT accepted a non-token")
	}
}
