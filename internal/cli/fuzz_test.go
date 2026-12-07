package cli

import (
	"reflect"
	"testing"
)

func TestFuzzParseMatch(t *testing.T) {
	set, err := fuzzParseMatch("200, 403 ,500")
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	for _, code := range []int{200, 403, 500} {
		if !set[code] {
			t.Errorf("expected %d in match set", code)
		}
	}
	if set[404] {
		t.Error("did not expect 404 in match set")
	}

	if _, err := fuzzParseMatch("200,oops"); err == nil {
		t.Error("expected error for non-numeric code")
	}
	if _, err := fuzzParseMatch("  ,  "); err == nil {
		t.Error("expected error for empty match set")
	}
}

func TestFuzzParseWordlist(t *testing.T) {
	in := []byte("admin\n# a comment\n\n  /login  \napi/v1\n")
	got := fuzzParseWordlist(in)
	want := []string{"admin", "login", "api/v1"}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %v, want %v", got, want)
	}
}
