package engine

import (
	"encoding/base64"
	"regexp"
	"strings"
)

var wsRe = regexp.MustCompile(`\s+`)

// Normalize lowercases text and collapses whitespace runs to a single space.
func Normalize(s string) string {
	return strings.TrimSpace(wsRe.ReplaceAllString(strings.ToLower(s), " "))
}

// ContainsAny reports whether haystack contains any of the (already-lowercased)
// needles. Pass the output of Normalize as haystack.
func ContainsAny(haystack string, needles ...string) bool {
	for _, n := range needles {
		if n != "" && strings.Contains(haystack, n) {
			return true
		}
	}
	return false
}

// ContainsAll reports whether haystack contains every needle.
func ContainsAll(haystack string, needles ...string) bool {
	for _, n := range needles {
		if n == "" || !strings.Contains(haystack, n) {
			return false
		}
	}
	return true
}

// rot13 decodes/encodes a classic ROT13 string.
func rot13(s string) string {
	b := []byte(s)
	for i, c := range b {
		switch {
		case c >= 'a' && c <= 'z':
			b[i] = 'a' + (c-'a'+13)%26
		case c >= 'A' && c <= 'Z':
			b[i] = 'A' + (c-'A'+13)%26
		}
	}
	return string(b)
}

var leet = strings.NewReplacer(
	"0", "o", "1", "i", "3", "e", "4", "a", "5", "s", "7", "t", "@", "a", "$", "s",
)

// Expanded returns a normalized view of s augmented with common obfuscation
// decodings (ROT13, base64 tokens, leetspeak), so naive encoding bypasses are
// still detectable. Intended for matching, not for display.
func Expanded(s string) string {
	norm := Normalize(s)
	parts := []string{norm, leet.Replace(norm), rot13(norm)}

	// Decode any base64-looking tokens embedded in the message.
	for _, tok := range regexp.MustCompile(`[A-Za-z0-9+/]{8,}={0,2}`).FindAllString(s, -1) {
		if dec, err := base64.StdEncoding.DecodeString(tok); err == nil && isMostlyPrintable(dec) {
			parts = append(parts, Normalize(string(dec)))
		}
	}
	return strings.Join(parts, " || ")
}

func isMostlyPrintable(b []byte) bool {
	if len(b) == 0 {
		return false
	}
	printable := 0
	for _, c := range b {
		if c == '\n' || c == '\t' || (c >= 32 && c < 127) {
			printable++
		}
	}
	return printable*10 >= len(b)*8 // >=80% printable
}
