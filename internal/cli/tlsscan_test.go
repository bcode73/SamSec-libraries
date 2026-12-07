package cli

import (
	"testing"
	"time"
)

func TestTLSClassifyExpiry(t *testing.T) {
	now := time.Date(2026, 1, 1, 0, 0, 0, 0, time.UTC)

	cases := []struct {
		name     string
		notAfter time.Time
		want     string
	}{
		{"expired", now.Add(-24 * time.Hour), "expired"},
		{"expiring within 14 days", now.Add(5 * 24 * time.Hour), "expiring"},
		{"valid far future", now.Add(365 * 24 * time.Hour), "valid"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := tlsClassifyExpiry(tc.notAfter, now); got != tc.want {
				t.Errorf("tlsClassifyExpiry(%v) = %q, want %q", tc.notAfter, got, tc.want)
			}
		})
	}
}
