package controllers

import (
	"testing"
	"time"
)

// TestParseScheduledAt locks the accepted scheduledAt formats. In particular
// it proves the review CAP-10 warning was a false positive: Go's
// time.RFC3339 / RFC3339Nano layouts accept the 'Z' suffix natively, so no
// Z→+00:00 normalization is needed.
func TestParseScheduledAt(t *testing.T) {
	ref := time.Date(2026, 9, 3, 10, 15, 30, 0, time.UTC)

	cases := []struct {
		name string
		in   string
		want time.Time
	}{
		{"RFC3339 with Z suffix", "2026-09-03T10:15:30Z", ref},
		{"RFC3339 with +00:00 offset", "2026-09-03T10:15:30+00:00", ref},
		{"RFC3339Nano with Z suffix", "2026-09-03T10:15:30.123456Z", ref.Add(123456000 * time.Nanosecond)},
		{"RFC3339 with non-zero offset normalized to UTC", "2026-09-03T12:15:30+02:00", ref},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := ParseScheduledAt(tc.in)
			if err != nil {
				t.Fatalf("ParseScheduledAt(%q) returned error: %v", tc.in, err)
			}
			if !got.Equal(tc.want) {
				t.Errorf("ParseScheduledAt(%q) = %v, want %v", tc.in, got, tc.want)
			}
			if got.Location() != time.UTC {
				t.Errorf("ParseScheduledAt(%q) returned non-UTC location %v", tc.in, got.Location())
			}
		})
	}

	for _, invalid := range []string{"", "not-a-date", "2026-09-03", "2026-09-03T10:15:30"} {
		if _, err := ParseScheduledAt(invalid); err == nil {
			t.Errorf("ParseScheduledAt(%q) should have returned an error", invalid)
		}
	}
}
