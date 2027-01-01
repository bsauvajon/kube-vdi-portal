package controllers

import "time"

// ParseScheduledAt parses a VdiBatchJob scheduledAt value (RFC3339, with or
// without fractional seconds) into a UTC time.Time. RFC3339Nano is tried
// first, then plain RFC3339.
//
// Both layouts natively accept the 'Z' suffix — Go's time package treats
// 'Z' and '+00:00' interchangeably for the Z07:00 layout token — so no
// explicit Z→+00:00 normalization is needed (review CAP-10).
func ParseScheduledAt(s string) (time.Time, error) {
	t, err := time.Parse(time.RFC3339Nano, s)
	if err != nil {
		t, err = time.Parse(time.RFC3339, s)
	}
	if err != nil {
		return time.Time{}, err
	}
	return t.UTC(), nil
}
