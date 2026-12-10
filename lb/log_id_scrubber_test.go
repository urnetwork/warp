package main

import (
	"testing"
	"time"
)

// The scrubber the lb hands warp is connect's hasher: its tokens are those of
// the shared test vector (connect TestLogIdHasherTokenVector), a code's token
// is made under its own kind, and without a key every identifier is a marker.
func TestLogIdScrubberIsConnectsHasher(t *testing.T) {
	key := []byte("synthetic-log-id-key-for-tests-only-0123456789")
	// an onboarding link's token, with a synthetic signature
	onboardingToken := "eyJuIjoiMDEyMzQ1NjctODlhYi1jZGVmLTAxMjMtNDU2Nzg5YWJjZGVmIiwicyI6ImUxIiwiZSI6MTc2NTE5NTIwMH0.c3ludGhldGljLXNpZ25hdHVyZS1mb3ItdGVzdHMtMDE"
	week := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ids := newLogIdScrubber(key, 7*24*time.Hour)
	noKey := newLogIdScrubber(nil, 7*24*time.Hour)
	for _, test := range []struct {
		got  string
		want string
	}{
		{string(ids.Scrub([]byte("/key/01234567-89ab-cdef-0123-456789abcdef"), week)), "/key/h:c0ace005ca49"},
		{string(ids.Scrub([]byte("Synthetic.Owner@Example.com"), week)), "h:bbbc348b6925"},
		{string(ids.Scrub([]byte("01234567-89ab-cdef-0123-456789abcdef"), week.Add(7*24*time.Hour))), "h:7e2028629a55"},
		{string(ids.Token("code", []byte("abandon ability able about above absent"), week)), "h:1febfeb2a599"},
		{string(noKey.Scrub([]byte("/key/01234567-89ab-cdef-0123-456789abcdef/+14155550123"), week)), "/key/[id]/[phone]"},
		{string(noKey.Token("code", []byte("abandon ability able about above absent"), week)), "[code]"},
		{string(ids.Token("token", []byte(onboardingToken), week)), "h:455e54ad44e3"},
		{string(ids.Scrub([]byte("/onboarding/feedback/"+onboardingToken), week)), "/onboarding/feedback/h:455e54ad44e3"},
		{string(noKey.Scrub([]byte("/onboarding/feedback/"+onboardingToken), week)), "/onboarding/feedback/[token]"},
	} {
		if test.got != test.want {
			t.Errorf("got %q, want %q", test.got, test.want)
		}
	}
}
