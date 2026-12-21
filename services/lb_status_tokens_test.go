package services

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"testing"
)

const (
	lbStatusTestTokenOne = "synthetic-status-token-one-0123456789"
	lbStatusTestTokenTwo = "synthetic-status-token-two-0123456789"
)

// The status tokens load from the top of services.yml: the polls send the
// first, and a front is given the hash of each, sorted.
func TestLoadServicesConfigReadsTheLbStatusTokens(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, "lb_status_tokens:\n    - "+lbStatusTestTokenOne+"\n    - "+lbStatusTestTokenTwo+"\nversions:\n    - services: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	if servicesConfig.GetLbStatusToken() != lbStatusTestTokenOne {
		t.Fatal("the polls would not send the first listed token")
	}
	want := []string{}
	for _, token := range []string{lbStatusTestTokenOne, lbStatusTestTokenTwo} {
		tokenHash := sha256.Sum256([]byte(token))
		want = append(want, hex.EncodeToString(tokenHash[:]))
	}
	slices.Sort(want)
	if got := servicesConfig.LbStatusTokenSha256s(); !slices.Equal(got, want) {
		t.Fatalf("token hashes = %v, want %v", got, want)
	}
}

// A services.yml without the setting loads as before it: no token to send
// and no hash to give a front.
func TestLoadServicesConfigWithoutLbStatusTokensHasNone(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, "versions:\n    - services: {}\n")
	if err != nil {
		t.Fatal(err)
	}
	if token := servicesConfig.GetLbStatusToken(); token != "" {
		t.Fatal("a services config without tokens has one to send")
	}
	if tokenSha256s := servicesConfig.LbStatusTokenSha256s(); len(tokenSha256s) != 0 {
		t.Fatalf("a services config without tokens has hashes %v", tokenSha256s)
	}
}

// A token that is guessable, that a header or an nginx map would not hold as
// written, or that is listed twice as nginx compares it, is refused by its
// index. No refusal quotes a token.
func TestLoadServicesConfigRefusesAnUnusableLbStatusToken(t *testing.T) {
	for _, c := range []struct {
		name   string
		tokens []string
		want   string
	}{
		{"empty", []string{`""`}, "lb_status_tokens[0] must be 32 to 96 characters"},
		{"short", []string{"synthetic-short"}, "lb_status_tokens[0] must be 32 to 96 characters"},
		{"long", []string{strings.Repeat("synthetic", 11)}, "lb_status_tokens[0] must be 32 to 96 characters"},
		{"quote", []string{lbStatusTestTokenOne, `synthetic-status-token-"-0123456789`}, "lb_status_tokens[1] may hold only letters, digits, '-' and '_'"},
		{"space", []string{`"synthetic status token 0123456789 0"`}, "lb_status_tokens[0] may hold only letters, digits, '-' and '_'"},
		{"repeat", []string{lbStatusTestTokenOne, lbStatusTestTokenTwo, strings.ToUpper(lbStatusTestTokenOne)}, "lb_status_tokens[2] duplicates lb_status_tokens[0]"},
	} {
		_, err := loadInlineServicesConfig(t, "lb_status_tokens:\n    - "+strings.Join(c.tokens, "\n    - ")+"\nversions:\n    - services: {}\n")
		if err == nil || !strings.HasSuffix(err.Error(), c.want) {
			t.Errorf("%s: err = %v, want %q", c.name, err, c.want)
			continue
		}
		if strings.Contains(strings.ToLower(err.Error()), "synthetic") {
			t.Errorf("%s: the refusal quotes a token", c.name)
		}
	}
}
