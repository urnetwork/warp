package main

import (
	"strings"
	"testing"
	"time"
)

// The errors of an auth.yml and a services.yml that do not decode name the file
// and the line, and hold nothing of the file.
func TestVaultFilesThatDoNotDecodeAreNotQuoted(t *testing.T) {
	const secret = "Zqxjk-synthetic"
	require := func(err error, want string) {
		t.Helper()
		if err == nil || err.Error() != want {
			t.Errorf("the error is %v, want %q", err, want)
		}
	}
	_, err := insertOauthSignerKey([]byte("reject_expired: false\noauth: "+secret+"\n"), "NEWKID", time.Now())
	require(err, "auth.yml: line 2 does not decode")
	_, err = dnsServicesLbAddresses([]byte("domain: example.com\n\nversions: *" + secret + "\n"))
	require(err, "services.yml: line 3 does not decode")
	if err != nil && strings.Contains(err.Error(), "Zqxjk") {
		t.Errorf("the error quotes the file: %v", err)
	}
}
