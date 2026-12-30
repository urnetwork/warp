package main

import (
	"os"
	"path/filepath"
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
	vaultHome := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultHome, "test"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultHome, "test", "auth.yml"), []byte("reject_expired: false\n\noauth: "+secret+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	err = writeOauthPublicJwks(vaultHome, "test", oauthSignerKeySetId)
	require(err, "auth.yml: line 3 does not decode")
	if err != nil && strings.Contains(err.Error(), "Zqxjk") {
		t.Errorf("the error quotes the file: %v", err)
	}
}
