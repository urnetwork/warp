package main

import (
	"os"
	"strings"
	"testing"
)

// Every certificate is issued with a P-384 key: 256-bit curves are no longer
// used for our certificates, and lego's other EC choice, `ec256`, is one. The
// arguments are built inside certsIssue, which runs lego, so the source is read
// for a key type that bypasses the constant.
func TestCertsIssueKeyTypeIsP384(t *testing.T) {
	if legoKeyType != "ec384" {
		t.Fatalf("certsIssue issues %q keys; want ec384", legoKeyType)
	}
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(source), `"--key-type", legoKeyType,`); count != 1 {
		t.Fatalf("certsIssue passes legoKeyType to lego %d times; want once", count)
	}
	if count := strings.Count(string(source), `"--key-type"`); count != 1 {
		t.Fatalf("main.go passes --key-type %d times; want once", count)
	}
}
