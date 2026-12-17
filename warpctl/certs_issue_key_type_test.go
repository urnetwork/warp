package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Every certificate is issued with a P-384 key: 256-bit curves are no longer
// used for our certificates, and lego's other EC choice, `ec256`, is one. The
// lego command certsIssueLegoCommand builds for each registrar is read for the
// key type it passes, and the source for a key type that bypasses the constant.
func TestCertsIssueKeyTypeIsP384(t *testing.T) {
	if legoKeyType != "ec384" {
		t.Fatalf("certsIssue issues %q keys; want ec384", legoKeyType)
	}
	for _, registrar := range []string{"route53", "cloudflare"} {
		home := t.TempDir()
		cmd, err := certsIssueLegoCommand(registrar, []string{"edge.example.com"}, "admin@example.com", filepath.Join(home, "lego"), home, "synthetic-cloudflare-dns-api-token", certsIssueDefaultDnsResolvers())
		if err != nil {
			t.Fatal(err)
		}
		keyTypes := []string{}
		for i, arg := range cmd.Args {
			if arg == "--key-type" && i+1 < len(cmd.Args) {
				keyTypes = append(keyTypes, cmd.Args[i+1])
			}
		}
		if len(keyTypes) != 1 || keyTypes[0] != "ec384" {
			t.Errorf("the %s lego command passes --key-type %v; want once, ec384", registrar, keyTypes)
		}
	}
	source, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	if count := strings.Count(string(source), `"--key-type", legoKeyType,`); count != 1 {
		t.Fatalf("certsIssueLegoCommand passes legoKeyType to lego %d times; want once", count)
	}
	if count := strings.Count(string(source), `"--key-type"`); count != 1 {
		t.Fatalf("main.go passes --key-type %d times; want once", count)
	}
}
