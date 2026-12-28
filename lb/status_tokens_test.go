package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

const (
	statusTestTokenOne = "synthetic-status-token-one-0123456789"
	statusTestTokenTwo = "synthetic-status-token-two-0123456789"
)

// A vault with the services.yml of env "test".
func statusTokenTestVault(t *testing.T, servicesYaml string) string {
	t.Helper()
	vaultDir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(vaultDir, "test"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "test", "services.yml"), []byte(servicesYaml), 0o600); err != nil {
		t.Fatal(err)
	}
	return vaultDir
}

// The lb writes each listed token as an entry of the config's map, in a file
// only its owner reads.
func TestWriteStatusTokenMapWritesEachToken(t *testing.T) {
	vaultDir := statusTokenTestVault(t, "lb_status_tokens: ["+statusTestTokenOne+", "+statusTestTokenTwo+"]\nversions:\n    - services: {}\n")
	path := filepath.Join(t.TempDir(), "lb-status-tokens.map")
	if err := writeStatusTokenMap(vaultDir, "test", path); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if want := "\"" + statusTestTokenOne + "\" 1;\n\"" + statusTestTokenTwo + "\" 1;\n"; string(data) != want {
		t.Fatalf("map entries = %q, want %q", data, want)
	}
	info, err := os.Stat(path)
	if err != nil {
		t.Fatal(err)
	}
	if mode := info.Mode().Perm(); mode != 0o600 {
		t.Fatalf("the token file has mode %o, want 600", mode)
	}
}

// Without tokens there is no file, and one from an earlier start of the
// container goes, so a token taken out of the vault stops working.
func TestWriteStatusTokenMapWithoutTokensLeavesNoFile(t *testing.T) {
	vaultDir := statusTokenTestVault(t, "versions:\n    - services: {}\n")
	path := filepath.Join(t.TempDir(), "lb-status-tokens.map")
	for _, earlier := range []bool{false, true} {
		if earlier {
			if err := os.WriteFile(path, []byte("\""+statusTestTokenOne+"\" 1;\n"), 0o600); err != nil {
				t.Fatal(err)
			}
		}
		if err := writeStatusTokenMap(vaultDir, "test", path); err != nil {
			t.Fatal(err)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Fatalf("a token file stays without tokens (earlier start %t): %v", earlier, err)
		}
	}
}

// A vault that is missing or refused is an error the lb logs before it starts
// nginx anyway, so it holds no token, not even the one yaml would quote.
func TestWriteStatusTokenMapErrorsHoldNoToken(t *testing.T) {
	path := filepath.Join(t.TempDir(), "lb-status-tokens.map")
	for name, vaultDir := range map[string]string{
		"missing":   t.TempDir(),
		"malformed": statusTokenTestVault(t, "lb_status_tokens: "+statusTestTokenOne+"\nversions:\n    - services: {}\n"),
		"refused":   statusTokenTestVault(t, "lb_status_tokens: [synthetic-short]\nversions:\n    - services: {}\n"),
	} {
		err := writeStatusTokenMap(vaultDir, "test", path)
		if err == nil {
			t.Errorf("%s: no error", name)
			continue
		}
		if strings.Contains(err.Error(), "synthetic") {
			t.Errorf("%s: the error quotes a token", name)
		}
		if _, err := os.Stat(path); !os.IsNotExist(err) {
			t.Errorf("%s: a token file was written", name)
		}
	}
}
