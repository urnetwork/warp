package services

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The error of a services.yml or a vault grafana.yml that does not decode names
// the file and the line, and holds nothing of the file.
func TestVaultFilesThatDoNotDecodeAreNotQuoted(t *testing.T) {
	const secret = "Zqxjk-synthetic"
	root := t.TempDir()
	vaultDir, configDir := filepath.Join(root, "vault"), filepath.Join(root, "config")
	write := func(dir string, name string, content string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Join(dir, "test"), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "test", name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	require := func(err error, name string, line string) {
		t.Helper()
		if err == nil {
			t.Fatalf("%s decodes", name)
		}
		if text := err.Error(); strings.Contains(text, "Zqxjk") || !strings.HasSuffix(text, name+": "+line+" does not decode") {
			t.Errorf("the error of %s is %q", name, text)
		}
	}

	write(vaultDir, "services.yml", "domain: example.com\nversions: "+secret+"\n")
	_, err := LoadServicesConfigFrom(vaultDir, "test")
	require(err, "services.yml", "line 2")

	write(vaultDir, "grafana.yml", "users: "+secret+"\n")
	write(configDir, "grafana.yml", "users: []\n")
	_, err = LoadGrafanaConfigFrom(configDir, vaultDir, "test")
	require(err, "grafana.yml", "line 1")
}
