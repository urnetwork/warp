package main

import (
	"strings"
	"testing"
)

// The LB's TLS versions: TLS 1.3 only, as on the Go front (server
// nginx/tls_settings.go). TLS 1.2 lets a session settle on a plain key
// exchange, never the hybrid, so a client that can't do better is refused
// with a protocol_version alert instead.
const lbSslProtocols = "TLSv1.3"

// Every generated LB config sets ssl_protocols to TLS 1.3 alone, and nothing
// else, so the nginx way back takes no TLS 1.2 client the Go front refuses.
// Before the change each block allowed TLSv1.2 as well.
func TestNginxConfigOffersTls13Only(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	protocolsDirectives := 0
	for blockName, config := range nginxConfig.Generate() {
		for _, line := range strings.Split(config, "\n") {
			directive := strings.TrimSpace(line)
			if i := strings.Index(directive, "#"); 0 <= i {
				directive = strings.TrimSpace(directive[:i])
			}
			if !strings.HasPrefix(directive, "ssl_protocols") {
				continue
			}
			protocolsDirectives += 1
			if want := "ssl_protocols " + lbSslProtocols + ";"; directive != want {
				t.Errorf("block %s: %q, want %q", blockName, directive, want)
			}
		}
	}
	if protocolsDirectives == 0 {
		t.Fatal("generated LB config has no ssl_protocols directive")
	}
}
