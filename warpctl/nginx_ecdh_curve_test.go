package main

import (
	"strings"
	"testing"
)

// The LB TLS key-exchange groups, in server preference order. The hybrid
// post-quantum X25519MLKEM768 comes first, as on the Go front, so a recorded
// session stays safe even if X25519 is broken later, and a sidecar's own
// client requires it (sidecar DESIGN §19, owner decision 821's answer 4);
// nginx can only load it with OpenSSL 3.5 or newer, which lb/Dockerfile
// provides. X25519 follows so a client without the hybrid is still accepted
// in the first flight: with
// secp384r1 alone, every handshake from a client that offers X25519 costs a
// HelloRetryRequest round trip plus a P-384 ECDH, which on edge-3 managed 809
// ops/s against 25,412 for X25519 and let handshake retries saturate the LB.
// prime256v1 and secp384r1 remain for clients without X25519.
const lbEcdhCurves = "X25519MLKEM768:X25519:prime256v1:secp384r1"

// Every generated LB server block negotiates X25519MLKEM768 first, then
// X25519, P-256 and P-384, and nothing else. A block without the hybrid would
// put the clients DNS sends to it back on a plain key exchange, and a
// P-384-only block would keep forcing the HelloRetryRequest path.
func TestNginxConfigPrefersHybridKeyExchange(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	curveDirectives := 0
	for blockName, config := range nginxConfig.Generate() {
		for _, line := range strings.Split(config, "\n") {
			directive := strings.TrimSpace(line)
			if i := strings.Index(directive, "#"); 0 <= i {
				directive = strings.TrimSpace(directive[:i])
			}
			if !strings.HasPrefix(directive, "ssl_ecdh_curve") {
				continue
			}
			curveDirectives += 1
			if want := "ssl_ecdh_curve " + lbEcdhCurves + ";"; directive != want {
				t.Errorf("block %s: %q, want %q", blockName, directive, want)
			}
		}
	}
	if curveDirectives == 0 {
		t.Fatal("generated LB config has no ssl_ecdh_curve directive")
	}
}
