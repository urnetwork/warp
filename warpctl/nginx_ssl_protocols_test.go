package main

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// The LB's TLS versions: TLS 1.3 only, as on the Go front (server
// nginx/tls_settings.go). TLS 1.2 lets a session settle on a plain key
// exchange, never the hybrid, so a client that can't do better is refused
// with a protocol_version alert instead.
const lbSslProtocols = "TLSv1.3"

// Every generated LB config of services without an api service sets
// ssl_protocols to TLS 1.3 alone, and nothing else, so the nginx way back
// takes no TLS 1.2 client the Go front refuses. Before the change each block
// allowed TLSv1.2 as well.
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

// The api's names, in the parity config its env names test-api.service.example
// and test-api.other.example, its own name api.service.example and its
// redirect alias old-api.service.example, are the one place the lb still
// takes TLS 1.2 for now (lbApiTakesTls12): each of their 443 server blocks
// sets ssl_protocols TLSv1.2 TLSv1.3, as the Go front keeps TLS 1.2 on them
// (server nginx/tls.go, tls12NamesOf), and every other block, connect's and
// mcp's included, inherits the http block's TLSv1.3. Before the change no
// block took TLS 1.2, then only the api's env names did.
func TestNginxConfigKeepsTls12OnTheApiNamesOnly(t *testing.T) {
	servicesYaml, err := os.ReadFile(filepath.Join("testdata", "lbalt_parity_services.yml"))
	if err != nil {
		t.Fatal(err)
	}
	env := setupTestVault(t, servicesYaml)
	servicesConfig := getServicesConfig(env)
	tlsDir := filepath.Join(os.Getenv("WARP_HOME"), "vault", env, "tls", "1.0.0")
	for _, hostname := range servicesConfig.Hostnames(env, nil) {
		if base, ok := strings.CutPrefix(hostname, "*."); ok {
			generateTestTLSFiles(t, tlsDir, base, true)
		} else {
			generateTestTLSFiles(t, tlsDir, hostname, false)
		}
	}
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	if !lbApiTakesTls12 {
		t.Fatal("the lb no longer keeps TLS 1.2 on the api's names; the owner's 2026-12-07 decision keeps it for now")
	}
	wantTls12ServerNames := []string{"test-api.service.example", "test-api.other.example", "api.service.example", "old-api.service.example"}
	blockConfigs := nginxConfig.Generate()
	if len(blockConfigs) == 0 {
		t.Fatal("the generator wrote no config")
	}
	for blockName, config := range blockConfigs {
		// each ssl_protocols directive by the server_name before it, "" for
		// the http block's
		serverName := ""
		httpProtocols := []string{}
		tls12ServerNames := []string{}
		for _, line := range strings.Split(config, "\n") {
			directive := strings.TrimSpace(line)
			if i := strings.Index(directive, "#"); 0 <= i {
				directive = strings.TrimSpace(directive[:i])
			}
			if name, ok := strings.CutPrefix(directive, "server_name "); ok {
				serverName = strings.TrimSuffix(name, ";")
				continue
			}
			if !strings.HasPrefix(directive, "ssl_protocols") {
				continue
			}
			switch {
			case serverName == "":
				httpProtocols = append(httpProtocols, directive)
			case directive == "ssl_protocols TLSv1.2 TLSv1.3;":
				tls12ServerNames = append(tls12ServerNames, serverName)
			default:
				t.Errorf("block %s: server %s sets %q", blockName, serverName, directive)
			}
		}
		if want := []string{"ssl_protocols " + lbSslProtocols + ";"}; !slices.Equal(httpProtocols, want) {
			t.Errorf("block %s: the http block sets %q, want %q", blockName, httpProtocols, want)
		}
		if !slices.Equal(tls12ServerNames, wantTls12ServerNames) {
			t.Errorf("block %s: TLS 1.2 is taken on %q, want %q", blockName, tls12ServerNames, wantTls12ServerNames)
		}
	}
}

// The rule itself: while the api takes TLS 1.2, every host of the api
// service does; otherwise only its env host in each domain, the carve-out a
// sender without TLS 1.3 is given; and never a host of another service.
func TestLbServiceHostTakesTls12(t *testing.T) {
	domains := []string{"service.example", "other.example"}
	cases := []struct {
		service       string
		serviceHost   string
		apiTakesTls12 bool
		want          bool
	}{
		{service: "api", serviceHost: "api.service.example", apiTakesTls12: true, want: true},
		{service: "api", serviceHost: "test-api.other.example", apiTakesTls12: true, want: true},
		{service: "api", serviceHost: "old-api.service.example", apiTakesTls12: true, want: true},
		{service: "api", serviceHost: "test-api.service.example", apiTakesTls12: false, want: true},
		{service: "api", serviceHost: "test-api.other.example", apiTakesTls12: false, want: true},
		{service: "api", serviceHost: "api.service.example", apiTakesTls12: false, want: false},
		{service: "api", serviceHost: "beta-api.service.example", apiTakesTls12: false, want: false},
		{service: "connect", serviceHost: "connect.service.example", apiTakesTls12: true, want: false},
		{service: "connect", serviceHost: "test-connect.service.example", apiTakesTls12: false, want: false},
		{service: "mcp", serviceHost: "test-mcp.service.example", apiTakesTls12: true, want: false},
	}
	for _, c := range cases {
		if got := lbServiceHostTakesTls12("test", domains, c.service, c.serviceHost, c.apiTakesTls12); got != c.want {
			t.Errorf("%s %s with apiTakesTls12 %t: %t, want %t", c.service, c.serviceHost, c.apiTakesTls12, got, c.want)
		}
	}
}
