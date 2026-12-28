package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"embed"
	"encoding/pem"
	"fmt"
	"math/big"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/go-playground/assert/v2"
	"gopkg.in/yaml.v3"

	"github.com/urnetwork/warp/services"
)

//go:embed testdata/services.yml
var testServicesFS embed.FS

type portAssignment struct {
	externalPort  int
	internalPorts []int
}

type portAssignmentKey struct {
	host    string
	service string
	block   string
	port    int
}

// setTestWarpHome isolates the test home and its derived paths from overrides
// inherited from the caller.
func setTestWarpHome(t *testing.T, home string) {
	t.Helper()
	t.Setenv("WARP_HOME", home)
	t.Setenv("WARP_VERSION_HOME", home)
	t.Setenv("WARP_VAULT_HOME", "")
	t.Setenv("WARP_SCOPED_VAULT_HOME", "")
	t.Setenv("WARP_CONFIG_HOME", "")
	t.Setenv("WARP_SITE_HOME", "")
	t.Setenv("WARP_RUN_HOME", "")
	t.Setenv("WARP_SIGNER_VAULT_HOME", "")
}

// Inherited deployment paths must resolve under the temporary fixture home.
func TestSetTestWarpHomeIsolatesInheritedPaths(t *testing.T) {
	inheritedHome := t.TempDir()
	t.Setenv("WARP_VAULT_HOME", filepath.Join(inheritedHome, "vault"))
	t.Setenv("WARP_SCOPED_VAULT_HOME", filepath.Join(inheritedHome, "vault-scoped"))
	t.Setenv("WARP_CONFIG_HOME", filepath.Join(inheritedHome, "config"))
	t.Setenv("WARP_SITE_HOME", filepath.Join(inheritedHome, "site"))
	t.Setenv("WARP_RUN_HOME", filepath.Join(inheritedHome, "run"))
	t.Setenv("WARP_SIGNER_VAULT_HOME", filepath.Join(inheritedHome, "vault-signer"))
	home := t.TempDir()

	setTestWarpHome(t, home)

	settings := getWarpState().warpSettings
	for name, got := range map[string]string{
		"vault":        settings.RequireVaultHome(),
		"vault-scoped": settings.RequireScopedVaultHome(),
		"config":       settings.RequireConfigHome(),
		"site":         settings.RequireSiteHome(),
		"run":          settings.RequireRunHome(),
		"vault-signer": settings.RequireSignerVaultHome(),
	} {
		if want := filepath.Join(home, name); got != want {
			t.Errorf("%s home = %q, want %q", name, got, want)
		}
	}
}

func setupTestVault(t *testing.T, servicesYaml []byte) string {
	t.Helper()
	tmpDir := t.TempDir()
	warpHome := tmpDir
	vaultDir := filepath.Join(warpHome, "vault", "test")
	if err := os.MkdirAll(vaultDir, 0755); err != nil {
		t.Fatal(err)
	}
	warpSettingsPath := filepath.Join(warpHome, "warp.json")
	if err := os.WriteFile(warpSettingsPath, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "services.yml"), servicesYaml, 0644); err != nil {
		t.Fatal(err)
	}
	setTestWarpHome(t, warpHome)
	return "test"
}

func generateTestTLSFiles(t *testing.T, dir string, domain string, wildcard bool) {
	t.Helper()

	var keyDirName, pemFileName, keyFileName string
	if wildcard {
		keyDirName = fmt.Sprintf("star.%s", domain)
		pemFileName = fmt.Sprintf("star.%s.pem", domain)
		keyFileName = fmt.Sprintf("star.%s.key", domain)
	} else {
		keyDirName = domain
		pemFileName = fmt.Sprintf("%s.pem", domain)
		keyFileName = fmt.Sprintf("%s.key", domain)
	}

	certDir := filepath.Join(dir, keyDirName)
	if err := os.MkdirAll(certDir, 0755); err != nil {
		t.Fatal(err)
	}

	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}

	template := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: domain},
		NotBefore:    time.Now(),
		NotAfter:     time.Now().Add(24 * time.Hour),
		DNSNames:     []string{domain},
	}
	if wildcard {
		template.DNSNames = append(template.DNSNames, "*."+domain)
	}

	certDER, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: certDER})
	keyDER, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})

	if err := os.WriteFile(filepath.Join(certDir, pemFileName), certPEM, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(certDir, keyFileName), keyPEM, 0600); err != nil {
		t.Fatal(err)
	}
}

func setupTestVaultWithTLS(t *testing.T, servicesYaml []byte) (env string, vaultDir string) {
	t.Helper()
	tmpDir := t.TempDir()
	warpHome := tmpDir
	vaultDir = filepath.Join(warpHome, "vault", "test")
	if err := os.MkdirAll(vaultDir, 0755); err != nil {
		t.Fatal(err)
	}
	warpSettingsPath := filepath.Join(warpHome, "warp.json")
	if err := os.WriteFile(warpSettingsPath, []byte(`{}`), 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "services.yml"), servicesYaml, 0644); err != nil {
		t.Fatal(err)
	}

	tlsDir := filepath.Join(vaultDir, "tls", "1.0.0")
	if err := os.MkdirAll(tlsDir, 0755); err != nil {
		t.Fatal(err)
	}
	generateTestTLSFiles(t, tlsDir, "example.com", true)
	generateTestTLSFiles(t, tlsDir, "example.com", false)

	setTestWarpHome(t, warpHome)
	return "test", vaultDir
}

func TestNginxConfigPrefersExactTLSForManagerAlias(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	servicesYaml := strings.ReplaceAll(string(baseYaml), "example.com", "primary.example")
	servicesYaml = strings.Replace(
		servicesYaml,
		"        svc-a:\n",
		"        svc-a:\n            expose_aliases:\n                - manager.primary.example\n",
		1,
	)

	env := setupTestVault(t, []byte(servicesYaml))
	vaultDir := filepath.Join(os.Getenv("WARP_HOME"), "vault", env)
	fallbackVersion := "2026.9.3"
	fallbackDir := filepath.Join(vaultDir, "tls", fallbackVersion)
	generateTestTLSFiles(t, fallbackDir, "primary.example", true)
	generateTestTLSFiles(t, fallbackDir, "primary.example", false)
	exactVersion := "2026.9.2"
	exactDir := filepath.Join(vaultDir, "tls", exactVersion)
	generateTestTLSFiles(t, exactDir, "manager.primary.example", false)

	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	exactPemPath := filepath.Join(
		"tls", exactVersion, "manager.primary.example", "manager.primary.example.pem",
	)
	exactKeyPath := filepath.Join(
		"tls", exactVersion, "manager.primary.example", "manager.primary.example.key",
	)
	managerTLS, ok := nginxConfig.domainTlsKeys["manager.primary.example"]
	if !ok {
		t.Fatal("manager alias has no selected TLS files")
	}
	if managerTLS.relativeTlsPemPath != exactPemPath || managerTLS.relativeTlsKeyPath != exactKeyPath {
		t.Fatalf(
			"manager alias selected TLS files (%q, %q), want exact files (%q, %q)",
			managerTLS.relativeTlsPemPath,
			managerTLS.relativeTlsKeyPath,
			exactPemPath,
			exactKeyPath,
		)
	}

	wantCertificate := "ssl_certificate     /srv/warp/vault/" + exactPemPath + ";"
	wantKey := "ssl_certificate_key /srv/warp/vault/" + exactKeyPath + ";"
	managerServerCount := 0
	for blockName, config := range nginxConfig.Generate() {
		lines := strings.Split(config, "\n")
		for i, line := range lines {
			if strings.TrimSpace(line) != "server_name manager.primary.example;" {
				continue
			}
			managerServerCount++
			end := min(i+8, len(lines))
			managerTLSLines := strings.Join(lines[i:end], "\n")
			if !strings.Contains(managerTLSLines, wantCertificate) || !strings.Contains(managerTLSLines, wantKey) {
				t.Errorf(
					"block %s manager server does not use exact TLS files:\n%s",
					blockName,
					managerTLSLines,
				)
			}
		}
	}
	if managerServerCount == 0 {
		t.Fatal("generated config contains no manager server block")
	}
}

// Pins the one source-attribution header accepted by backend services.
func TestNginxConfigOverwritesOnlyUrForwardedAddress(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	forwardedAddressDirective := "proxy_set_header X-UR-Forwarded-For $warp_client_addr:$remote_port;"
	forwardedAddressMap := "map $remote_addr $warp_client_addr {"
	forwardedIPv6BracketRule := `"~:" "[$remote_addr]";`
	legacyAddressStrip := "proxy_set_header X-Forwarded-For \"\";"
	legacyPortStrip := "proxy_set_header X-Forwarded-Source-Port \"\";"
	forwardedAddressCount := 0
	legacyAddressStripCount := 0
	legacyPortStripCount := 0
	for blockName, config := range nginxConfig.Generate() {
		if strings.Contains(config, forwardedAddressDirective) &&
			(!strings.Contains(config, forwardedAddressMap) || !strings.Contains(config, forwardedIPv6BracketRule)) {
			t.Errorf("block %s forwards UR client addresses without the IPv6 bracket map", blockName)
		}
		if strings.Contains(config, "proxy_set_header X-Forwarded-For $") {
			t.Errorf("block %s forwards a legacy client-address value", blockName)
		}
		if strings.Contains(config, "proxy_set_header X-Forwarded-Source-Port $") {
			t.Errorf("block %s forwards a legacy client-port value", blockName)
		}
		forwardedAddressCount += strings.Count(config, forwardedAddressDirective)
		legacyAddressStripCount += strings.Count(config, legacyAddressStrip)
		legacyPortStripCount += strings.Count(config, legacyPortStrip)
	}

	if forwardedAddressCount == 0 {
		t.Fatal("generated config has no UR client-address overwrite")
	}
	if legacyAddressStripCount != forwardedAddressCount || legacyPortStripCount != forwardedAddressCount {
		t.Fatalf(
			"generated %d UR overwrites, %d legacy-address strips, and %d legacy-port strips",
			forwardedAddressCount,
			legacyAddressStripCount,
			legacyPortStripCount,
		)
	}
}

// The SDK sends X-UR-ClientInfo (connect client_info.go) on every API request,
// including from the webapp.example web app. A browser sends a request with a custom
// header only after a CORS preflight that names it, so every generated CORS
// block must allow the header or every cross-origin SDK request fails.
// The intended-network fence needs its preflight deployed before any client
// adopts it; the server rejects stale-network credentials with a stable 412.
func TestNginxConfigCorsAllowsClientIdentityHeaders(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	// each directive's list, and what it must hold: the client identity headers, and what the key origin's page
	// Worker sends and reads cross-origin (sidecar §18.8, plan-SDK-small-readings #4), with every earlier entry kept
	for _, c := range []struct {
		directive string
		separator string
		required  []string
	}{
		{
			directive: "add_header 'Access-Control-Allow-Headers' '",
			separator: ",",
			required: []string{
				"DNT", "User-Agent", "X-Requested-With", "If-Modified-Since", "Cache-Control", "Content-Type", "Range",
				"X-Client-Version", "X-UR-ClientInfo", "X-UR-Intended-Network-Id", "Authorization", "Accept",
				"Mcp-Session-Id", "MCP-Protocol-Version", "Last-Event-ID", "DPoP", "If-Match", "If-None-Match",
			},
		},
		{
			directive: "add_header 'Access-Control-Allow-Methods' '",
			separator: ", ",
			required:  []string{"GET", "POST", "PUT", "DELETE", "OPTIONS"},
		},
		{
			directive: "add_header 'Access-Control-Expose-Headers' '",
			separator: ",",
			// Date among them: the page Worker signs its DPoP proof's iat by the api's clock (sidecar §7.4, QD-776)
			required: []string{"Content-Length", "Content-Range", "Accept", "Mcp-Session-Id", "MCP-Protocol-Version", "Last-Event-ID", "ETag", "Retry-After", "Date"},
		},
	} {
		count := 0
		for blockName, config := range nginxConfig.Generate() {
			for _, line := range strings.Split(config, "\n") {
				i := strings.Index(line, c.directive)
				if i < 0 {
					continue
				}
				count += 1
				values := line[i+len(c.directive):]
				values = values[:strings.Index(values, "'")]
				for _, required := range c.required {
					if !slices.Contains(strings.Split(values, c.separator), required) {
						t.Errorf("block %s's %s%q lacks %s", blockName, c.directive, values, required)
					}
				}
			}
		}
		if count == 0 {
			t.Fatalf("generated config has no %s directive", c.directive)
		}
	}
	// the lb never lets a page send credentials cross-origin
	for blockName, config := range nginxConfig.Generate() {
		if strings.Contains(config, "Access-Control-Allow-Credentials") {
			t.Errorf("block %s allows credentials cross-origin", blockName)
		}
	}
}

// A browser x402 client (x402-foundation/x402 specs/transports-v2/http.md,
// "Browser clients") asks for terms with X-UR-X402, sends its payment in
// PAYMENT-SIGNATURE (x402 v2) or X-PAYMENT (v1), and reads the terms in
// PAYMENT-REQUIRED and the receipt in PAYMENT-RESPONSE (v2) or
// X-PAYMENT-RESPONSE (v1). None of these is CORS-safelisted, so every
// generated CORS block must allow the request headers and expose the
// response headers: without the allow list the browser refuses the paid
// retry at the preflight, and without the expose list it hides the price.
// Before this change the lists named none of them.
func TestNginxConfigCorsCarriesX402Headers(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, directive := range []struct {
		prefix   string
		required []string
	}{
		{"add_header 'Access-Control-Allow-Headers' '", []string{"X-UR-X402", "PAYMENT-SIGNATURE", "X-PAYMENT", "Content-Type", "Authorization"}},
		{"add_header 'Access-Control-Expose-Headers' '", []string{"PAYMENT-REQUIRED", "PAYMENT-RESPONSE", "X-PAYMENT-RESPONSE"}},
	} {
		count := 0
		for blockName, config := range nginxConfig.Generate() {
			for _, line := range strings.Split(config, "\n") {
				i := strings.Index(line, directive.prefix)
				if i < 0 {
					continue
				}
				count += 1
				headers := line[i+len(directive.prefix):]
				headers = headers[:strings.Index(headers, "'")]
				for _, required := range directive.required {
					if !slices.Contains(strings.Split(headers, ","), required) {
						t.Errorf("block %s: %s%s' does not name %s", blockName, directive.prefix, headers, required)
					}
				}
			}
		}
		if count == 0 {
			t.Fatalf("generated config has no %s directive", directive.prefix)
		}
	}
}

// A browser client of an API POST that deduplicates (server
// router/idempotency.go) sends the operation's key in X-UR-Idempotency-Key,
// or in the IETF draft's Idempotency-Key, reads Idempotent-Replayed on a
// replayed answer, and reads Retry-After on the 409 or 503 that asks it to
// retry with the same key. None of these is CORS-safelisted, so every
// generated CORS block must allow both request headers and expose both
// response headers: without the allow list the browser refuses the keyed POST
// at its preflight, and the request never leaves. Before this change the
// lists named none of them.
func TestNginxConfigCorsCarriesIdempotencyHeaders(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	for _, directive := range []struct {
		prefix   string
		required []string
	}{
		{"add_header 'Access-Control-Allow-Headers' '", []string{"Idempotency-Key", "X-UR-Idempotency-Key"}},
		{"add_header 'Access-Control-Expose-Headers' '", []string{"Idempotent-Replayed", "Retry-After"}},
	} {
		count := 0
		for blockName, config := range nginxConfig.Generate() {
			for _, line := range strings.Split(config, "\n") {
				i := strings.Index(line, directive.prefix)
				if i < 0 {
					continue
				}
				count += 1
				headers := line[i+len(directive.prefix):]
				headers = headers[:strings.Index(headers, "'")]
				for _, required := range directive.required {
					if !slices.Contains(strings.Split(headers, ","), required) {
						t.Errorf("block %s: %s%s' does not name %s", blockName, directive.prefix, headers, required)
					}
				}
			}
		}
		if count == 0 {
			t.Fatalf("generated config has no %s directive", directive.prefix)
		}
	}
}

// An mcp 401 names where to authorize in WWW-Authenticate (rfc 9728 5.1), and
// a browser client of an allowed origin reads the challenge to start the flow.
// WWW-Authenticate is not CORS-safelisted, so a browser hid it from the client
// until every generated CORS block exposed it: the client saw the 401 and
// nothing to act on. Before this change the expose list did not name it.
func TestNginxConfigCorsExposesWwwAuthenticate(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	exposeHeadersDirective := "add_header 'Access-Control-Expose-Headers' '"
	exposeHeadersCount := 0
	for blockName, config := range nginxConfig.Generate() {
		for _, line := range strings.Split(config, "\n") {
			i := strings.Index(line, exposeHeadersDirective)
			if i < 0 {
				continue
			}
			exposeHeadersCount += 1
			headers := line[i+len(exposeHeadersDirective):]
			headers = headers[:strings.Index(headers, "'")]
			if !slices.Contains(strings.Split(headers, ","), "WWW-Authenticate") {
				t.Errorf("block %s exposes CORS headers %q without WWW-Authenticate", blockName, headers)
			}
			// the directive applies to every status, the 401 included
			if !strings.HasSuffix(strings.TrimSpace(line), "' always;") {
				t.Errorf("block %s: %q is not sent on every status", blockName, strings.TrimSpace(line))
			}
		}
	}
	if exposeHeadersCount == 0 {
		t.Fatal("generated config has no CORS expose-headers directive")
	}
}

// Proxy traffic leaves through a small set of infrastructure prefixes. The
// services config puts those prefixes in exclude_subnets; every generated LB
// must turn them into an empty nginx limit key so neither request nor
// connection limiting can aggregate proxy traffic behind one egress address.
func TestNginxConfigExcludesConfiguredSubnetsFromRateLimits(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	excludedSubnets := []string{
		"10.0.0.0/8",
		"172.16.0.0/12",
		"192.168.0.0/16",
		"198.51.100.0/24",
		"2001:db8:1234::/48",
	}
	limitedBlockCount := 0
	for blockName, config := range nginxConfig.Generate() {
		if !strings.Contains(config, "limit_req_zone $limit_key") {
			continue
		}
		limitedBlockCount++

		for _, subnet := range excludedSubnets {
			directive := subnet + " 1;"
			if count := strings.Count(config, directive); count != 1 {
				t.Errorf("block %s contains %d copies of exclusion %q, want 1", blockName, count, directive)
			}
		}
		if !strings.Contains(config, "geo $limit_key_exclude {") {
			t.Errorf("block %s does not classify excluded source subnets", blockName)
		}
		if !strings.Contains(
			config,
			`map "$limit_key_exclude:$limit_status_host:$limit_status_path" $limit_key {`,
		) ||
			!strings.Contains(config, `~^1: "";`) ||
			!strings.Contains(config, "default $binary_remote_addr;") {
			t.Errorf("block %s does not map excluded sources to an empty rate-limit key", blockName)
		}
		if strings.Contains(config, "limit_req_zone $binary_remote_addr") ||
			strings.Contains(config, "limit_conn_zone $binary_remote_addr") {
			t.Errorf("block %s bypasses the exclusion-aware rate-limit key", blockName)
		}
	}

	if limitedBlockCount == 0 {
		t.Fatal("generated config has no rate-limited LB blocks")
	}
}

// Without hidden prefixes, Warpctl polls the LB's root status routes. Keep
// those fallback paths pinned independently from the prefixed configuration
// below so a prefix-related refactor cannot silently restore rate limiting.
func TestNginxConfigExemptsRootLbStatusRoutesWithoutHiddenPrefix(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}

	limitedBlockCount := 0
	for blockName, config := range nginxConfig.Generate() {
		if !strings.Contains(config, "limit_req_zone $limit_key") {
			continue
		}
		limitedBlockCount++

		for _, required := range []string{
			"map $host $limit_status_host {",
			"test-lb.example.com 1;",
			"map $uri $limit_status_path {",
			"/status 1;",
			"/by/service/svc-a/status 1;",
			"/by/b/svc-a/beta/status 1;",
			`map "$limit_key_exclude:$limit_status_host:$limit_status_path" $limit_key {`,
			`0:1:1 "";`,
			"default $binary_remote_addr;",
		} {
			if !strings.Contains(config, required) {
				t.Errorf("block %s is missing root status exclusion %q", blockName, required)
			}
		}

		for _, forbidden := range []string{
			"test-svc-a.example.com 1;",
			"/status/ 1;",
			"/by/service/svc-a/status/ 1;",
			"/by/b/svc-a/beta/status/ 1;",
			"/by/b/svc-a/beta/hello 1;",
			`0:0:1 "";`,
			`0:1:0 "";`,
		} {
			if strings.Contains(config, forbidden) {
				t.Errorf("block %s broadly exempts root near miss %q", blockName, forbidden)
			}
		}
	}

	if limitedBlockCount == 0 {
		t.Fatal("generated config has no rate-limited LB blocks")
	}
}

// Status sampling intentionally opens enough fresh connections to observe a
// mixed rollout. Those generated control-plane requests must not consume the
// ordinary client's shared request/connection bucket, while a service-host
// status, application path, or near miss must remain limited.
func TestNginxConfigExemptsOnlyExactLbStatusRoutesFromRateLimits(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	servicesYaml = []byte(strings.Replace(
		string(servicesYaml),
		"domains:\n    example.com: route53\n",
		"domains:\n    example.com: route53\nlb_hidden_prefixes:\n    - control-one\n    - control-two\n",
		1,
	))

	env, _ := setupTestVaultWithTLS(t, servicesYaml)
	nginxConfig, err := NewNginxConfig(env, []string{"alias"})
	if err != nil {
		t.Fatal(err)
	}

	limitedBlockCount := 0
	for blockName, config := range nginxConfig.Generate() {
		if !strings.Contains(config, "limit_req_zone $limit_key") {
			continue
		}
		limitedBlockCount++

		for _, required := range []string{
			"map $host $limit_status_host {",
			"test-lb.example.com 1;",
			"alias-lb.example.com 1;",
			"map $uri $limit_status_path {",
			"/control-one/status 1;",
			"/control-one/by/service/svc-a/status 1;",
			"/control-one/by/b/svc-a/beta/status 1;",
			"/control-two/status 1;",
			"/control-two/by/service/svc-a/status 1;",
			"/control-two/by/b/svc-a/beta/status 1;",
			`map "$limit_key_exclude:$limit_status_host:$limit_status_path" $limit_key {`,
			`~^1: "";`,
			`0:1:1 "";`,
			"default $binary_remote_addr;",
		} {
			if !strings.Contains(config, required) {
				t.Errorf("block %s is missing exact status exclusion %q", blockName, required)
			}
		}

		for _, forbidden := range []string{
			"test-svc-a.example.com 1;",
			"/status/ 1;",
			"/control-one/status/ 1;",
			"/control-one/by/service/svc-a/status/ 1;",
			"/control-one/by/b/svc-a/beta/status/ 1;",
			"/control-one/by/b/svc-a/beta/hello 1;",
			`0:0:1 "";`,
			`0:1:0 "";`,
		} {
			if strings.Contains(config, forbidden) {
				t.Errorf("block %s broadly exempts non-control request %q", blockName, forbidden)
			}
		}
	}

	if limitedBlockCount == 0 {
		t.Fatal("generated config has no rate-limited LB blocks")
	}
}

func collectPortAssignments(hostPortBlocks map[string]map[string]map[string]map[int]*PortBlock) map[portAssignmentKey]portAssignment {
	assignments := map[portAssignmentKey]portAssignment{}
	for host, services := range hostPortBlocks {
		for service, blocks := range services {
			for block, ports := range blocks {
				for port, pb := range ports {
					key := portAssignmentKey{
						host:    host,
						service: service,
						block:   block,
						port:    port,
					}
					internalCopy := make([]int, len(pb.internalPorts))
					copy(internalCopy, pb.internalPorts)
					assignments[key] = portAssignment{
						externalPort:  pb.externalPort,
						internalPorts: internalCopy,
					}
				}
			}
		}
	}
	return assignments
}

// buildVersionedConfig creates a services.yml containing only the last numVersions
// versions from the base config. It does this by parsing the YAML into a generic
// structure to avoid round-trip issues with typed fields.
func buildVersionedConfig(t *testing.T, baseYaml []byte, numVersions int) []byte {
	t.Helper()

	var raw map[string]any
	if err := yaml.Unmarshal(baseYaml, &raw); err != nil {
		t.Fatalf("failed to parse base config: %v", err)
	}

	versions, ok := raw["versions"].([]any)
	if !ok {
		t.Fatal("versions field missing or wrong type")
	}

	totalVersions := len(versions)
	raw["versions"] = versions[totalVersions-numVersions:]

	out, err := yaml.Marshal(raw)
	if err != nil {
		t.Fatalf("failed to marshal config: %v", err)
	}
	return out
}

func TestPortBlockStabilityAcrossVersions(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	var fullConfig services.ServicesConfig
	err = yaml.Unmarshal(baseYaml, &fullConfig)
	assert.Equal(t, err, nil)
	totalVersions := len(fullConfig.Versions)
	assert.Equal(t, totalVersions >= 2, true)

	var prevAssignments map[portAssignmentKey]portAssignment

	for numVersions := 1; numVersions <= totalVersions; numVersions++ {
		configYaml := buildVersionedConfig(t, baseYaml, numVersions)
		env := setupTestVault(t, configYaml)
		hostPortBlocks := getPortBlocks(env)
		currentAssignments := collectPortAssignments(hostPortBlocks)

		if prevAssignments != nil {
			for key, prevAssign := range prevAssignments {
				curAssign, ok := currentAssignments[key]
				if !ok {
					continue
				}

				assert.Equal(t, curAssign.externalPort, prevAssign.externalPort)

				prevInternals := map[int]bool{}
				for _, p := range prevAssign.internalPorts {
					prevInternals[p] = true
				}
				for _, p := range curAssign.internalPorts {
					delete(prevInternals, p)
				}
				assert.Equal(t, len(prevInternals), 0)
			}
		}

		prevAssignments = currentAssignments
	}
}

func TestPortBlockNoOverlap(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env := setupTestVault(t, baseYaml)
	hostPortBlocks := getPortBlocks(env)

	for _, services := range hostPortBlocks {
		externalToOwner := map[int]string{}
		internalToOwner := map[int]string{}

		for service, blocks := range services {
			for block, ports := range blocks {
				for port, pb := range ports {
					owner := fmt.Sprintf("%s/%s/%d", service, block, port)

					_, externalClaimed := externalToOwner[pb.externalPort]
					assert.Equal(t, externalClaimed, false)
					externalToOwner[pb.externalPort] = owner

					for _, ip := range pb.internalPorts {
						_, internalClaimed := internalToOwner[ip]
						assert.Equal(t, internalClaimed, false)
						internalToOwner[ip] = owner

						_, usedAsExternal := externalToOwner[ip]
						assert.Equal(t, usedAsExternal, false)
					}

					_, usedAsInternal := internalToOwner[pb.externalPort]
					assert.Equal(t, usedAsInternal, false)
				}
			}
		}
	}
}

func TestPortBlockForcedExternalPorts(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env := setupTestVault(t, baseYaml)
	hostPortBlocks := getPortBlocks(env)

	expected := map[string]map[int]int{
		"edge-0.example.com-eth0": {80: 7080, 443: 7443},
		"edge-0.example.com-eth1": {80: 7081, 443: 7444},
		"edge-1.example.com-eth0": {80: 7082, 443: 7445},
		"edge-1.example.com-eth1": {80: 7083, 443: 7446},
	}

	for _, services := range hostPortBlocks {
		lbBlocks, ok := services["lb"]
		if !ok {
			continue
		}
		for block, ports := range lbBlocks {
			if expectedPorts, ok := expected[block]; ok {
				for servicePort, expectedExternal := range expectedPorts {
					if pb, ok := ports[servicePort]; ok {
						assert.Equal(t, pb.externalPort, expectedExternal)
					}
				}
			}
		}
	}
}

func TestPortBlockInternalPortCount(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env := setupTestVault(t, baseYaml)
	hostPortBlocks := getPortBlocks(env)

	var fullConfig services.ServicesConfig
	err = yaml.Unmarshal(baseYaml, &fullConfig)
	assert.Equal(t, err, nil)
	expectedParallelBlockCount := fullConfig.Versions[0].ParallelBlockCount

	for _, services := range hostPortBlocks {
		for _, blocks := range services {
			for _, ports := range blocks {
				for _, pb := range ports {
					assert.Equal(t, len(pb.internalPorts), expectedParallelBlockCount)
				}
			}
		}
	}
}

func TestGetBlocksSummaryTransparent(t *testing.T) {
	servicesYaml := []byte(`
domain: example.com
domains:
    example.com: route53

versions:
-   external_ports: 7000-7200,7443-7449
    internal_ports: 7201-7442,7450-10000
    routing_tables: 100-120
    parallel_block_count: 30
    services_docker_network: testservices
    lb:
        ports:
            - 80
            - 443
        interfaces:
            edge-0.example.com:
                eth0:
                    docker_network: warpeth0
                    concurrent_clients: 786432
                    cores: 24
                    ipv4: 10.0.0.1
                    ipv6: "fd00::1"
            metrics-0.example.com:
                eth0:
                    transparent: true
                    docker_network: warpeth0
                    ipv4: 10.0.0.2
                    ipv6: "fd00::2"
    host_services:
        metrics-0.example.com:
            - svc-everywhere
            - svc-direct
    services:
        svc-everywhere:
            ports:
                - 80
            blocks:
                - g1: 1
        svc-direct:
            hosts:
                - metrics-0.example.com
            ports:
                - 80
            blocks:
                - g1: 1
        svc-normal:
            ports:
                - 80
            blocks:
                - g1: 1
`)

	env := setupTestVault(t, servicesYaml)

	// routed by both the normal lb and the transparent host, so pollable via the lb
	_, transparent := getBlocksSummary(env, "svc-everywhere")
	assert.Equal(t, transparent, false)

	// only on the transparent host, so not pollable via the lb
	_, transparent = getBlocksSummary(env, "svc-direct")
	assert.Equal(t, transparent, true)

	_, transparent = getBlocksSummary(env, "svc-normal")
	assert.Equal(t, transparent, false)

	// the lb blocks are themselves the lb, and not all of them are transparent
	_, transparent = getBlocksSummary(env, "lb")
	assert.Equal(t, transparent, false)
}

const nginxLongStatusMapPath = "/synthetic-private-status-prefix-0123456789/by/service/svc-a/status"

func nginxServicesWithLongStatusMapKey(t testing.TB, baseYaml []byte) []byte {
	t.Helper()
	servicesYaml := strings.Replace(
		string(baseYaml),
		"domains:\n    example.com: route53\n",
		"domains:\n    example.com: route53\nlb_hidden_prefixes:\n    - synthetic-private-status-prefix-0123456789\n",
		1,
	)
	if servicesYaml == string(baseYaml) {
		t.Fatal("test services fixture lacks domains insertion boundary")
	}
	return []byte(servicesYaml)
}

// Returns an installed nginx that can run the generated production config, or
// skips the test when there is none.
func nginxConfigValidationBinary(t *testing.T) string {
	t.Helper()
	nginxBinary := ""
	if configuredBinary := os.Getenv("NGINX_UDP_PROXY_V2_BINARY"); configuredBinary != "" {
		resolvedBinary, err := exec.LookPath(configuredBinary)
		if err != nil {
			t.Fatalf("NGINX_UDP_PROXY_V2_BINARY=%q is not executable: %v", configuredBinary, err)
		}
		if err := validateNginxConfigBinaryCapabilities(resolvedBinary); err != nil {
			t.Fatalf("NGINX_UDP_PROXY_V2_BINARY=%q cannot validate the generated production config: %v", resolvedBinary, err)
		}
		nginxBinary = resolvedBinary
	} else {
		candidates := []string{
			filepath.Join("..", "lb", "build", "nginx-local", "sbin", "nginx"),
			"/tmp/urnetwork-nginx-udp-v2-full/sbin/nginx",
			"nginx",
		}
		var rejections []string
		nginxBinary, rejections = selectNginxConfigValidationBinary(candidates, func(candidate string) (string, error) {
			resolvedBinary, err := exec.LookPath(candidate)
			if err != nil {
				return "", err
			}
			if err := validateNginxConfigBinaryCapabilities(resolvedBinary); err != nil {
				return "", fmt.Errorf("%s: %w", resolvedBinary, err)
			}
			return resolvedBinary, nil
		})
		if nginxBinary == "" && len(rejections) > 0 {
			t.Skipf("no installed NGINX can validate the generated production config (%s)", strings.Join(rejections, "; "))
		}
	}
	if nginxBinary == "" {
		t.Skip("NGINX not found; install a production-capable build or set NGINX_UDP_PROXY_V2_BINARY")
	}
	return nginxBinary
}

// Rewrites a generated lb config to load outside the lb image: certificates
// from the test vault, local mime types and upstreams, and none of what needs
// root, the image's files or the network. Its listens stay on the production
// ports, some of which only root may bind on Linux: checkNginxConfig and
// loopbackNginxListens move them.
func localNginxConfig(config string, vaultDir string) string {
	config = strings.ReplaceAll(config, "/srv/warp/vault/", vaultDir+"/")

	config = strings.ReplaceAll(config, "user www-data;", "")
	config = strings.ReplaceAll(config, "pid /run/nginx.pid;", "")
	config = strings.ReplaceAll(config, "include /etc/nginx/modules-enabled/*.conf;", "")
	config = strings.ReplaceAll(config, "use epoll;", "")

	mimeTypesLocations := []string{
		"/opt/homebrew/etc/nginx/mime.types",
		"/usr/local/etc/nginx/mime.types",
		"/etc/nginx/mime.types",
	}
	localMimeTypes := ""
	for _, p := range mimeTypesLocations {
		if _, err := os.Stat(p); err == nil {
			localMimeTypes = p
			break
		}
	}
	if localMimeTypes != "" {
		config = strings.ReplaceAll(config, "include /etc/nginx/mime.types;", "include "+localMimeTypes+";")
	} else {
		config = strings.ReplaceAll(config, "include /etc/nginx/mime.types;", "")
	}

	config = strings.ReplaceAll(config, "server testservices:", "server 127.0.0.1:")

	lines := strings.Split(config, "\n")
	filtered := make([]string, 0, len(lines))
	for _, line := range lines {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ssl_dhparam") {
			continue
		}
		if strings.HasPrefix(trimmed, "resolver ") {
			continue
		}
		filtered = append(filtered, line)
	}
	return strings.Join(filtered, "\n")
}

func TestNginxConfigValidation(t *testing.T) {
	nginxBinary := nginxConfigValidationBinary(t)

	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)
	baseYaml = nginxServicesWithLongStatusMapKey(t, baseYaml)

	env, vaultDir := setupTestVaultWithTLS(t, baseYaml)

	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	blockConfigs := nginxConfig.Generate()
	assert.NotEqual(t, len(blockConfigs), 0)

	for block, config := range blockConfigs {
		config = localNginxConfig(config, vaultDir)
		if output, confPath, err := checkNginxConfig(t, nginxBinary, config); err != nil {
			t.Errorf("nginx config validation failed for block %s:\n%s\n\nConfig written to: %s", block, output, confPath)
		}
	}
}

func runNginxConfigTest(nginxBinary string, confPath string, prefixDir string) ([]byte, error) {
	cmd := exec.Command(nginxBinary, "-t", "-c", confPath, "-p", prefixDir, "-e", filepath.Join(prefixDir, "error.log"))
	return cmd.CombinedOutput()
}

// The private status prefix plus a normal service name can make an exact URI
// map key larger than nginx's platform-selected default map hash bucket. The
// production failure rejected the whole LB config before any listener bound.
func TestNginxStatusMapSizesLongGeneratedKeys(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)
	env, _ := setupTestVaultWithTLS(t, nginxServicesWithLongStatusMapKey(t, baseYaml))

	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	sawStatusPath := false
	for blockName, config := range nginxConfig.Generate() {
		statusPathAt := strings.Index(config, nginxLongStatusMapPath)
		if statusPathAt < 0 {
			continue
		}
		sawStatusPath = true

		bucketSizeAt := strings.Index(config, "map_hash_bucket_size 128;")
		statusMapAt := strings.Index(config, "map $uri $limit_status_path")
		if bucketSizeAt < 0 {
			t.Fatalf("block %s omits explicit map hash capacity for %q", blockName, nginxLongStatusMapPath)
		}
		if statusMapAt < 0 || bucketSizeAt > statusMapAt || statusMapAt > statusPathAt {
			t.Fatalf("block %s does not size the map before the generated long key", blockName)
		}
	}
	if !sawStatusPath {
		t.Fatalf("synthetic config did not reproduce long status key %q", nginxLongStatusMapPath)
	}
}

var nginxConfigRequiredBuildOptions = []string{
	"--with-http_ssl_module",
	"--with-http_v2_module",
	"--with-http_v3_module",
	"--with-http_realip_module",
	"--with-http_stub_status_module",
	"--with-stream",
	"--with-stream_ssl_module",
	"--with-stream_ssl_preread_module",
}

var nginxConfigForbiddenBuildOptions = []string{
	"--without-http_gzip_module",
	"--without-http_rewrite_module",
}

// The repository-local nginx_local build is deliberately small: it exercises
// UDP upstream PROXY protocol v2 without requiring local OpenSSL/PCRE headers.
// It is not necessarily capable of parsing the complete production config.
// Check capabilities before selecting the first executable so that installing
// nginx_local cannot make the broader config suite fail with a misleading
// "unknown directive ssl_protocols" while a full system/image build is also
// available.
func validateNginxConfigBinaryCapabilities(nginxBinary string) error {
	versionOutput, err := exec.Command(nginxBinary, "-V").CombinedOutput()
	if err != nil {
		return fmt.Errorf("read build configuration: %w: %s", err, strings.TrimSpace(string(versionOutput)))
	}
	return validateNginxConfigBuildCapabilities(string(versionOutput))
}

func validateNginxConfigBuildCapabilities(versionOutput string) error {
	var major int
	var minor int
	var patch int
	if _, err := fmt.Sscanf(versionOutput, "nginx version: nginx/%d.%d.%d", &major, &minor, &patch); err != nil {
		return fmt.Errorf("parse version %q: %w", strings.TrimSpace(versionOutput), err)
	}
	if major < 1 || (major == 1 && (minor < 31 || (minor == 31 && patch < 4))) {
		return fmt.Errorf("nginx %d.%d.%d predates UDP upstream PROXY protocol v2", major, minor, patch)
	}

	buildOptions := map[string]bool{}
	for _, field := range strings.Fields(versionOutput) {
		buildOptions[field] = true
	}
	missing := []string{}
	for _, option := range nginxConfigRequiredBuildOptions {
		if !buildOptions[option] {
			missing = append(missing, option)
		}
	}
	disabled := []string{}
	for _, option := range nginxConfigForbiddenBuildOptions {
		if buildOptions[option] {
			disabled = append(disabled, option)
		}
	}
	if len(missing) == 0 && len(disabled) == 0 {
		return nil
	}
	return fmt.Errorf("missing required build options %v; incompatible disabled modules %v", missing, disabled)
}

func selectNginxConfigValidationBinary(
	candidates []string,
	inspect func(string) (string, error),
) (string, []string) {
	rejections := []string{}
	for _, candidate := range candidates {
		resolvedBinary, err := inspect(candidate)
		if err != nil {
			rejections = append(rejections, fmt.Sprintf("%s: %v", candidate, err))
			continue
		}
		return resolvedBinary, rejections
	}
	return "", rejections
}

func TestNginxConfigValidationSkipsModuleIncompleteBinary(t *testing.T) {
	localUdpOnly := `nginx version: nginx/1.31.4 (urnetwork-test)
configure arguments: --with-stream --without-http_rewrite_module --without-http_gzip_module`
	err := validateNginxConfigBuildCapabilities(localUdpOnly)
	if err == nil {
		t.Fatal("UDP-only local NGINX was accepted for full production config validation")
	}
	for _, want := range []string{
		"--with-http_ssl_module",
		"--with-stream_ssl_module",
		"--without-http_rewrite_module",
		"--without-http_gzip_module",
	} {
		if !strings.Contains(err.Error(), want) {
			t.Fatalf("capability rejection missing %q: %v", want, err)
		}
	}

	productionBuild := "nginx version: nginx/1.31.4\nconfigure arguments: " +
		strings.Join(nginxConfigRequiredBuildOptions, " ")
	if err := validateNginxConfigBuildCapabilities(productionBuild); err != nil {
		t.Fatalf("production-capable NGINX was rejected: %v", err)
	}

	selected, rejections := selectNginxConfigValidationBinary(
		[]string{"local-udp-only", "production-full"},
		func(candidate string) (string, error) {
			if candidate == "local-udp-only" {
				return "", validateNginxConfigBuildCapabilities(localUdpOnly)
			}
			return "/resolved/production-full", validateNginxConfigBuildCapabilities(productionBuild)
		},
	)
	if selected != "/resolved/production-full" {
		t.Fatalf("selected binary = %q, want production-capable fallback", selected)
	}
	if len(rejections) != 1 || !strings.Contains(rejections[0], "local-udp-only") {
		t.Fatalf("candidate rejections = %v, want the UDP-only fixture", rejections)
	}
}

func TestVS2023CorsWildcardNeverAllowsCredentials(t *testing.T) {
	baseYaml := []byte(`
domain: example.com
domains:
  example.com: test
versions:
  - external_ports: 7000-7100
    internal_ports: 7200-7300
    routing_tables: 100-110
    parallel_block_count: 1
    services_docker_network: testservices
    lb:
      ports:
        - 80
        - 443
      interfaces:
        edge.example.com:
          eth0:
            docker_network: warpeth0
            concurrent_clients: 1
            cores: 1
            ipv4: 192.0.2.1
    services:
      api:
        cors_origins:
          - https://example.com
        ports:
          - 80
        blocks:
          - g1: 1
      mcp:
        cors_origins_from: api
        ports:
          - 80
        blocks:
          - g1: 1
`)

	generate := func(servicesYaml []byte) string {
		t.Helper()
		env, _ := setupTestVaultWithTLS(t, servicesYaml)
		nginxConfig, err := NewNginxConfig(env, nil)
		if err != nil {
			t.Fatal(err)
		}
		blockConfigs := nginxConfig.Generate()
		configs := make([]string, 0, len(blockConfigs))
		for _, config := range blockConfigs {
			configs = append(configs, config)
		}
		return strings.Join(configs, "\n")
	}

	// drift.example/PLAN.md W2: no service is sent credentialed cross-origin
	// requests, so not even an exact allowlist permits them
	exactConfig := generate(baseYaml)
	if !strings.Contains(exactConfig, "if ($http_origin = 'https://example.com')") {
		t.Fatal("exact-origin CORS did not echo the allowlisted origin")
	}
	if strings.Contains(exactConfig, "Access-Control-Allow-Credentials") {
		t.Fatal("exact-origin CORS permitted credentialed requests")
	}
	if !strings.Contains(exactConfig, "add_header 'Vary' 'Origin' always;") {
		t.Fatal("exact-origin CORS did not vary caches by Origin")
	}

	wildcardYaml := []byte(strings.ReplaceAll(string(baseYaml), "https://example.com", `"*"`))
	wildcardConfig := generate(wildcardYaml)
	if !strings.Contains(wildcardConfig, "set $cors_origin '*';") {
		t.Fatal("wildcard CORS origin was not rendered")
	}
	if strings.Contains(wildcardConfig, "Access-Control-Allow-Credentials") {
		t.Fatal("wildcard CORS was combined with credential permission")
	}
	if strings.Contains(wildcardConfig, "add_header 'Vary' 'Origin'") {
		t.Fatal("wildcard CORS unnecessarily varied caches by Origin")
	}
}

// A stream port declared for BOTH tcp and udp (e.g. a memberlist gossip port)
// must produce exactly one nginx `upstream stream-service-block-<svc>-<port>`
// block. Emitting it once per protocol makes nginx fail with a "duplicate
// upstream" emerg that aborts the entire lb config (regression:
// config.go addStreamUpstreamBlocks). svc-c declares 5353 as both a tcp and a
// udp stream port in testdata/services.yml. Unlike TestNginxConfigValidation
// this needs no nginx binary -- it inspects the generated config directly.
func TestNginxStreamUpstreamDedupedForTcpUdpPort(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env, _ := setupTestVaultWithTLS(t, baseYaml)

	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	blockConfigs := nginxConfig.Generate()
	assert.NotEqual(t, len(blockConfigs), 0)

	// the `upstream ` prefix matches the upstream declaration, not the
	// `proxy_pass stream-service-block-...` references, so the count is the
	// number of upstream blocks for this port.
	upstreamDecl := "upstream stream-service-block-svc-c-5353"
	sawUpstream := false
	for block, config := range blockConfigs {
		count := strings.Count(config, upstreamDecl)
		if count > 0 {
			sawUpstream = true
		}
		if count > 1 {
			t.Errorf("duplicate stream upstream for a tcp+udp port in block %s: %q appears %d times (want 1)", block, upstreamDecl, count)
		}
	}
	assert.Equal(t, sawUpstream, true)
}

// UDP needs PPv2 source metadata while existing TCP backends retain PPv1.
func TestNginxStreamProxyProtocolVersionMatchesTransport(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env, _ := setupTestVaultWithTLS(t, baseYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	blockConfigs := nginxConfig.Generate()
	assert.NotEqual(t, len(blockConfigs), 0)

	udpServerCount := 0
	tcpServerCount := 0
	for blockName, config := range blockConfigs {
		for _, port := range []int{443, 5353} {
			listen := fmt.Sprintf("listen %d udp reuseport;", port)
			searchAt := 0
			for {
				listenAt := strings.Index(config[searchAt:], listen)
				if listenAt < 0 {
					break
				}
				listenAt += searchAt
				endAt := strings.Index(config[listenAt:], "}")
				if endAt < 0 {
					t.Fatalf("block %s UDP/%d server has no closing brace", blockName, port)
				}
				serverBlock := config[listenAt : listenAt+endAt]
				for _, required := range []string{
					fmt.Sprintf("listen [::]:%d udp reuseport;", port),
					"proxy_protocol v2;",
					"proxy_timeout 30s;",
					"proxy_requests 0;",
					fmt.Sprintf("proxy_pass stream-service-block-svc-c-%d;", port),
				} {
					if !strings.Contains(serverBlock, required) {
						t.Fatalf("block %s UDP/%d server omits %q:\n%s", blockName, port, required, serverBlock)
					}
				}
				udpServerCount += 1
				searchAt = listenAt + len(listen)
			}
		}

		for _, port := range []int{444, 1080, 5353} {
			listen := fmt.Sprintf("listen %d;", port)
			searchAt := 0
			for {
				listenAt := strings.Index(config[searchAt:], listen)
				if listenAt < 0 {
					break
				}
				listenAt += searchAt
				endAt := strings.Index(config[listenAt:], "}")
				if endAt < 0 {
					t.Fatalf("block %s TCP/%d server has no closing brace", blockName, port)
				}
				serverBlock := config[listenAt : listenAt+endAt]
				if !strings.Contains(serverBlock, "proxy_protocol on;") {
					t.Fatalf("block %s TCP/%d server does not preserve PROXY protocol v1:\n%s", blockName, port, serverBlock)
				}
				tcpServerCount += 1
				searchAt = listenAt + len(listen)
			}
		}
	}

	if udpServerCount == 0 || tcpServerCount == 0 {
		t.Fatalf("did not find both UDP and TCP stream servers: udp=%d tcp=%d", udpServerCount, tcpServerCount)
	}
}

// Legacy edge blocks without sizing still need a syntactically valid config.
func TestNginxConfigWithoutCapacitySizingRetainsRequiredEventsBlock(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	servicesYaml := strings.ReplaceAll(
		string(baseYaml),
		"                    concurrent_clients: 786432\n",
		"",
	)
	servicesYaml = strings.ReplaceAll(
		servicesYaml,
		"                    cores: 24\n",
		"",
	)
	env, _ := setupTestVaultWithTLS(t, []byte(servicesYaml))
	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	blockConfigs := nginxConfig.Generate()
	assert.NotEqual(t, len(blockConfigs), 0)
	for blockName, config := range blockConfigs {
		if !strings.Contains(config, "events {") {
			t.Fatalf("block %s omits the required events section", blockName)
		}
		if !strings.Contains(config, "worker_connections 512;") {
			t.Fatalf("block %s does not retain the nginx default worker connection capacity", blockName)
		}
	}
}

// The lb terminates user traffic, so it must not write down who its users are.
// nginx makes that easy to lose by accident: an `access_log` with no format
// name silently falls back to the built-in "combined", which leads with
// $remote_addr, and a missing main level `error_log` sends stream errors --
// which carry the client address -- to a file inside the container rather than
// through the lb process that scrubs them (see warp.ClientAddrScrubber).
func TestNginxLogsOmitClientAddr(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env, _ := setupTestVaultWithTLS(t, baseYaml)

	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	blockConfigs := nginxConfig.Generate()
	assert.NotEqual(t, len(blockConfigs), 0)

	// every variable that resolves to the address of the peer on the other end
	// of the connection, directly or via a header it forwarded
	clientAddrVars := []string{
		"$remote_addr",
		"$binary_remote_addr",
		"$realip_remote_addr",
		"$proxy_protocol_addr",
		"$proxy_add_x_forwarded_for",
		"$http_x_forwarded_for",
		"$http_x_real_ip",
		"$http_x_ur_forwarded_for",
	}

	for block, config := range blockConfigs {
		sawLogFormat := false
		sawAccessLog := false
		sawMainErrorLog := false

		// a log_format wraps across lines, so collect each statement through to
		// its terminating `;` before looking for addresses in it
		statement := ""

		for _, line := range strings.Split(config, "\n") {
			trimmed := strings.TrimSpace(line)

			// main level directives are the only ones generated unindented, and
			// the main level is what the stream block inherits
			if line == "error_log stderr;" {
				sawMainErrorLog = true
			}

			if statement != "" || strings.HasPrefix(trimmed, "log_format ") {
				statement += " " + trimmed
				if !strings.HasSuffix(trimmed, ";") {
					continue
				}
				sawLogFormat = true
				for _, clientAddrVar := range clientAddrVars {
					if strings.Contains(statement, clientAddrVar) {
						t.Errorf("block %s logs the client address (%s): %q", block, clientAddrVar, strings.TrimSpace(statement))
					}
				}
				statement = ""
				continue
			}

			if strings.HasPrefix(trimmed, "access_log ") {
				sawAccessLog = true
				fields := strings.Fields(strings.TrimSuffix(trimmed, ";"))
				// `access_log <target>;` names no format, so nginx uses
				// "combined" -- $remote_addr first
				if len(fields) < 3 && fields[1] != "off" {
					t.Errorf("block %s access_log names no format, so nginx logs the client address via \"combined\": %q", block, trimmed)
				}
			}
		}

		assert.Equal(t, sawLogFormat, true)
		assert.Equal(t, sawAccessLog, true)
		assert.Equal(t, sawMainErrorLog, true)
	}
}

// Production unit rendering must keep the proxy capability exception narrow
// while giving Grafana only its fixed uid, scoped secret, and computed peers.
func TestSystemdUnitsRenderContainerIsolationContract(t *testing.T) {
	servicesYaml := []byte(`
domain: example.com
versions:
  - external_ports: 7000-7200
    internal_ports: 7201-7400
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: services
    lb:
      ports: [80]
      interfaces:
        edge-a.example.com:
          eth0:
            docker_network: warpeth0
    services:
      grafana:
        user: "65532:65532"
        secret_files: [grafana.yml]
        mount:
          vault: no
          config: yes
          docker: no
        ports: [80, 3000, 3101, 3201]
        tcp_stream_ports: [6490, 6491, 6492, 6493]
        udp_stream_ports: [6492, 6493]
        blocks:
          - g1: 1
      proxy:
        cap_net_admin: true
        ports: [8080]
        blocks:
          - g1: 1
`)
	env := setupTestVault(t, servicesYaml)
	hostUnits := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()["edge-a.example.com"]

	proxyUnit := hostUnits["proxy"]["g1"].serviceUnit
	if !strings.Contains(proxyUnit, "--cap_net_admin=yes") {
		t.Fatalf("proxy unit omits capability exception:\n%s", proxyUnit)
	}

	grafanaUnit := hostUnits["grafana"]["g1"].serviceUnit
	for _, required := range []string{
		"--cap_net_admin=no",
		"--mount_vault=no",
		"--mount_docker=no",
		"--user=65532:65532",
		"--secret-file=grafana.yml",
		"--envvar=WARP_RING_HOSTS:edge-a.example.com",
	} {
		if !strings.Contains(grafanaUnit, required) {
			t.Fatalf("grafana unit omits %q:\n%s", required, grafanaUnit)
		}
	}
}

// env_vars is a map, so its order must not reach the unit: the same config
// has to render a byte-identical unit on every run, or each regeneration
// shows a false diff against the installed unit.
func TestSystemdUnitsRenderEnvVarsInKeyOrder(t *testing.T) {
	servicesYaml := []byte(`
domain: example.com
versions:
  - external_ports: 7000-7200
    internal_ports: 7201-7400
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: services
    lb:
      ports: [80]
      interfaces:
        edge-a.example.com:
          eth0:
            docker_network: warpeth0
    services:
      alt:
        ports: [8080]
        env_vars:
          URNETWORK_ALT_EXIT_PROFILE: "1"
          GOMEMLIMIT: 8192MiB
          GODEBUG: adaptivestackstart=0
        blocks:
          - g1: 1
`)
	env := setupTestVault(t, servicesYaml)
	ordered := "--envvar=GODEBUG:adaptivestackstart=0 --envvar=GOMEMLIMIT:8192MiB --envvar=URNETWORK_ALT_EXIT_PROFILE:1"
	for i := 0; i < 20; i++ {
		altUnit := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()["edge-a.example.com"]["alt"]["g1"].serviceUnit
		if !strings.Contains(altUnit, ordered) {
			t.Fatalf("render %d lists env vars out of key order:\n%s", i, altUnit)
		}
	}
}

func TestSystemdUnitsPropagateForwardPortsOnlyToLoadBalancer(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	env := setupTestVault(t, baseYaml)
	hostUnits := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()

	lbCount := 0
	for _, serviceUnits := range hostUnits {
		for service, blockUnits := range serviceUnits {
			for _, units := range blockUnits {
				hasForwardPorts := strings.Contains(units.serviceUnit, `--forwardports="udp:53:5353"`)
				if service == "lb" {
					lbCount++
					if !hasForwardPorts {
						t.Fatalf("lb unit omits forward-port configuration:\n%s", units.serviceUnit)
					}
				} else if hasForwardPorts {
					t.Fatalf("non-lb unit %s received forward-port configuration", service)
				}
			}
		}
	}
	if lbCount == 0 {
		t.Fatal("test generated no load-balancer units")
	}
}

func TestForwardPortEncodingIsDeterministicAndRoundTrips(t *testing.T) {
	forwardPorts := newForwardPorts()
	forwardPorts["udp"][443] = 8443
	forwardPorts["tcp"][25] = 2525
	forwardPorts["udp"][53] = 8053

	encoded := formatForwardPorts(forwardPorts)
	if want := "tcp:25:2525;udp:53:8053;udp:443:8443"; encoded != want {
		t.Fatalf("encoded=%q want=%q", encoded, want)
	}
	if got := fmt.Sprint(parseForwardPorts(encoded)); got != fmt.Sprint(forwardPorts) {
		t.Fatalf("round trip=%s want=%v", got, forwardPorts)
	}
}

// Keeps rolling privacy bounded to the immediately preceding generation and
// ignores a former target that is absent from the current LB allocation.
func TestRollingPrivateForwardTargetPortsKeepsOnlyPreviousActiveTargets(t *testing.T) {
	config := &services.ServicesConfig{Versions: []*services.ServicesConfigVersion{
		{
			Lb: &services.LbConfig{
				StreamPortServiceConfig: services.StreamPortServiceConfig{
					UdpStreamPortServices: map[int]string{443: "connect", 4053: "connect", 8053: "connect"},
				},
				ForwardPortConfig: services.ForwardPortConfig{UdpForwardPorts: map[int]int{53: 4053}},
			},
		},
		{
			Lb: &services.LbConfig{
				StreamPortServiceConfig: services.StreamPortServiceConfig{
					UdpStreamPortServices: map[int]string{443: "connect", 8053: "connect", 9053: "connect"},
				},
				ForwardPortConfig: services.ForwardPortConfig{
					UdpForwardPorts: map[int]int{53: 8053},
					TcpForwardPorts: map[int]int{54: 9053},
				},
			},
		},
		{
			Lb: &services.LbConfig{
				StreamPortServiceConfig: services.StreamPortServiceConfig{
					UdpStreamPortServices: map[int]string{7053: "connect"},
				},
				ForwardPortConfig: services.ForwardPortConfig{UdpForwardPorts: map[int]int{53: 7053}},
			},
		},
	}}

	if got, want := fmt.Sprint(rollingPrivateForwardTargetPorts(config)), "[8053]"; got != want {
		t.Fatalf("rolling private targets=%s want=%s", got, want)
	}
}

// Proves the migration metadata crosses the configuration/runtime boundary;
// helper-only tests would miss an omitted systemd argument.
func TestSystemdUnitsCarryPreviousForwardTargetAsPrivatePort(t *testing.T) {
	servicesYaml := []byte(`
domain: example.com
versions:
  - external_ports: 7000-7200,7443-7449
    internal_ports: 7201-7442,7450-7600
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: services
    lb:
      ports: [80, 443]
      udp_stream_port_services:
        443: connect
        4053: connect
        8053: connect
      udp_forward_ports:
        53: 4053
      interfaces:
        edge-a.example.com:
          eth0:
            docker_network: warpeth0
            ipv4: 10.0.0.1
    services:
      connect:
        ports: [80]
        udp_stream_ports: [443, 4053, 8053]
        blocks:
          - g1: 1
  - external_ports: 7000-7200,7443-7449
    internal_ports: 7201-7442,7450-7600
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: services
    lb:
      ports: [80, 443]
      udp_stream_port_services:
        443: connect
        8053: connect
      udp_forward_ports:
        53: 8053
      interfaces:
        edge-a.example.com:
          eth0:
            docker_network: warpeth0
            ipv4: 10.0.0.1
    services:
      connect:
        ports: [80]
        udp_stream_ports: [443, 8053]
        blocks:
          - g1: 1
`)
	env := setupTestVault(t, servicesYaml)
	hostUnits := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()["edge-a.example.com"]

	lbCount := 0
	for service, blockUnits := range hostUnits {
		for _, units := range blockUnits {
			hasPrivatePort := strings.Contains(units.serviceUnit, `--privateports="8053"`)
			if service == "lb" {
				lbCount++
				if !hasPrivatePort {
					t.Fatalf("lb unit omits previous private target:\n%s", units.serviceUnit)
				}
			} else if hasPrivatePort {
				t.Fatalf("non-lb unit %s received private-port configuration", service)
			}
		}
	}
	if lbCount == 0 {
		t.Fatal("test generated no load-balancer units")
	}
}

// A host-pinned service that publishes its own public udp ports. The proxy
// hosts carry a transparent lb interface, which is what gives the service block
// the routed interface its dnat is scoped to (connect/EXTENDER.md 3.L2).
const externalUdpPortsServicesYaml = `
domain: example.com
versions:
  - external_ports: 7000-7100
    internal_ports: 7201-7400
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: services
    lb:
      ports: [80, 443]
      udp_stream_port_services:
        443: connect
      tcp_stream_port_services:
        444: connect
      interfaces:
        edge-a.example.com:
          eth0:
            docker_network: warpeth0
            ipv4: 10.0.0.1
        alt-a.example.com:
          eth1:
            transparent: true
            docker_network: warpeth1
            ipv4: 10.0.0.2
    host_services:
      alt-a.example.com:
        - alt
    services:
      connect:
        ports: [80]
        udp_stream_ports: [443]
        tcp_stream_ports: [444]
        blocks:
          - g1: 1
      alt:
        exposed: false
        hosts:
          - alt-a.example.com
        ports: [80]
        external_udp_ports: [443, 4053]
        external_udp_forward_ports:
          53: 4053
        blocks:
          - g1: 1
`

// Drops the alt service so the same document can be generated with and without
// a public udp claim.
func withoutAltService(t *testing.T, servicesYaml string) string {
	t.Helper()
	altIndex := strings.Index(servicesYaml, "      alt:\n")
	if altIndex < 0 {
		t.Fatal("fixture has no alt service")
	}
	return servicesYaml[:altIndex]
}

// The claim allocates like any other service port, so the container reads the
// host port from WARP_PORTS and never binds the public port itself.
func TestExternalUdpPortsAllocateHostPorts(t *testing.T) {
	env := setupTestVault(t, []byte(externalUdpPortsServicesYaml))
	hostPortBlocks := getPortBlocks(env)

	altPortBlocks, ok := hostPortBlocks[""]["alt"]["g1"]
	if !ok {
		t.Fatal("alt block has no port blocks")
	}
	for _, servicePort := range []int{80, 443, 4053} {
		portBlock, ok := altPortBlocks[servicePort]
		if !ok {
			t.Fatalf("alt service port %d has no allocation", servicePort)
		}
		if portBlock.externalPort < 7000 || 7100 < portBlock.externalPort {
			t.Fatalf("alt service port %d external port=%d outside the pool", servicePort, portBlock.externalPort)
		}
		if portBlock.externalPort == servicePort {
			t.Fatalf("alt service port %d was published as its own external port", servicePort)
		}
		if len(portBlock.internalPorts) != 4 {
			t.Fatalf("alt service port %d internal ports=%v want 4", servicePort, portBlock.internalPorts)
		}
	}
	if got, want := altPortBlocks[443].lbTypes["udp"], "external"; got != want {
		t.Fatalf("alt udp 443 lb type=%q want=%q", got, want)
	}
	// the http port keeps the lb type that puts it in the nginx http blocks
	if got, want := altPortBlocks[80].lbTypes["tcp"], "http"; got != want {
		t.Fatalf("alt tcp 80 lb type=%q want=%q", got, want)
	}
}

// The public port never reaches the container through nginx, so no lb upstream
// or stream server may be generated for it.
func TestExternalUdpPortsProduceNoLbStreamBlocks(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, []byte(externalUdpPortsServicesYaml))
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	for block, config := range nginxConfig.Generate() {
		if strings.Contains(config, "stream-service-block-alt-") {
			t.Fatalf("block %s generated an lb upstream for an external port:\n%s", block, config)
		}
		if strings.Contains(config, "listen 4053") {
			t.Fatalf("block %s made the lb listen on an external port:\n%s", block, config)
		}
	}
}

// Proves the claim crosses the configuration/runtime boundary on both units: the
// owning block is told to publish, and the host's lb is told to leave the port
// free so only one chain dnats it.
func TestExternalUdpPortsReachServiceAndLbUnits(t *testing.T) {
	env := setupTestVault(t, []byte(externalUdpPortsServicesYaml))
	hostsUnits := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()

	altUnitCount := 0
	lbUnitCount := 0
	for _, units := range hostsUnits["alt-a.example.com"]["alt-eth1"] {
		altUnitCount += 1
		if !strings.Contains(units.serviceUnit, "--externaludpports=443,4053") {
			t.Fatalf("alt unit omits its public udp ports:\n%s", units.serviceUnit)
		}
		// the block's own alias rides its dnat, so its unit carries it
		if !strings.Contains(units.serviceUnit, `--forwardports="udp:53:4053"`) {
			t.Fatalf("alt unit omits its public udp alias:\n%s", units.serviceUnit)
		}
		if !strings.Contains(units.serviceUnit, `--rttable="eth1:`) {
			t.Fatalf("alt unit has no routed interface to publish on:\n%s", units.serviceUnit)
		}
		portBlocksIndex := strings.Index(units.serviceUnit, "--portblocks=")
		if portBlocksIndex < 0 {
			t.Fatalf("alt unit has no allocation:\n%s", units.serviceUnit)
		}
		portBlocksArg := strings.Fields(units.serviceUnit[portBlocksIndex:])[0]
		allocatedServicePorts := map[string]bool{}
		for _, portBlockPart := range strings.Split(strings.TrimPrefix(portBlocksArg, "--portblocks="), ";") {
			allocatedServicePorts[strings.SplitN(portBlockPart, ":", 2)[0]] = true
		}
		for _, servicePort := range []string{"80", "443", "4053"} {
			if !allocatedServicePorts[servicePort] {
				t.Fatalf("alt unit omits the allocation for service port %s:\n%s", servicePort, portBlocksArg)
			}
		}
	}
	if altUnitCount == 0 {
		t.Fatal("no alt units were generated")
	}
	for _, units := range hostsUnits["alt-a.example.com"]["lb"] {
		lbUnitCount += 1
		if !strings.Contains(units.serviceUnit, `--reservedudpports="443,4053"`) {
			t.Fatalf("lb unit on the claiming host does not reserve the public udp ports:\n%s", units.serviceUnit)
		}
		// the alias belongs to the alt block, never to the lb on that host
		if strings.Contains(units.serviceUnit, "udp:53:4053") {
			t.Fatalf("lb unit on the claiming host carries the alt alias:\n%s", units.serviceUnit)
		}
	}
	if lbUnitCount == 0 {
		t.Fatal("no lb units were generated on the claiming host")
	}
	for _, units := range hostsUnits["edge-a.example.com"]["lb"] {
		if strings.Contains(units.serviceUnit, "--reservedudpports") {
			t.Fatalf("lb unit on a host with no claim reserved ports:\n%s", units.serviceUnit)
		}
	}
}

// The feature changes nothing for an lb interface on a host with no claim, and
// changes nothing but the reservation on the host that has one.
func TestExternalUdpPortsLeaveLbInterfaceMappingUnchanged(t *testing.T) {
	withAltEnv := setupTestVault(t, []byte(externalUdpPortsServicesYaml))
	withAlt := NewSystemdUnits(withAltEnv, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()

	withoutAltEnv := setupTestVault(t, []byte(withoutAltService(t, externalUdpPortsServicesYaml)))
	withoutAlt := NewSystemdUnits(withoutAltEnv, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()

	for _, host := range []string{"edge-a.example.com", "alt-a.example.com"} {
		for block, units := range withoutAlt[host]["lb"] {
			claimedUnits, ok := withAlt[host]["lb"][block]
			if !ok {
				t.Fatalf("lb block %s on %s disappeared", block, host)
			}
			want := units.serviceUnit
			if host == "alt-a.example.com" {
				want = strings.Replace(
					want,
					"--services_dockernet=",
					`--reservedudpports="443,4053" --services_dockernet=`,
					1,
				)
			}
			if claimedUnits.serviceUnit != want {
				t.Fatalf("lb block %s on %s changed:\n%s\nwant:\n%s", block, host, claimedUnits.serviceUnit, want)
			}
		}
	}
}

// The production fixture declares no public udp or tcp claim, so no such flag
// appears.
func TestServiceUnitsCarryNoExternalUdpPortsByDefault(t *testing.T) {
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	env := setupTestVault(t, servicesYaml)
	hostsUnits := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()

	lbUnitCount := 0
	for host, servicesUnits := range hostsUnits {
		for service, blockUnits := range servicesUnits {
			for block, units := range blockUnits {
				if strings.Contains(units.serviceUnit, "--externaludpports") ||
					strings.Contains(units.serviceUnit, "--reservedudpports") ||
					strings.Contains(units.serviceUnit, "--externaltcpports") ||
					strings.Contains(units.serviceUnit, "--reservedtcpports") {
					t.Fatalf("%s %s %s gained a public port flag:\n%s", host, service, block, units.serviceUnit)
				}
				if service == "lb" {
					lbUnitCount += 1
					if !strings.Contains(units.serviceUnit, `--forwardports="udp:53:5353"`) {
						t.Fatalf("lb unit %s lost its forward mapping:\n%s", block, units.serviceUnit)
					}
				}
			}
		}
	}
	if lbUnitCount == 0 {
		t.Fatal("test generated no load-balancer units")
	}
}

// W9 (DESIGN 19.5): ns-a is a dns edge running only dnsedge, which owns public
// udp and tcp 53 on its transparent interface, beside an lb host whose whodis
// answers udp 53 through the lb's forward to 4053.
const externalTcpPortsServicesYaml = `
domain: example.com
versions:
  - external_ports: 7000-7100
    internal_ports: 7201-7400
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: services
    lb:
      ports: [80, 443]
      udp_stream_port_services:
        4053: whodis
      udp_forward_ports:
        53: 4053
      interfaces:
        edge-a.example.com:
          eth0:
            docker_network: warpeth0
            ipv4: 192.0.2.1
        ns-a.example.com:
          eth1:
            transparent: true
            docker_network: warpeth1
            ipv4: 192.0.2.53
    host_services:
      ns-a.example.com:
        - dnsedge
    services:
      whodis:
        ports: [80]
        udp_stream_ports: [4053]
        blocks:
          - g1: 1
      dnsedge:
        exposed: false
        hosts:
          - ns-a.example.com
        ports: [80]
        external_udp_ports: [53]
        external_tcp_ports: [53]
        blocks:
          - g1: 1
`

// the fixture with one line replaced, which must be there
func externalTcpPortsServicesYamlWith(t *testing.T, line string, replacement string) string {
	t.Helper()
	if !strings.Contains(externalTcpPortsServicesYaml, line) {
		t.Fatalf("fixture has no %q", line)
	}
	return strings.Replace(externalTcpPortsServicesYaml, line, replacement, 1)
}

func externalTcpPortsUnits(t *testing.T, servicesYaml string) map[string]map[string]map[string]*Units {
	t.Helper()
	env := setupTestVault(t, []byte(servicesYaml))
	return NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true).Generate()
}

// The tcp claim and the udp claim of one service port are one port block: one
// host port from the pool, which the container binds on both protocols, never
// the public port itself, with the external lb type on each protocol.
func TestExternalTcpPortsAllocateHostPorts(t *testing.T) {
	env := setupTestVault(t, []byte(externalTcpPortsServicesYaml))
	dnsedgePortBlocks, ok := getPortBlocks(env)[""]["dnsedge"]["g1"]
	if !ok {
		t.Fatal("dnsedge block has no port blocks")
	}
	portBlock, ok := dnsedgePortBlocks[53]
	if !ok {
		t.Fatal("dnsedge service port 53 has no allocation")
	}
	if portBlock.externalPort < 7000 || 7100 < portBlock.externalPort {
		t.Fatalf("dnsedge port 53 external port=%d outside the pool", portBlock.externalPort)
	}
	if len(portBlock.internalPorts) != 4 {
		t.Fatalf("dnsedge port 53 internal ports=%v want 4", portBlock.internalPorts)
	}
	for _, portType := range []string{"tcp", "udp"} {
		if !portBlock.externalPortTypes[portType] || portBlock.lbTypes[portType] != "external" {
			t.Errorf("dnsedge %s 53: port type %t, lb type %q, want the external lb type", portType, portBlock.externalPortTypes[portType], portBlock.lbTypes[portType])
		}
	}
	if got, want := dnsedgePortBlocks[80].lbTypes["tcp"], "http"; got != want {
		t.Fatalf("dnsedge tcp 80 lb type=%q want=%q", got, want)
	}
}

// The claim crosses the configuration/runtime boundary on both units: the
// dnsedge block is told to publish tcp 53 beside udp 53 on its routed
// interface, and the lb of its host to leave both free. The lb host keeps its
// whodis forward of udp 53 and reserves nothing.
func TestExternalTcpPortsReachServiceAndLbUnits(t *testing.T) {
	hostsUnits := externalTcpPortsUnits(t, externalTcpPortsServicesYaml)

	dnsedgeUnitCount := 0
	for _, units := range hostsUnits["ns-a.example.com"]["dnsedge-eth1"] {
		dnsedgeUnitCount += 1
		for _, flag := range []string{"--externaltcpports=53 ", "--externaludpports=53 ", `--rttable="eth1:`, "--portblocks=53:"} {
			if !strings.Contains(units.serviceUnit, flag) {
				t.Errorf("dnsedge unit omits %s:\n%s", flag, units.serviceUnit)
			}
		}
		// tcp has no aliases, and dnsedge declares none for udp
		if strings.Contains(units.serviceUnit, "--forwardports") {
			t.Errorf("dnsedge unit carries a forward:\n%s", units.serviceUnit)
		}
	}
	if dnsedgeUnitCount == 0 {
		t.Fatal("no dnsedge units were generated")
	}
	nsLbUnitCount := 0
	for _, units := range hostsUnits["ns-a.example.com"]["lb"] {
		nsLbUnitCount += 1
		for _, flag := range []string{`--reservedtcpports="53"`, `--reservedudpports="53"`} {
			if !strings.Contains(units.serviceUnit, flag) {
				t.Errorf("lb unit on the dns edge omits %s:\n%s", flag, units.serviceUnit)
			}
		}
	}
	if nsLbUnitCount == 0 {
		t.Fatal("no lb units were generated on the dns edge")
	}
	edgeLbUnitCount := 0
	for _, units := range hostsUnits["edge-a.example.com"]["lb"] {
		edgeLbUnitCount += 1
		if strings.Contains(units.serviceUnit, "--reservedtcpports") || strings.Contains(units.serviceUnit, "--reservedudpports") {
			t.Errorf("lb unit on a host with no claim reserves ports:\n%s", units.serviceUnit)
		}
		if !strings.Contains(units.serviceUnit, `--forwardports="udp:53:4053"`) {
			t.Errorf("lb unit on the lb host lost its whodis forward:\n%s", units.serviceUnit)
		}
	}
	if edgeLbUnitCount == 0 {
		t.Fatal("no lb units were generated on the lb host")
	}
	if _, ok := hostsUnits["edge-a.example.com"]["dnsedge"]; ok {
		t.Fatal("dnsedge has units on the lb host")
	}
}

// The tcp claim adds its two flags and nothing else: without it every unit is
// byte for byte what it was.
func TestExternalTcpPortsAddOnlyTheirFlags(t *testing.T) {
	withTcp := externalTcpPortsUnits(t, externalTcpPortsServicesYaml)
	withoutTcp := externalTcpPortsUnits(t, externalTcpPortsServicesYamlWith(t, "        external_tcp_ports: [53]\n", ""))

	unitCount := 0
	for host, servicesUnits := range withoutTcp {
		for service, blockUnits := range servicesUnits {
			for block, units := range blockUnits {
				unitCount += 1
				tcpUnits, ok := withTcp[host][service][block]
				if !ok {
					t.Fatalf("%s %s %s disappeared", host, service, block)
				}
				want := units.serviceUnit
				switch {
				case host == "ns-a.example.com" && service == "dnsedge-eth1":
					want = strings.Replace(want, "--externaludpports=53 ", "--externaludpports=53 --externaltcpports=53 ", 1)
				case host == "ns-a.example.com" && service == "lb":
					want = strings.Replace(want, `--reservedudpports="53" `, `--reservedudpports="53" --reservedtcpports="53" `, 1)
				}
				if tcpUnits.serviceUnit != want {
					t.Errorf("%s %s %s:\n%s\nwant:\n%s", host, service, block, tcpUnits.serviceUnit, want)
				}
			}
		}
	}
	if unitCount == 0 {
		t.Fatal("no units were generated")
	}
}

// A tcp claim on a host with no transparent interface has no routed interface
// to be published on, so generating the units refuses it rather than leave it
// silently unpublished, as it refuses a udp claim.
func TestExternalTcpPortsRequireATransparentInterface(t *testing.T) {
	servicesYaml := externalTcpPortsServicesYamlWith(t,
		"        hosts:\n          - ns-a.example.com\n        ports: [80]\n        external_udp_ports: [53]\n",
		"        hosts:\n          - edge-a.example.com\n        ports: [80]\n",
	)
	env := setupTestVault(t, []byte(servicesYaml))
	systemdUnits := NewSystemdUnits(env, "/srv/warp/main", "/usr/local/bin/warpctl", true)

	var recovered any
	func() {
		defer func() {
			recovered = recover()
		}()
		systemdUnits.Generate()
	}()
	if recovered == nil {
		t.Fatal("generated units for a tcp claim on a host with no transparent interface")
	}
	if message := fmt.Sprint(recovered); !strings.Contains(message, "Service dnsedge claims external tcp ports but edge-a.example.com has no transparent lb interface") {
		t.Fatalf("refusal = %s", message)
	}
}

// The public port never reaches the container through nginx, so no lb stream
// upstream or listener is generated for it.
func TestExternalTcpPortsProduceNoLbStreamBlocks(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, []byte(externalTcpPortsServicesYaml))
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	blockConfigs := nginxConfig.Generate()
	if len(blockConfigs) == 0 {
		t.Fatal("no lb block config generated")
	}
	listen53 := regexp.MustCompile(`\blisten\s+(?:\S*:)?53\b`)
	for block, config := range blockConfigs {
		// its http port keeps the lb's status routes, as any service's does
		if strings.Contains(config, "stream-service-block-dnsedge") {
			t.Errorf("block %s generated an lb stream upstream for dnsedge:\n%s", block, config)
		}
		if listen53.MatchString(config) {
			t.Errorf("block %s makes the lb listen on 53:\n%s", block, config)
		}
	}
}

// 8443, 8883 and 5671 go unsplit to tlsedge on every lb interface (§19 W7,
// owner decision 121): each a tcp stream server on both families sending PROXY
// v1, over tlsedge's upstream for that port, beside the split's 443.
func TestTlsEdgePortsRenderProxyV1StreamsOnEveryInterface(t *testing.T) {
	servicesYaml := tlsSplitServicesYaml(t, func(servicesYaml string) string {
		servicesYaml = strings.Replace(servicesYaml, "            8443: tlsedge\n", "            8443: tlsedge\n            8883: tlsedge\n            5671: tlsedge\n", 1)
		return strings.Replace(servicesYaml, "                - 443\n                - 8443\n            blocks:\n", "                - 443\n                - 8443\n                - 8883\n                - 5671\n            blocks:\n", 1)
	})
	blockConfigs := renderTlsSplitTest(t, servicesYaml)
	if len(blockConfigs) != 4 {
		t.Fatalf("%d blocks", len(blockConfigs))
	}
	for block, config := range blockConfigs {
		stream := nginxBlockText(t, config, "stream")
		for _, port := range []int{8443, 8883, 5671} {
			upstream := nginxBlockText(t, stream, fmt.Sprintf("upstream stream-service-block-tlsedge-%d", port))
			if strings.Count(upstream, "server testservices:") != 2 {
				t.Errorf("block %s: upstream for %d lists %d servers", block, port, strings.Count(upstream, "server testservices:"))
			}
			want := fmt.Sprintf("listen %d;\n        listen [::]:%d;\n        proxy_protocol on;\n        proxy_pass stream-service-block-tlsedge-%d;", port, port, port)
			found := 0
			for _, server := range nginxServerTexts(stream) {
				if strings.Contains(server, want) {
					found++
					// v1: nginx's stream proxy_protocol on is v1; v2 is only ever set for udp
					if strings.Contains(server, "proxy_protocol v2") || strings.Contains(server, " udp") {
						t.Errorf("block %s: port %d is not a tcp PROXY v1 stream:\n%s", block, port, server)
					}
				}
			}
			if found != 1 {
				t.Errorf("block %s: %d servers for tlsedge's %d", block, found, port)
			}
		}
	}
}

// W4 on the vyos fixture: TCP 25 to mxedge's platform listener on edge-3's
// two interfaces, standing in for rpt.bringyour.com's, by each interface's
// own tcp_stream_port_services, and, with router (M7), to mxedge's router on
// every other interface through the lb's default. warp's per-interface
// override needs no new code (SetDefaultStreamPortServices), so these
// fixtures pin it.
func w4ServicesYaml(withRouter bool) func(string) string {
	return func(servicesYaml string) string {
		if withRouter {
			servicesYaml = strings.Replace(servicesYaml, "        tcp_stream_port_services:\n            444: svc-c\n            1080: svc-c\n",
				"        tcp_stream_port_services:\n            25: mxedge\n            444: svc-c\n            1080: svc-c\n", 1)
		}
		for _, routerInterface := range []string{"eth8", "eth6"} {
			servicesYaml = strings.Replace(servicesYaml, "                    router: r-us-tst-5-8\n                    router_interface: "+routerInterface+"\n",
				"                    router: r-us-tst-5-8\n                    router_interface: "+routerInterface+"\n                    tcp_stream_port_services:\n                        25: mxedge-platform\n", 1)
		}
		services := "        mxedge-platform:\n            ports:\n                - 80\n            tcp_stream_ports:\n                - 25\n            blocks:\n                - g1: 1\n"
		if withRouter {
			services += "        mxedge:\n            ports:\n                - 80\n            tcp_stream_ports:\n                - 25\n            blocks:\n                - g1: 1\n"
		}
		return strings.Replace(servicesYaml, "    services:\n        web:\n", "    services:\n"+services+"        web:\n", 1)
	}
}

// The service each lb block's TCP 25 stream server proxies to, "" with none.
func w4Port25Services(t *testing.T, withRouter bool) map[string]string {
	t.Helper()
	servicesYaml, err := os.ReadFile(filepath.Join("testdata", "services-vyos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	env, _ := setupTestVaultWithTLS(t, []byte(w4ServicesYaml(withRouter)(string(servicesYaml))))
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	blockServices := map[string]string{}
	for block, config := range nginxConfig.Generate() {
		blockServices[block] = ""
		for _, server := range nginxServerTexts(config) {
			if !strings.Contains(server, "listen 25;") {
				continue
			}
			for _, service := range []string{"mxedge-platform", "mxedge"} {
				if strings.Contains(server, "proxy_pass stream-service-block-"+service+"-25;") {
					if blockServices[block] != "" {
						t.Errorf("%s routes 25 twice", block)
					}
					blockServices[block] = service
					break
				}
			}
			if !strings.Contains(server, "proxy_protocol on;") {
				t.Errorf("%s's 25 sends no PROXY header:\n%s", block, server)
			}
		}
	}
	return blockServices
}

func TestW4RoutesPort25ToThePlatformListenerOnItsTwoInterfaces(t *testing.T) {
	for _, withRouter := range []bool{false, true} {
		blockServices := w4Port25Services(t, withRouter)
		for block, service := range blockServices {
			want := ""
			switch {
			case block == "edge-3.example.com-ens1np0" || block == "edge-3.example.com-ens2np1":
				want = "mxedge-platform"
			case withRouter && strings.HasPrefix(block, "fern"):
				// transparent: no lb front, so no stream server
			case withRouter:
				want = "mxedge"
			}
			if service != want {
				t.Errorf("with the router %v: %s routes 25 to %q, want %q", withRouter, block, service, want)
			}
		}
		t.Logf("with the router %v: %v", withRouter, blockServices)
		if blockServices["edge-3.example.com-ens1np0"] == "" {
			t.Fatalf("no block rendered: %v", blockServices)
		}
	}
}

// Connect and an edge host's dns signer, each mounting W12's run directory (sidecar
// DESIGN §19.5; owner decision 809), and a block mounting none, for the unit tests.
const runMountServicesYaml = `
domain: example.com
domains:
    example.com: route53
versions:
-   external_ports: 7000-7200
    internal_ports: 7201-10000
    routing_tables: 100-120
    parallel_block_count: 30
    services_docker_network: testservices
    lb:
        ports:
            - 80
            - 443
        interfaces:
            edge-0.example.com:
                eth0:
                    docker_network: warpeth0
                    ipv4: 10.0.0.1
                    ipv6: "fd00::1"
            edge-1.example.com:
                eth0:
                    docker_network: warpeth0
                    ipv4: 10.0.0.2
                    ipv6: "fd00::2"
    services:
        connect:
            mount:
                run: yes
                data: yes
            ports:
                - 80
            blocks:
                - beta: 1
                - g1: 99
        dnssigner-edge-0:
            exposed: false
            hosts:
                - edge-0.example.com
            mount:
                vault: no
                config: yes
                site: no
                run: yes
            user: "65532:65532"
            env_vars:
                WARP_VAULT_HOME: /srv/warp/secrets
            secret_files:
                - dns-zsk.private
            ports:
                - 80
            blocks:
                - g1: 1
        evs:
            ports:
                - 80
            blocks:
                - beta: 1
                - g1: 99
`

// The units carry --mount_run=yes for connect's blocks and the signer's, the signer's
// on its one host alone, and nothing of the run mount on any other unit, so a unit
// that does not mount it is byte-for-byte what it was before W12.
func TestUnitsMountTheRunDirectoryForConnectAndTheSignerAlone(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, []byte(runMountServicesYaml))
	units := NewSystemdUnits(env, "/srv/warp/test", "/usr/local/sbin/warpctl", true).Generate()
	for _, host := range []string{"edge-0.example.com", "edge-1.example.com"} {
		for _, block := range []string{"beta", "g1"} {
			unit := units[host]["connect"][block]
			if unit == nil || !strings.Contains(unit.serviceUnit, "--mount_run=yes") || !strings.Contains(unit.serviceUnit, "--mount_data=yes") {
				t.Errorf("%s's connect %s unit lacks the run and data mounts: %v", host, block, unit)
			}
		}
		evs := units[host]["evs"]["g1"]
		if evs == nil || strings.Contains(evs.serviceUnit, "--mount_run") {
			t.Errorf("%s's evs unit names the run mount: %v", host, evs)
		}
	}
	signer := units["edge-0.example.com"]["dnssigner-edge-0"]["g1"]
	if signer == nil {
		t.Fatalf("no signer unit on its host: %v", units["edge-0.example.com"])
	}
	for _, want := range []string{"--mount_vault=no", "--mount_run=yes", "--secret-file=dns-zsk.private", "--user=65532:65532"} {
		if !strings.Contains(signer.serviceUnit, want) {
			t.Errorf("the signer's unit lacks %s:\n%s", want, signer.serviceUnit)
		}
	}
	if other := units["edge-1.example.com"]["dnssigner-edge-0"]; len(other) != 0 {
		t.Errorf("edge-0's signer runs on edge-1 too: %v", other)
	}
}

// `warpctl ls config-services` lists the current version's services by name, the
// loader's config-updater among them, which the release's tooling reads the
// signers' names from.
func TestConfigServiceNamesListTheCurrentVersion(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, []byte(runMountServicesYaml))
	got := configServiceNames(getServicesConfig(env))
	want := []string{"config-updater", "connect", "dnssigner-edge-0", "evs"}
	if !slices.Equal(got, want) {
		t.Errorf("config services = %q, want %q", got, want)
	}
}

// Owner decision 821 at the lb (§19): a token's two signatures make it about
// 6 KB, so every host a sidecar calls takes a 16 KiB request line or header
// field. The http level sets it once and no server overrides it, so every
// server, the sidecar's hosts among them, inherits it.
func TestNginxLargeClientHeaderBuffersHoldATwoSignatureToken(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	assert.Equal(t, err, nil)

	env, _ := setupTestVaultWithTLS(t, baseYaml)

	nginxConfig, err := NewNginxConfig(env, nil)
	assert.Equal(t, err, nil)

	blockConfigs := nginxConfig.Generate()
	assert.NotEqual(t, len(blockConfigs), 0)

	for block, config := range blockConfigs {
		http := nginxBlockText(t, config, "http")
		directives := []string{}
		for _, line := range strings.Split(config, "\n") {
			if trimmed := strings.TrimSpace(line); strings.HasPrefix(trimmed, "large_client_header_buffers ") {
				directives = append(directives, trimmed)
			}
		}
		if len(directives) != 1 || directives[0] != "large_client_header_buffers 8 16k;" {
			t.Errorf("block %s: want one `large_client_header_buffers 8 16k;`, got %q", block, directives)
		}
		if !strings.Contains(http, "large_client_header_buffers 8 16k;") {
			t.Errorf("block %s: large_client_header_buffers is not set at the http level", block)
		}
		if !strings.Contains(http, "server {") {
			t.Errorf("block %s: no server inherits the http level", block)
		}
	}
}
