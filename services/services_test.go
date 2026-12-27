package services

import (
	"bytes"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// newVault writes testdata/services.yml into a temp vault dir at the given
// relative subdir ("test" = local dev layout, "." = container layout where the
// env-specific vault is mounted at the root) and returns the vault dir.
func newVault(t *testing.T, relDir string) string {
	t.Helper()
	data, err := os.ReadFile(filepath.Join("testdata", "services.yml"))
	if err != nil {
		t.Fatal(err)
	}
	vaultDir := t.TempDir()
	dir := filepath.Join(vaultDir, relDir)
	if err := os.MkdirAll(dir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "services.yml"), data, 0644); err != nil {
		t.Fatal(err)
	}
	return vaultDir
}

func mustLoad(t *testing.T) *ServicesConfig {
	t.Helper()
	servicesConfig, err := LoadServicesConfigFrom(newVault(t, "test"), "test")
	if err != nil {
		t.Fatal(err)
	}
	return servicesConfig
}

// loadInlineServices writes a focused services document and returns its parse
// error so rejection tests exercise the production loader.
func loadInlineServicesConfig(t *testing.T, servicesYaml string) (*ServicesConfig, error) {
	t.Helper()
	vaultDir := t.TempDir()
	envDir := filepath.Join(vaultDir, "test")
	if err := os.MkdirAll(envDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(envDir, "services.yml"), []byte(servicesYaml), 0600); err != nil {
		t.Fatal(err)
	}
	return LoadServicesConfigFrom(vaultDir, "test")
}

func loadInlineServices(t *testing.T, servicesYaml string) error {
	t.Helper()
	_, err := loadInlineServicesConfig(t, servicesYaml)
	return err
}

// CAP_NET_ADMIN is an explicit, reviewed exception for proxy only.
func TestLoadServicesConfigRejectsCapabilityOnNonProxy(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - services:
      api:
        cap_net_admin: true
`)
	if err == nil {
		t.Fatal("expected CAP_NET_ADMIN on api to fail")
	}
}

// The outbound mail edge is the one sidecar service given the capability, for
// its SO_MARK (sidecar DESIGN §19.4, plan-OPS-small-readings #14).
func TestLoadServicesConfigAllowsCapabilityOnSmtpEdge(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - services:
      smtpedge:
        cap_net_admin: true
`)
	if err != nil {
		t.Fatal(err)
	}
}

// Extending the allowlist to the outbound mail edge extends it to nothing
// else: every other edge and platform service is still refused, whatever its
// name shares with an allowed one.
func TestLoadServicesConfigRejectsCapabilityOnEveryOtherService(t *testing.T) {
	for _, service := range []string{"api", "tlsedge", "mxedge", "mxedge-platform", "sockets", "evs", "gkm", "dns", "dnsedge-1", "taskworker", "smtpedge-2", "smtp", "proxy-2", "lb"} {
		err := loadInlineServices(t, "\nversions:\n  - services:\n      "+service+":\n        cap_net_admin: true\n")
		if err == nil || !strings.Contains(err.Error(), "cap_net_admin") {
			t.Errorf("CAP_NET_ADMIN on %s: %v, want it refused", service, err)
		}
		if MayRequestCapNetAdmin(service) {
			t.Errorf("%s may request CAP_NET_ADMIN", service)
		}
	}
	for _, service := range []string{"proxy", SmtpEdgeService} {
		if !MayRequestCapNetAdmin(service) {
			t.Errorf("%s may not request CAP_NET_ADMIN", service)
		}
	}
}

// Proxy retains the capability required by SO_MARK on Ubuntu 22.04.
func TestLoadServicesConfigAllowsCapabilityOnProxy(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - services:
      proxy:
        cap_net_admin: true
`)
	if err != nil {
		t.Fatal(err)
	}
}

// No service may reintroduce raw Docker API access through configuration.
func TestLoadServicesConfigRejectsDockerSocketMount(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - services:
      grafana:
        mount:
          docker: yes
`)
	if err == nil {
		t.Fatal("expected a Docker API mount to fail")
	}
}

// W12's run directory, the dns signer's socket (sidecar DESIGN §19.5): connect and
// each edge host's dns signer, dnssigner-<host>, may mount it, and no other service.
func TestLoadServicesConfigAllowsTheRunMountToConnectAndTheSignersAlone(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - services:
      connect:
        mount:
          run: yes
          data: yes
      dnssigner-edge-0:
        exposed: false
        hosts:
          - edge-0.example.com
        mount:
          vault: no
          run: yes
        secret_files:
          - dns-zsk.private
      evs:
        mount:
          run: no
`)
	if err != nil {
		t.Fatal(err)
	}
	version := servicesConfig.Versions[0]
	if version.Services["connect"].Mount[RunMount] != "yes" || version.Services["dnssigner-edge-0"].Mount[RunMount] != "yes" {
		t.Errorf("the run mounts read %v and %v", version.Services["connect"].Mount, version.Services["dnssigner-edge-0"].Mount)
	}
	for _, service := range []string{"evs", "dns", "dnsedge-1", "dnssigner", "dnssigner-", "connect-alt", "api"} {
		err := loadInlineServices(t, "\nversions:\n  - services:\n      "+service+":\n        mount:\n          run: yes\n")
		if err == nil || !strings.Contains(err.Error(), "run mount") {
			t.Errorf("%s mounted the run directory: %v", service, err)
		}
	}
	if err := loadInlineServices(t, "\nversions:\n  - services:\n      connect:\n        mount:\n          run: root\n"); err == nil || !strings.Contains(err.Error(), "yes or no") {
		t.Errorf("a run mode other than yes or no loaded: %v", err)
	}
}

// The zone's signing key (dns-zsk*) reaches a dns signer alone (sidecar DESIGN
// §12.6's keys; owner decision 809): any other service naming one is refused, in
// any version of the file, the dns API and connect included.
func TestLoadServicesConfigKeepsTheZskToTheSigners(t *testing.T) {
	for _, service := range []string{"connect", "dns", "dnsedge-1", "dnssigner", "evs"} {
		for _, secretFile := range []string{"dns-zsk.private", "dns-zsk-standby.private"} {
			err := loadInlineServices(t, "\nversions:\n  - services:\n      "+service+":\n        secret_files:\n          - "+secretFile+"\n")
			if err == nil || !strings.Contains(err.Error(), "signing key") {
				t.Errorf("%s mounted %s: %v", service, secretFile, err)
			}
		}
	}
	// an older version is held to it too
	err := loadInlineServices(t, `
versions:
  - services:
      api: {}
  - services:
      api:
        secret_files:
          - dns-zsk.private
`)
	if err == nil || !strings.Contains(err.Error(), "version 1") {
		t.Errorf("an older version's api mounted the zsk: %v", err)
	}
}

// One dns signer a host (owner decision 809; QD-1458's eleventh answer): each is
// pinned to exactly one host and unexposed, so a release deploys them host by host
// and none is behind the lb.
func TestLoadServicesConfigPinsEachSignerToOneHost(t *testing.T) {
	for _, shape := range []string{
		"exposed: false\n",
		"exposed: false\n        hosts:\n          - edge-0.example.com\n          - edge-1.example.com\n",
		"hosts:\n          - edge-0.example.com\n",
	} {
		err := loadInlineServices(t, "\nversions:\n  - services:\n      dnssigner-edge-0:\n        "+shape)
		if err == nil || !strings.Contains(err.Error(), "exactly one host") {
			t.Errorf("a signer shaped %q loaded: %v", shape, err)
		}
	}
	if err := loadInlineServices(t, "\nversions:\n  - services:\n      dnssigner-edge-0:\n        exposed: false\n        hosts:\n          - edge-0.example.com\n"); err != nil {
		t.Errorf("a signer pinned to one host, unexposed: %v", err)
	}
}

// Scoped secret mounts accept basenames only, preventing traversal into vault.
func TestLoadServicesConfigRejectsSecretTraversal(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - services:
      grafana:
        secret_files:
          - ../jwt.yml
`)
	if err == nil {
		t.Fatal("expected a traversing secret file to fail")
	}
}

func TestLoadServicesConfigAcceptsValidatedForwardPort(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - lb:
      udp_stream_port_services:
        8053: connect
      udp_forward_ports:
        53: 8053
      interfaces:
        edge.example.com:
          eth0: {}
    services:
      connect:
        udp_stream_ports: [8053]
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := servicesConfig.Latest().Lb.UdpForwardPorts[53]; got != 8053 {
		t.Fatalf("UDP forward target=%d want=8053", got)
	}
}

func TestLoadServicesConfigRejectsUnsafeForwardPorts(t *testing.T) {
	tests := []struct {
		name               string
		forwardPorts       string
		servicePorts       string
		interfaceOverrides string
		versionOverrides   string
	}{
		{name: "port-zero", forwardPorts: "0: 8053", servicePorts: "- 8053"},
		{name: "identity", forwardPorts: "8053: 8053", servicePorts: "- 8053"},
		{name: "chained", forwardPorts: "53: 8053\n        8053: 9000", servicePorts: "- 8053\n          - 9000"},
		{name: "missing-lb-target", forwardPorts: "53: 8054", servicePorts: "- 8053"},
		{name: "service-missing-target", forwardPorts: "53: 8053", servicePorts: "- 443"},
		{name: "direct-source-conflict", forwardPorts: "8053: 9000", servicePorts: "- 8053\n          - 9000"},
		{name: "external-pool-conflict", forwardPorts: "53: 8053", servicePorts: "- 8053", versionOverrides: "    external_ports: 1-100\n"},
		{
			name:               "interface-source-conflict",
			forwardPorts:       "53: 8053",
			servicePorts:       "- 8053",
			interfaceOverrides: "            udp_stream_port_services:\n              53: connect",
		},
		{
			name:               "interface-target-override",
			forwardPorts:       "53: 8053",
			servicePorts:       "- 8053",
			interfaceOverrides: "            udp_stream_port_services:\n              8053: other",
		},
		{
			name:               "interface-forced-external-conflict",
			forwardPorts:       "53: 8053",
			servicePorts:       "- 8053",
			interfaceOverrides: "            external_ports:\n              53: 443",
		},
	}
	for _, test := range tests {
		t.Run(test.name, func(t *testing.T) {
			interfaceBlock := "          eth0: {}"
			if test.interfaceOverrides != "" {
				interfaceBlock = "          eth0:\n" + test.interfaceOverrides
			}
			servicesYaml := `
versions:
  -
` + test.versionOverrides + `    lb:
      udp_stream_port_services:
        8053: connect
        9000: connect
      udp_forward_ports:
        ` + test.forwardPorts + `
      interfaces:
        edge.example.com:
` + interfaceBlock + `
    services:
      connect:
        udp_stream_ports:
          ` + test.servicePorts + `
`
			if err := loadInlineServices(t, servicesYaml); err == nil {
				t.Fatal("unsafe forward configuration was accepted")
			}
		})
	}
}

func TestLoadServicesConfigFromEnvDir(t *testing.T) {
	// local dev layout: <vaultDir>/<env>/services.yml
	servicesConfig, err := LoadServicesConfigFrom(newVault(t, "test"), "test")
	if err != nil {
		t.Fatal(err)
	}
	if servicesConfig.Domain != "example.com" {
		t.Errorf("domain = %q, want example.com", servicesConfig.Domain)
	}
	if len(servicesConfig.Versions) != 1 {
		t.Fatalf("versions = %d, want 1", len(servicesConfig.Versions))
	}
	if got := servicesConfig.Latest().ParallelBlockCount; got != 4 {
		t.Errorf("parallel_block_count = %d, want 4", got)
	}
}

func TestLoadServicesConfigFromVaultRoot(t *testing.T) {
	// container layout: the env-specific vault is mounted directly at the root,
	// so <vaultDir>/<env>/services.yml does not exist and we fall back
	servicesConfig, err := LoadServicesConfigFrom(newVault(t, "."), "test")
	if err != nil {
		t.Fatal(err)
	}
	if servicesConfig.Domain != "example.com" {
		t.Errorf("domain = %q, want example.com", servicesConfig.Domain)
	}
}

func TestLoadServicesConfigFromMissingReturnsError(t *testing.T) {
	// must return an error rather than panic
	if _, err := LoadServicesConfigFrom(t.TempDir(), "test"); err == nil {
		t.Error("expected an error for a missing services.yml")
	}
}

func TestLoadServicesConfigFromInjectsConfigUpdater(t *testing.T) {
	servicesConfig := mustLoad(t)
	configUpdater, ok := servicesConfig.Latest().Services["config-updater"]
	if !ok {
		t.Fatal("expected a default config-updater service to be injected")
	}
	if configUpdater.IsExposed() {
		t.Error("config-updater should not be exposed")
	}
	if configUpdater.IsLbExposed() {
		t.Error("config-updater should not be lb exposed")
	}
	if len(configUpdater.Blocks) != 1 || configUpdater.Blocks[0]["main"] != 1 {
		t.Errorf("config-updater blocks = %v, want [main:1]", configUpdater.Blocks)
	}
}

// Query authorization comes from config while the matching password comes
// from the scoped vault document.
func TestLoadGrafanaConfigFromSeparatesRolesAndPasswords(t *testing.T) {
	configDir := t.TempDir()
	vaultDir := t.TempDir()
	for _, rootDir := range []string{configDir, vaultDir} {
		if err := os.Mkdir(filepath.Join(rootDir, "main"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "main", "grafana.yml"), []byte(`
users:
  - name: warpctl
    roles: [query]
`), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "main", "grafana.yml"), []byte(`
users:
  - name: warpctl
    password: secret
`), 0600); err != nil {
		t.Fatal(err)
	}
	grafanaConfig, err := LoadGrafanaConfigFrom(configDir, vaultDir, "main")
	if err != nil {
		t.Fatal(err)
	}
	queryUser, err := grafanaConfig.QueryUser()
	if err != nil {
		t.Fatal(err)
	}
	if queryUser.Name != "warpctl" || queryUser.Password != "secret" || !slices.Equal(queryUser.Roles, []string{"query"}) {
		t.Fatalf("query user = %+v", queryUser)
	}
}

// A vault document cannot grant itself a query role.
func TestLoadGrafanaConfigFromRejectsSecretRoles(t *testing.T) {
	configDir := t.TempDir()
	vaultDir := t.TempDir()
	for _, rootDir := range []string{configDir, vaultDir} {
		if err := os.Mkdir(filepath.Join(rootDir, "main"), 0700); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(configDir, "main", "grafana.yml"), []byte("users: [{name: warpctl, roles: [query]}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(vaultDir, "main", "grafana.yml"), []byte("users: [{name: warpctl, password: secret, roles: [query]}]\n"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadGrafanaConfigFrom(configDir, vaultDir, "main"); err == nil {
		t.Fatal("expected vault-owned roles to fail")
	}
}

// Host-side consumers pick semantic version order rather than lexical order.
func TestResolveConfigPathUsesLatestSemanticVersion(t *testing.T) {
	configDir := t.TempDir()
	for _, version := range []string{"1.9.0", "1.10.0"} {
		versionDir := filepath.Join(configDir, version)
		if err := os.Mkdir(versionDir, 0700); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(versionDir, "grafana.yml"), []byte(version), 0600); err != nil {
			t.Fatal(err)
		}
	}
	configPath, err := resolveConfigPath(configDir, "main", "grafana.yml")
	if err != nil {
		t.Fatal(err)
	}
	if filepath.Base(filepath.Dir(configPath)) != "1.10.0" {
		t.Fatalf("config path = %s", configPath)
	}
}

func TestLatest(t *testing.T) {
	servicesConfig := mustLoad(t)
	if servicesConfig.Latest() != servicesConfig.Versions[0] {
		t.Error("Latest() should be Versions[0]")
	}
}

func TestResolveCorsOriginsInheritsWithoutDrift(t *testing.T) {
	version := &ServicesConfigVersion{Services: map[string]*ServiceConfig{
		"api": {
			CorsOrigins: []string{"https://app.primary.example", "https://app.second.example"},
		},
		"mcp": {
			CorsOriginsFrom: "api",
		},
	}}

	origins, err := version.ResolveCorsOrigins("mcp")
	if err != nil {
		t.Fatal(err)
	}
	want := []string{"https://app.primary.example", "https://app.second.example"}
	if !slices.Equal(origins, want) {
		t.Fatalf("mcp origins = %v, want %v", origins, want)
	}

	// The caller receives a copy; rendering one service cannot mutate the
	// source service's policy.
	origins[0] = "https://changed.invalid"
	if version.Services["api"].CorsOrigins[0] != want[0] {
		t.Fatal("resolved CORS origins alias the source service slice")
	}
}

func TestResolveCorsOriginsRejectsInvalidReferences(t *testing.T) {
	tests := []struct {
		service string
		version *ServicesConfigVersion
	}{
		{
			service: "mcp",
			version: &ServicesConfigVersion{Services: map[string]*ServiceConfig{
				"mcp": {CorsOriginsFrom: "missing"},
			}},
		},
		{
			service: "mcp",
			version: &ServicesConfigVersion{Services: map[string]*ServiceConfig{
				"api": {CorsOriginsFrom: "mcp"},
				"mcp": {CorsOriginsFrom: "api"},
			}},
		},
		{
			service: "api",
			version: &ServicesConfigVersion{Services: map[string]*ServiceConfig{
				"api": {
					CorsOrigins:     []string{"https://app.primary.example"},
					CorsOriginsFrom: "web",
				},
				"web": {},
			}},
		},
	}
	for _, test := range tests {
		if _, err := test.version.ResolveCorsOrigins(test.service); err == nil {
			t.Fatal("expected invalid CORS inheritance to fail")
		}
	}
}

func TestHostsForService(t *testing.T) {
	version := mustLoad(t).Latest()

	tests := []struct {
		service string
		want    []string
		why     string
	}{
		{
			"api",
			[]string{"edge-a.example.com", "edge-b.example.com", "edge-c.example.com"},
			"every lb host: edge-b's host_services includes api, the others are unlisted",
		},
		{
			"web",
			[]string{"edge-a.example.com", "edge-c.example.com"},
			"edge-b is dropped because its host_services list does not include web",
		},
		{
			"edge",
			[]string{"edge-a.example.com"},
			"edge-b dropped by host_services, edge-c dropped by the service hosts list",
		},
	}
	for _, test := range tests {
		got := HostsForService(version, test.service)
		if !slices.Equal(got, test.want) {
			t.Errorf("HostsForService(%q) = %v, want %v (%s)", test.service, got, test.want, test.why)
		}
	}
}

func TestPortConfigPorts(t *testing.T) {
	api := mustLoad(t).Latest().Services["api"]

	// "8080+2" expands to 3 consecutive ports, "9000-9002" is an inclusive range
	wantHttp := []int{8000, 8080, 8081, 8082, 9000, 9001, 9002}
	if got := api.HttpTcpPorts(); !slices.Equal(got, wantHttp) {
		t.Errorf("HttpTcpPorts() = %v, want %v", got, wantHttp)
	}
	if got := api.StreamTcpPorts(); !slices.Equal(got, []int{5000}) {
		t.Errorf("StreamTcpPorts() = %v, want [5000]", got)
	}
	if got := api.StreamUdpPorts(); !slices.Equal(got, []int{5353}) {
		t.Errorf("StreamUdpPorts() = %v, want [5353]", got)
	}
	// TcpPorts is http + stream tcp; UdpPorts is stream udp
	if got := api.TcpPorts(); !slices.Equal(got, append(slices.Clone(wantHttp), 5000)) {
		t.Errorf("TcpPorts() = %v", got)
	}
	if got := api.UdpPorts(); !slices.Equal(got, []int{5353}) {
		t.Errorf("UdpPorts() = %v, want [5353]", got)
	}
}

func TestServiceConfigMethods(t *testing.T) {
	version := mustLoad(t).Latest()
	api := version.Services["api"]
	web := version.Services["web"]
	edge := version.Services["edge"]

	// exposure defaults to true when unset, and is honored when set
	if !api.IsExposed() || !api.IsLbExposed() {
		t.Error("api should default to exposed and lb exposed")
	}
	if web.IsExposed() || web.IsLbExposed() {
		t.Error("web is explicitly not exposed")
	}

	// status mode
	if !api.IsStandardStatus() || api.GetStatusMode() != "standard" {
		t.Errorf("api status = %q, want standard", api.GetStatusMode())
	}
	if web.IsStandardStatus() || web.GetStatusMode() != "none" {
		t.Errorf("web status = %q, want none", web.GetStatusMode())
	}

	// bool flags default false
	if !web.IsWebsocket() || api.IsWebsocket() {
		t.Error("only web is a websocket service")
	}
	if api.IsStreamable() || api.IsStateful() {
		t.Error("streamable/stateful default to false")
	}

	// an empty hosts list includes every host
	if !api.IncludesHost("edge-b.example.com") {
		t.Error("api has no hosts restriction so it includes every host")
	}
	if !edge.IncludesHost("edge-a.example.com") || edge.IncludesHost("edge-c.example.com") {
		t.Error("edge is restricted to edge-a")
	}

	if got := api.MemoryLimitBytes(); got != 512*1024*1024 {
		t.Errorf("MemoryLimitBytes() = %d, want %d", got, 512*1024*1024)
	}
	if got := web.MemoryLimitBytes(); got != 0 {
		t.Errorf("MemoryLimitBytes() with no limit = %d, want 0", got)
	}
}

func TestServicesConfigLookups(t *testing.T) {
	servicesConfig := mustLoad(t)

	if got := servicesConfig.GetDomain(); got != "example.com" {
		t.Errorf("GetDomain() = %q, want example.com", got)
	}
	if got := servicesConfig.DomainNames(); !slices.Equal(got, []string{"example.com"}) {
		t.Errorf("DomainNames() = %v, want [example.com]", got)
	}
	if got := servicesConfig.GetHiddenPrefix(); got != "h1dden" {
		t.Errorf("GetHiddenPrefix() = %q, want h1dden", got)
	}
	if got := servicesConfig.GetLbHiddenPrefix(); got != "lbh1dden" {
		t.Errorf("GetLbHiddenPrefix() = %q, want lbh1dden", got)
	}

	// lb is always exposed and never lb exposed; unknown services are neither
	if !servicesConfig.IsExposed("lb") || servicesConfig.IsLbExposed("lb") {
		t.Error("lb should be exposed but not lb exposed")
	}
	if !servicesConfig.IsStandardStatus("lb") {
		t.Error("lb should be standard status")
	}
	if servicesConfig.IsExposed("web") {
		t.Error("web is not exposed")
	}
	if servicesConfig.IsExposed("nope") || servicesConfig.IsLbExposed("nope") || servicesConfig.IsStandardStatus("nope") {
		t.Error("an unknown service should not be exposed or standard status")
	}
}

// log_uri is opt in per service.
func TestLoadServicesConfigParsesLogUri(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - services:
      evs:
        log_uri: true
      web: {}
`)
	if err != nil {
		t.Fatal(err)
	}
	services := servicesConfig.Latest().Services
	if !services["evs"].LogUri {
		t.Fatal("evs log_uri was not parsed")
	}
	if services["web"].LogUri {
		t.Fatal("log_uri is on for a service that does not set it")
	}
}

// A public port a service publishes itself is only meaningful where the service
// is pinned: warp must know which host installs the dnat.
func TestLoadServicesConfigRejectsExternalPortsWithoutHosts(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - lb:
      interfaces:
        edge.example.com:
          eth0: {}
    services:
      alt:
        external_udp_ports: [443, 4053]
`)
	if err == nil {
		t.Fatal("expected external_udp_ports without hosts to fail")
	}
}

func TestLoadServicesConfigAcceptsHostPinnedExternalPorts(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - lb:
      interfaces:
        edge.example.com:
          eth0: {}
    services:
      alt:
        hosts:
          - edge.example.com
        ports: [80]
        external_udp_ports: [443, 4053]
`)
	if err != nil {
		t.Fatal(err)
	}
	altConfig := servicesConfig.Latest().Services["alt"]
	if got := altConfig.ExternalUdpPorts; !slices.Equal(got, []int{443, 4053}) {
		t.Fatalf("external udp ports=%v want=[443 4053]", got)
	}
	if got := altConfig.AllExternalPorts()["udp"]; !slices.Equal(got, []int{443, 4053}) {
		t.Fatalf("all external udp ports=%v want=[443 4053]", got)
	}
	if got := altConfig.AllExternalPorts()["tcp"]; len(got) != 0 {
		t.Fatalf("all external tcp ports=%v want empty", got)
	}
	// the claim must stay out of the lb-fronted port sets
	if got := altConfig.AllStreamPorts()["udp"]; len(got) != 0 {
		t.Fatalf("stream udp ports=%v want empty", got)
	}
	if got := altConfig.AllHttpPorts()["tcp"]; !slices.Equal(got, []int{80}) {
		t.Fatalf("http tcp ports=%v want=[80]", got)
	}
}

// One port key carries one lb type, so a port cannot be fronted by the lb and
// published by the service at the same time.
func TestLoadServicesConfigRejectsExternalPortThatIsAlsoAnLbPort(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - lb:
      interfaces:
        edge.example.com:
          eth0: {}
    services:
      alt:
        hosts:
          - edge.example.com
        udp_stream_ports: [4053]
        external_udp_ports: [4053]
`)
	if err == nil {
		t.Fatal("expected a port declared as both a stream and an external port to fail")
	}
}

// Exactly one block may dnat a public port on a host interface.
func TestLoadServicesConfigRejectsExternalPortClaimedTwiceOnAHost(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - lb:
      interfaces:
        edge.example.com:
          eth0: {}
    services:
      alt:
        hosts:
          - edge.example.com
        external_udp_ports: [4053]
      alt2:
        hosts:
          - edge.example.com
        external_udp_ports: [4053]
`)
	if err == nil {
		t.Fatal("expected two services claiming one public port on a host to fail")
	}
}

// The same public port on disjoint hosts has a single owner per host.
func TestLoadServicesConfigAcceptsExternalPortOnDisjointHosts(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - lb:
      interfaces:
        edge-0.example.com:
          eth0: {}
        edge-1.example.com:
          eth0: {}
    services:
      alt:
        hosts:
          - edge-0.example.com
        external_udp_ports: [4053]
      alt2:
        hosts:
          - edge-1.example.com
        external_udp_ports: [4053]
`)
	if err != nil {
		t.Fatal(err)
	}
}

func TestLoadServicesConfigRejectsExternalPortOutOfRange(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - lb:
      interfaces:
        edge.example.com:
          eth0: {}
    services:
      alt:
        hosts:
          - edge.example.com
        external_udp_ports: [70000]
`)
	if err == nil {
		t.Fatal("expected an out of range external udp port to fail")
	}
}

// W9 (DESIGN 19.5): a dns edge owns 53 on both protocols, as one service port
// whose tcp and udp claims are separate.
const externalTcpPortsDnsEdgeYaml = `
versions:
  - lb:
      interfaces:
        edge.example.com:
          eth0: {}
        ns-a.example.com:
          eth1:
            transparent: true
    services:
      dnsedge:
        exposed: false
        hosts:
          - ns-a.example.com
        ports: [80]
        external_udp_ports: [53]
        external_tcp_ports: [53]
`

func TestLoadServicesConfigAcceptsHostPinnedExternalTcpPorts(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, externalTcpPortsDnsEdgeYaml)
	if err != nil {
		t.Fatal(err)
	}
	dnsedgeConfig := servicesConfig.Latest().Services["dnsedge"]
	if got := dnsedgeConfig.ExternalTcpPorts; !slices.Equal(got, []int{53}) {
		t.Fatalf("external tcp ports=%v want=[53]", got)
	}
	allExternalPorts := dnsedgeConfig.AllExternalPorts()
	if !slices.Equal(allExternalPorts["tcp"], []int{53}) || !slices.Equal(allExternalPorts["udp"], []int{53}) {
		t.Fatalf("all external ports=%v want tcp and udp [53]", allExternalPorts)
	}
	// the copy is the caller's to sort
	allExternalPorts["tcp"][0] = 54
	if dnsedgeConfig.ExternalTcpPorts[0] != 53 {
		t.Fatal("all external ports shares its slice with the config")
	}
	// the claim stays out of the lb-fronted port sets, and tcp has no aliases
	if got := dnsedgeConfig.AllStreamPorts()["tcp"]; len(got) != 0 {
		t.Fatalf("stream tcp ports=%v want empty", got)
	}
	if got := dnsedgeConfig.AllHttpPorts()["tcp"]; !slices.Equal(got, []int{80}) {
		t.Fatalf("http tcp ports=%v want=[80]", got)
	}
	if got := dnsedgeConfig.AllExternalForwardPorts(); len(got) != 0 {
		t.Fatalf("external forward ports=%v want none", got)
	}
}

// The tcp claim takes the udp claim's refusals: an lb service, which runs on
// every lb host behind the lb, has no host to install the dnat on; a port the
// lb fronts for the service; a port out of range or repeated; and a port
// another service claims on the same host.
func TestLoadServicesConfigRejectsInvalidExternalTcpPorts(t *testing.T) {
	cases := []struct {
		name    string
		replace string
		with    string
		want    string
	}{
		{
			name:    "an lb service",
			replace: "        hosts:\n          - ns-a.example.com\n",
			with:    "",
			want:    "declares external ports without a hosts list",
		},
		{
			name:    "a tcp stream port of the service",
			replace: "        external_tcp_ports: [53]\n",
			with:    "        tcp_stream_ports: [53]\n        external_tcp_ports: [53]\n",
			want:    "declares tcp port 53 as both an lb port and an external port",
		},
		{
			name:    "an http port of the service",
			replace: "        external_tcp_ports: [53]\n",
			with:    "        external_tcp_ports: [53, 80]\n",
			want:    "declares tcp port 80 as both an lb port and an external port",
		},
		{
			name:    "out of range",
			replace: "        external_tcp_ports: [53]\n",
			with:    "        external_tcp_ports: [70000]\n",
			want:    "external tcp port 70000 is outside 1..65535",
		},
		{
			name:    "repeated",
			replace: "        external_tcp_ports: [53]\n",
			with:    "        external_tcp_ports: [53, 53]\n",
			want:    "repeats external tcp port 53",
		},
		{
			name:    "claimed twice on a host",
			replace: "        external_tcp_ports: [53]\n",
			with:    "        external_tcp_ports: [53]\n      dnsedge-b:\n        exposed: false\n        hosts:\n          - ns-a.example.com\n        external_tcp_ports: [53]\n",
			want:    `services "dnsedge" and "dnsedge-b" both claim external tcp port 53 on ns-a.example.com`,
		},
	}
	for _, c := range cases {
		servicesYaml := strings.Replace(externalTcpPortsDnsEdgeYaml, c.replace, c.with, 1)
		if servicesYaml == externalTcpPortsDnsEdgeYaml {
			t.Fatalf("%s: the fixture has no %q", c.name, c.replace)
		}
		if err := loadInlineServices(t, servicesYaml); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: err=%v want %q", c.name, err, c.want)
		}
	}
}

// A claim is per protocol: one service may own udp 53 on a host while another
// owns tcp 53 there, since each dnats only its own protocol, and two dns edges
// on disjoint hosts each own both.
func TestLoadServicesConfigAcceptsExternalPortsOfOtherProtocolsOrHosts(t *testing.T) {
	otherProtocol := strings.Replace(externalTcpPortsDnsEdgeYaml,
		"        external_tcp_ports: [53]\n",
		"      dnsedge-tcp:\n        exposed: false\n        hosts:\n          - ns-a.example.com\n        external_tcp_ports: [53]\n",
		1,
	)
	if err := loadInlineServices(t, otherProtocol); err != nil {
		t.Errorf("udp and tcp 53 owned apart on one host: %v", err)
	}
	otherHost := strings.Replace(externalTcpPortsDnsEdgeYaml,
		"        external_tcp_ports: [53]\n",
		"        external_tcp_ports: [53]\n      dnsedge-b:\n        exposed: false\n        hosts:\n          - edge.example.com\n        external_udp_ports: [53]\n        external_tcp_ports: [53]\n",
		1,
	)
	if err := loadInlineServices(t, otherHost); err != nil {
		t.Errorf("53 owned on two hosts: %v", err)
	}
}

// The production main env lives in the sibling vault repository and is
// git-crypt encrypted at rest, so the assertions run only where a decrypted
// checkout is present, and only on request (WARP_VAULT_TESTS=1): a default
// run never reads the vault. The TestSyntheticMain tests run the same checks
// on synthetic configs. The shape, not the host names, is what is pinned.
func loadSiblingVaultServicesConfig(t *testing.T, env string) *ServicesConfig {
	t.Helper()
	if os.Getenv("WARP_VAULT_TESTS") != "1" {
		t.Skip("reads the sibling production vault; set WARP_VAULT_TESTS=1 to run")
	}
	vaultDir := filepath.Join("..", "..", "vault")
	data, err := os.ReadFile(filepath.Join(vaultDir, env, "services.yml"))
	if err != nil {
		t.Skipf("no sibling vault checkout: %s", err)
	}
	if bytes.HasPrefix(data, []byte("\x00GITCRYPT")) {
		t.Skip("sibling vault checkout is locked")
	}
	servicesConfig, err := LoadServicesConfigFrom(vaultDir, env)
	if err != nil {
		t.Fatal(err)
	}
	return servicesConfig
}

// A synthetic main env with the shape the TestVaultMain checks pin. In the
// head version connect is behind the lb on udp 443 and 4053 with public udp 53
// forwarded to 4053, and is the lb_alt service with lb_alt on for the front
// interface, so it serves the alt protocols there and declares the alt names;
// the proxy hosts run proxy on transparent interfaces, and there is no alt
// service. The older version keeps alt beside proxy on the proxy hosts with no
// lb in front, as main's older versions do.
const syntheticMainServicesYaml = `
domain: example.com
versions:
  - lb:
      interfaces:
        edge-0.example.com:
          eth0: {}
        proxy-0.example.com:
          eth0:
            transparent: true
        proxy-1.example.com:
          eth0:
            transparent: true
      udp_stream_port_services:
        443: connect
        4053: connect
      udp_forward_ports:
        53: 4053
    host_services:
      edge-0.example.com: [connect]
      proxy-0.example.com: [proxy]
      proxy-1.example.com: [proxy]
    services:
      connect:
        lb_alt: true
        dns_aliases: [alt.example.com, alt-v4.example.com, alt-v6.example.com]
        ports: [80, 5080, 5090]
        udp_stream_ports: [443, 4053]
        blocks:
          - g1: 1
      proxy:
        hosts: [proxy-0.example.com, proxy-1.example.com]
        ports: [80]
  - lb:
      interfaces:
        edge-0.example.com:
          eth0: {}
        proxy-0.example.com:
          eth0:
            transparent: true
        proxy-1.example.com:
          eth0:
            transparent: true
      udp_stream_port_services:
        443: connect
        4053: connect
      udp_forward_ports:
        53: 4053
    host_services:
      edge-0.example.com: [connect]
      proxy-0.example.com: [proxy, alt]
      proxy-1.example.com: [proxy, alt]
    services:
      connect:
        ports: [80, 5080, 5090]
        udp_stream_ports: [443, 4053]
        blocks:
          - g1: 1
      proxy:
        hosts: [proxy-0.example.com, proxy-1.example.com]
        ports: [80]
      alt:
        hosts: [proxy-0.example.com, proxy-1.example.com]
        exposed: false
        ports: [80, 5080, 5090]
        external_udp_ports: [443, 4053]
        dns_aliases: [alt.example.com, alt-v4.example.com, alt-v6.example.com]
        blocks:
          - g1: 1
`

func loadSyntheticMainServicesConfig(t *testing.T) *ServicesConfig {
	t.Helper()
	servicesConfig, err := loadInlineServicesConfig(t, syntheticMainServicesYaml)
	if err != nil {
		t.Fatal(err)
	}
	return servicesConfig
}

// The version's config of service, failing the test when the version does not
// define it, so a service that leaves the vault fails a check instead of
// panicking it.
func requireServiceConfig(t *testing.T, version *ServicesConfigVersion, service string) *ServiceConfig {
	t.Helper()
	serviceConfig := version.Services[service]
	if serviceConfig == nil {
		t.Fatalf("the version has no %s service", service)
	}
	return serviceConfig
}

// The lb set serves the alt protocols and names (server/LBALT.md D14). The
// head version has no alt service and no host lists it, while an older
// version may keep it, pinning its port allocations. connect, the lb_alt
// service, has lb_alt on for every lb interface that runs a front, so each
// publishes h3 on udp 443, whodis on udp 4053 and public udp 53 forwarded to
// it (connect/EXTENDER.md 3.L2), and connect declares the alt names, which
// warpctl dns derives as dns-only aliases of the lb set.
func TestVaultMainAltServedByLbAlt(t *testing.T) {
	checkMainAltServedByLbAlt(t, loadSiblingVaultServicesConfig(t, "main"))
}

func TestSyntheticMainAltServedByLbAlt(t *testing.T) {
	checkMainAltServedByLbAlt(t, loadSyntheticMainServicesConfig(t))
}

func checkMainAltServedByLbAlt(t *testing.T, servicesConfig *ServicesConfig) {
	t.Helper()
	version := servicesConfig.Latest()
	if _, ok := version.Services["alt"]; ok {
		t.Fatal("the head version still has an alt service")
	}
	for host, hostServices := range version.HostServices {
		if slices.Contains(hostServices, "alt") {
			t.Errorf("host_services of %s lists alt, which the head version does not define", host)
		}
	}

	if lbAltService, ok := LbAltService(version); !ok || lbAltService != "connect" {
		t.Fatalf("lb_alt service = %q %t want connect", lbAltService, ok)
	}
	connectConfig := requireServiceConfig(t, version, "connect")
	if !connectConfig.IsLbAlt() {
		t.Fatal("connect's lb_alt default is off")
	}
	if version.Lb == nil {
		t.Fatal("the head version has no lb")
	}
	frontCount := 0
	for host, lbBlocks := range version.Lb.Interfaces {
		for interfaceName, lbBlock := range lbBlocks {
			if lbBlock == nil || lbBlock.Transparent {
				continue
			}
			frontCount += 1
			if !IsLbAltInterface(version, host, interfaceName) {
				t.Errorf("%s %s runs a front but is not lb_alt", host, interfaceName)
				continue
			}
			if got := LbAltPublicPorts(version, host, interfaceName)["udp"]; !slices.Equal(got, []int{53, 443, 4053}) {
				t.Errorf("%s %s publishes udp %v want [53 443 4053]", host, interfaceName, got)
			}
		}
	}
	if frontCount == 0 {
		t.Fatal("the head version has no front interface")
	}

	// with every front lb_alt, the names alias the whole lb set
	domain := servicesConfig.GetDomain()
	altNames := []string{"alt." + domain, "alt-v4." + domain, "alt-v6." + domain}
	if got := connectConfig.DnsAliases; !slices.Equal(got, altNames) {
		t.Fatalf("connect dns aliases = %v want %v", got, altNames)
	}
}

// The whodis port is 4053 everywhere from now on: the lb forwards public 53 to
// it (connect/EXTENDER.md 3.L2). The 8053 listener that the draining lb
// generations forwarded to was dropped in v23, so it is no longer mapped and
// the routers in front of the lb interfaces no longer open it.
func TestVaultMainConnectDnsPortStaysOn4053(t *testing.T) {
	checkMainConnectDnsPort(t, loadSiblingVaultServicesConfig(t, "main").Latest())
}

func TestSyntheticMainConnectDnsPortStaysOn4053(t *testing.T) {
	checkMainConnectDnsPort(t, loadSyntheticMainServicesConfig(t).Latest())
}

func checkMainConnectDnsPort(t *testing.T, version *ServicesConfigVersion) {
	t.Helper()
	udpStreamPortServices := version.Lb.UdpStreamPortServices
	for _, servicePort := range []int{443, 4053} {
		if got := udpStreamPortServices[servicePort]; got != "connect" {
			t.Fatalf("lb udp %d is served by %q want connect", servicePort, got)
		}
	}
	if _, mapped := udpStreamPortServices[8053]; mapped {
		t.Fatal("lb udp 8053 is still mapped; the pre-4053 lb generation has drained")
	}
	if got := version.Lb.UdpForwardPorts[53]; got != 4053 {
		t.Fatalf("lb forwards public udp 53 to %d want 4053", got)
	}

	connectUdpPorts := requireServiceConfig(t, version, "connect").AllStreamPorts()["udp"]
	for _, servicePort := range []int{443, 4053} {
		if !slices.Contains(connectUdpPorts, servicePort) {
			t.Fatalf("connect udp stream ports=%v have no %d listener", connectUdpPorts, servicePort)
		}
	}
	if slices.Contains(connectUdpPorts, 8053) {
		t.Fatalf("connect udp stream ports=%v still carry 8053", connectUdpPorts)
	}
}

// Every lb interface behind a generated router names its router and port,
// so the routers open exactly what warp publishes there. The topology is
// pinned by its shape, which carries no production value: router and host
// names are spelled from the vault's own site prefix and domain, and the
// addresses and interface names, which only the vault holds, are checked by
// how they relate.
func TestVaultMainRouterAttachments(t *testing.T) {
	servicesConfig := loadSiblingVaultServicesConfig(t, "main")
	routerNames := servicesConfig.RouterNames()
	if len(routerNames) == 0 {
		t.Fatal("main has no routers")
	}
	// the routers are <site>-<n>-<m>, the hosts <site>-<n>-edge-<k>.<domain>
	groups := RouterNamePattern.FindStringSubmatch(routerNames[0])
	if groups == nil {
		t.Fatalf("router %s does not follow the <site>-<n>-<m> convention", routerNames[0])
	}
	site := groups[1]
	named := func(suffixes ...string) []string {
		names := []string{}
		for _, suffix := range suffixes {
			names = append(names, site+"-"+suffix)
		}
		return names
	}
	domain := servicesConfig.GetDomain()
	hostName := func(suffix string) string {
		return site + "-" + suffix + "." + domain
	}
	if !slices.Equal(routerNames, named("5-1", "5-2", "5-3", "5-4", "5-5", "5-6", "5-7", "5-8", "5-9", "5-a")) {
		t.Fatalf("routers=%v", routerNames)
	}
	// the gateways: two of hurricane electric's, one of ours (5-a, a gateway
	// edge router). Each holds a /27 with the isp's address in it and a /48
	// with the isp's ipv6 address in it.
	gateway1, gateway2, gateway3 := site+"-5-gateway-1", site+"-5-gateway-2", site+"-5-gateway-3"
	if got := servicesConfig.GatewayNames(); !slices.Equal(got, []string{gateway1, gateway2, gateway3}) {
		t.Fatalf("gateways=%v", got)
	}
	gatewayBlock := func(name string) netip.Prefix {
		block, err := netip.ParsePrefix(servicesConfig.Gateways[name].Ipv4)
		if err != nil {
			t.Fatalf("%s ipv4: %v", name, err)
		}
		return block
	}
	for _, name := range []string{gateway1, gateway2, gateway3} {
		gateway := servicesConfig.Gateways[name]
		ipv4 := gatewayBlock(name)
		ipv4Gateway, ipv4GatewayErr := netip.ParseAddr(gateway.Ipv4Gateway)
		ipv6, ipv6Err := netip.ParsePrefix(gateway.Ipv6)
		ipv6Gateway, ipv6GatewayErr := netip.ParseAddr(gateway.Ipv6Gateway)
		if ipv4GatewayErr != nil || ipv6Err != nil || ipv6GatewayErr != nil {
			t.Errorf("%s = %+v", name, gateway)
			continue
		}
		if ipv4.Bits() != 27 || ipv4 != ipv4.Masked() || !ipv4.Contains(ipv4Gateway) || ipv6.Bits() != 48 || ipv6 != ipv6.Masked() || !ipv6.Contains(ipv6Gateway) {
			t.Errorf("%s = %+v", name, gateway)
		}
	}
	if servicesConfig.IsManagedGateway(gateway1) || servicesConfig.IsManagedGateway(gateway2) || servicesConfig.GatewayManager(gateway3) != site+"-5-a" {
		t.Fatal("only gateway-3 is ours, by 5-a")
	}
	// 5-a is gateway-3's gateway and the edge router of its hosts: the isp
	// link on eth1, its id 5a naming no octet so its management bridge is
	// the 192.168.203.0/24 planned for gateway-3. It is on the vpn (no longer
	// planned, since 2026-11-24) at the address the vpn server pins to its
	// profile's CN, the legacy alias 5-10, and not in uisp yet
	ours := servicesConfig.Routers[site+"-5-a"]
	oursGateway := servicesConfig.Gateways[gateway3]
	oursWan, oursWanErr := netip.ParsePrefix(ours.WanIpv4)
	oursIsp, oursIspErr := netip.ParsePrefix(ours.IspIpv6)
	if ours.GetClass() != RouterClassGatewayEdge || ours.Planned || ours.ManagementIpv4 != "172.28.208.190" || ours.Gateway != gateway3 || ours.WanInterface != "eth1" || oursIspErr != nil || oursIsp.Bits() != 126 || oursWanErr != nil || oursWan.Bits() != 27 || oursWan.Masked() != gatewayBlock(gateway3) || ours.WanGatewayIpv4 != oursGateway.Ipv4Gateway || ours.WanIpv6Prefix != oursGateway.Ipv6 || ours.WanGatewayIpv6 != oursIsp.Addr().Next().String() || !slices.Equal(ours.LanInterfaces, []string{"eth3", "eth4", "eth5", "eth6", "eth7", "eth8"}) || !slices.Equal(ours.BridgeInterfaces, []string{"eth0", "eth2"}) || ours.LanIpv4 != "192.168.203.1/24" || ours.Unms != UnmsPending {
		t.Fatalf("5-a = %+v", ours)
	}
	if got := servicesConfig.RoutersBehind(gateway2); !slices.Equal(got, named("5-1", "5-6", "5-7", "5-8", "5-9")) {
		t.Fatalf("behind gateway-2 = %v", got)
	}
	if got := servicesConfig.RoutersBehind(gateway1); !slices.Equal(got, named("5-2", "5-3", "5-4", "5-5")) {
		t.Fatalf("behind gateway-1 = %v", got)
	}
	if got := servicesConfig.RoutersBehind(gateway3); len(got) != 0 {
		t.Fatalf("behind gateway-3 = %v", got)
	}
	// the derived fields
	if r, gateway := servicesConfig.Routers[site+"-5-8"], servicesConfig.Gateways[gateway2]; r.WanGatewayIpv4 != gateway.Ipv4Gateway || r.WanIpv6Prefix != gateway.Ipv6 || r.WanGatewayIpv6 != gateway.Ipv6Gateway {
		t.Fatalf("5-8 derived fields = %+v", r)
	}
	// the regional lan router: the planetoid backup pulls are its public ports
	lan := servicesConfig.Routers[site+"-5-1"]
	lanWan, lanWanErr := netip.ParsePrefix(lan.WanIpv4)
	if lan.GetClass() != RouterClassLan || lanWanErr != nil || lanWan.Bits() != 27 || lanWan.Masked() != gatewayBlock(gateway2) || len(lan.LanInterfaces) != 0 || !slices.Equal(lan.BridgeInterfaces, []string{"eth0", "eth2", "eth3", "eth4", "eth5", "eth6", "eth7", "eth8"}) {
		t.Fatalf("lan router = %+v", lan)
	}
	if got := lan.PublicPorts; len(got) != 2 || got[8022] == nil || got[8022].Host != site+"-5-edge-2" || got[8022].Port != 22 || got[8023] == nil || got[8023].Host != site+"-5-edge-6" || got[8023].Port != 22 || got[8023].GetProtocol() != "tcp" {
		t.Fatalf("lan public ports = %+v", got)
	}
	for _, router := range routerNames {
		if router != site+"-5-1" && router != site+"-5-a" && servicesConfig.Routers[router].GetClass() != RouterClassEdge {
			t.Errorf("%s is not an edge router", router)
		}
	}
	// the EdgeRouter 4s keep the platform conntrack sizing, the Infinities
	// carry the larger table; every router runs the same firmware and is
	// attached to the same uisp controller, except 5-a, which is not in uisp
	// yet
	controller := ""
	for _, router := range routerNames {
		routerConfig := servicesConfig.Routers[router]
		if routerConfig.Unms == UnmsPending {
			if router != site+"-5-a" {
				t.Errorf("%s unms is pending", router)
			}
		} else {
			host, _, found := strings.Cut(strings.TrimPrefix(routerConfig.Unms, "wss://"), ":443+")
			if !strings.HasPrefix(routerConfig.Unms, "wss://") || !found || host == "" || (controller != "" && host != controller) {
				t.Errorf("%s unms is not a wss connection to the shared uisp controller on 443", router)
			}
			if controller == "" {
				controller = host
			}
		}
		infinity := slices.Contains(named("5-1", "5-6", "5-7", "5-8", "5-9", "5-a"), router)
		if infinity != (routerConfig.ConntrackTableSize == 1048576 && routerConfig.ConntrackHashSize == 131072) {
			t.Errorf("%s conntrack sizing = %d/%d", router, routerConfig.ConntrackTableSize, routerConfig.ConntrackHashSize)
		}
		if routerConfig.EdgeosRelease != "v3.0.1.5862409.250924.1408" {
			t.Errorf("%s edgeos_release = %s", router, routerConfig.EdgeosRelease)
		}
		if routerConfig.MasqueradeWanBlock || routerConfig.OffloadsIpv6Forwarding() || !routerConfig.OffloadsIpv4Forwarding() {
			t.Errorf("%s has unexpected nat or offload toggles", router)
		}
	}
	// the four port routers: WAN eth3, the host on eth0, eth1/eth2 bridged
	for _, router := range named("5-2", "5-3", "5-4", "5-5") {
		routerConfig := servicesConfig.Routers[router]
		if routerConfig.WanInterface != "eth3" || !slices.Equal(routerConfig.LanInterfaces, []string{"eth0"}) || !slices.Equal(routerConfig.BridgeInterfaces, []string{"eth1", "eth2"}) {
			t.Errorf("%s port layout = wan %s lan %v bridge %v", router, routerConfig.WanInterface, routerConfig.LanInterfaces, routerConfig.BridgeInterfaces)
		}
		if gateway := servicesConfig.Gateways[gateway1]; routerConfig.Gateway != gateway1 || routerConfig.WanIpv6Prefix != gateway.Ipv6 || routerConfig.WanGatewayIpv4 != gateway.Ipv4Gateway {
			t.Errorf("%s is not behind gateway-1", router)
		}
	}
	// the routers' own WAN addresses, each on its gateway's /27: the router
	// id as the last octet on the first block; the hosts keep the addresses
	// dns already names
	for _, router := range named("5-2", "5-3", "5-4", "5-5", "5-6", "5-7") {
		routerConfig := servicesConfig.Routers[router]
		wan, err := netip.ParsePrefix(routerConfig.WanIpv4)
		if err != nil || !wan.Addr().Is4() || wan.Bits() != 27 || wan.Masked() != gatewayBlock(routerConfig.Gateway) {
			t.Errorf("%s wan_ipv4 = %s is not on its gateway's /27", router, routerConfig.WanIpv4)
			continue
		}
		if routerConfig.Gateway == gateway1 {
			if id, err := RouterId(router); err != nil || strconv.Itoa(int(wan.Addr().As4()[3])) != id {
				t.Errorf("%s wan_ipv4 = %s does not end in the router id", router, routerConfig.WanIpv4)
			}
		}
	}
	// the interfaces behind a router that runs the generated configuration:
	// two on edge-3 and two on edge-4 behind 5-8, the transparent interfaces
	// of the two lan hosts outside the site's naming behind 5-9, and two on
	// edge-7 behind 5-a.
	// edge-0 and edge-1 sit behind 5-2 to 5-7, which still run their legacy
	// configuration, so they stay legacy attachments (below) until the
	// cutover attaches them.
	const otherHost = "<a host outside the site's naming>"
	want := []string{
		hostName("5-edge-3") + " " + site + "-5-8 eth6",
		hostName("5-edge-3") + " " + site + "-5-8 eth8",
		hostName("5-edge-4") + " " + site + "-5-8 eth5",
		hostName("5-edge-4") + " " + site + "-5-8 eth7",
		hostName("5-edge-7") + " " + site + "-5-a eth5",
		hostName("5-edge-7") + " " + site + "-5-a eth6",
		otherHost + " " + site + "-5-9 eth4",
		otherHost + " " + site + "-5-9 eth6",
	}
	got := []string{}
	otherHosts := map[string]bool{}
	for host, lbBlocks := range servicesConfig.Latest().Lb.Interfaces {
		for _, lbBlock := range lbBlocks {
			if lbBlock.Router == "" {
				continue
			}
			attachedHost := host
			if !strings.HasPrefix(host, site+"-") {
				attachedHost = otherHost
				otherHosts[host] = true
			}
			got = append(got, attachedHost+" "+lbBlock.Router+" "+lbBlock.RouterInterface)
		}
	}
	slices.Sort(want)
	slices.Sort(got)
	if !slices.Equal(got, want) || len(otherHosts) != 2 {
		t.Errorf("attachments=%v on %d other hosts want %v on 2", got, len(otherHosts), want)
	}
	// edge-5 left the lb set in v25 to become the MinIO host, freeing 5-9
	// eth3
	if _, ok := servicesConfig.Latest().Lb.Interfaces[hostName("5-edge-5")]; ok {
		t.Errorf("edge-5 still has lb interfaces")
	}
	// the legacy attachments: no router, and an ipv6 only where the legacy
	// router advertises one, from its pre-convention /64 (the bare router id
	// in the fourth hextet); 5-3 and 5-5 advertise none. A convention address
	// here would name an address no host holds, which dns would publish and
	// the edge-ipv6 signal would page on.
	for _, legacy := range []struct {
		host       string
		routers    []string
		advertised []string
	}{
		{hostName("5-edge-0"), named("5-2", "5-3", "5-7"), named("5-2", "5-7")},
		{hostName("5-edge-1"), named("5-4", "5-5", "5-6"), named("5-4", "5-6")},
	} {
		fronts := 0
		advertised := []string{}
		for interfaceName, lbBlock := range servicesConfig.Latest().Lb.Interfaces[legacy.host] {
			if lbBlock.Transparent || lbBlock.Ipv4 == "" {
				continue
			}
			fronts += 1
			if lbBlock.Router != "" || lbBlock.RouterInterface != "" {
				t.Errorf("%s %s is attached to %s %s, but its routers run their legacy configuration", legacy.host, interfaceName, lbBlock.Router, lbBlock.RouterInterface)
			}
			if lbBlock.Ipv6 == "" {
				continue
			}
			ipv6, err := netip.ParseAddr(lbBlock.Ipv6)
			if err != nil {
				t.Errorf("%s %s ipv6: %v", legacy.host, interfaceName, err)
				continue
			}
			advertiser := ""
			for _, router := range legacy.routers {
				legacyPrefix, err := RouterLegacyIpv6Prefix(router, servicesConfig.Routers[router])
				if err != nil {
					t.Fatal(err)
				}
				if legacyPrefix.Contains(ipv6) {
					advertiser = router
				}
			}
			if advertiser == "" {
				t.Errorf("%s %s ipv6 %s is outside the /64s its legacy routers %v advertise", legacy.host, interfaceName, ipv6, legacy.routers)
				continue
			}
			advertised = append(advertised, advertiser)
		}
		slices.Sort(advertised)
		if fronts != len(legacy.routers) || !slices.Equal(advertised, legacy.advertised) {
			t.Errorf("%s has %d front interfaces with ipv6 from %v want %d with ipv6 from %v", legacy.host, fronts, advertised, len(legacy.routers), legacy.advertised)
		}
	}
	// the addresses the hosts hold: the ipv4 dns names (a legacy router
	// holds it in front of the host), the ipv6 by slaac from the /64 of the
	// port and the interface MAC (EUI-64), and the main-lb weights by lb
	// capacity approved on 2026-10-11: 150 on one interface each of edge-0
	// and edge-1, 50 on edge-3 and edge-4, 10 on the 1G links behind an
	// EdgeRouter 4. Per host: each front's weight, and whether it has ipv6.
	wantFronts := map[string][]string{
		hostName("5-edge-0"): {"10", "10 ipv6", "150 ipv6"},
		hostName("5-edge-1"): {"10", "10 ipv6", "150 ipv6"},
		hostName("5-edge-3"): {"50 ipv6", "50 ipv6"},
		hostName("5-edge-4"): {"50 ipv6", "50 ipv6"},
		hostName("5-edge-7"): {"50 ipv6", "50 ipv6"},
	}
	gotFronts := map[string][]string{}
	ipv4s := map[string]bool{}
	for host, lbBlocks := range servicesConfig.Latest().Lb.Interfaces {
		for interfaceName, lbBlock := range lbBlocks {
			if lbBlock.Transparent || lbBlock.Ipv4 == "" {
				continue
			}
			ipv4, err := netip.ParseAddr(lbBlock.Ipv4)
			if err != nil || !ipv4.Is4() || ipv4s[lbBlock.Ipv4] {
				t.Errorf("%s %s ipv4 %s is not an address of its own", host, interfaceName, lbBlock.Ipv4)
			}
			ipv4s[lbBlock.Ipv4] = true
			front := strconv.Itoa(lbBlock.GetDnsWeight())
			if lbBlock.Ipv6 != "" {
				front += " ipv6"
			}
			gotFronts[host] = append(gotFronts[host], front)
		}
	}
	for host := range gotFronts {
		slices.Sort(gotFronts[host])
	}
	if len(gotFronts) != len(wantFronts) {
		t.Errorf("fronts on %d hosts want %d", len(gotFronts), len(wantFronts))
	}
	for host, fronts := range wantFronts {
		if !slices.Equal(gotFronts[host], fronts) {
			t.Errorf("%s fronts = %v want %v", host, gotFronts[host], fronts)
		}
	}
	// the alt names are dns-only aliases of the lb set, which connect, the
	// lb_alt service, declares (TestVaultMainAltServedByLbAlt)
	if got := requireServiceConfig(t, servicesConfig.Latest(), "connect").DnsAliases; !slices.Equal(got, []string{"alt." + domain, "alt-v4." + domain, "alt-v6." + domain}) {
		t.Errorf("connect dns aliases = %v", got)
	}
	if servicesConfig.Dns == nil || servicesConfig.Dns.Ttl != 60 || !slices.Equal(servicesConfig.Dns.Unmanaged, []string{domain, "www." + domain}) || !slices.Equal(servicesConfig.DnsOtherDomainServices(), []string{"web", "mmm"}) {
		t.Errorf("dns block = %+v", servicesConfig.Dns)
	}
	proxy := requireServiceConfig(t, servicesConfig.Latest(), "proxy")
	if got := proxy.PublicPorts; len(got) != 5 || got[8080] != "socks" || got[8084] != "wg" {
		t.Fatalf("proxy public ports=%v", got)
	}
}

// The derivations TestVaultMainRouterAttachments pins on the production
// topology, on the synthetic router-safety fixture: the router and gateway
// names, which gateway is ours, the routers behind each gateway, the fields a
// router takes from its gateway, the classes, the release and offload
// defaults, and the lb interface attachments and addresses.
func TestSyntheticRouterAttachments(t *testing.T) {
	servicesConfig, err := loadRouterSafetyConfig(t, nil)
	if err != nil {
		t.Fatal(err)
	}
	if got := servicesConfig.RouterNames(); !slices.Equal(got, []string{"r-test-1-1", "r-test-1-2", "r-test-1-3", "r-test-1-gateway-1"}) {
		t.Fatalf("routers=%v", got)
	}
	if got := servicesConfig.GatewayNames(); !slices.Equal(got, []string{"r-test-1-gateway-1", "r-test-1-gateway-2"}) {
		t.Fatalf("gateways=%v", got)
	}
	if !servicesConfig.IsManagedGateway("r-test-1-gateway-1") || servicesConfig.IsManagedGateway("r-test-1-gateway-2") {
		t.Fatal("only gateway-1 is ours")
	}
	if got := servicesConfig.RoutersBehind("r-test-1-gateway-1"); !slices.Equal(got, []string{"r-test-1-1", "r-test-1-2", "r-test-1-3"}) {
		t.Fatalf("behind gateway-1 = %v", got)
	}
	if got := servicesConfig.RoutersBehind("r-test-1-gateway-2"); len(got) != 0 {
		t.Fatalf("behind gateway-2 = %v", got)
	}
	// the derived fields: the routers behind gateway-1 and the gateway router
	// itself all take them from gateway-1's entry
	for _, router := range servicesConfig.RouterNames() {
		routerConfig := servicesConfig.Routers[router]
		if routerConfig.WanGatewayIpv4 != "203.0.113.1" || routerConfig.WanIpv6Prefix != "2001:db8:10::/48" || routerConfig.WanGatewayIpv6 != "2001:db8:10::1" {
			t.Errorf("%s derived fields = %+v", router, routerConfig)
		}
		if routerConfig.EdgeosRelease != "synthetic" || routerConfig.MasqueradeWanBlock || routerConfig.OffloadsIpv6Forwarding() || !routerConfig.OffloadsIpv4Forwarding() {
			t.Errorf("%s has unexpected release, nat or offload toggles", router)
		}
	}
	for router, class := range map[string]string{"r-test-1-1": RouterClassEdge, "r-test-1-2": RouterClassEdge, "r-test-1-3": RouterClassLan, "r-test-1-gateway-1": RouterClassGateway} {
		if got := servicesConfig.Routers[router].GetClass(); got != class {
			t.Errorf("%s class = %s want %s", router, got, class)
		}
	}
	want := map[string]string{
		"alpha.example eth0": "r-test-1-1 eth2",
		"alpha.example eth1": "r-test-1-1 eth3",
		"bravo.example eth0": "r-test-1-2 eth2",
	}
	got := map[string]string{}
	for host, lbBlocks := range servicesConfig.Latest().Lb.Interfaces {
		for interfaceName, lbBlock := range lbBlocks {
			if lbBlock.Router != "" {
				got[host+" "+interfaceName] = lbBlock.Router + " " + lbBlock.RouterInterface
			}
		}
	}
	for hostInterface, attachment := range want {
		if got[hostInterface] != attachment {
			t.Errorf("%s is attached to %q want %q", hostInterface, got[hostInterface], attachment)
		}
	}
	if len(got) != len(want) {
		t.Fatalf("attachments=%v want exactly the %d interfaces behind the routers", got, len(want))
	}
	lbBlock := servicesConfig.Latest().Lb.Interfaces["alpha.example"]["eth0"]
	if got := []string{lbBlock.Ipv4, lbBlock.Ipv6, strconv.Itoa(lbBlock.GetDnsWeight())}; !slices.Equal(got, []string{"203.0.113.10", "2001:db8:10:1120::2", "100"}) {
		t.Errorf("alpha.example eth0 = %v", got)
	}
}

// The document-level `default_rate_limit` block is parsed. The lb blocks
// alias it, and a service that runs with no lb in front of it applies the
// same limits itself (connect/EXTENDER.md 3.L5).
func TestServicesConfigParsesTheDefaultRateLimit(t *testing.T) {
	servicesConfig := &ServicesConfig{}
	err := yaml.Unmarshal([]byte(`
default_rate_limit: &default_rate_limit
    requests_per_minute: 450
    burst: 150
    net_connections: 50
    exclude_subnets:
        - "192.0.2.0/24"
        - "2001:db8::/32"

versions:
-   lb:
        interfaces:
            host0:
                eth0:
                    rate_limit: *default_rate_limit
    services: {}
`), servicesConfig)
	if err != nil {
		t.Fatal(err)
	}

	rateLimit := servicesConfig.GetDefaultRateLimit()
	if rateLimit != servicesConfig.DefaultRateLimit {
		t.Fatal("the parsed block is not the effective default rate limit")
	}
	if rateLimit.RequestsPerMinute != 450 || rateLimit.Burst != 150 || rateLimit.NetConnections != 50 {
		t.Fatalf("default rate limit = %+v", rateLimit)
	}
	wantPrefixes := []netip.Prefix{
		netip.MustParsePrefix("192.0.2.0/24"),
		netip.MustParsePrefix("2001:db8::/32"),
	}
	if !slices.Equal(rateLimit.ExcludePrefixes(), wantPrefixes) {
		t.Fatalf("exclude prefixes = %v want %v", rateLimit.ExcludePrefixes(), wantPrefixes)
	}

	// an lb block that aliases the anchor gets the same values
	lbRateLimit := servicesConfig.Latest().Lb.Interfaces["host0"]["eth0"].GetRateLimit()
	if lbRateLimit.RequestsPerMinute != rateLimit.RequestsPerMinute ||
		lbRateLimit.Burst != rateLimit.Burst ||
		lbRateLimit.NetConnections != rateLimit.NetConnections ||
		!slices.Equal(lbRateLimit.ExcludeSubnets, rateLimit.ExcludeSubnets) {
		t.Fatalf("lb rate limit = %+v want %+v", lbRateLimit, rateLimit)
	}
	// the checks TestVaultMainDefaultRateLimit pins on the production main env
	checkMainDefaultRateLimit(t, servicesConfig)
}

// A document with no block falls back to the same defaults an lb block with
// no rate limit of its own gets, so a caller never has to special-case it.
func TestServicesConfigDefaultRateLimitFallsBackToTheWarpDefault(t *testing.T) {
	servicesConfig := &ServicesConfig{}
	if err := yaml.Unmarshal([]byte("versions:\n-   services: {}\n"), servicesConfig); err != nil {
		t.Fatal(err)
	}
	if servicesConfig.DefaultRateLimit != nil {
		t.Fatalf("absent block parsed as %+v", servicesConfig.DefaultRateLimit)
	}
	fallback := servicesConfig.GetDefaultRateLimit()
	warpDefault := DefaultRateLimit()
	if fallback.RequestsPerMinute != warpDefault.RequestsPerMinute ||
		fallback.Burst != warpDefault.Burst ||
		fallback.Delay != warpDefault.Delay ||
		fallback.NetConnections != warpDefault.NetConnections {
		t.Fatalf("fallback = %+v want %+v", fallback, warpDefault)
	}
}

// The production block reaches a service that has no lb in front of it.
func TestVaultMainDefaultRateLimit(t *testing.T) {
	checkMainDefaultRateLimit(t, loadSiblingVaultServicesConfig(t, "main"))
}

func checkMainDefaultRateLimit(t *testing.T, servicesConfig *ServicesConfig) {
	t.Helper()
	rateLimit := servicesConfig.DefaultRateLimit
	if rateLimit == nil {
		t.Fatal("the main env has no default_rate_limit")
	}
	if rateLimit.RequestsPerMinute <= 0 || rateLimit.Burst <= 0 || rateLimit.NetConnections <= 0 {
		t.Fatalf("main default rate limit = %+v", rateLimit)
	}
	if len(rateLimit.ExcludePrefixes()) == 0 {
		t.Fatal("the main default rate limit excludes no subnet")
	}
}

// streamable_paths is a list of api-router-style patterns: service-relative,
// beginning with /, valid regex, on a plain http service. It does not make the
// service `streamable`.
func TestLoadServicesConfigAcceptsStreamablePaths(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - services:
      api:
        streamable_paths:
          - /sn/attempt-artifact
          - /log/[^/]+/upload
`)
	if err != nil {
		t.Fatal(err)
	}
	api := servicesConfig.Versions[0].Services["api"]
	if got := api.GetStreamablePaths(); !slices.Equal(got, []string{"/sn/attempt-artifact", "/log/[^/]+/upload"}) {
		t.Fatalf("streamable paths = %v", got)
	}
	if api.IsStreamable() {
		t.Fatal("streamable_paths does not stream the whole service")
	}
}

// The anchors are implied, so a pattern begins with / and never with ^.
func TestLoadServicesConfigRejectsStreamablePathWithoutLeadingSlash(t *testing.T) {
	for _, streamablePath := range []string{"^/upload/.*", "upload/.*", ""} {
		err := loadInlineServices(t, fmt.Sprintf(`
versions:
  - services:
      api:
        streamable_paths:
          - %q
`, streamablePath))
		if err == nil {
			t.Fatalf("expected streamable path %q to be rejected", streamablePath)
		}
	}
}

func TestLoadServicesConfigRejectsStreamablePathRegexError(t *testing.T) {
	err := loadInlineServices(t, `
versions:
  - services:
      api:
        streamable_paths:
          - "/upload/(.*"
`)
	if err == nil {
		t.Fatal("expected an unbalanced pattern to be rejected")
	}
}

// A `streamable` service streams every path already, and a websocket
// location carries the upgrade headers a nested location would not.
func TestLoadServicesConfigRejectsStreamablePathsOnStreamingOrWebsocketService(t *testing.T) {
	for _, mode := range []string{"streamable: true", "websocket: true"} {
		err := loadInlineServices(t, fmt.Sprintf(`
versions:
  - services:
      api:
        %s
        streamable_paths:
          - /upload/.*
`, mode))
		if err == nil {
			t.Fatalf("expected streamable_paths with %s to be rejected", mode)
		}
	}
}

// The lb compares no_access_log with nginx's $host, which is lowercase with no
// trailing dot, so an entry is spelled the same way before the comparison.
func TestNoAccessLogHostsSpellHostsAsNginxHost(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
no_access_log:
  - www.drift.example
  - DRIFT.example.
  - drift.example
versions:
  - services:
      mmm:
        expose_aliases: [drift.example, www.drift.example]
`)
	if err != nil {
		t.Fatal(err)
	}
	if got := servicesConfig.NoAccessLogHosts(); !slices.Equal(got, []string{"drift.example", "www.drift.example"}) {
		t.Fatalf("no_access_log hosts = %v", got)
	}
}

// An entry that can never equal a request's $host would leave the host it was
// meant for logged, so the config does not load.
func TestLoadServicesConfigRejectsInexactNoAccessLogHost(t *testing.T) {
	for _, host := range []string{"*.drift.example", ".drift.example", "https://drift.example", "drift.example:443", "drift.example/r/", "drift", ""} {
		err := loadInlineServices(t, fmt.Sprintf(`
no_access_log:
  - %q
versions:
  - services:
      mmm:
        expose_aliases: [drift.example]
`, host))
		if err == nil || !strings.Contains(err.Error(), "no_access_log") {
			t.Fatalf("no_access_log entry %q: err = %v, want it rejected", host, err)
		}
	}
}

// A document with §13.4's split: two lb hosts, tlsedge on both with stream
// ports 443 and 8443, the lb's http ports 80 and 443.
const tlsSplitServicesYaml = `
versions:
  - lb:
      ports: [80, 443]
      tls_split:
        roots: [root.example]
        service: tlsedge
        proxy_buffer_size: 32kib
        client_hello: {timeout_s: 10, max_bytes: 16384}
      tcp_stream_port_services:
        8443: tlsedge
      interfaces:
        edge-0.example.com:
          eth0: {}
        edge-1.example.com:
          eth0: {}
    services:
      web:
        ports: [80]
      tlsedge:
        ports: [80]
        tcp_stream_ports: [443, 8443]
`

// The split loads, with its values and its defaults read back.
func TestLoadServicesConfigAcceptsATlsSplit(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, tlsSplitServicesYaml)
	if err != nil {
		t.Fatal(err)
	}
	split := servicesConfig.Latest().Lb.TlsSplit
	if split == nil || !slices.Equal(split.GetRoots(), []string{"root.example"}) || split.GetService() != "tlsedge" {
		t.Fatalf("split %+v", split)
	}
	if byteCount, err := split.GetProxyBufferByteCount(); err != nil || byteCount != 32*1024 {
		t.Errorf("proxy buffer %d, %v", byteCount, err)
	}
	if split.GetClientHelloTimeoutSeconds() != 10 || split.GetClientHelloMaxBytes() != 16384 {
		t.Errorf("client hello %d s, %d bytes", split.GetClientHelloTimeoutSeconds(), split.GetClientHelloMaxBytes())
	}

	// unset: the service is tlsedge, the buffer nginx's, the hello bounds §13.5's
	defaults, err := loadInlineServicesConfig(t, strings.NewReplacer(
		"        service: tlsedge\n", "",
		"        proxy_buffer_size: 32kib\n", "",
		"        client_hello: {timeout_s: 10, max_bytes: 16384}\n", "",
	).Replace(tlsSplitServicesYaml))
	if err != nil {
		t.Fatal(err)
	}
	split = defaults.Latest().Lb.TlsSplit
	if byteCount, err := split.GetProxyBufferByteCount(); err != nil || byteCount != 0 {
		t.Errorf("unset proxy buffer %d, %v", byteCount, err)
	}
	if split.GetService() != TlsEdgeService || split.GetClientHelloTimeoutSeconds() != 10 || split.GetClientHelloMaxBytes() != 16384 {
		t.Errorf("defaults %s %d %d", split.GetService(), split.GetClientHelloTimeoutSeconds(), split.GetClientHelloMaxBytes())
	}
}

// A host whose interfaces are all transparent runs no lb and renders no split, so it needs no tlsedge: the proxy's
// hosts and the search signer's, which their host_services keep to their own service. One front among its interfaces
// and the split is there, and the service must be too.
func TestLoadServicesConfigAsksNoTlsEdgeOfATransparentHost(t *testing.T) {
	directYaml := strings.NewReplacer(
		"    services:\n", "    host_services:\n      direct-0.example.com: [web]\n    services:\n",
		"        edge-1.example.com:\n", "        direct-0.example.com:\n          eth0: {transparent: true}\n        edge-1.example.com:\n",
	).Replace(tlsSplitServicesYaml)
	servicesConfig, err := loadInlineServicesConfig(t, directYaml)
	if err != nil {
		t.Fatal(err)
	}
	if hosts := HostsForService(servicesConfig.Latest(), "tlsedge"); !slices.Equal(hosts, []string{"edge-0.example.com", "edge-1.example.com"}) {
		t.Errorf("tlsedge runs on %q", hosts)
	}
	frontYaml := strings.Replace(directYaml, "          eth0: {transparent: true}\n", "          eth0: {transparent: true}\n          eth1: {}\n", 1)
	if frontYaml == directYaml {
		t.Fatal("the document's transparent interface moved")
	}
	if _, err := loadInlineServicesConfig(t, frontYaml); err == nil || !strings.Contains(err.Error(), "does not run on lb host direct-0.example.com") {
		t.Errorf("a front beside the transparent interface with no tlsedge on the host: %v", err)
	}
}

// Each split the lb cannot render is refused at load, with its positive twin
// the document above.
func TestLoadServicesConfigRejectsABrokenTlsSplit(t *testing.T) {
	for _, c := range []struct {
		name    string
		old     string
		new     string
		message string
	}{
		{name: "no roots", old: "        roots: [root.example]\n", new: "        roots: []\n", message: "names no roots"},
		{name: "root not a name", old: "roots: [root.example]", new: "roots: [\"*.root.example\"]", message: "not a lowercase dns name"},
		{name: "one label root", old: "roots: [root.example]", new: "roots: [example]", message: "not a lowercase dns name"},
		{name: "nested roots", old: "roots: [root.example]", new: "roots: [root.example, sub.root.example]", message: "is under root"},
		{name: "repeated root", old: "roots: [root.example]", new: "roots: [root.example, root.example]", message: "repeats"},
		{name: "unknown service", old: "        service: tlsedge\n", new: "        service: nothing\n", message: "is not a service"},
		{name: "service without tcp 443", old: "tcp_stream_ports: [443, 8443]", new: "tcp_stream_ports: [8443]", message: "declares no tcp stream port 443"},
		{name: "service missing from an lb host", old: "    services:\n", new: "    host_services:\n      edge-1.example.com: [web]\n    services:\n", message: "does not run on lb host edge-1.example.com"},
		{name: "no http 443", old: "      ports: [80, 443]\n", new: "      ports: [80]\n", message: "needs 443 among the lb's ports"},
		{name: "443 given to a stream service", old: "        8443: tlsedge\n", new: "        8443: tlsedge\n        443: tlsedge\n", message: "tcp_stream_port_services gives"},
		{name: "443 given on an interface", old: "          eth0: {}\n        edge-1", new: "          eth0: {tcp_stream_port_services: {443: tlsedge}}\n        edge-1", message: "edge-0.example.com eth0's tcp_stream_port_services"},
		{name: "proxy buffer not a byte count", old: "proxy_buffer_size: 32kib", new: "proxy_buffer_size: lots", message: "not a positive byte count"},
		{name: "proxy buffer zero", old: "proxy_buffer_size: 32kib", new: "proxy_buffer_size: 0kib", message: "not a positive byte count"},
		{name: "negative hello timeout", old: "timeout_s: 10", new: "timeout_s: -1", message: "client_hello bounds must be positive"},
		{name: "negative hello bytes", old: "max_bytes: 16384", new: "max_bytes: -1", message: "client_hello bounds must be positive"},
	} {
		servicesYaml := strings.Replace(tlsSplitServicesYaml, c.old, c.new, 1)
		if servicesYaml == tlsSplitServicesYaml {
			t.Fatalf("%s: the document lacks %q", c.name, c.old)
		}
		_, err := loadInlineServicesConfig(t, servicesYaml)
		if err == nil || !strings.Contains(err.Error(), c.message) {
			t.Errorf("%s: %v", c.name, err)
		}
	}
}

// tlsedge takes 443, 8443, 8883 and 5671 and nothing else (§22.5): a fifth tcp
// stream port, a udp one, a public port of its own, or a stream port service
// entry giving it another port is refused, and the four load.
func TestLoadServicesConfigHoldsTheTlsEdgeToItsPorts(t *testing.T) {
	fourPorts := strings.NewReplacer(
		"        8443: tlsedge\n", "        8443: tlsedge\n        8883: tlsedge\n        5671: tlsedge\n",
		"tcp_stream_ports: [443, 8443]", "tcp_stream_ports: [443, 8443, 8883, 5671]",
	).Replace(tlsSplitServicesYaml)
	if _, err := loadInlineServicesConfig(t, fourPorts); err != nil {
		t.Fatalf("the four ports: %v", err)
	}
	for _, c := range []struct {
		name    string
		old     string
		new     string
		message string
	}{
		{name: "a fifth tcp stream port", old: "tcp_stream_ports: [443, 8443, 8883, 5671]", new: "tcp_stream_ports: [443, 8443, 8883, 5671, 9443]", message: "declares tcp stream port 9443"},
		{name: "a udp stream port", old: "tcp_stream_ports: [443, 8443, 8883, 5671]\n", new: "tcp_stream_ports: [443, 8443, 8883, 5671]\n        udp_stream_ports: [443]\n", message: "declares udp stream ports"},
		{name: "an external port", old: "tcp_stream_ports: [443, 8443, 8883, 5671]\n", new: "tcp_stream_ports: [443, 8443, 8883, 5671]\n        hosts: [edge-0.example.com, edge-1.example.com]\n        external_tcp_ports: [9000]\n", message: "declares external tcp ports [9000]"},
		{name: "the lb giving it another port", old: "        5671: tlsedge\n", new: "        5671: tlsedge\n        8080: tlsedge\n", message: "gives tls edge \"tlsedge\" tcp port 8080"},
		{name: "the lb giving it a udp port", old: "      tcp_stream_port_services:\n", new: "      udp_stream_port_services:\n        8443: tlsedge\n      tcp_stream_port_services:\n", message: "udp port 8443"},
		{name: "an interface giving it another port", old: "          eth0: {}\n        edge-1", new: "          eth0: {tcp_stream_port_services: {2376: tlsedge}}\n        edge-1", message: "edge-0.example.com eth0 gives"},
	} {
		servicesYaml := strings.Replace(fourPorts, c.old, c.new, 1)
		if servicesYaml == fourPorts {
			t.Fatalf("%s: the document lacks %q", c.name, c.old)
		}
		_, err := loadInlineServicesConfig(t, servicesYaml)
		if err == nil || !strings.Contains(err.Error(), c.message) {
			t.Errorf("%s: %v", c.name, err)
		}
	}

	// a split naming another service holds that one to the same ports
	renamed := strings.NewReplacer("service: tlsedge", "service: edge2", "      tlsedge:\n", "      edge2:\n", ": tlsedge\n", ": edge2\n").Replace(fourPorts)
	if _, err := loadInlineServicesConfig(t, renamed); err != nil {
		t.Fatalf("a renamed edge: %v", err)
	}
	if _, err := loadInlineServicesConfig(t, strings.Replace(renamed, "tcp_stream_ports: [443, 8443, 8883, 5671]", "tcp_stream_ports: [443, 8443, 8883, 5671, 6443]", 1)); err == nil || !strings.Contains(err.Error(), `"edge2" declares tcp stream port 6443`) {
		t.Errorf("a renamed edge on a fifth port: %v", err)
	}
}

// sidecar.yml's drained list: absent file, none; the env's own and the newest
// version's layouts read; a repeated or empty entry and a file that does not
// parse refused.
func TestLoadSidecarDrainedFrom(t *testing.T) {
	configDir := t.TempDir()
	if drained, err := LoadSidecarDrainedFrom(configDir, "test"); err != nil || drained != nil {
		t.Fatalf("absent: %v, %v", drained, err)
	}
	if drained, err := LoadSidecarDrainedFrom(filepath.Join(configDir, "missing"), "test"); err != nil || drained != nil {
		t.Fatalf("no config dir: %v, %v", drained, err)
	}
	envDir := filepath.Join(configDir, "test")
	if err := os.MkdirAll(envDir, 0755); err != nil {
		t.Fatal(err)
	}
	write := func(content string) {
		t.Helper()
		if err := os.WriteFile(filepath.Join(envDir, "sidecar.yml"), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	write("sidecar:\n  dns: {enabled: false}\n  drained: [edge-3-ens1np0, edge-0-ens2]\n  preview_networks: []\n")
	drained, err := LoadSidecarDrainedFrom(configDir, "test")
	if err != nil || !slices.Equal(drained, []string{"edge-3-ens1np0", "edge-0-ens2"}) {
		t.Fatalf("drained %v, %v", drained, err)
	}
	write("sidecar:\n  dns: {enabled: false}\n")
	if drained, err := LoadSidecarDrainedFrom(configDir, "test"); err != nil || len(drained) != 0 {
		t.Fatalf("none listed: %v, %v", drained, err)
	}
	for _, broken := range []string{
		"sidecar:\n  drained: [edge-3-ens1np0, edge-3-ens1np0]\n",
		"sidecar:\n  drained: [\"\"]\n",
		"sidecar: [\n",
	} {
		write(broken)
		if _, err := LoadSidecarDrainedFrom(configDir, "test"); err == nil {
			t.Errorf("%q loaded", broken)
		}
	}
}

// fragmentBaseYaml with a dns block of the given records' yaml.
func dnsRecordsServicesYaml(records string) string {
	return strings.Replace(fragmentBaseYaml, "versions:\n", "dns:\n    records:\n"+records+"versions:\n", 1)
}

// W11's declared records load: names with underscores and a wildcard, A and
// AAAA from named lb interfaces, MX and TXT as written.
func TestDnsRecordsLoad(t *testing.T) {
	servicesConfig, err := ParseServicesConfig([]byte(dnsRecordsServicesYaml(
		"        -   name: rpt.example.com\n"+
			"            interfaces:\n"+
			"                -   host: edge-0.example.com\n"+
			"                    interface: eth0\n"+
			"                -   host: edge-1.example.com\n"+
			"                    interface: eth0\n"+
			"            mx:\n"+
			"                - 10 rpt.example.com\n"+
			"        -   name: \"*._report._dmarc.rpt.example.com\"\n"+
			"            txt:\n"+
			"                - v=DMARC1\n")), "services.yml", "test")
	if err != nil {
		t.Fatal(err)
	}
	records := servicesConfig.DnsRecords()
	if len(records) != 2 || records[0].Name != "rpt.example.com" || len(records[0].Interfaces) != 2 || records[0].Interfaces[1].Host != "edge-1.example.com" ||
		!slices.Equal(records[0].Mx, []string{"10 rpt.example.com"}) || !slices.Equal(records[1].Txt, []string{"v=DMARC1"}) {
		t.Errorf("records = %+v", records)
	}
}

// A record the sync could not publish as written is refused at load.
func TestDnsRecordsRefuseWhatCannotBePublished(t *testing.T) {
	interfaceRecord := func(name string) string {
		return "        -   name: " + name + "\n            interfaces:\n                -   host: edge-0.example.com\n                    interface: eth0\n"
	}
	for _, c := range []struct {
		records string
		want    string
	}{
		{records: interfaceRecord("Rpt.example.com"), want: "not a lowercase dns name"},
		{records: interfaceRecord("rpt.example.com."), want: "not a lowercase dns name"},
		{records: interfaceRecord("rpt.example.com") + interfaceRecord("rpt.example.com"), want: "listed twice"},
		{records: "        -   name: rpt.example.com\n", want: "publishes nothing"},
		{records: "        -   name: rpt.example.com\n            interfaces:\n                -   host: edge-9.example.com\n                    interface: eth0\n", want: "no lb interface"},
		{records: "        -   name: rpt.example.com\n            mx:\n                - 70000 rpt.example.com\n", want: "past 65535"},
		{records: "        -   name: rpt.example.com\n            mx:\n                - rpt.example.com\n", want: "not a preference"},
		{records: "        -   name: rpt.example.com\n            txt:\n                - 'say \"hi\"'\n", want: "quote or backslash"},
		{records: "        -   name: rpt.example.com\n            txt:\n                - \"" + strings.Repeat("x", 256) + "\"\n", want: "past 255 bytes"},
		{records: "        -   name: rpt.example.com\n            txt:\n                - a\n                - a\n", want: "repeats a value"},
	} {
		_, err := ParseServicesConfig([]byte(dnsRecordsServicesYaml(c.records)), "services.yml", "test")
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%q: %v, want %q", c.records, err, c.want)
		}
	}
}

// fragmentBaseYaml with a dns block listing the given names unproxied.
func dnsUnproxiedServicesYaml(hosts ...string) string {
	block := "dns:\n    unproxied:\n"
	for _, host := range hosts {
		block += "        - \"" + host + "\"\n"
	}
	return strings.Replace(fragmentBaseYaml, "versions:\n", block+"versions:\n", 1)
}

// dns.unproxied (QD-012) holds exact hosts, read as nginx's $host spells them,
// and the loader refuses anything that names no one record: a wildcard, a url,
// a port.
func TestDnsUnproxiedHoldsExactHosts(t *testing.T) {
	servicesConfig, err := ParseServicesConfig([]byte(dnsUnproxiedServicesYaml("Origin.Example.Net.", "origin.example.net", "key.example.org")), "services.yml", "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := servicesConfig.DnsUnproxiedHosts(); !slices.Equal(got, []string{"key.example.org", "origin.example.net"}) {
		t.Errorf("unproxied hosts = %q", got)
	}
	none, err := ParseServicesConfig([]byte(fragmentBaseYaml), "services.yml", "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := none.DnsUnproxiedHosts(); len(got) != 0 {
		t.Errorf("a file with no dns block lists %q unproxied", got)
	}
	for _, host := range []string{"*.example.net", "https://origin.example.net", "origin.example.net:443", "origin", "origin..example.net", ""} {
		if _, err := ParseServicesConfig([]byte(dnsUnproxiedServicesYaml(host)), "services.yml", "test"); err == nil || !strings.Contains(err.Error(), "not an exact hostname") {
			t.Errorf("unproxied %q: %v", host, err)
		}
	}
}

// fragmentBaseYaml with the given hosts in no_frame_options.
func noFrameOptionsServicesYaml(hosts ...string) string {
	block := "no_frame_options:\n"
	for _, host := range hosts {
		block += "    - \"" + host + "\"\n"
	}
	return strings.Replace(fragmentBaseYaml, "versions:\n", block+"versions:\n", 1)
}

// no_frame_options (QD-678) holds exact hosts, spelled as nginx's $host spells them, and the loader
// refuses anything that names no one server block: a wildcard, a url, a port, a path.
func TestNoFrameOptionsHoldsExactHosts(t *testing.T) {
	servicesConfig, err := ParseServicesConfig([]byte(noFrameOptionsServicesYaml("Key.Example.Net.", "key.example.net", "framed.example.org")), "services.yml", "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := servicesConfig.NoFrameOptionsHosts(); !slices.Equal(got, []string{"framed.example.org", "key.example.net"}) {
		t.Errorf("no_frame_options hosts = %q", got)
	}
	none, err := ParseServicesConfig([]byte(fragmentBaseYaml), "services.yml", "test")
	if err != nil {
		t.Fatal(err)
	}
	if got := none.NoFrameOptionsHosts(); len(got) != 0 {
		t.Errorf("a file with no no_frame_options lists %q", got)
	}
	for _, host := range []string{"*.example.net", "https://key.example.net", "key.example.net:443", "key.example.net/v1/", "key", "key..example.net", ""} {
		if _, err := ParseServicesConfig([]byte(noFrameOptionsServicesYaml(host)), "services.yml", "test"); err == nil || !strings.Contains(err.Error(), "no_frame_options entry") || !strings.Contains(err.Error(), "not an exact hostname") {
			t.Errorf("no_frame_options %q: %v", host, err)
		}
	}
}

// A value services.yml leaves unset reads as DefaultServicesSettings gives it, which holds what the
// constants it replaced held (QD-702), and a value the file sets reads as written.
func TestUnsetServicesValuesReadAsTheDefaultSettings(t *testing.T) {
	settings := DefaultServicesSettings()
	if settings.DnsTtlSeconds != 60 || settings.DnsWeight != 100 || settings.TlsSplitClientHelloTimeoutSeconds != 10 || settings.TlsSplitClientHelloMaxByteCount != 16*1024 {
		t.Errorf("default settings %+v", settings)
	}

	unset := mustParseServicesConfig(t, fragmentBaseYaml)
	if got := unset.GetDnsTtl(); got != settings.DnsTtlSeconds {
		t.Errorf("unset ttl %d, want %d", got, settings.DnsTtlSeconds)
	}
	if got := unset.Latest().Lb.Interfaces["edge-0.example.com"]["eth0"].GetDnsWeight(); got != settings.DnsWeight {
		t.Errorf("unset dns_weight %d, want %d", got, settings.DnsWeight)
	}
	split := &TlsSplitConfig{}
	if split.GetClientHelloTimeoutSeconds() != settings.TlsSplitClientHelloTimeoutSeconds || split.GetClientHelloMaxBytes() != settings.TlsSplitClientHelloMaxByteCount {
		t.Errorf("unset client hello %d s, %d bytes", split.GetClientHelloTimeoutSeconds(), split.GetClientHelloMaxBytes())
	}

	set := mustParseServicesConfig(t, strings.Replace(
		strings.Replace(fragmentBaseYaml, "versions:\n", "dns:\n    ttl: 300\nversions:\n", 1),
		"                    ipv4: 192.0.2.10\n",
		"                    ipv4: 192.0.2.10\n                    dns_weight: 10\n",
		1,
	))
	if got := set.GetDnsTtl(); got != 300 {
		t.Errorf("ttl %d, want the file's 300", got)
	}
	if got := set.Latest().Lb.Interfaces["edge-0.example.com"]["eth0"].GetDnsWeight(); got != 10 {
		t.Errorf("dns_weight %d, want the file's 10", got)
	}
	split = &TlsSplitConfig{ClientHello: &TlsSplitClientHello{TimeoutSeconds: 5, MaxBytes: 4096}}
	if split.GetClientHelloTimeoutSeconds() != 5 || split.GetClientHelloMaxBytes() != 4096 {
		t.Errorf("client hello %d s, %d bytes, want the block's 5 s and 4096 bytes", split.GetClientHelloTimeoutSeconds(), split.GetClientHelloMaxBytes())
	}
}

// smtpedge.yml as warp reads it (W7, W11): the edge's own file, of which only
// helo_domain and the sending addresses are taken, each address an ipv4
// address with a HELO name under helo_domain; every other key is the edge's
// and is passed over.
func TestParseSmtpEdgeSendingTakesTheSendingAddresses(t *testing.T) {
	sending, err := ParseSmtpEdgeSending([]byte(`
root: ur.example
report_host: rpt.example.com
helo_domain: Out.Example.com
sending_addresses:
  - {address: 192.0.2.10, helo: o1.out.example.com}
  - {address: 192.0.2.11, helo: O2.out.example.com., fwmark: 101}
router_interfaces: []
proof_key_sets: []
`))
	if err != nil {
		t.Fatal(err)
	}
	want := []*SmtpEdgeSendingAddress{
		{Address: "192.0.2.10", Helo: "o1.out.example.com", Fwmark: 0},
		{Address: "192.0.2.11", Helo: "o2.out.example.com", Fwmark: 101},
	}
	if !reflect.DeepEqual(sending.Addresses, want) {
		t.Errorf("sending addresses = %+v", sending.Addresses)
	}
	empty, err := ParseSmtpEdgeSending([]byte("root: ur.example\n"))
	if err != nil || empty == nil || len(empty.Addresses) != 0 {
		t.Errorf("a file with no sending address: %+v, %v", empty, err)
	}
}

// A list the router rule or a record could not be built from is refused
// whole: an address that is not ipv4, a HELO name outside helo_domain or not
// a host name, a repeat, a negative mark, or no helo_domain.
func TestParseSmtpEdgeSendingRefusesABrokenList(t *testing.T) {
	for name, document := range map[string]string{
		"ipv6 address":       "helo_domain: out.example.com\nsending_addresses:\n  - {address: \"2001:db8::1\", helo: o1.out.example.com}\n",
		"a prefix":           "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.0/24, helo: o1.out.example.com}\n",
		"no address":         "helo_domain: out.example.com\nsending_addresses:\n  - {helo: o1.out.example.com}\n",
		"helo elsewhere":     "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: o1.example.net}\n",
		"helo is the zone":   "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: out.example.com}\n",
		"helo not a name":    "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: \"o 1.out.example.com\"}\n",
		"no helo domain":     "sending_addresses:\n  - {address: 192.0.2.10, helo: o1.out.example.com}\n",
		"repeated address":   "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: o1.out.example.com}\n  - {address: 192.0.2.10, helo: o2.out.example.com}\n",
		"repeated helo":      "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: o1.out.example.com}\n  - {address: 192.0.2.11, helo: o1.out.example.com}\n",
		"negative fwmark":    "helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: o1.out.example.com, fwmark: -1}\n",
		"an empty entry":     "helo_domain: out.example.com\nsending_addresses:\n  -\n",
		"not a yaml mapping": "- sending_addresses\n",
	} {
		if sending, err := ParseSmtpEdgeSending([]byte(document)); err == nil {
			t.Errorf("%s: parsed as %+v", name, sending.Addresses)
		}
	}
}

// The file is optional: an env without it has no outbound mail edge, and
// nothing is derived for it. One that is there is read from config/<env>.
func TestLoadSmtpEdgeSendingFromIsNilWithoutTheFile(t *testing.T) {
	configDir := t.TempDir()
	if sending, err := LoadSmtpEdgeSendingFrom(configDir, "test"); err != nil || sending != nil {
		t.Fatalf("no file: %+v, %v", sending, err)
	}
	if sending, err := LoadSmtpEdgeSendingFrom(filepath.Join(configDir, "absent"), "test"); err != nil || sending != nil {
		t.Fatalf("no config home: %+v, %v", sending, err)
	}
	if err := os.MkdirAll(filepath.Join(configDir, "test"), 0755); err != nil {
		t.Fatal(err)
	}
	path := filepath.Join(configDir, "test", "smtpedge.yml")
	if err := os.WriteFile(path, []byte("helo_domain: out.example.com\nsending_addresses:\n  - {address: 192.0.2.10, helo: o1.out.example.com}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	sending, err := LoadSmtpEdgeSendingFrom(configDir, "test")
	if err != nil || sending == nil || len(sending.Addresses) != 1 || sending.Path != path {
		t.Fatalf("the file: %+v, %v", sending, err)
	}
	if err := os.WriteFile(path, []byte("sending_addresses:\n  - {address: nowhere, helo: o1.out.example.com}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	if sending, err := LoadSmtpEdgeSendingFrom(configDir, "test"); err == nil || sending != nil || !strings.Contains(err.Error(), path) {
		t.Fatalf("a broken file: %+v, %v", sending, err)
	}
}

// A sending address is one of the edge's own hosts' lb addresses (owner
// decision 124): each is found on its lb interface, and one that is no lb
// interface's, or is on a host the edge does not run on, is refused.
func TestSmtpEdgeSendingAddressesAreTheEdgesLbInterfaces(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - lb:
      interfaces:
        edge-0.example.com:
          eth0:
            ipv4: 192.0.2.10
          eth1:
            ipv4: 192.0.2.12
        edge-1.example.com:
          eth0:
            ipv4: 192.0.2.11
        edge-2.example.com:
          eth0:
            ipv4: 192.0.2.13
    services:
      smtpedge:
        exposed: false
        cap_net_admin: true
        hosts:
          - edge-0.example.com
          - edge-1.example.com
`)
	if err != nil {
		t.Fatal(err)
	}
	version := servicesConfig.Versions[0]
	sending := &SmtpEdgeSending{Path: "smtpedge.yml", Addresses: []*SmtpEdgeSendingAddress{
		{Address: "192.0.2.11", Helo: "o2.out.example.com"},
		{Address: "192.0.2.12", Helo: "o3.out.example.com"},
	}}
	found, err := sending.LbInterfaces(version)
	if err != nil {
		t.Fatal(err)
	}
	if len(found) != 2 || found[0].Host != "edge-1.example.com" || found[0].Interface != "eth0" || found[1].Host != "edge-0.example.com" || found[1].Interface != "eth1" {
		t.Errorf("found = %+v", found)
	}
	for name, address := range map[string]string{"no lb interface": "192.0.2.99", "a host without the edge": "192.0.2.13"} {
		refused := &SmtpEdgeSending{Path: "smtpedge.yml", Addresses: []*SmtpEdgeSendingAddress{{Address: address, Helo: "o9.out.example.com"}}}
		if found, err := refused.LbInterfaces(version); err == nil {
			t.Errorf("%s: found %+v", name, found)
		}
	}
	var none *SmtpEdgeSending
	if found, err := none.LbInterfaces(version); err != nil || len(found) != 0 {
		t.Errorf("no file: %+v, %v", found, err)
	}
}

// A block override replaces the service's cores for that block only: the
// other blocks, and a service with no overrides, keep the service's cores.
func TestLoadServicesConfigAppliesBlockCoresOverride(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, `
versions:
  - services:
      connect:
        cores: 16
        block_overrides:
          g4:
            cores: 10
        blocks:
          - beta: 1
          - g1: 24
          - g2: 25
          - g3: 25
          - g4: 25
      api:
        cores: 8
        blocks:
          - beta: 1
          - g4: 99
      taskworker:
        block_overrides:
          g2:
            cores: 2
        blocks:
          - g1: 50
          - g2: 50
`)
	if err != nil {
		t.Fatal(err)
	}
	services := servicesConfig.Latest().Services
	for _, c := range []struct {
		service string
		block   string
		cores   int
	}{
		{service: "connect", block: "beta", cores: 16},
		{service: "connect", block: "g1", cores: 16},
		{service: "connect", block: "g3", cores: 16},
		{service: "connect", block: "g4", cores: 10},
		{service: "api", block: "beta", cores: 8},
		{service: "api", block: "g4", cores: 8},
		// a service with no cores of its own gets the override's limit on
		// the block, and no limit elsewhere
		{service: "taskworker", block: "g1", cores: 0},
		{service: "taskworker", block: "g2", cores: 2},
	} {
		if got := services[c.service].GetBlockCores(c.block); got != c.cores {
			t.Errorf("%s %s cores = %d want %d", c.service, c.block, got, c.cores)
		}
	}
	if got := services["connect"].Cores; got != 16 {
		t.Fatalf("the override changed the service's own cores to %d", got)
	}
}

// The services config is parsed leniently, so a block override that cannot
// take effect is refused at load rather than left to change nothing: an
// unknown block, an entry that sets nothing (a misspelled key leaves it
// empty), a negative limit, or a core limit that the service's GOMAXPROCS env
// var would replace in the container.
func TestLoadServicesConfigRejectsIneffectiveBlockOverrides(t *testing.T) {
	for _, c := range []struct {
		name     string
		service  string
		contains string
	}{
		{name: "unknown block", contains: `block override "g5" names none of the service's blocks`, service: `
        cores: 16
        block_overrides:
          g5:
            cores: 10`},
		{name: "empty entry", contains: `block override "g4" sets nothing`, service: `
        cores: 16
        block_overrides:
          g4: {}`},
		{name: "null entry", contains: `block override "g4" sets nothing`, service: `
        cores: 16
        block_overrides:
          g4:`},
		{name: "misspelled key", contains: `block override "g4" sets nothing`, service: `
        cores: 16
        block_overrides:
          g4:
            core: 10`},
		{name: "negative cores", contains: `block override "g4" has negative cores -1`, service: `
        cores: 16
        block_overrides:
          g4:
            cores: -1`},
		{name: "env var wins", contains: `env_vars set GOMAXPROCS`, service: `
        cores: 16
        env_vars:
          GOMAXPROCS: "16"
        block_overrides:
          g4:
            cores: 10`},
	} {
		err := loadInlineServices(t, fmt.Sprintf(`
versions:
  - services:
      connect:%s
        blocks:
          - g1: 50
          - g4: 50
`, c.service))
		if err == nil || !strings.Contains(err.Error(), c.contains) || !strings.Contains(err.Error(), `service "connect"`) {
			t.Errorf("%s: err = %v, want it rejected with %q", c.name, err, c.contains)
		}
	}
}
