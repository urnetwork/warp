// Tests for how an lb build resolves tls paths once a vault can hold tls/current:
// which paths it bakes, which vaults it refuses, and that a vault without
// tls/current bakes what it always did.

package main

import (
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"

	"github.com/coreos/go-semver/semver"
)

// The shared vault fixture writes P-256 certificates, which the chain check
// refuses, and config_test.go belongs to the track before this one; the tests
// below check the chains directly. Remove once that fixture writes P-384.
func init() {
	lbCreateConfigSkipsTlsChainCheck = true
}

// A vault with versions of the fixture's wildcard and top names, and with the
// newest version named by the returned value.
func setupTlsCurrentVault(t *testing.T) (env string, vaultDir string, newestVersion string) {
	t.Helper()
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	env, vaultDir = setupTestVaultWithTLS(t, servicesYaml)
	newestVersion = "2.0.0"
	generateTestTLSFiles(t, filepath.Join(vaultDir, "tls", newestVersion), "example.com", true)
	generateTestTLSFiles(t, filepath.Join(vaultDir, "tls", newestVersion), "example.com", false)
	return env, vaultDir, newestVersion
}

// Links tls/current/<name> to one version, relatively, as sidecarctl's certs swap
// writes it.
func linkTlsCurrent(t *testing.T, vaultDir string, name string, version string) {
	t.Helper()
	currentDir := filepath.Join(vaultDir, "tls", tlsCurrentDirName)
	if err := os.MkdirAll(currentDir, 0755); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join("..", version, name), filepath.Join(currentDir, name)); err != nil {
		t.Fatal(err)
	}
}

// Every block's config, as `warpctl lb create-config` would write it.
func generateTlsConfigs(t *testing.T, env string) map[string]string {
	t.Helper()
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	return nginxConfig.Generate()
}

// The value of each ssl_certificate and ssl_certificate_key directive, across
// every generated block.
func tlsDirectivePaths(blockConfigs map[string]string) map[string]bool {
	paths := map[string]bool{}
	for _, config := range blockConfigs {
		for _, line := range strings.Split(config, "\n") {
			fields := strings.Fields(strings.TrimSuffix(strings.TrimSpace(line), ";"))
			if len(fields) == 2 && (fields[0] == "ssl_certificate" || fields[0] == "ssl_certificate_key") {
				paths[fields[1]] = true
			}
		}
	}
	return paths
}

// Fails unless the configs name exactly these tls paths, so that a stray versioned
// path fails as a missing one does.
func requireTlsPaths(t *testing.T, blockConfigs map[string]string, wantPaths ...string) {
	t.Helper()
	paths := tlsDirectivePaths(blockConfigs)
	for _, wantPath := range wantPaths {
		if !paths[wantPath] {
			t.Errorf("generated config never names %s; it names %v", wantPath, paths)
		}
	}
	if len(paths) != len(wantPaths) {
		t.Errorf("generated config names %d tls paths, want %d: %v", len(paths), len(wantPaths), paths)
	}
}

// What is deployed today: no vault holds tls/current, so the lb must keep
// reading the newest version, as every host holds it. Reading tls/current here
// would stop nginx starting on all of them.
func TestNginxConfigKeepsVersionedTlsPathsWithoutCurrent(t *testing.T) {
	env, _, newestVersion := setupTlsCurrentVault(t)

	requireTlsPaths(t, generateTlsConfigs(t, env),
		fmt.Sprintf("/srv/warp/vault/tls/%s/star.example.com/star.example.com.pem", newestVersion),
		fmt.Sprintf("/srv/warp/vault/tls/%s/star.example.com/star.example.com.key", newestVersion),
	)
}

// W5 itself: a name the vault holds in tls/current is read from there, whatever
// versions hold it too.
func TestNginxConfigReadsTlsCurrent(t *testing.T) {
	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	linkTlsCurrent(t, vaultDir, "star.example.com", newestVersion)

	requireTlsPaths(t, generateTlsConfigs(t, env),
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.pem",
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.key",
	)
}

// A pair line as sidecarctl's certs swap reads an lb's paths from it
// (lbTlsPathRegex in server/sidecarctl/cmd_certs_swap.go): the directive, then a
// path holding no space or semicolon, then the semicolon. The swap reads only
// lines of this shape, so a line it could not read would leave it seeing no name
// there and refusing every swap.
var swapTlsLineRegex = regexp.MustCompile(`^\s*ssl_certificate(?:_key)?\s+([^\s;]+)\s*;\s*$`)

// The other half of the swap's reading: every pair line the build writes has the
// swap's shape, and names the path the swap looks for, the vault mount's
// tls/current/<name>/<name>.pem or .key, for a name the vault holds there.
func TestNginxConfigWritesTlsLinesTheSwapReads(t *testing.T) {
	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	linkTlsCurrent(t, vaultDir, "star.example.com", newestVersion)
	wantPaths := []string{
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.pem",
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.key",
	}

	lineCount := 0
	for block, config := range generateTlsConfigs(t, env) {
		for _, line := range strings.Split(config, "\n") {
			trimmed := strings.TrimSpace(line)
			if !strings.Contains(line, "ssl_certificate") || strings.HasPrefix(trimmed, "#") {
				continue
			}
			lineCount += 1
			match := swapTlsLineRegex.FindStringSubmatch(line)
			if match == nil {
				t.Errorf("block %s writes %q, a pair line the swap cannot read", block, line)
				continue
			}
			if !slices.Contains(wantPaths, match[1]) {
				t.Errorf("block %s reads %s, not a path the swap moves", block, match[1])
			}
		}
	}
	if lineCount == 0 {
		t.Fatal("the build wrote no pair line, so this read nothing")
	}
}

// Any line setting the worker count, as sidecarctl's certs swap finds one
// (lbWorkerProcessesLineRegex in server/sidecarctl/cmd_certs_swap.go): the
// directive anywhere before a comment. With no such line the swap takes
// nginx's default of one worker.
var swapWorkerProcessesLineRegex = regexp.MustCompile(`(?m)^[^#\n]*\bworker_processes\b`)

// The count itself, as the swap reads it (lbWorkerProcessesRegex): a number
// opening its line. A line setting the count any other way, as auto, or a
// second line, refuses every swap.
var swapWorkerProcessesRegex = regexp.MustCompile(`(?m)^\s*worker_processes\s+([0-9]+)\s*;`)

// The swap's other reading of a block: how many workers it runs, which is
// what tells the lb's own reload from a late worker of an earlier one. A block
// sized for its load sets the count once, as its cores, in the shape the swap
// reads; a block without capacity sizing sets none, and nginx runs its default
// of one. Either way the swap reads, from what its grep prints of the block,
// the count nginx runs.
func TestNginxConfigWritesWorkerCountsTheSwapReads(t *testing.T) {
	sizedYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	unsizedYaml := strings.ReplaceAll(string(sizedYaml), "                    concurrent_clients: 786432\n", "")
	unsizedYaml = strings.ReplaceAll(unsizedYaml, "                    cores: 24\n", "")
	if strings.Contains(unsizedYaml, "cores: 24") || unsizedYaml == string(sizedYaml) {
		t.Fatal("the fixture's lb sizing moved, so this would not test a block without it")
	}
	cases := []struct {
		label        string
		servicesYaml string
		wantCount    int
	}{
		{label: "sized", servicesYaml: string(sizedYaml), wantCount: 24},
		{label: "without capacity sizing", servicesYaml: unsizedYaml, wantCount: 1},
	}
	for _, c := range cases {
		env, vaultDir := setupTestVaultWithTLS(t, []byte(c.servicesYaml))
		linkTlsCurrent(t, vaultDir, "star.example.com", "1.0.0")
		blockConfigs := generateTlsConfigs(t, env)
		if len(blockConfigs) == 0 {
			t.Fatalf("%s: generated no blocks", c.label)
		}
		for block, config := range blockConfigs {
			grepLines := []string{}
			for _, line := range strings.Split(config, "\n") {
				if strings.Contains(line, "ssl_certificate") || strings.Contains(line, "worker_processes") {
					grepLines = append(grepLines, line)
				}
			}
			grepOutput := strings.Join(grepLines, "\n")
			workerCount := 0
			switch len(swapWorkerProcessesLineRegex.FindAllString(grepOutput, -1)) {
			case 0:
				workerCount = 1
			case 1:
				if match := swapWorkerProcessesRegex.FindStringSubmatch(grepOutput); match != nil {
					if count, err := strconv.Atoi(match[1]); err == nil {
						workerCount = count
					}
				}
			}
			if workerCount != c.wantCount {
				t.Errorf("%s: the swap reads %d workers in block %s, want %d, from:\n%s", c.label, workerCount, block, c.wantCount, grepOutput)
			}
		}
	}
}

// Generate walks maps, so two runs over one vault can order their lines
// differently. What a block says is the same if its sorted lines are.
func sortedConfigLines(config string) string {
	lines := strings.Split(config, "\n")
	slices.Sort(lines)
	return strings.Join(lines, "\n")
}

// The reason for tls/current: its paths carry no version, so moving a link
// needs no new lb image.
func TestNginxConfigIsTheSameWhereverCurrentPoints(t *testing.T) {
	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	linkTlsCurrent(t, vaultDir, "star.example.com", newestVersion)
	atNewest := generateTlsConfigs(t, env)

	link := filepath.Join(vaultDir, "tls", tlsCurrentDirName, "star.example.com")
	if err := os.Remove(link); err != nil {
		t.Fatal(err)
	}
	linkTlsCurrent(t, vaultDir, "star.example.com", "1.0.0")
	atOldest := generateTlsConfigs(t, env)

	if len(atNewest) == 0 {
		t.Fatal("generated no blocks")
	}
	for block, config := range atNewest {
		if sortedConfigLines(config) != sortedConfigLines(atOldest[block]) {
			t.Errorf("block %s changed with the link's target", block)
		}
	}
}

// Links are one form of a tls/current entry. The lb must load the same paths
// from a real directory, and from a tls/current that is itself one link.
func TestNginxConfigReadsTlsCurrentRealDirectory(t *testing.T) {
	env, vaultDir, _ := setupTlsCurrentVault(t)
	generateTestTLSFiles(t, filepath.Join(vaultDir, "tls", tlsCurrentDirName), "example.com", true)

	requireTlsPaths(t, generateTlsConfigs(t, env),
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.pem",
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.key",
	)
}

// tls/current as one link to a version, rather than a directory of links.
func TestNginxConfigReadsTlsCurrentThatIsOneLink(t *testing.T) {
	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	if err := os.Symlink(newestVersion, filepath.Join(vaultDir, "tls", tlsCurrentDirName)); err != nil {
		t.Fatal(err)
	}

	requireTlsPaths(t, generateTlsConfigs(t, env),
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.pem",
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.key",
	)
}

// Names move to tls/current one at a time, so a name without an entry keeps its
// version, and the exact-host-first order holds across the two.
func TestNginxConfigFallsBackToVersionsPerName(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	servicesYaml := strings.Replace(
		string(baseYaml),
		"        svc-a:\n",
		"        svc-a:\n            expose_aliases:\n                - manager.example.com\n",
		1,
	)
	env, vaultDir := setupTestVaultWithTLS(t, []byte(servicesYaml))
	exactVersion := "1.5.0"
	generateTestTLSFiles(t, filepath.Join(vaultDir, "tls", exactVersion), "manager.example.com", false)
	linkTlsCurrent(t, vaultDir, "star.example.com", "1.0.0")

	requireTlsPaths(t, generateTlsConfigs(t, env),
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.pem",
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.key",
		fmt.Sprintf("/srv/warp/vault/tls/%s/manager.example.com/manager.example.com.pem", exactVersion),
		fmt.Sprintf("/srv/warp/vault/tls/%s/manager.example.com/manager.example.com.key", exactVersion),
	)
}

// vault/<env> outranks vault/all for tls/current as it does for versions.
func TestNginxConfigKeepsEnvOverAllForTlsCurrent(t *testing.T) {
	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	allDir := filepath.Join(filepath.Dir(vaultDir), "all")
	generateTestTLSFiles(t, filepath.Join(allDir, "tls", newestVersion), "example.com", true)
	linkTlsCurrent(t, allDir, "star.example.com", newestVersion)

	requireTlsPaths(t, generateTlsConfigs(t, env),
		fmt.Sprintf("/srv/warp/vault/tls/%s/star.example.com/star.example.com.pem", newestVersion),
		fmt.Sprintf("/srv/warp/vault/tls/%s/star.example.com/star.example.com.key", newestVersion),
	)
}

// vault/all holds the certificates, so tls/current has to work there.
func TestNginxConfigReadsTlsCurrentFromAll(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	env := setupTestVault(t, baseYaml)
	allDir := filepath.Join(os.Getenv("WARP_HOME"), "vault", "all")
	generateTestTLSFiles(t, filepath.Join(allDir, "tls", "1.0.0"), "example.com", true)
	generateTestTLSFiles(t, filepath.Join(allDir, "tls", "1.0.0"), "example.com", false)
	linkTlsCurrent(t, allDir, "star.example.com", "1.0.0")

	requireTlsPaths(t, generateTlsConfigs(t, env),
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.pem",
		"/srv/warp/vault/tls/current/star.example.com/star.example.com.key",
	)
}

// Both homes an lb build reads tls from: vault/<env>, and vault/all, where the
// certificates live.
func tlsHomeDirs(vaultDir string) []string {
	return []string{vaultDir, filepath.Join(filepath.Dir(vaultDir), "all")}
}

// A broken entry must not read as an absent one. That would bake the name's
// version into the lb image, and the next swap would quietly miss it until the
// certificate expired.
func TestNginxConfigRefusesDanglingTlsCurrent(t *testing.T) {
	for homeIndex := range 2 {
		env, vaultDir, _ := setupTlsCurrentVault(t)
		linkTlsCurrent(t, tlsHomeDirs(vaultDir)[homeIndex], "star.example.com", "9.9.9")

		_, err := NewNginxConfig(env, nil)
		if err == nil || !strings.Contains(err.Error(), "star.example.com") {
			t.Errorf("home %d: NewNginxConfig error = %v, want one naming the broken entry", homeIndex, err)
		}
	}
}

// A pair needs both its files, in either home. In each case the name still
// resolves to a good pair in a version, so nothing but the check refuses it.
func TestNginxConfigRefusesTlsCurrentMissingAFile(t *testing.T) {
	for homeIndex := range 2 {
		for _, fileName := range []string{"star.example.com.pem", "star.example.com.key"} {
			env, vaultDir, _ := setupTlsCurrentVault(t)
			homeDir := tlsHomeDirs(vaultDir)[homeIndex]
			generateTestTLSFiles(t, filepath.Join(homeDir, "tls", "3.0.0"), "example.com", true)
			if err := os.Remove(filepath.Join(homeDir, "tls", "3.0.0", "star.example.com", fileName)); err != nil {
				t.Fatal(err)
			}
			linkTlsCurrent(t, homeDir, "star.example.com", "3.0.0")

			_, err := NewNginxConfig(env, nil)
			if err == nil || !strings.Contains(err.Error(), fileName) {
				t.Errorf("home %d: NewNginxConfig error = %v, want one naming %s", homeIndex, err, fileName)
			}
		}
	}
}

// A tls/current that is one dangling link holds no entry to refuse, and is still
// not an absence.
func TestNginxConfigRefusesDanglingTlsCurrentLink(t *testing.T) {
	for homeIndex := range 2 {
		env, vaultDir, _ := setupTlsCurrentVault(t)
		tlsDir := filepath.Join(tlsHomeDirs(vaultDir)[homeIndex], "tls")
		if err := os.MkdirAll(tlsDir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.Symlink("9.9.9", filepath.Join(tlsDir, tlsCurrentDirName)); err != nil {
			t.Fatal(err)
		}

		if _, err := NewNginxConfig(env, nil); err == nil {
			t.Errorf("home %d: NewNginxConfig accepted a tls/current that is a dangling link", homeIndex)
		}
	}
}

// A swap leaves its temporary link beside the entries only if it died midway,
// and an operator's finder leaves files there. Neither is a name.
func TestNginxConfigIgnoresHiddenTlsCurrentEntries(t *testing.T) {
	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	linkTlsCurrent(t, vaultDir, "star.example.com", newestVersion)
	hiddenPath := filepath.Join(vaultDir, "tls", tlsCurrentDirName, ".star.example.com.swap")
	if err := os.Symlink("../9.9.9/star.example.com", hiddenPath); err != nil {
		t.Fatal(err)
	}

	if _, err := NewNginxConfig(env, nil); err != nil {
		t.Fatal(err)
	}
}

// Every reader that walks tls/ for versions, here and in server's resolver,
// skips what does not parse as a semver, and that is all that keeps tls/current
// out of their results: server's jwt keyring treats each key it finds as a
// signing key version. Those readers never see this name while it stays this
// way.
func TestTlsCurrentIsNotAVersion(t *testing.T) {
	if _, err := semver.NewVersion(tlsCurrentDirName); err == nil {
		t.Fatalf("%q parses as a version", tlsCurrentDirName)
	}
}

// Let's Encrypt certificates no longer name an OCSP responder, so stapling has
// nothing to do, and nginx warns of that at every start and reload.
func TestNginxConfigDoesNotStaple(t *testing.T) {
	env, _, _ := setupTlsCurrentVault(t)

	blockConfigs := generateTlsConfigs(t, env)
	if len(blockConfigs) == 0 {
		t.Fatal("generated no blocks")
	}
	for block, config := range blockConfigs {
		if strings.Contains(config, "ssl_stapling") {
			t.Errorf("block %s still staples", block)
		}
	}
}

// The real nginx loads the generated paths through a link, which is what the
// config tests above cannot show.
func TestNginxConfigValidationThroughTlsCurrent(t *testing.T) {
	nginxBinary := nginxConfigValidationBinary(t)

	env, vaultDir, newestVersion := setupTlsCurrentVault(t)
	linkTlsCurrent(t, vaultDir, "star.example.com", newestVersion)

	for block, config := range generateTlsConfigs(t, env) {
		if !strings.Contains(config, "/srv/warp/vault/tls/current/star.example.com/") {
			t.Fatalf("block %s does not read tls/current", block)
		}
		tmpDir := t.TempDir()
		confPath := filepath.Join(tmpDir, "nginx.conf")
		if err := os.WriteFile(confPath, []byte(localNginxConfig(config, vaultDir)), 0644); err != nil {
			t.Fatal(err)
		}
		for _, dir := range []string{"logs", "run"} {
			if err := os.MkdirAll(filepath.Join(tmpDir, dir), 0755); err != nil {
				t.Fatal(err)
			}
		}
		output, err := runNginxConfigTest(nginxBinary, confPath, tmpDir)
		if err != nil {
			t.Errorf("nginx refused block %s: %v\n%s", block, err, output)
		}
	}
}

// A self-signed certificate for the key, or one issued by the given issuer.
func tlsChainCert(t *testing.T, name string, key crypto.Signer, issuer *x509.Certificate, issuerKey crypto.Signer) *x509.Certificate {
	t.Helper()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: name},
		NotBefore:             time.Unix(0, 0),
		NotAfter:              time.Unix(0, 0).Add(24 * time.Hour),
		DNSNames:              []string{name},
		IsCA:                  issuer == nil,
		BasicConstraintsValid: true,
	}
	if issuer == nil {
		issuer, issuerKey = template, key
	}
	der, err := x509.CreateCertificate(rand.Reader, template, issuer, key.Public(), issuerKey)
	if err != nil {
		t.Fatal(err)
	}
	cert, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	return cert
}

func tlsChainPem(certs ...*x509.Certificate) []byte {
	var out []byte
	for _, cert := range certs {
		out = append(out, pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert.Raw})...)
	}
	return out
}

func tlsChainEcdsaKey(t *testing.T, curve elliptic.Curve) crypto.Signer {
	t.Helper()
	key, err := ecdsa.GenerateKey(curve, rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	return key
}

// A chain is served only if it is RSA or P-384 to its root: each certificate's
// key, and the key that signed each, the last one's root included.
func TestCheckTlsChainAcceptsOnlyRsaOrP384ToTheRoot(t *testing.T) {
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatal(err)
	}
	_, ed25519Key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	p384Root := tlsChainEcdsaKey(t, elliptic.P384())
	p384Leaf := tlsChainEcdsaKey(t, elliptic.P384())
	p256Root := tlsChainEcdsaKey(t, elliptic.P256())
	p256Leaf := tlsChainEcdsaKey(t, elliptic.P256())

	p384RootCert := tlsChainCert(t, "p384 root", p384Root, nil, nil)
	rsaRootCert := tlsChainCert(t, "rsa root", rsaKey, nil, nil)
	p256RootCert := tlsChainCert(t, "p256 root", p256Root, nil, nil)

	for _, c := range []struct {
		name  string
		chain []byte
		ok    bool
	}{
		{"p384 leaf under a p384 root", tlsChainPem(tlsChainCert(t, "leaf", p384Leaf, p384RootCert, p384Root), p384RootCert), true},
		{"p384 leaf under an rsa root, root not sent", tlsChainPem(tlsChainCert(t, "leaf", p384Leaf, rsaRootCert, rsaKey)), true},
		{"rsa leaf under a p384 root", tlsChainPem(tlsChainCert(t, "leaf", rsaKey, p384RootCert, p384Root)), true},
		{"p256 leaf", tlsChainPem(tlsChainCert(t, "leaf", p256Leaf, p384RootCert, p384Root)), false},
		{"p384 leaf under a p256 root, root not sent", tlsChainPem(tlsChainCert(t, "leaf", p384Leaf, p256RootCert, p256Root)), false},
		{"p384 leaf with a p256 root sent", tlsChainPem(tlsChainCert(t, "leaf", p384Leaf, p384RootCert, p384Root), p256RootCert), false},
		{"ed25519 leaf", tlsChainPem(tlsChainCert(t, "leaf", ed25519Key, p384RootCert, p384Root)), false},
		{"no certificate", nil, false},
	} {
		err := checkTlsChain(c.chain)
		if c.ok && err != nil {
			t.Errorf("%s: refused: %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: accepted", c.name)
		}
	}
}

// The check before each deploy reads every pem the lb would serve: the
// fixture's P-256 certificates are refused, naming the host, and the same vault
// passes once each pem holds a P-384 chain.
func TestNginxConfigCheckTlsChainsReadsEveryServedPem(t *testing.T) {
	env, vaultDir, _ := setupTlsCurrentVault(t)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	err = nginxConfig.CheckTlsChains()
	if err == nil {
		t.Fatal("a P-256 chain was accepted")
	}
	if !strings.Contains(err.Error(), "P-256") {
		t.Errorf("refusal does not name the curve: %v", err)
	}

	root := tlsChainEcdsaKey(t, elliptic.P384())
	rootCert := tlsChainCert(t, "root", root, nil, nil)
	leaf := tlsChainEcdsaKey(t, elliptic.P384())
	chain := tlsChainPem(tlsChainCert(t, "leaf", leaf, rootCert, root), rootCert)
	rewritten := 0
	err = filepath.Walk(filepath.Dir(vaultDir), func(path string, info os.FileInfo, err error) error {
		if err != nil {
			return err
		}
		if info.Mode().IsRegular() && strings.HasSuffix(path, ".pem") {
			rewritten += 1
			return os.WriteFile(path, chain, 0644)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if rewritten == 0 {
		t.Fatal("the fixture has no pem")
	}
	if err := nginxConfig.CheckTlsChains(); err != nil {
		t.Fatalf("a P-384 chain was refused: %v", err)
	}
}

// Every service answer that carries the security headers names the group its
// TLS negotiated, and a cross-origin page may read it.
func TestNginxConfigAddsSidecarTlsGroup(t *testing.T) {
	env, _, _ := setupTlsCurrentVault(t)
	blockConfigs := generateTlsConfigs(t, env)
	securityHeaders, groupHeaders, exposed := 0, 0, 0
	for _, config := range blockConfigs {
		for _, line := range strings.Split(config, "\n") {
			line = strings.TrimSpace(line)
			switch {
			case strings.HasPrefix(line, "add_header Strict-Transport-Security"):
				securityHeaders += 1
			case line == "add_header Sidecar-Tls-Group $ssl_curve always;":
				groupHeaders += 1
			case strings.HasPrefix(line, "add_header 'Access-Control-Expose-Headers'"):
				if !strings.Contains(line, ",Sidecar-Tls-Group,") {
					t.Errorf("Sidecar-Tls-Group is not exposed: %s", line)
				}
				exposed += 1
			}
		}
	}
	if securityHeaders == 0 || groupHeaders != securityHeaders {
		t.Errorf("%d answers carry the security headers, %d Sidecar-Tls-Group", securityHeaders, groupHeaders)
	}
	if exposed == 0 {
		t.Error("no cross-origin answer in the fixture")
	}
}

// A Go front that answers as the lb does, with the group of the connection it
// ended: a client offering X25519MLKEM768 gets it, and one offering only an
// older group gets that one, since the front goes on offering them.
func TestGoFrontHeaderShowsTheNegotiatedGroup(t *testing.T) {
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Sidecar-Tls-Group", r.TLS.CurveID.String())
	}))
	server.TLS = &tls.Config{
		CurvePreferences: []tls.CurveID{tls.X25519MLKEM768, tls.X25519, tls.CurveP256, tls.CurveP384},
	}
	server.StartTLS()
	defer server.Close()

	for _, c := range []struct {
		offer []tls.CurveID
		want  string
	}{
		{[]tls.CurveID{tls.X25519MLKEM768, tls.X25519}, "X25519MLKEM768"},
		{[]tls.CurveID{tls.X25519MLKEM768}, "X25519MLKEM768"},
		{[]tls.CurveID{tls.X25519}, "X25519"},
		{[]tls.CurveID{tls.CurveP384}, "CurveP384"},
	} {
		client := server.Client()
		transport := client.Transport.(*http.Transport).Clone()
		transport.TLSClientConfig.CurvePreferences = c.offer
		client.Transport = transport
		response, err := client.Get(server.URL)
		if err != nil {
			t.Fatal(err)
		}
		response.Body.Close()
		if got := response.Header.Get("Sidecar-Tls-Group"); got != c.want {
			t.Errorf("offering %v: Sidecar-Tls-Group %q, want %q", c.offer, got, c.want)
		}
	}
}
