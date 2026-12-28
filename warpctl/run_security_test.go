package main

// Regression tests for the per-service container privilege and logging
// contract used by every generated systemd unit.

import (
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// A normal service must not inherit network-administration authority.
func TestContainerIsolationArgsDefaultHasNoCapability(t *testing.T) {
	args, err := containerIsolationArgs("api", false, "", MOUNT_MODE_NO)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(args, "--cap-add=CAP_NET_ADMIN") {
		t.Fatalf("default isolation args grant CAP_NET_ADMIN: %v", args)
	}
}

// The explicit proxy exception must retain the Ubuntu 22.04 SO_MARK capability.
func TestContainerIsolationArgsExplicitCapability(t *testing.T) {
	args, err := containerIsolationArgs("proxy", true, "", MOUNT_MODE_NO)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--cap-add=CAP_NET_ADMIN") {
		t.Fatalf("explicit isolation args omit CAP_NET_ADMIN: %v", args)
	}
}

// A stale non-proxy unit cannot bypass the loader's capability allowlist.
func TestContainerIsolationArgsRejectsNonProxyCapability(t *testing.T) {
	if _, err := containerIsolationArgs("api", true, "", MOUNT_MODE_NO); err == nil {
		t.Fatal("expected a non-proxy capability request to fail")
	}
}

// The outbound mail edge is given the capability for SO_MARK, still under its
// unprivileged user (sidecar DESIGN §19.4, plan-OPS-small-readings #14).
func TestContainerIsolationArgsGrantsSmtpEdgeItsCapability(t *testing.T) {
	args, err := containerIsolationArgs("smtpedge", true, "65532:65532", MOUNT_MODE_NO)
	if err != nil {
		t.Fatal(err)
	}
	if !slices.Contains(args, "--cap-add=CAP_NET_ADMIN") {
		t.Fatalf("smtpedge's isolation args omit CAP_NET_ADMIN: %v", args)
	}
	if index := slices.Index(args, "--user"); index == -1 || index+1 == len(args) || args[index+1] != "65532:65532" {
		t.Fatalf("smtpedge's isolation args drop its user: %v", args)
	}
	// without the request it holds none, as every service
	args, err = containerIsolationArgs("smtpedge", false, "65532:65532", MOUNT_MODE_NO)
	if err != nil {
		t.Fatal(err)
	}
	if slices.Contains(args, "--cap-add=CAP_NET_ADMIN") {
		t.Fatalf("smtpedge holds CAP_NET_ADMIN unasked: %v", args)
	}
}

// Extending the exception to the outbound mail edge extends it to no other
// service: api, the other edges and every name near an allowed one are
// refused at run, whatever a stale or hand-written unit asks.
func TestContainerIsolationArgsRejectsEveryOtherServiceCapability(t *testing.T) {
	for _, service := range []string{"api", "tlsedge", "mxedge", "mxedge-platform", "sockets", "evs", "gkm", "dns", "dnsedge-1", "taskworker", "lb", "smtpedge-2", "smtp", "proxy-2", ""} {
		if args, err := containerIsolationArgs(service, true, "65532:65532", MOUNT_MODE_NO); err == nil {
			t.Errorf("%q was granted CAP_NET_ADMIN: %v", service, args)
		}
	}
}

// The former Grafana socket path must fail closed even if a stale unit asks for it.
func TestContainerIsolationArgsRejectsDockerSocket(t *testing.T) {
	if _, err := containerIsolationArgs("grafana", false, "65532:65532", MOUNT_MODE_YES); err == nil {
		t.Fatal("expected a Docker API socket request to fail")
	}
}

// A direct run invocation cannot escape the vault through a scoped filename.
func TestScopedSecretMountArgsRejectsTraversal(t *testing.T) {
	if _, err := scopedSecretMountArgs(t.TempDir(), t.TempDir(), "main", []string{"../pg.yml"}); err == nil {
		t.Fatal("expected scoped secret traversal to fail")
	}
}

// A symlink cannot turn an approved basename into an arbitrary host file.
func TestScopedSecretMountArgsRejectsSymlink(t *testing.T) {
	vaultHome := t.TempDir()
	envHome := filepath.Join(vaultHome, "main")
	if err := os.Mkdir(envHome, 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.Symlink(filepath.Join(vaultHome, "outside.yml"), filepath.Join(envHome, "grafana.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := scopedSecretMountArgs(t.TempDir(), vaultHome, "main", []string{"grafana.yml"}); err == nil {
		t.Fatal("expected a scoped secret symlink to fail")
	}
}

// Repeating a mount target is rejected instead of relying on Docker ordering.
func TestScopedSecretMountArgsRejectsDuplicate(t *testing.T) {
	vaultHome := t.TempDir()
	secretPath := filepath.Join(vaultHome, "grafana.yml")
	if err := os.WriteFile(secretPath, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	if _, err := scopedSecretMountArgs(t.TempDir(), vaultHome, "main", []string{"grafana.yml", "grafana.yml"}); err == nil {
		t.Fatal("expected a duplicate scoped secret to fail")
	}
}

// A regular environment secret becomes one exact read-only bind.
func TestScopedSecretMountArgsMountsRegularFileReadOnly(t *testing.T) {
	vaultHome := t.TempDir()
	envHome := filepath.Join(vaultHome, "main")
	if err := os.Mkdir(envHome, 0700); err != nil {
		t.Fatal(err)
	}
	secretPath := filepath.Join(envHome, "grafana.yml")
	if err := os.WriteFile(secretPath, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
	args, err := scopedSecretMountArgs(t.TempDir(), vaultHome, "main", []string{"grafana.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if len(args) != 2 || args[0] != "--mount" || !strings.Contains(args[1], "source="+secretPath) || !strings.HasSuffix(args[1], ",readonly") {
		t.Fatalf("scoped secret args = %v", args)
	}
}

// writeTestSecret writes a regular secret file, making its directory.
func writeTestSecret(t *testing.T, path string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte("secret"), 0600); err != nil {
		t.Fatal(err)
	}
}

// The single mount source of one secret file's args.
func scopedSecretMountSource(t *testing.T, args []string, secretFile string) string {
	t.Helper()
	if len(args) != 2 || args[0] != "--mount" {
		t.Fatalf("scoped secret args = %v", args)
	}
	source, _, ok := strings.Cut(strings.TrimPrefix(args[1], "type=bind,source="), ",")
	if !ok || !strings.HasSuffix(args[1], ",target=/srv/warp/secrets/"+secretFile+",readonly") {
		t.Fatalf("scoped secret args = %v", args)
	}
	return source
}

// A file in the scoped vault home is mounted in place of the vault home's
// copy, so the copy every vault-mounting service sees can be removed.
func TestScopedSecretMountArgsPrefersTheScopedVaultHome(t *testing.T) {
	scopedVaultHome, vaultHome := t.TempDir(), t.TempDir()
	scopedPath := filepath.Join(scopedVaultHome, "verify.yml")
	writeTestSecret(t, scopedPath)
	writeTestSecret(t, filepath.Join(vaultHome, "main", "verify.yml"))
	writeTestSecret(t, filepath.Join(vaultHome, "verify.yml"))
	args, err := scopedSecretMountArgs(scopedVaultHome, vaultHome, "main", []string{"verify.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if source := scopedSecretMountSource(t, args, "verify.yml"); source != scopedPath {
		t.Fatalf("source = %q, want the scoped copy %q", source, scopedPath)
	}
}

// Inside the scoped vault home, the env's directory comes first, as in the
// vault home.
func TestScopedSecretMountArgsPrefersTheScopedEnvDirectory(t *testing.T) {
	scopedVaultHome := t.TempDir()
	envPath := filepath.Join(scopedVaultHome, "main", "client.yml")
	writeTestSecret(t, envPath)
	writeTestSecret(t, filepath.Join(scopedVaultHome, "client.yml"))
	args, err := scopedSecretMountArgs(scopedVaultHome, t.TempDir(), "main", []string{"client.yml"})
	if err != nil {
		t.Fatal(err)
	}
	if source := scopedSecretMountSource(t, args, "client.yml"); source != envPath {
		t.Fatalf("source = %q, want the env's scoped copy %q", source, envPath)
	}
}

// A file the scoped vault home lacks, or a scoped home that does not exist
// yet, falls back to the vault home, so units keep starting while a host has
// no scoped copy.
func TestScopedSecretMountArgsFallsBackToTheVaultHome(t *testing.T) {
	scopedVaultHome, vaultHome := t.TempDir(), t.TempDir()
	writeTestSecret(t, filepath.Join(scopedVaultHome, "client.yml"))
	vaultPath := filepath.Join(vaultHome, "grafana.yml")
	writeTestSecret(t, vaultPath)
	for _, scoped := range []string{scopedVaultHome, filepath.Join(scopedVaultHome, "absent"), ""} {
		args, err := scopedSecretMountArgs(scoped, vaultHome, "main", []string{"grafana.yml"})
		if err != nil {
			t.Fatalf("scoped home %q: %v", scoped, err)
		}
		if source := scopedSecretMountSource(t, args, "grafana.yml"); source != vaultPath {
			t.Fatalf("scoped home %q: source = %q, want the vault copy %q", scoped, source, vaultPath)
		}
	}
}

// A symlink in the scoped vault home is refused, not passed over for the
// vault home's copy.
func TestScopedSecretMountArgsRejectsAScopedSymlink(t *testing.T) {
	scopedVaultHome, vaultHome := t.TempDir(), t.TempDir()
	writeTestSecret(t, filepath.Join(vaultHome, "verify.yml"))
	if err := os.Symlink(filepath.Join(vaultHome, "verify.yml"), filepath.Join(scopedVaultHome, "verify.yml")); err != nil {
		t.Fatal(err)
	}
	if _, err := scopedSecretMountArgs(scopedVaultHome, vaultHome, "main", []string{"verify.yml"}); err == nil {
		t.Fatal("expected a scoped vault symlink to fail")
	}
}

// A file in neither home fails the unit's start rather than mounting nothing.
func TestScopedSecretMountArgsRejectsAMissingFile(t *testing.T) {
	if _, err := scopedSecretMountArgs(t.TempDir(), t.TempDir(), "main", []string{"verify.yml"}); err == nil {
		t.Fatal("expected a missing scoped secret to fail")
	}
}

// A TLS edge may start before its public charge keys are provisioned. All other scoped mounts still have to resolve.
func TestServiceSecretMountArgsAllowOnlyAbsentTlsedgeChargeKeys(t *testing.T) {
	home := t.TempDir()
	setTestWarpHome(t, home)
	vaultHome := filepath.Join(home, "vault")
	if err := os.Mkdir(vaultHome, 0700); err != nil {
		t.Fatal(err)
	}
	const requiredFile = "pg-tlsedge.yml"
	if err := os.WriteFile(filepath.Join(vaultHome, requiredFile), []byte("fixture"), 0600); err != nil {
		t.Fatal(err)
	}
	settings := &WarpSettings{}
	files := []string{oauthChargePublicJwksFileName, requiredFile}
	args, err := serviceSecretMountArgs(settings, "test", "tlsedge", files)
	if want := []string{"--mount", "type=bind,source=" + filepath.Join(vaultHome, requiredFile) + ",target=/srv/warp/secrets/" + requiredFile + ",readonly"}; err != nil || !slices.Equal(args, want) {
		t.Fatalf("regular routing's mounts without charge keys: %v, %v", args, err)
	}
	if _, err := serviceSecretMountArgs(settings, "test", "api", files); err == nil {
		t.Fatal("another service treated the missing charge key file as optional")
	}
	if _, err := serviceSecretMountArgs(settings, "test", "tlsedge", []string{"redis.yml"}); err == nil {
		t.Fatal("tlsedge treated a required secret as optional")
	}
	if _, err := serviceSecretMountArgs(settings, "test", "tlsedge", append(files, oauthChargePublicJwksFileName)); err == nil {
		t.Fatal("a repeated charge key mount was accepted")
	}
	keyPath := filepath.Join(vaultHome, oauthChargePublicJwksFileName)
	if err := os.Symlink("missing", keyPath); err != nil {
		t.Fatal(err)
	}
	if _, err := serviceSecretMountArgs(settings, "test", "tlsedge", files); err == nil {
		t.Fatal("an existing symlink was treated as a missing charge key file")
	}
	if err := os.Remove(keyPath); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(keyPath, []byte(`{"keys":[]}`), 0600); err != nil {
		t.Fatal(err)
	}
	args, err = serviceSecretMountArgs(settings, "test", "tlsedge", files)
	if err != nil || !slices.Contains(args, "type=bind,source="+keyPath+",target=/srv/warp/secrets/"+oauthChargePublicJwksFileName+",readonly") {
		t.Fatalf("a provisioned public charge key file was not mounted read-only: %v, %v", args, err)
	}
}

// Journald tags are the collector's deterministic env/service/block identity.
func TestContainerLogArgsUseJournaldTag(t *testing.T) {
	want := []string{"--log-driver=journald", "--log-opt", "tag=warp|main|api|g1"}
	if args := containerLogArgs("main", "api", "g1"); !slices.Equal(args, want) {
		t.Fatalf("log args = %v, want %v", args, want)
	}
}
