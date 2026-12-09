package main

// A deploy pins the version's image by the digest its build recorded
// (IMAGE-DIGESTS.md). These run the real CLI parser and deploy command: the
// DynamoDB SDK reaches a loopback table with fixture credentials, and the
// registry is the command hooks. No AWS endpoint or registry is reached.

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
)

// Synthetic image indexes the fixture registry can serve; no registry holds
// them.
var (
	pinDeployReleasedIndex = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"annotations":{"fixture":"released"}}`)
	pinDeployTamperedIndex = []byte(`{"schemaVersion":2,"mediaType":"application/vnd.oci.image.index.v1+json","manifests":[],"annotations":{"fixture":"tampered"}}`)
)

func pinDeployDigest(index []byte) string {
	return fmt.Sprintf("sha256:%x", sha256.Sum256(index))
}

// A deploy's external effects in order: registry reads of an image index
// ("index:<image>") or of a tag's existence ("exists:<image>"), tags set
// ("tag:<tag><-<source>"), and deployment records written
// ("record:<key>=<version>@<image digest or none>").
type pinDeployFixture struct {
	stateLock sync.Mutex
	effects   []string
	// deployment records by key, as the table holds them
	records map[string]map[string]map[string]string
	// the index the registry serves for every tag
	registryIndex []byte
	output        bytes.Buffer
}

// Every svc-a block (beta, g1) runs 1.0.0 under a record written before
// digests were pinned.
func newPinDeployFixture(t *testing.T) *pinDeployFixture {
	t.Helper()
	f := &pinDeployFixture{
		records:       map[string]map[string]map[string]string{},
		registryIndex: pinDeployReleasedIndex,
	}
	for _, block := range []string{"beta", "g1"} {
		f.records["test-svc-a-"+block] = map[string]map[string]string{"version": {"S": "1.0.0"}}
	}
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	setupTestVault(t, servicesYaml)
	home := os.Getenv("WARP_HOME")
	settings, err := json.Marshal(map[string]string{
		"dockerNamespace": "fixture",
		"vaultHome":       filepath.Join(home, "vault"),
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "warp.json"), settings, 0o600); err != nil {
		t.Fatal(err)
	}
	// an unexpected direct command cannot reach the host's Docker
	t.Setenv("PATH", t.TempDir())

	table := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			Key  map[string]map[string]string
			Item map[string]map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		f.stateLock.Lock()
		defer f.stateLock.Unlock()
		switch r.Header.Get("X-Amz-Target") {
		case "DynamoDB_20120810.GetItem":
			if item, ok := f.records[request.Key["env-service-block"]["S"]]; ok {
				json.NewEncoder(w).Encode(map[string]any{"Item": item})
			} else {
				io.WriteString(w, "{}")
			}
		case "DynamoDB_20120810.PutItem":
			key := request.Item["env-service-block"]["S"]
			imageDigest := "none"
			if attribute, ok := request.Item["image-digest"]; ok {
				imageDigest = attribute["S"]
			}
			f.effects = append(f.effects, fmt.Sprintf("record:%s=%s@%s", key, request.Item["version"]["S"], imageDigest))
			f.records[key] = request.Item
			io.WriteString(w, "{}")
		default:
			t.Errorf("unexpected table operation %q", r.Header.Get("X-Amz-Target"))
			http.Error(w, "unexpected operation", http.StatusBadRequest)
		}
	}))
	t.Cleanup(table.Close)
	useLoopbackDynamo(t, home, table.URL)

	dockerArgs := func(cmd *exec.Cmd) []string {
		args := cmd.Args
		if filepath.Base(args[0]) == "sudo" {
			args = args[1:]
		}
		if filepath.Base(args[0]) != "docker" || cmd.Dir != home {
			return nil
		}
		return args
	}
	effect := func(effect string) {
		f.stateLock.Lock()
		defer f.stateLock.Unlock()
		f.effects = append(f.effects, effect)
	}
	oldRun, oldOutAndLog := runAndLogFunc, outAndLogFunc
	oldOut, oldErr := Out.Writer(), Err.Writer()
	t.Cleanup(func() {
		runAndLogFunc, outAndLogFunc = oldRun, oldOutAndLog
		Out.SetOutput(oldOut)
		Err.SetOutput(oldErr)
	})
	Out.SetOutput(&f.output)
	Err.SetOutput(io.Discard)
	runAndLogFunc = func(cmd *exec.Cmd) error {
		args := dockerArgs(cmd)
		switch {
		case len(args) == 5 && slices.Equal(args[1:4], []string{"buildx", "imagetools", "inspect"}):
			effect("exists:" + args[4])
			return nil
		case len(args) == 7 && slices.Equal(args[1:5], []string{"buildx", "imagetools", "create", "-t"}):
			effect(fmt.Sprintf("tag:%s<-%s", args[5], args[6]))
			return nil
		}
		return fmt.Errorf("unexpected fixture command %v", cmd.Args)
	}
	outAndLogFunc = func(cmd *exec.Cmd) ([]byte, error) {
		args := dockerArgs(cmd)
		if len(args) == 6 && slices.Equal(args[1:5], []string{"buildx", "imagetools", "inspect", "--raw"}) {
			effect("index:" + args[5])
			return f.registryIndex, nil
		}
		return nil, fmt.Errorf("unexpected fixture output command %v", cmd.Args)
	}
	return f
}

// Runs `warpctl <args>` through main, returning its panic.
func (f *pinDeployFixture) warpctl(args ...string) (failure any) {
	oldArgs := os.Args
	defer func() {
		os.Args = oldArgs
		failure = recover()
	}()
	os.Args = append([]string{"warpctl"}, args...)
	main()
	return nil
}

// Deploys svc-a 2.0.0 to every block, without convergence polling.
func (f *pinDeployFixture) deploy(options ...string) (failure any) {
	return f.warpctl(append([]string{"deploy", "test", "svc-a", "2.0.0", "--percent=100", "--timeout=0"}, options...)...)
}

func (f *pinDeployFixture) assertEffects(t *testing.T, want []string) {
	t.Helper()
	f.stateLock.Lock()
	defer f.stateLock.Unlock()
	if !slices.Equal(f.effects, want) {
		t.Fatalf("deploy effects:\n%s\nwant:\n%s", strings.Join(f.effects, "\n"), strings.Join(want, "\n"))
	}
}

// A rollout that names no digest is refused before it reads, tags or records
// anything.
func TestDeployWithoutImageDigestChangesNothing(t *testing.T) {
	f := newPinDeployFixture(t)
	failure := f.deploy()
	if failure == nil || !strings.Contains(fmt.Sprint(failure), "needs --image-digest") {
		t.Fatalf("deploy without an image digest = %v, want a refusal", failure)
	}
	f.assertEffects(t, nil)
}

// The build's digest is checked against the registry's index for the version
// tag, every tag is set from the pinned content, and every block's record
// pins it.
func TestDeployPinsTheBuildsImageDigest(t *testing.T) {
	f := newPinDeployFixture(t)
	imageDigest := pinDeployDigest(pinDeployReleasedIndex)
	if failure := f.deploy("--image-digest=" + imageDigest); failure != nil {
		t.Fatalf("deploy failed: %v", failure)
	}
	f.assertEffects(t, []string{
		"index:fixture/test-svc-a:2.0.0",
		"tag:fixture/test-svc-a:beta-latest<-fixture/test-svc-a@" + imageDigest,
		"record:test-svc-a-beta=2.0.0@" + imageDigest,
		"tag:fixture/test-svc-a:g1-latest<-fixture/test-svc-a@" + imageDigest,
		"record:test-svc-a-g1=2.0.0@" + imageDigest,
	})
}

// A registry whose version tag names other content than the build recorded,
// as a swapped image or a forged registry connection would, is refused before
// any tag or record changes.
func TestDeployRefusesRegistryImageOtherThanPinned(t *testing.T) {
	f := newPinDeployFixture(t)
	f.registryIndex = pinDeployTamperedIndex
	imageDigest := pinDeployDigest(pinDeployReleasedIndex)
	failure := f.deploy("--image-digest=" + imageDigest)
	want := fmt.Sprintf("is %s in the registry, not the pinned %s", pinDeployDigest(pinDeployTamperedIndex), imageDigest)
	if failure == nil || !strings.Contains(fmt.Sprint(failure), want) {
		t.Fatalf("deploy of a registry image other than pinned = %v, want %q", failure, want)
	}
	f.assertEffects(t, []string{"index:fixture/test-svc-a:2.0.0"})
}

// Only a full lowercase sha256 digest pins an image; anything else is refused
// before the registry is read.
func TestDeployRefusesMalformedImageDigest(t *testing.T) {
	released := pinDeployDigest(pinDeployReleasedIndex)
	for _, imageDigest := range []string{
		"latest",
		strings.TrimPrefix(released, "sha256:"),
		released[:len(released)-1],
		strings.ToUpper(released),
		"sha512:" + strings.TrimPrefix(released, "sha256:"),
	} {
		f := newPinDeployFixture(t)
		failure := f.deploy("--image-digest=" + imageDigest)
		if failure == nil || !strings.Contains(fmt.Sprint(failure), "invalid image digest") {
			t.Errorf("deploy pinned to %q = %v, want a refusal", imageDigest, failure)
		}
		f.assertEffects(t, nil)
	}
}

// The future-image preflight runs before the image exists, so it reads no
// index and takes no digest.
func TestDeployFutureImagePreflightTakesNoImageDigest(t *testing.T) {
	f := newPinDeployFixture(t)
	if failure := f.deploy("--preflight", "--allow-missing-image"); failure != nil {
		t.Fatalf("future-image preflight failed: %v", failure)
	}
	f.assertEffects(t, []string{"exists:fixture/test-svc-a:1.0.0"})
	failure := f.deploy("--preflight", "--allow-missing-image", "--image-digest="+pinDeployDigest(pinDeployReleasedIndex))
	if failure == nil || !strings.Contains(fmt.Sprint(failure), "takes no --image-digest") {
		t.Fatalf("future-image preflight with a digest = %v, want a refusal", failure)
	}
}

// ls versions --digests lists each block's version with the digest pinning
// it, and names a record a host would refuse.
func TestLsVersionsDigestsListsPinsAndUnpinnedRecords(t *testing.T) {
	f := newPinDeployFixture(t)
	imageDigest := pinDeployDigest(pinDeployReleasedIndex)
	f.records["test-svc-a-beta"] = map[string]map[string]string{
		"version":      {"S": "2.0.0"},
		"image-digest": {"S": imageDigest},
	}
	if failure := f.warpctl("ls", "versions", "test", "svc-a", "--digests"); failure != nil {
		t.Fatalf("ls versions --digests failed: %v", failure)
	}
	want := strings.Join([]string{
		"[svc-a]",
		"[svc-a][beta] 2.0.0 " + imageDigest,
		"[svc-a][g1] 1.0.0 (refused by hosts: no image digest)",
	}, "\n") + "\n"
	if f.output.String() != want {
		t.Fatalf("ls versions --digests output:\n%s\nwant:\n%s", f.output.String(), want)
	}
	f.assertEffects(t, nil)
}
