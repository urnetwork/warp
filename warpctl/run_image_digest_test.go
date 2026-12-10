package main

// Hosts run only the content a block's deployment record pins, and only when
// a key warpctl trusts signed the pin (IMAGE-DIGESTS.md). These drive a fresh worker's actual Run loop to its
// first decision: the record is read by the real DynamoDB client from a
// loopback table, and Docker is the command hooks plus a PATH fixture that
// lists no container. No registry, Docker daemon, firewall or AWS endpoint is
// reached.

import (
	"encoding/json"
	"errors"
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
	"sync/atomic"
	"testing"
	"time"

	"github.com/urnetwork/warp/warpctl/dynamo"
)

// Synthetic digests and image id; no registry holds them.
const (
	pinRunImageDigest      = "sha256:1111111111111111111111111111111111111111111111111111111111111111"
	pinRunOtherImageDigest = "sha256:2222222222222222222222222222222222222222222222222222222222222222"
	pinRunImageId          = "sha256:3333333333333333333333333333333333333333333333333333333333333333"
)

// A record of api 2.0.0 pinned to imageDigest and signed by the test key every
// test trusts (TestMain).
func pinRunSignedRecord(imageDigest string) map[string]map[string]string {
	return map[string]map[string]string{
		"version":          {"S": "2.0.0"},
		"image-digest":     {"S": imageDigest},
		"image-signatures": {"S": testImagePinSigs("test", "api", "2.0.0", imageDigest)},
	}
}

// What one Run of a fresh worker did with its deployment record.
type pinRunResult struct {
	// the image each `docker pull` named
	pulls []string
	// each `docker run`'s arguments
	runs [][]string
	log  string
}

// Ends Run at its first decision: a refused record, a failed start, or the
// next poll (which the loopback table fails).
type pinRunLogWriter struct {
	worker    *RunWorker
	stateLock sync.Mutex
	log       strings.Builder
}

func (self *pinRunLogWriter) Write(p []byte) (int, error) {
	line := string(p)
	self.stateLock.Lock()
	self.log.WriteString(line)
	self.stateLock.Unlock()
	for _, decision := range []string{"Refusing version=", "Start container failed", "Polled latest version error"} {
		if strings.Contains(line, decision) {
			self.worker.quitEvent.Set()
		}
	}
	return len(p), nil
}

// Runs a fresh api g1 worker against a table holding record. storedNames
// answers which repository digests the image store reports for a pulled
// image reference, each with a leading space. The `docker run` is the last
// step: the hook records it and ends Run. prepare sets up the worker before
// it runs.
func runPinnedImageWorker(t *testing.T, record map[string]map[string]string, storedNames func(imageRef string) string, prepare ...func(*RunWorker)) pinRunResult {
	t.Helper()
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	// docker() runs `docker` directly off Linux and `sudo docker` on Linux;
	// `docker ps` lists no container and every other command fails
	dockerScript := "#!/bin/sh\ncase \"$1\" in\n  ps) ;;\n  *) exit 97 ;;\nesac\n"
	sudoScript := "#!/bin/sh\nif [ \"$1\" = docker ]; then\n  shift\n  exec \"${0%/*}/docker\" \"$@\"\nfi\nexit 97\n"
	for name, script := range map[string]string{"docker": dockerScript, "sudo": sudoScript} {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)
	setTestWarpHome(t, home)

	var polls atomic.Int32
	table := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct{ ConsistentRead bool }
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil {
			t.Error(err)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		if target := r.Header.Get("X-Amz-Target"); target != "DynamoDB_20120810.GetItem" {
			t.Errorf("worker changed the table: %s", target)
			http.Error(w, "unexpected operation", http.StatusBadRequest)
			return
		}
		if !request.ConsistentRead && 1 < polls.Add(1) {
			// Run's next poll: the decision on the first one stands
			w.WriteHeader(http.StatusBadRequest)
			io.WriteString(w, `{"__type":"ValidationException","message":"fixture serves one poll"}`)
			return
		}
		json.NewEncoder(w).Encode(map[string]any{"Item": record})
	}))
	t.Cleanup(table.Close)
	useLoopbackDynamo(t, home, table.URL)
	client, err := dynamo.NewClient()
	if err != nil {
		t.Fatal(err)
	}

	namespace := "fixture"
	worker := &RunWorker{
		warpState:             &WarpState{warpSettings: &WarpSettings{DockerNamespace: &namespace}},
		dynamoClient:          client,
		env:                   "test",
		service:               "api",
		block:                 "g1",
		portBlocks:            parsePortBlocks("80:41080:42080"),
		servicesDockerNetwork: &DockerNetwork{networkName: "fixture", ipv4: &NetworkInterface{interfaceIp: "127.0.0.1"}},
		statusMode:            STATUS_MODE_NO,
		vaultMountMode:        MOUNT_MODE_NO,
		configMountMode:       MOUNT_MODE_NO,
		siteMountMode:         MOUNT_MODE_NO,
		dataMountMode:         MOUNT_MODE_NO,
		dockerMountMode:       MOUNT_MODE_NO,
	}
	for _, prepareWorker := range prepare {
		prepareWorker(worker)
	}

	var resultLock sync.Mutex
	result := pinRunResult{}
	oldRun, oldOut, oldQuiet, oldSudo := runAndLogFunc, outAndLogFunc, runQuietFunc, sudo2Func
	runAndLogFunc = func(cmd *exec.Cmd) error {
		args := strings.Join(cmd.Args, " ")
		switch {
		case strings.Contains(args, "docker pull "):
			resultLock.Lock()
			defer resultLock.Unlock()
			result.pulls = append(result.pulls, cmd.Args[len(cmd.Args)-1])
			return nil
		case strings.Contains(args, "docker container prune "):
			return nil
		case strings.Contains(args, "iptables "):
			// Run's block redirect setup: every rule check finds none
			if strings.Contains(args, " -C ") {
				return errors.New("fixture rule absent")
			}
			return nil
		}
		return fmt.Errorf("fixture refused command %v", cmd.Args)
	}
	outAndLogFunc = func(cmd *exec.Cmd) ([]byte, error) {
		args := strings.Join(cmd.Args, " ")
		switch {
		case strings.Contains(args, "docker image inspect "):
			return []byte(pinRunImageId + storedNames(cmd.Args[len(cmd.Args)-1]) + "\n"), nil
		case strings.Contains(args, "docker run "):
			resultLock.Lock()
			defer resultLock.Unlock()
			result.runs = append(result.runs, slices.Clone(cmd.Args))
			return nil, errors.New("fixture ends the run at docker run")
		}
		return nil, fmt.Errorf("fixture refused output command %v", cmd.Args)
	}
	runQuietFunc = func(cmd *exec.Cmd) (commandOutput, error) {
		return commandOutput{}, fmt.Errorf("fixture refused quiet command %v", cmd.Args)
	}
	sudo2Func = nil
	logWriter := &pinRunLogWriter{worker: worker}
	oldWriter := Err.Writer()
	Err.SetOutput(logWriter)

	done := make(chan struct{})
	go func() {
		defer close(done)
		worker.Run()
	}()
	select {
	case <-done:
	case <-time.After(30 * time.Second):
		// Run still owns the hooks; restoring them under it would race
		panic("fixture Run reached no decision")
	}
	Err.SetOutput(oldWriter)
	runAndLogFunc, outAndLogFunc, runQuietFunc, sudo2Func = oldRun, oldOut, oldQuiet, oldSudo

	logWriter.stateLock.Lock()
	defer logWriter.stateLock.Unlock()
	result.log = logWriter.log.String()
	return result
}

// A record that pins its version's image: the host pulls the repository at
// that digest, never the version tag, and runs the image the store holds
// under it, labeled with the pinned reference.
func TestRunWorkerRunsOnlyThePinnedImage(t *testing.T) {
	imageRef := "fixture/test-api@" + pinRunImageDigest
	result := runPinnedImageWorker(t,
		pinRunSignedRecord(pinRunImageDigest),
		func(pulled string) string { return " " + pulled },
	)
	if !slices.Equal(result.pulls, []string{imageRef}) {
		t.Fatalf("pulls = %v, want only %s\n%s", result.pulls, imageRef, result.log)
	}
	if len(result.runs) != 1 {
		t.Fatalf("docker runs = %d, want 1\n%s", len(result.runs), result.log)
	}
	run := result.runs[0]
	if run[len(run)-1] != pinRunImageId {
		t.Fatalf("docker run started %q, want the pinned image's id %s", run[len(run)-1], pinRunImageId)
	}
	if !strings.Contains(strings.Join(run, " "), "--label warp.pinned_image="+imageRef) {
		t.Fatalf("container is not labeled with its pinned image: %v", run)
	}
}

// A record without a valid image digest, as a deploy by an older warpctl
// writes, is refused: nothing is pulled or started.
func TestRunWorkerRefusesRecordWithoutImageDigest(t *testing.T) {
	for _, record := range []map[string]map[string]string{
		{"version": {"S": "2.0.0"}},
		{"version": {"S": "2.0.0"}, "image-digest": {"S": ""}},
		{"version": {"S": "2.0.0"}, "image-digest": {"S": "sha256:1111"}},
		{"version": {"S": "2.0.0"}, "image-digest": {"S": strings.ToUpper(pinRunImageDigest)}},
		{"version": {"S": "2.0.0"}, "image-digest": {"S": "2.0.0"}},
	} {
		result := runPinnedImageWorker(t, record, func(pulled string) string { return " " + pulled })
		if len(result.pulls) != 0 || len(result.runs) != 0 {
			t.Errorf("record %v: pulls %v, runs %d; want none", record, result.pulls, len(result.runs))
		}
		if !strings.Contains(result.log, "Refusing version=2.0.0") {
			t.Errorf("record %v: refusal not logged\n%s", record, result.log)
		}
	}
}

// An image the store holds under other content than the record pins is
// refused before it runs.
func TestRunWorkerRefusesImageStoredUnderOtherDigest(t *testing.T) {
	imageRef := "fixture/test-api@" + pinRunImageDigest
	result := runPinnedImageWorker(t,
		pinRunSignedRecord(pinRunImageDigest),
		func(string) string { return " fixture/test-api@" + pinRunOtherImageDigest },
	)
	if !slices.Equal(result.pulls, []string{imageRef}) {
		t.Fatalf("pulls = %v, want only %s\n%s", result.pulls, imageRef, result.log)
	}
	if len(result.runs) != 0 {
		t.Fatalf("an image stored under other content ran: %v", result.runs)
	}
	if !strings.Contains(result.log, "not stored under its pinned digest") {
		t.Fatalf("refusal not logged\n%s", result.log)
	}
}

// A record whose pin no trusted key signed for this block's env, service,
// version and digest is refused: nothing is pulled or started. The pin's
// signature is missing, by an unknown key, for other content, under another
// purpose's label, or not a signature file.
func TestRunWorkerRefusesPinNotSignedByATrustedKey(t *testing.T) {
	otherKey := newTestImagePinKey(0x17)
	for _, sigs := range []string{
		"",
		signTestImagePin(otherKey, mlDsaBuildContext, "test", "api", "2.0.0", pinRunImageDigest),
		testImagePinSigs("test", "api", "2.0.0", pinRunOtherImageDigest),
		testImagePinSigs("test", "api", "2.0.1", pinRunImageDigest),
		testImagePinSigs("test", "connect", "2.0.0", pinRunImageDigest),
		testImagePinSigs("main", "api", "2.0.0", pinRunImageDigest),
		signTestImagePin(testImagePinPrivateKey, "urnetwork-release-1", "test", "api", "2.0.0", pinRunImageDigest),
		"urnetwork-signatures 1\n",
	} {
		record := pinRunSignedRecord(pinRunImageDigest)
		record["image-signatures"] = map[string]string{"S": sigs}
		result := runPinnedImageWorker(t, record, func(pulled string) string { return " " + pulled })
		if len(result.pulls) != 0 || len(result.runs) != 0 {
			t.Errorf("signatures %.60q: pulls %v, runs %d; want none", sigs, result.pulls, len(result.runs))
		}
		if !strings.Contains(result.log, "Refusing version=2.0.0") {
			t.Errorf("signatures %.60q: refusal not logged\n%s", sigs, result.log)
		}
	}
}

// A hand deploy's pin, signed by the release repo's deploy key under its own
// label, runs like a release's.
func TestRunWorkerRunsAPinSignedWithTheDeployKey(t *testing.T) {
	imageRef := "fixture/test-api@" + pinRunImageDigest
	record := pinRunSignedRecord(pinRunImageDigest)
	record["image-signatures"] = map[string]string{
		"S": signTestImagePin(testDeployImagePinPrivateKey, mlDsaDeployContext, "test", "api", "2.0.0", pinRunImageDigest),
	}
	result := runPinnedImageWorker(t, record, func(pulled string) string { return " " + pulled })
	if !slices.Equal(result.pulls, []string{imageRef}) || len(result.runs) != 1 {
		t.Fatalf("pulls %v, runs %d; want the deploy-key pin started once\n%s", result.pulls, len(result.runs), result.log)
	}
}
