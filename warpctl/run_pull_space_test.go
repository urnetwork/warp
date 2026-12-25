package main

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-semver/semver"
)

func TestPullSpaceWaitGrowsForOneVersion(t *testing.T) {
	version, lastVersion := semver.New("2026.12.25+2"), semver.New("2026.12.24+1")
	now := time.Unix(1000, 0)
	wait := pullSpaceWait{}
	if wait.holds(version, now) {
		t.Fatal("holds a version that did not fail")
	}
	wait.deployFailed(version, errors.New("registry is away"), now)
	if wait.holds(version, now) {
		t.Fatal("holds a version that failed for another reason")
	}
	spaceErr := errors.Join(&pullSpaceError{reason: "the disk is full"}, errors.New("cleanup"))
	for _, minutes := range []int{1, 2, 4, 8, 16, 32, 60, 60} {
		wait.deployFailed(version, spaceErr, now)
		next := now.Add(time.Duration(minutes) * time.Minute)
		if !wait.holds(version, next.Add(-time.Second)) || wait.holds(version, next) {
			t.Fatalf("does not hold for %d minutes: %+v", minutes, wait)
		}
		// the way out of a full disk is to promote the last version again
		if wait.holds(lastVersion, now) {
			t.Fatal("holds another version")
		}
		now = next
	}
	wait.deployFailed(lastVersion, spaceErr, now)
	if !wait.holds(lastVersion, now) || wait.holds(lastVersion, now.Add(time.Minute)) {
		t.Fatalf("another version does not start with the first wait: %+v", wait)
	}
}

// Quits Run at the first line that holds `quitText`, and keeps the log.
type pullSpaceLogWriter struct {
	worker   *RunWorker
	quitText string

	stateLock sync.Mutex
	log       strings.Builder
}

func (self *pullSpaceLogWriter) Write(p []byte) (int, error) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.log.Write(p)
	if strings.Contains(string(p), self.quitText) {
		self.worker.quitEvent.Set()
	}
	return len(p), nil
}

// Drives the actual Run loop to a pull that finds the disk full. Docker is a
// fixture: `docker ps` lists nothing, and the hooks answer the pull, the info
// and the manifest. No real Docker, sudo or registry is contacted.
func TestRunWorkerWaitsAfterPullFoundDiskFull(t *testing.T) {
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSudoFixture(t, bin, "#!/bin/sh\ncase \"$*\" in\n  \"docker ps \"*) ;;\n  *) exit 97 ;;\nesac\n")
	t.Setenv("PATH", bin)
	setTestWarpHome(t, home)

	namespace := "fixture"
	worker := &RunWorker{
		warpState:       &WarpState{warpSettings: &WarpSettings{DockerNamespace: &namespace}},
		dynamoClient:    fixedDeploymentVersionClient{version: configPushNewConfig},
		env:             "test",
		service:         "config-updater",
		block:           "main",
		portBlocks:      &PortBlocks{externalsToInternals: map[int][]int{}, externalsToService: map[int]int{}},
		statusMode:      STATUS_MODE_NO,
		vaultMountMode:  MOUNT_MODE_NO,
		configMountMode: MOUNT_MODE_ROOT,
		siteMountMode:   MOUNT_MODE_NO,
		dataMountMode:   MOUNT_MODE_NO,
		dockerMountMode: MOUNT_MODE_NO,
	}

	// larger than any disk, so that some of it is always missing
	const layerByteCount = int64(1) << 60
	otherArchitecture := "arm64"
	if runtime.GOARCH == otherArchitecture {
		otherArchitecture = "amd64"
	}
	manifest := fmt.Sprintf(
		`[{"Descriptor":{"platform":{"architecture":%q}},"OCIManifest":{"layers":[{"size":7}]}},`+
			`{"Descriptor":{"platform":{"architecture":%q}},"OCIManifest":{"layers":[{"size":%d},{"size":1}]}}]`,
		otherArchitecture, runtime.GOARCH, layerByteCount)
	pullCount := 0
	oldRun, oldQuiet, oldSudo2, oldWriter := runAndLogFunc, runQuietFunc, sudo2Func, Err.Writer()
	defer func() {
		runAndLogFunc, runQuietFunc, sudo2Func = oldRun, oldQuiet, oldSudo2
		Err.SetOutput(oldWriter)
	}()
	sudo2Func = nil
	runAndLogFunc = func(cmd *exec.Cmd) error {
		args := strings.Join(cmd.Args, " ")
		if strings.Contains(args, "docker container prune ") {
			return nil
		}
		if strings.Contains(args, "docker pull ") {
			pullCount += 1
			fmt.Fprintln(cmd.Stderr, "failed to register layer: write /shared/models/a: no space left on device")
		}
		return fmt.Errorf("fixture refused command %v", cmd.Args)
	}
	runQuietFunc = func(cmd *exec.Cmd) (commandOutput, error) {
		args := strings.Join(cmd.Args, " ")
		if strings.Contains(args, "docker info ") {
			return commandOutput{stdout: []byte(home + "\n")}, nil
		}
		if strings.Contains(args, "docker manifest inspect ") {
			return commandOutput{stdout: []byte(manifest)}, nil
		}
		return commandOutput{}, fmt.Errorf("fixture refused quiet command %v", cmd.Args)
	}
	run := func(quitText string) string {
		t.Helper()
		// the worker logs an unchanged poll once
		worker.polledVersionsLog = polledVersionsLog{}
		logWriter := &pullSpaceLogWriter{worker: worker, quitText: quitText}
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
			panic("fixture Run did not reach " + quitText)
		}
		logWriter.stateLock.Lock()
		defer logWriter.stateLock.Unlock()
		return logWriter.log.String()
	}

	log := run("Next try in ")
	if pullCount != 1 || !strings.Contains(log, "Next try in 1m0s.") {
		t.Fatalf("%d pulls:\n%s", pullCount, log)
	}
	if !strings.Contains(log, fmt.Sprintf("about %d are needed", 2*(layerByteCount+1))) || !strings.Contains(log, "bytes are missing") {
		t.Fatalf("does not say what is missing:\n%s", log)
	}

	// the next poll is within the wait
	if log := run("Polled latest versions"); pullCount != 1 || strings.Contains(log, "Deploy version=") {
		t.Fatalf("deploys within the wait:\n%s", log)
	}

	worker.pullSpaceWait.nextTime = time.Now()
	if log := run("Next try in "); pullCount != 2 || !strings.Contains(log, "Next try in 2m0s.") {
		t.Fatalf("%d pulls after the wait:\n%s", pullCount, log)
	}

	// a service's image is tried again at the next poll
	worker.service = "api"
	worker.pullSpaceWait = pullSpaceWait{}
	if log := run("Deploy fail "); pullCount != 3 || strings.Contains(log, "Next try in ") || worker.pullSpaceWait.holds(semver.New(configPushNewConfig), time.Now()) {
		t.Fatalf("a service waits:\n%s", log)
	}
}
