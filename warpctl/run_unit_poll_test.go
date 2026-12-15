package main

// Tests of what a warp unit runs between deploys (CPUOPT20 small item 1): the
// commands that need root start without sudo when warpctl is root, as the
// units on the hosts are; the run loop lists its block's running containers
// through the Docker Engine API, once a pass and without starting a process,
// and still finds a container that exited on the next pass; and an lb unit's
// routing reconcile writes no route already in place.

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/coreos/go-semver/semver"
)

// As root, ip, ip6tables, iptables and docker run as themselves: sudo added
// only a process, a PAM session and its log lines to each.
func TestPrivilegedCommandsRunWithoutSudoAsRoot(t *testing.T) {
	for _, c := range []struct {
		cmd  *exec.Cmd
		want []string
	}{
		{privilegedCommandForEuid(0, []string{"ip"}, "route", "show", "table", "100"), []string{"ip", "route", "show", "table", "100"}},
		{privilegedCommandForEuid(0, []string{"ip", "-6"}, "rule", "list"), []string{"ip", "-6", "rule", "list"}},
		{privilegedCommandForEuid(0, []string{"iptables"}, "-t", "nat", "-C", "POSTROUTING"), []string{"iptables", "-t", "nat", "-C", "POSTROUTING"}},
		{privilegedCommandForEuid(0, []string{"ip6tables"}, "-t", "nat", "-S"), []string{"ip6tables", "-t", "nat", "-S"}},
		{dockerCommandForEuid("linux", 0, "ps", "-f", "name=^/test-api-g1-", "--format", "{{.ID}}"), []string{"docker", "ps", "-f", "name=^/test-api-g1-", "--format", "{{.ID}}"}},
	} {
		if !slices.Equal(c.cmd.Args, c.want) {
			t.Errorf("as root: %v, want %v", c.cmd.Args, c.want)
		}
	}
}

// Any other user still runs them under sudo, and docker off linux as itself.
func TestPrivilegedCommandsKeepSudoForOtherUsers(t *testing.T) {
	for _, c := range []struct {
		cmd  *exec.Cmd
		want []string
	}{
		{privilegedCommandForEuid(1000, []string{"ip"}, "route", "show"), []string{"sudo", "ip", "route", "show"}},
		{privilegedCommandForEuid(1000, []string{"ip", "-6"}, "rule", "list"), []string{"sudo", "ip", "-6", "rule", "list"}},
		{dockerCommandForEuid("linux", 1000, "ps"), []string{"sudo", "docker", "ps"}},
		{dockerCommandForEuid("darwin", 501, "ps"), []string{"docker", "ps"}},
		{dockerCommandForEuid("darwin", 0, "ps"), []string{"docker", "ps"}},
	} {
		if !slices.Equal(c.cmd.Args, c.want) {
			t.Errorf("not root: %v, want %v", c.cmd.Args, c.want)
		}
		if c.cmd.Env != nil {
			t.Errorf("%v: environment set, want the inherited one", c.cmd.Args)
		}
	}
}

// A docker client that runs as root without sudo reads its registry
// credentials from root's home, as under sudo, and not from the vault home
// `service run` puts in warpctl's HOME.
func TestDockerAsRootReadsCredentialsFromRootsHome(t *testing.T) {
	t.Setenv("HOME", "/srv/warp-test/vault")
	cmd := dockerCommandForEuid("linux", 0, "pull", "example.invalid/test-api:latest")
	home := ""
	for _, value := range cmd.Env {
		if after, ok := strings.CutPrefix(value, "HOME="); ok {
			// the last of duplicate keys wins
			home = after
		}
	}
	if home != rootHomeDir() {
		t.Fatalf("docker as root has HOME=%q, want root's home %q", home, rootHomeDir())
	}
	if rootHomeDir() == "" {
		t.Fatal("root's home is empty")
	}
}

// The API version the fake engine speaks.
const fakeDockerEngineApiVersion = "1.47"

// A Docker Engine API on a unix socket: it answers /_ping with its API
// version, and its version's /containers/json from answers, one a listing
// (the last one repeats). It records each listing and counts the pings.
type fakeDockerEngine struct {
	socketPath string

	stateLock sync.Mutex
	// each listing's status, and its full container ids when 200
	answers  []fakeDockerEngineAnswer
	requests []*http.Request
	pings    int
}

type fakeDockerEngineAnswer struct {
	status       int
	containerIds []string
}

// Starts the fake engine; the test's cleanup stops it.
func newFakeDockerEngine(t *testing.T, answers ...fakeDockerEngineAnswer) *fakeDockerEngine {
	t.Helper()
	// a unix socket path has to stay short: no test name in it
	dir, err := os.MkdirTemp("", "warpengine")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	engine := &fakeDockerEngine{
		socketPath: filepath.Join(dir, "docker.sock"),
		answers:    answers,
	}
	listener, err := net.Listen("unix", engine.socketPath)
	if err != nil {
		t.Fatal(err)
	}
	server := httptest.NewUnstartedServer(http.HandlerFunc(engine.serve))
	server.Listener.Close()
	server.Listener = listener
	server.Start()
	t.Cleanup(server.Close)
	return engine
}

func (self *fakeDockerEngine) serve(w http.ResponseWriter, r *http.Request) {
	if r.Method == http.MethodGet && r.URL.Path == "/_ping" {
		self.stateLock.Lock()
		self.pings += 1
		self.stateLock.Unlock()
		w.Header().Set("API-Version", fakeDockerEngineApiVersion)
		w.Write([]byte("OK"))
		return
	}
	if r.Method != http.MethodGet || r.URL.Path != "/v"+fakeDockerEngineApiVersion+"/containers/json" {
		http.Error(w, `{"message":"fixture: unexpected request"}`, http.StatusNotFound)
		return
	}
	answer := func() fakeDockerEngineAnswer {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.requests = append(self.requests, r)
		i := min(len(self.requests), len(self.answers)) - 1
		return self.answers[i]
	}()
	if answer.status != http.StatusOK {
		http.Error(w, `{"message":"fixture: engine refused"}`, answer.status)
		return
	}
	containers := []map[string]any{}
	for _, containerId := range answer.containerIds {
		containers = append(containers, map[string]any{
			"Id":    containerId,
			"Names": []string{"/fixture"},
			"State": "running",
		})
	}
	json.NewEncoder(w).Encode(containers)
}

// The listings so far.
func (self *fakeDockerEngine) recorded() []*http.Request {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.requests)
}

func (self *fakeDockerEngine) pinged() int {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return self.pings
}

// A synthetic full container id.
func fixtureContainerId(n int) string {
	return fmt.Sprintf("c0ffee%058d", n)
}

// The engine sends the request `docker ps -f name=<pattern>` sends: running
// containers only, filtered by the anchored name pattern, in the API version
// the daemon reports. It lists ids as docker ps prints them, in the daemon's
// order.
func TestDockerEngineListsRunningContainersAsDockerPsDoes(t *testing.T) {
	engine := newFakeDockerEngine(t, fakeDockerEngineAnswer{
		status:       http.StatusOK,
		containerIds: []string{fixtureContainerId(2), "sha256:" + fixtureContainerId(1)},
	})
	pattern := containerNamePrefixPattern("test-api-g1-2026.12.15-1200000000-")

	client := newDockerEngineAt(engine.socketPath)
	for range 2 {
		containerIds, err := client.runningContainerIds(t.Context(), pattern)
		if err != nil {
			t.Fatal(err)
		}
		if want := []string{fixtureContainerId(2)[:12], fixtureContainerId(1)[:12]}; !slices.Equal(containerIds, want) {
			t.Fatalf("container ids %v, want %v", containerIds, want)
		}
	}
	requests := engine.recorded()
	if len(requests) != 2 || engine.pinged() != 1 {
		t.Fatalf("%d listings and %d pings, want 2 listings in the version one ping read", len(requests), engine.pinged())
	}
	query := requests[0].URL.Query()
	if query.Has("all") {
		t.Fatalf("listing asks for stopped containers too: %s", requests[0].URL)
	}
	filters := map[string]map[string]bool{}
	if err := json.Unmarshal([]byte(query.Get("filters")), &filters); err != nil {
		t.Fatal(err)
	}
	if want := map[string]bool{pattern: true}; len(filters) != 1 || len(filters["name"]) != 1 || !filters["name"][pattern] {
		t.Fatalf("filters %v, want name %v", filters, want)
	}
	if pattern != `^/test-api-g1-2026\.12\.15-1200000000-` {
		t.Fatalf("pattern %q is not the anchored, quoted prefix", pattern)
	}
}

// A refusal or an answer that is not a listing is an error, never an empty
// listing, which would redeploy a running block.
func TestDockerEngineFailureIsNotAnEmptyListing(t *testing.T) {
	refusing := newFakeDockerEngine(t, fakeDockerEngineAnswer{status: http.StatusInternalServerError})
	if containerIds, err := newDockerEngineAt(refusing.socketPath).runningContainerIds(t.Context(), "^/test-"); err == nil {
		t.Fatalf("refused listing gave %v, want an error", containerIds)
	}
	missing := filepath.Join(t.TempDir(), "absent.sock")
	if containerIds, err := newDockerEngineAt(missing).runningContainerIds(t.Context(), "^/test-"); err == nil {
		t.Fatalf("absent socket gave %v, want an error", containerIds)
	}
}

// The engine is the socket the docker client would use.
func TestDockerEngineFollowsDockerHost(t *testing.T) {
	for _, c := range []struct {
		dockerHost string
		socketPath string
	}{
		{"", defaultDockerEngineSocket},
		{"unix:///run/test/docker.sock", "/run/test/docker.sock"},
		{"tcp://192.0.2.10:2376", ""},
		{"unix://", ""},
	} {
		engine, err := dockerEngineForHost(c.dockerHost)
		if c.socketPath == "" {
			if engine != nil || err == nil {
				t.Errorf("DOCKER_HOST %q: engine %v, err %v; want none, with the reason", c.dockerHost, engine, err)
			}
			continue
		}
		if err != nil || engine == nil || engine.socketPath != c.socketPath {
			t.Errorf("DOCKER_HOST %q: engine %v, err %v; want socket %s", c.dockerHost, engine, err, c.socketPath)
		}
	}
}

const unitPollVersion = "2026.12.15+1200000000"

// A run loop fixture: a block whose deployed version is the selected one, so
// every pass lists its running containers and decides from the listing
// alone. Every command hook refuses and records; docker and sudo on PATH
// record each start and fail. The version client counts passes and ends the
// worker at the read after the last pass; the log writer ends it at a deploy
// decision, before the deploy runs a command.
type unitPollFixture struct {
	t        *testing.T
	worker   *RunWorker
	passes   int
	startLog string

	stateLock sync.Mutex
	polls     int
	commands  []string
	log       strings.Builder
	// the version reads made when the deploy was decided, 0 for none
	deployPoll int
}

func newUnitPollFixture(t *testing.T, passes int, dockerScript string) *unitPollFixture {
	t.Helper()
	f := &unitPollFixture{t: t, passes: passes}
	home := t.TempDir()
	setTestWarpHome(t, home)
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	f.startLog = filepath.Join(home, "starts.log")
	record := fmt.Sprintf("printf '%%s\\n' \"${0##*/} $*\" >> '%s'\n", f.startLog)
	scripts := map[string]string{
		"docker": "#!/bin/sh\n" + record + dockerScript + "\nexit 97\n",
		"sudo":   "#!/bin/sh\n" + record + "if [ \"$1\" = docker ]; then\n  shift\n  exec \"${0%/*}/docker\" \"$@\"\nfi\nexit 97\n",
	}
	for name, script := range scripts {
		if err := os.WriteFile(filepath.Join(bin, name), []byte(script), 0o700); err != nil {
			t.Fatal(err)
		}
	}
	t.Setenv("PATH", bin)

	oldRun, oldOut, oldQuiet, oldSudo2 := runAndLogFunc, outAndLogFunc, runQuietFunc, sudo2Func
	t.Cleanup(func() {
		runAndLogFunc, outAndLogFunc, runQuietFunc, sudo2Func = oldRun, oldOut, oldQuiet, oldSudo2
	})
	runAndLogFunc = func(cmd *exec.Cmd) error {
		f.record(cmd)
		return errors.New("fixture refused command")
	}
	outAndLogFunc = func(cmd *exec.Cmd) ([]byte, error) {
		f.record(cmd)
		return nil, errors.New("fixture refused output command")
	}
	runQuietFunc = func(cmd *exec.Cmd) (commandOutput, error) {
		f.record(cmd)
		return commandOutput{}, errors.New("fixture refused quiet command")
	}
	sudo2Func = nil

	namespace := "fixture"
	f.worker = &RunWorker{
		warpState:       &WarpState{warpSettings: &WarpSettings{DockerNamespace: &namespace}},
		env:             "test",
		service:         "api",
		block:           "g1",
		portBlocks:      parsePortBlocks("80:41080:42080"),
		statusMode:      STATUS_MODE_NO,
		vaultMountMode:  MOUNT_MODE_NO,
		configMountMode: MOUNT_MODE_NO,
		siteMountMode:   MOUNT_MODE_NO,
		dataMountMode:   MOUNT_MODE_NO,
		dockerMountMode: MOUNT_MODE_NO,
		deployedVersion: semver.New(unitPollVersion),
		pollSettings: &runPollSettings{
			pollTimeout:         time.Millisecond,
			dockerEngineTimeout: 10 * time.Second,
		},
	}
	poll := func(ctx context.Context) (string, error) {
		f.stateLock.Lock()
		f.polls += 1
		done := f.passes < f.polls
		f.stateLock.Unlock()
		if done {
			f.worker.quitEvent.Set()
			return "", errors.New("fixture passes done")
		}
		return unitPollVersion, nil
	}
	f.worker.dynamoClient = deploymentVersionFuncs{get: poll, consistent: poll}

	previousWriter := Err.Writer()
	Err.SetOutput(f)
	t.Cleanup(func() { Err.SetOutput(previousWriter) })
	return f
}

func (self *unitPollFixture) record(cmd *exec.Cmd) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.commands = append(self.commands, strings.Join(cmd.Args, " "))
}

// The worker's log; a deploy decision ends the worker.
func (self *unitPollFixture) Write(p []byte) (int, error) {
	decided := func() bool {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.log.Write(p)
		if self.deployPoll == 0 && strings.Contains(string(p), "Deploy version=") {
			self.deployPoll = self.polls
			return true
		}
		return false
	}()
	if decided {
		self.worker.quitEvent.Set()
	}
	return len(p), nil
}

// Runs the worker until the fixture ends it.
func (self *unitPollFixture) run() {
	lbAltRunWorker(self.worker, 30*time.Second)
}

// The processes the worker started, as the PATH fixture recorded them.
func (self *unitPollFixture) starts() []string {
	self.t.Helper()
	out, err := os.ReadFile(self.startLog)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		self.t.Fatal(err)
	}
	if strings.TrimSpace(string(out)) == "" {
		return nil
	}
	return strings.Split(strings.TrimSpace(string(out)), "\n")
}

// Between deploys, every pass of a unit's run loop listed its block's running
// containers by starting `sudo docker ps` (`docker ps` off linux): about six
// sudo and docker process pairs a second on an edge. Now each pass lists them
// once, through the Docker Engine API, and the loop starts no process.
func TestRunLoopListsItsContainersOncePerPassWithoutStartingAProcess(t *testing.T) {
	const passes = 3
	engine := newFakeDockerEngine(t, fakeDockerEngineAnswer{
		status:       http.StatusOK,
		containerIds: []string{fixtureContainerId(1)},
	})
	f := newUnitPollFixture(t, passes, "")
	f.worker.dockerEngine = newDockerEngineAt(engine.socketPath)

	f.run()

	if starts := f.starts(); len(starts) != 0 {
		t.Fatalf("the loop started %d processes in %d passes: %v", len(starts), passes, starts)
	}
	if len(f.commands) != 0 {
		t.Fatalf("the loop ran commands: %v", f.commands)
	}
	if requests := engine.recorded(); len(requests) != passes || engine.pinged() != 1 {
		t.Fatalf("%d engine listings and %d pings in %d passes, want one listing a pass and one ping", len(requests), engine.pinged(), passes)
	}
	log := f.log.String()
	if f.deployPoll != 0 || strings.Contains(log, "Could not poll") {
		t.Fatalf("a running block was not left alone:\n%s", log)
	}
}

// A container that exits is found by the next pass's listing, and the loop
// deploys the block again: at most one poll timeout, plus that pass's version
// read and listing, after the exit.
func TestRunLoopRedeploysAContainerThatExitedOnTheNextPass(t *testing.T) {
	engine := newFakeDockerEngine(t,
		fakeDockerEngineAnswer{status: http.StatusOK, containerIds: []string{fixtureContainerId(1)}},
		// the container exited after the first pass's listing
		fakeDockerEngineAnswer{status: http.StatusOK},
	)
	f := newUnitPollFixture(t, 4, "")
	f.worker.dockerEngine = newDockerEngineAt(engine.socketPath)

	f.run()

	if f.deployPoll != 2 {
		t.Fatalf("deploy decided at version read %d, want 2, the pass after the exit:\n%s", f.deployPoll, f.log.String())
	}
	if requests := engine.recorded(); len(requests) != 2 {
		t.Fatalf("%d engine listings before the deploy, want 2", len(requests))
	}
	if !strings.Contains(f.log.String(), "Deploy version="+unitPollVersion) {
		t.Fatalf("deploy is not of the selected version:\n%s", f.log.String())
	}
}

// While the engine fails, each pass lists with docker ps, as the loop always
// did, so a running block is still seen as running; the loop logs the failure
// and the recovery once each.
func TestRunLoopListsWithDockerPsWhileTheEngineFails(t *testing.T) {
	engine := newFakeDockerEngine(t,
		fakeDockerEngineAnswer{status: http.StatusInternalServerError},
		fakeDockerEngineAnswer{status: http.StatusInternalServerError},
		fakeDockerEngineAnswer{status: http.StatusOK, containerIds: []string{fixtureContainerId(1)}},
	)
	f := newUnitPollFixture(t, 3, `case "$1" in
  ps) printf 'c0ffee000000\n'; exit 0 ;;
esac`)
	f.worker.dockerEngine = newDockerEngineAt(engine.socketPath)

	f.run()

	log := f.log.String()
	if f.deployPoll != 0 || strings.Contains(log, "Could not poll") {
		t.Fatalf("a running block was not left alone:\n%s", log)
	}
	listings := 0
	for _, start := range f.starts() {
		if strings.HasPrefix(start, "docker ps ") {
			listings += 1
		}
	}
	if listings != 2 {
		t.Fatalf("%d docker ps listings, want one for each failed engine listing: %v", listings, f.starts())
	}
	if strings.Count(log, "Docker engine listing failed") != 1 || strings.Count(log, "Docker engine listing recovered") != 1 {
		t.Fatalf("failure and recovery not logged once each:\n%s", log)
	}
	// after each failure the engine reads the daemon's version again
	if engine.pinged() != 3 {
		t.Fatalf("%d pings, want one at the start and one after each failure", engine.pinged())
	}
}
