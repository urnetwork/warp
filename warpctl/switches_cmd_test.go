package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/urnetwork/warp/switches"
	"github.com/urnetwork/warp/warpctl/dynamo"
)

// `warpctl switches`, from the command line to the item in the table, with
// DynamoDB on loopback and blocks of the test's own.
type switchesFixture struct {
	// the item as the table holds it, nil before the first send
	item map[string]map[string]string
	// what the blocks go by; each ask appends the env
	blocks func() []*switchesBlock
	output strings.Builder
}

func newSwitchesFixture(t *testing.T) *switchesFixture {
	t.Helper()
	servicesYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	setupTestVault(t, servicesYaml)
	home := os.Getenv("WARP_HOME")
	t.Setenv("PATH", t.TempDir())
	configHome := filepath.Join(home, "config")
	if err := os.MkdirAll(filepath.Join(configHome, "test"), 0o700); err != nil {
		t.Fatal(err)
	}
	settings, err := json.Marshal(map[string]string{"vaultHome": filepath.Join(home, "vault"), "configHome": configHome, "dockerNamespace": "fixture"})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(home, "warp.json"), settings, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(configHome, "test", "sidecar.yml"), []byte("sidecar:\n  evs: {enabled: true}\n  push: {enabled: true}\n"), 0o600); err != nil {
		t.Fatal(err)
	}

	f := &switchesFixture{blocks: func() []*switchesBlock { return nil }}
	table := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var request struct {
			TableName                 string
			ConsistentRead            bool
			Key, Item                 map[string]map[string]string
			ConditionExpression       string
			ExpressionAttributeValues map[string]map[string]string
		}
		if err := json.NewDecoder(r.Body).Decode(&request); err != nil || request.TableName != "deployment-blocks" {
			t.Errorf("table %q: %v", request.TableName, err)
		}
		w.Header().Set("Content-Type", "application/x-amz-json-1.0")
		switch operation := r.Header.Get("X-Amz-Target"); operation {
		case "DynamoDB_20120810.GetItem":
			if !request.ConsistentRead || request.Key["env-service-block"]["S"] != "test-live-switches" {
				t.Errorf("read %+v", request)
			}
			json.NewEncoder(w).Encode(map[string]any{"Item": f.item})
		case "DynamoDB_20120810.PutItem":
			if request.Item["env-service-block"]["S"] != "test-live-switches" {
				t.Errorf("wrote %+v", request.Item)
			}
			holds := f.item == nil && strings.HasPrefix(request.ConditionExpression, "attribute_not_exists")
			if f.item != nil {
				holds = request.ExpressionAttributeValues[":previous"]["N"] == f.item["revision"]["N"]
			}
			if !holds {
				w.WriteHeader(http.StatusBadRequest)
				io.WriteString(w, `{"__type":"ConditionalCheckFailedException","message":"The conditional request failed"}`)
				return
			}
			f.item = request.Item
			io.WriteString(w, "{}")
		default:
			t.Errorf("unexpected operation %q", operation)
		}
	}))
	t.Cleanup(table.Close)
	useLoopbackDynamo(t, home, table.URL)

	oldAsk, oldOut, oldTimeout, oldInterval := askSwitchesBlocks, Out.Writer(), switchesWaitTimeout, switchesAskInterval
	t.Cleanup(func() {
		askSwitchesBlocks, switchesWaitTimeout, switchesAskInterval = oldAsk, oldTimeout, oldInterval
		Out.SetOutput(oldOut)
	})
	askSwitchesBlocks = func(env string) []*switchesBlock { return f.blocks() }
	switchesWaitTimeout, switchesAskInterval = 200*time.Millisecond, 10*time.Millisecond
	Out.SetOutput(&f.output)
	return f
}

// Runs `warpctl switches args`, returning what it printed and why it failed.
func (self *switchesFixture) run(args ...string) (output string, failure any) {
	oldArgs := os.Args
	self.output.Reset()
	defer func() {
		os.Args = oldArgs
		failure = recover()
		output = self.output.String()
	}()
	os.Args = append([]string{"warpctl", "switches"}, args...)
	main()
	return
}

func (self *switchesFixture) set(t *testing.T) *switches.Set {
	t.Helper()
	set, err := switches.Parse("test", []byte(self.item["file"]["S"]))
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func TestSwitchesSendFromTheCommandLine(t *testing.T) {
	f := newSwitchesFixture(t)

	// nothing was ever sent, or the table was lost: said, never assumed
	if output, failure := f.run("close", "test", "evs", "--why=an incident", "--yes"); failure == nil || !strings.Contains(fmt.Sprint(failure), "--first") || f.item != nil {
		t.Fatalf("a first send without --first: %v\n%s", failure, output)
	}
	asks := 0
	f.blocks = func() []*switchesBlock {
		asks += 1
		revision := "0"
		if 2 < asks {
			revision = f.item["revision"]["N"]
		}
		return []*switchesBlock{{host: "edge-0", service: "api", block: "g1", status: &WarpStatusResponse{Switches: &revision}}}
	}
	output, failure := f.run("close", "test", "evs", "push", "--why=an incident", "--yes", "--first")
	if failure != nil {
		t.Fatal(failure)
	}
	first := f.set(t)
	if first.Switches["evs"].State != switches.Closed || first.Switches["push"].Why != "an incident" || first.Switches["evs"].Who == "" {
		t.Fatalf("the table holds %+v", first)
	}
	for _, want := range []string{"test  evs: never sent live -> closed", "closed means: ", "1 blocks go by revision"} {
		if !strings.Contains(output, want) {
			t.Fatalf("%q is not in\n%s", want, output)
		}
	}
	if asks != 3 {
		t.Fatalf("asked the blocks %d times", asks)
	}

	// opening one leaves the other as it was, and push says when it opens
	output, failure = f.run("open", "test", "evs", "--percent=10", "--why=it is over", "--yes")
	if failure != nil {
		t.Fatal(failure)
	}
	second := f.set(t)
	if evs := second.Switches["evs"]; evs.State != switches.Open || *evs.Percent != 10 || second.Switches["push"].State != switches.Closed || second.Revision <= first.Revision {
		t.Fatalf("the table holds %+v", second)
	}
	if !strings.Contains(output, "evs: closed -> open at 10%") {
		t.Fatalf("printed\n%s", output)
	}
	if output, failure = f.run("open", "test", "push", "--why=it is over", "--yes"); failure != nil || !strings.Contains(output, "connect opens it only at its next start") {
		t.Fatalf("%v\n%s", failure, output)
	}
}

// What the command refuses, it doesn't send.
func TestSwitchesRefuseToSend(t *testing.T) {
	f := newSwitchesFixture(t)
	if _, failure := f.run("close", "test", "evs", "--why=an incident", "--yes", "--first"); failure != nil {
		t.Fatal(failure)
	}
	before := f.item["file"]["S"]
	for name, args := range map[string][]string{
		"a switch that is none":      {"close", "test", "evs", "own_storage", "--why=x", "--yes"},
		"a check":                    {"close", "test", "acl_contract_gate", "--why=x", "--yes"},
		"no reason":                  {"close", "test", "push", "--why= ", "--yes"},
		"a share that is none":       {"open", "test", "evs", "--percent=101", "--why=x", "--yes"},
		"a share of a closed switch": {"open", "test", "push", "--percent=10", "--why=x", "--yes"},
		// standard input is not the env's name
		"no confirmation": {"open", "test", "evs", "--why=x"},
	} {
		if output, failure := f.run(args...); failure == nil || f.item["file"]["S"] != before {
			t.Errorf("%s was sent: %v\n%s", name, failure, output)
		}
	}

	// of two people who send at once, the second is told
	client, err := dynamo.NewClient()
	if err != nil {
		t.Fatal(err)
	}
	if err := client.PutSwitches(t.Context(), "test", []byte("x"), 9, 1); err == nil || !strings.Contains(err.Error(), "ConditionalCheckFailed") {
		t.Fatalf("a send over another's: %v", err)
	}
	if f.item["file"]["S"] != before {
		t.Fatal("a refused send changed the table")
	}
}

// status names every switch that differs from the config repo and every block
// that doesn't go by what was sent, with what to do.
func TestSwitchesStatusNamesWhatDiffers(t *testing.T) {
	f := newSwitchesFixture(t)
	if output, failure := f.run("status", "test"); failure != nil || !strings.Contains(output, "holds no live switches") {
		t.Fatalf("%v\n%s", failure, output)
	}
	if _, failure := f.run("close", "test", "evs", "gkm", "--why=an incident", "--yes", "--first"); failure != nil {
		t.Fatal(failure)
	}
	revision := f.set(t).Revision
	block := func(service string, state string) *switchesBlock {
		return &switchesBlock{host: "edge-0", service: service, block: "g1", status: &WarpStatusResponse{Switches: &state}}
	}
	f.blocks = func() []*switchesBlock {
		return []*switchesBlock{
			block("api", fmt.Sprint(revision)),
			block("connect", fmt.Sprint(revision-1)),
			block("evs", "none"),
			block("gkm", "broken"),
			{host: "edge-1", service: "api", block: "g1", err: errors.New("no connection")},
			{host: "edge-1", service: "web", block: "g1", status: &WarpStatusResponse{}},
		}
	}
	output, failure := f.run("status", "test")
	if failure != nil {
		t.Fatal(failure)
	}
	for _, want := range []string{
		"DIFFERS  evs is closed live and open in ",
		"LATE  edge-0 connect g1 still goes by revision",
		"LATE  edge-0 evs g1 takes no live switches: an older warpctl started it",
		"LATE  edge-0 gkm g1 found a broken file",
		"LATE  edge-1 api g1 does not answer: no connection",
		"1 blocks go by revision",
		"said nothing of switches: they read none, or run a release from before them: web",
	} {
		if !strings.Contains(output, want) {
			t.Errorf("%q is not in\n%s", want, output)
		}
	}
	if strings.Contains(output, "DIFFERS  gkm") {
		t.Errorf("gkm is closed in both:\n%s", output)
	}

	// a table that can't be read still leaves the blocks to be asked
	f.item = nil
	f.blocks = func() []*switchesBlock { return []*switchesBlock{block("api", fmt.Sprint(revision))} }
	if output, failure := f.run("status", "test"); failure != nil || !strings.Contains(output, "the table lost it") {
		t.Fatalf("%v\n%s", failure, output)
	}
}

// The services to ask are those that mount config, each block on each host of
// the service, and none is asked anywhere but at its host's front.
func TestSwitchesBlocksAreEveryBlockThatMountsConfig(t *testing.T) {
	newSwitchesFixture(t)
	config := getServicesConfig("test")
	got := []string{}
	for _, block := range switchesBlocks(config.Latest()) {
		got = append(got, block.host+" "+block.service+" "+block.block)
	}
	slices.Sort(got)
	if len(got) == 0 || len(slices.Compact(slices.Clone(got))) != len(got) {
		t.Fatalf("the blocks are %q", got)
	}
	if front := hostFrontAddress(config.Latest(), "edge-0.example.com"); front != "10.0.0.1" {
		t.Fatalf("edge-0's front is %q", front)
	}
	if front := hostFrontAddress(config.Latest(), "gone.example.com"); front != "" {
		t.Fatalf("a host without a front has %q", front)
	}
}

// A block's answer is read once, with the token on https alone, and never from
// where a redirect leads.
func TestFetchBlockStatusReadsTheSwitches(t *testing.T) {
	answer := func(w http.ResponseWriter, r *http.Request) {
		io.WriteString(w, `{"version":"1.0.0","config_version":"1.0.0","status":"ok","switches":"42"}`)
	}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/ok":
			if r.Header.Get(lbStatusTokenHeader) != "token" {
				t.Error("the token is missing")
			}
			answer(w, r)
		case "/away":
			http.Redirect(w, r, "/ok", http.StatusFound)
		case "/text":
			io.WriteString(w, "hello")
		}
	}))
	defer server.Close()
	client := server.Client()
	client.CheckRedirect = func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }
	status, err := fetchBlockStatus(client, server.URL+"/ok", "token")
	if err != nil || *status.Switches != "42" {
		t.Fatalf("read %+v, %v", status, err)
	}
	for _, path := range []string{"/away", "/text"} {
		if _, err := fetchBlockStatus(client, server.URL+path, "token"); err == nil {
			t.Errorf("%s was read as a status", path)
		}
	}
	server.Close()
	if _, err := fetchBlockStatus(client, server.URL+"/ok", "token"); err == nil {
		t.Error("a host that is off was read")
	}
}

// A block that mounts config gets the switches' directory beside it, and the
// variable that names it; a block that mounts none runs as before, and so does
// one whose host can't make the directory.
func TestRunWorkerMountsTheLiveSwitches(t *testing.T) {
	configHome := filepath.Join(t.TempDir(), "config")
	settings := &WarpSettings{ConfigHome: &configHome}
	sent, err := (*switches.Set)(nil).With("test", []string{"evs"}, switches.Setting{State: switches.Closed, Who: "ops", When: time.Now().UTC(), Why: "a test"})
	if err != nil {
		t.Fatal(err)
	}
	data, err := sent.Encode()
	if err != nil {
		t.Fatal(err)
	}
	table := fixedSwitchesTable(data)
	if newSwitchesHost(settings, "test", MOUNT_MODE_NO, table) != nil {
		t.Fatal("a block without config keeps switches")
	}
	worker := &RunWorker{configMountMode: MOUNT_MODE_YES, switchesHost: newSwitchesHost(settings, "test", MOUNT_MODE_YES, table)}
	worker.startSwitches(t.Context())
	// there before the first container starts
	if got, err := os.ReadFile(filepath.Join(filepath.Dir(configHome), "switches", "switches.yml")); err != nil || string(got) != string(data) {
		t.Fatalf("the host holds %q, %v", got, err)
	}
	want := []string{"--mount", "type=bind,source=" + filepath.Join(filepath.Dir(configHome), "switches") + ",target=/srv/warp/switches,readonly"}
	if got := worker.switchesMountArgs(); !slices.Equal(got, want) {
		t.Fatalf("mounts %q, want %q", got, want)
	}
	// the updater mounts the whole config home, and starts first on a new host
	updater := &RunWorker{configMountMode: MOUNT_MODE_ROOT, switchesHost: newSwitchesHost(settings, "test", MOUNT_MODE_ROOT, table)}
	if updater.switchesHost == nil || updater.switchesMountArgs() != nil {
		t.Fatal("the updater's worker does not keep the switches, or mounts them twice")
	}

	blocked := filepath.Join(t.TempDir(), "file", "config")
	if err := os.WriteFile(filepath.Dir(blocked), nil, 0o600); err != nil {
		t.Fatal(err)
	}
	without := &RunWorker{configMountMode: MOUNT_MODE_YES, switchesHost: newSwitchesHost(&WarpSettings{ConfigHome: &blocked}, "test", MOUNT_MODE_YES, table)}
	without.startSwitches(t.Context())
	if without.switchesMountArgs() != nil {
		t.Fatal("a host that can't make the directory mounts it")
	}
}

// A table that always holds this file.
type fixedSwitchesTable []byte

func (self fixedSwitchesTable) GetSwitches(ctx context.Context, env string) ([]byte, error) {
	return self, nil
}
