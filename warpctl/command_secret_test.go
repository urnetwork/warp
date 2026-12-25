package main

import (
	"bytes"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// Captures the Err log with the real runAndLog and outAndLog (no fixture hook)
// for the rest of the test.
func captureCommandLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	previousRunAndLog, previousOutAndLog := runAndLogFunc, outAndLogFunc
	runAndLogFunc, outAndLogFunc = nil, nil
	logged := &bytes.Buffer{}
	previousErrWriter := Err.Writer()
	Err.SetOutput(logged)
	t.Cleanup(func() {
		Err.SetOutput(previousErrWriter)
		runAndLogFunc, outAndLogFunc = previousRunAndLog, previousOutAndLog
	})
	return logged
}

// The secret-style arguments the command log must redact, each with a value
// that appears nowhere else, and the ordinary ones it must keep.
var commandSecretArgs = []string{
	"-e", "SYNTHETIC_API_TOKEN=synthetic-value-a1",
	"--env", "synthetic_db_password=synthetic-value-a2",
	"--env=SYNTHETIC_CLIENT_SECRET=synthetic-value-a3",
	"--password", "synthetic-value-a4",
	"--token=synthetic-value-a5",
	"-e", "WARP_ENV=test",
}

// The secret values of commandSecretArgs.
var commandSecretValues = []string{
	"synthetic-value-a1",
	"synthetic-value-a2",
	"synthetic-value-a3",
	"synthetic-value-a4",
	"synthetic-value-a5",
}

// Fails the test when text holds any of commandSecretValues.
func requireNoSecretValues(t *testing.T, what string, text string) {
	t.Helper()
	leakedValues := []string{}
	for _, value := range commandSecretValues {
		if strings.Contains(text, value) {
			leakedValues = append(leakedValues, value)
		}
	}
	if 0 < len(leakedValues) {
		t.Errorf("%s holds the secret values %v: %q", what, leakedValues, text)
	}
}

// Both lines runAndLog writes for a command, [run] and the exit line, redact
// the value of every secret-style argument, for a success and a failure.
func TestRunAndLogRedactsSecretArgs(t *testing.T) {
	logged := captureCommandLog(t)
	for _, exitCode := range []string{"0", "3"} {
		logged.Reset()
		args := append([]string{"-c", "exit " + exitCode, "sh"}, commandSecretArgs...)
		err := runAndLog(exec.Command("/bin/sh", args...))
		if (exitCode == "0") != (err == nil) {
			t.Fatalf("exit %s: err = %v", exitCode, err)
		}
		logLines := logged.String()
		requireNoSecretValues(t, "runAndLog's log", logLines)
		if !strings.Contains(logLines, "[run]") || !strings.Contains(logLines, "(exited "+exitCode+")") {
			t.Errorf("exit %s: no [run] and exit lines: %q", exitCode, logLines)
		}
		if strings.Count(logLines, "WARP_ENV=test") != 2 {
			t.Errorf("exit %s: an ordinary -e NAME=VALUE is not kept on both lines: %q", exitCode, logLines)
		}
	}
}

// outAndLog's [run] and exit lines redact the same way. The command's own
// output stays on the exit line.
func TestOutAndLogRedactsSecretArgs(t *testing.T) {
	logged := captureCommandLog(t)
	args := append([]string{"-c", "printf synthetic-output", "sh"}, commandSecretArgs...)
	out, err := outAndLog(exec.Command("/bin/sh", args...))
	if err != nil || string(out) != "synthetic-output" {
		t.Fatalf("out = %q, err = %v", out, err)
	}
	logLines := logged.String()
	requireNoSecretValues(t, "outAndLog's log", logLines)
	if !strings.Contains(logLines, "[run]") || !strings.Contains(logLines, "(exited 0): synthetic-output") {
		t.Errorf("no [run] and exit lines: %q", logLines)
	}
}

// A service env var named like a secret reaches its container through the
// docker client's environment (`-e NAME`, no value), never docker's argv or
// the run log. Other env vars keep `-e NAME=VALUE`.
func TestRunWorkerPassesSecretNamedEnvVarsByName(t *testing.T) {
	value := "synthetic-service-token-5d21"
	f := newPromotionLeaseFixture(t, false)
	worker := f.workers[0]
	worker.envVars = map[string]string{
		"SYNTHETIC_API_TOKEN": value,
		"SYNTHETIC_MODE":      "plain",
	}
	var runCmd *exec.Cmd
	outAndLogFunc = func(cmd *exec.Cmd) ([]byte, error) {
		if strings.Contains(strings.Join(cmd.Args, " "), "docker run ") {
			runCmd = cmd
		}
		return f.output(cmd)
	}
	if _, err := worker.startContainer(map[int]int{80: 41080}); err != nil {
		t.Fatal(err)
	}
	if runCmd == nil {
		t.Fatal("no docker run")
	}

	for _, arg := range runCmd.Args {
		if strings.Contains(arg, value) {
			t.Errorf("docker run's argv carries the secret value: %q", strings.ReplaceAll(arg, value, "<value>"))
		}
	}
	tokenIndex := slices.Index(runCmd.Args, "SYNTHETIC_API_TOKEN")
	if tokenIndex < 1 || runCmd.Args[tokenIndex-1] != "-e" {
		t.Errorf("no `-e SYNTHETIC_API_TOKEN` (name only): %v", runCmd.Args)
	}
	if !slices.Contains(runCmd.Args, "SYNTHETIC_MODE=plain") {
		t.Errorf("an ordinary env var lost its -e NAME=VALUE: %v", runCmd.Args)
	}
	if !slices.Contains(runCmd.Env, "SYNTHETIC_API_TOKEN="+value) {
		t.Error("the docker client's environment does not carry the secret, so the container would get none")
	}
	// sudo resets the environment without -E
	if runCmd.Args[0] == "sudo" && runCmd.Args[1] != "-E" {
		t.Errorf("sudo does not keep the environment: %v", runCmd.Args)
	}
}

// docker inspect prints each container's environment. The run worker parses
// it, and the log keeps only the command and its exit.
func TestInspectServiceBlockContainersKeepsEnvOutOfLog(t *testing.T) {
	value := "synthetic-inspect-secret-90ab"
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	writeSudoFixture(t, bin, `#!/bin/sh
case "$*" in
  "docker inspect c0ffee0000a1") printf '%s\n' '[{"Id": "c0ffee0000a1", "Config": {"Env": ["WARP_PORTS=80:8001", "SYNTHETIC_API_TOKEN=`+value+`"]}}]' ;;
  *) exit 97 ;;
esac
`)
	t.Setenv("PATH", bin)
	logged := captureCommandLog(t)

	containers, err := (&RunWorker{}).inspectServiceBlockContainers([]string{"c0ffee0000a1"})
	if err != nil {
		t.Fatal(err)
	}
	if len(containers) != 1 || containers[0].ContainerId != "c0ffee0000a1" || !slices.Contains(containers[0].Config.Env, "WARP_PORTS=80:8001") {
		t.Fatalf("inspect parsed %+v", containers)
	}
	logLines := logged.String()
	if strings.Contains(logLines, value) || strings.Contains(logLines, "WARP_PORTS") {
		t.Errorf("the log holds the containers' environment: %q", strings.ReplaceAll(logLines, value, "<value>"))
	}
	if !strings.Contains(logLines, "[run]") || !strings.Contains(logLines, "(exited 0)") {
		t.Errorf("no [run] and exit lines: %q", logLines)
	}
}
