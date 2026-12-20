package main

// The warpctl tests' command guard: no test runs a program of the host that
// needs root or changes the host, such as sudo, docker, ip or iptables.
//
// Tests fake these commands through the command hooks (runAndLogFunc,
// outAndLogFunc, runQuietFunc, sudo2Func) or with fixture scripts on their own
// PATH. A test that does neither, a fixture restored to nil, and a goroutine
// that outlives its test's fixtures all reach the real command; and some
// commands, such as sudo2(...).Output() in run.go and lbalt_split.go and
// retirementCommandOutput, run directly, past every hook. Every one of them
// finds its program by name on PATH (privilegedCommandForEuid, docker, the
// lb_alt split writer, conntrack cleanup), so TestMain puts a directory in
// front of PATH that holds a refusing script for each guarded program. The
// script records the command and exits 126 with a line naming it, and once
// the tests end TestMain fails the test binary if anything was refused, so a
// leak cannot pass silently. A test's own fixture scripts are on the PATH it
// sets, so they run as before, and when it restores PATH the guard is back.
//
// Two exceptions. The lb_alt netns harness, which is opted into driving the
// host's Docker (lbalt_netns_test.go), finds docker on the PATH the test
// binary started with (commandGuardHostPath). Inside its containers, where
// the edge tests run the container's own ip and iptables as root, the
// container is the host they change, so there is no guard. A test binary
// that a test starts again, such as TestRetirementCommandHelper's, keeps the
// guard of the binary that started it.

import (
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// The programs the guard refuses: those warpctl runs that need root or change
// the host or other hosts (util.go's sudo and docker, ip and iptables of the
// routing tables and the lb_alt split, conntrack cleanup, the dns preflight's
// ansible), and the other system tools of that kind.
var commandGuardPrograms = []string{
	"sudo",
	"docker",
	"ip",
	"iptables",
	"ip6tables",
	"iptables-restore",
	"ip6tables-restore",
	"iptables-save",
	"ip6tables-save",
	"nft",
	"conntrack",
	"sysctl",
	"systemctl",
	"route",
	"mount",
	"umount",
	"ansible",
	"ansible-playbook",
}

// Names, to a test binary that a test starts again, the refusal log of the
// guard it keeps.
const commandGuardLogEnvName = "WARPCTL_TEST_COMMAND_GUARD_LOG"

// The PATH the test binary started with, before the guard's directory went in
// front of it.
var commandGuardHostPath = ""

func TestMain(m *testing.M) {
	os.Exit(runWithCommandGuard(m))
}

// Runs the tests behind the guard, and returns the test binary's exit code:
// the tests' own, or 1 when the guard refused a command.
func runWithCommandGuard(m *testing.M) int {
	commandGuardHostPath = os.Getenv("PATH")
	if os.Getenv(lbAltNetnsRoleEnvName) != "" || os.Getenv(commandGuardLogEnvName) != "" {
		return m.Run()
	}

	guardDir, err := os.MkdirTemp("", "warpctl-command-guard-")
	if err != nil {
		fmt.Fprintf(os.Stderr, "warpctl test command guard: %s\n", err)
		return 1
	}
	defer os.RemoveAll(guardDir)
	refusalLog := filepath.Join(guardDir, "refused")
	if err := writeCommandGuardScripts(filepath.Join(guardDir, "bin"), refusalLog); err != nil {
		fmt.Fprintf(os.Stderr, "warpctl test command guard: %s\n", err)
		return 1
	}
	os.Setenv("PATH", filepath.Join(guardDir, "bin")+string(os.PathListSeparator)+commandGuardHostPath)
	os.Setenv(commandGuardLogEnvName, refusalLog)

	code := m.Run()

	refused, err := os.ReadFile(refusalLog)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		fmt.Fprintf(os.Stderr, "warpctl test command guard: %s\n", err)
		return 1
	}
	if 0 < len(refused) {
		lines := strings.Split(strings.TrimSpace(string(refused)), "\n")
		fmt.Fprintf(os.Stderr, "warpctl test command guard: refused %d command(s) on the host:\n", len(lines))
		for _, line := range lines {
			fmt.Fprintf(os.Stderr, "    %s\n", line)
		}
		fmt.Fprintln(os.Stderr, "FAIL: a test ran a guarded program without its fixture (command_guard_test.go)")
		return 1
	}
	return code
}

// Writes into dir a refusing script for each guarded program, which appends
// the command to refusalLog, names it on stderr and exits 126.
func writeCommandGuardScripts(dir string, refusalLog string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	quotedLog := "'" + strings.ReplaceAll(refusalLog, "'", `'\''`) + "'"
	script := strings.Join([]string{
		"#!/bin/sh",
		"# warpctl's test command guard (command_guard_test.go)",
		`printf '%s\n' "${0##*/} $*" >> ` + quotedLog,
		`printf 'warpctl test command guard: refused to run %s on the host (command_guard_test.go)\n' "${0##*/} $*" >&2`,
		"exit 126",
		"",
	}, "\n")
	for _, program := range commandGuardPrograms {
		if err := os.WriteFile(filepath.Join(dir, program), []byte(script), 0o700); err != nil {
			return err
		}
	}
	return nil
}

// The path of program in the directories of pathList, as exec.LookPath finds
// it in PATH.
func lookPathIn(program string, pathList string) (string, error) {
	for _, dir := range filepath.SplitList(pathList) {
		if dir == "" || !filepath.IsAbs(dir) {
			continue
		}
		candidate := filepath.Join(dir, program)
		if info, err := os.Stat(candidate); err == nil && info.Mode().IsRegular() && info.Mode().Perm()&0o111 != 0 {
			return candidate, nil
		}
	}
	return "", fmt.Errorf("%s: not found in the PATH the test binary started with", program)
}
