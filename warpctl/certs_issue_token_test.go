package main

import (
	"bytes"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
)

// `certs issue` passed cloudflare's dns api token to lego as
// `-e CF_DNS_API_TOKEN=<token>`. The token sat in docker's argv (ps, sudo's
// log) and in both lines runAndLog writes for the command, the [run] line and
// the exit line, so every run printed it to the terminal. The token must reach
// lego only through the docker client's environment, which
// `-e CF_DNS_API_TOKEN` (no value) copies into the container.
func TestCertsIssueCloudflareTokenNeverInArgvOrLog(t *testing.T) {
	token := "synthetic-cloudflare-dns-api-token-7f3a9c"

	// a docker (through sudo where docker() uses it) that records the argv it
	// was given and the token its environment carried
	home := t.TempDir()
	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	argvPath := filepath.Join(home, "docker-argv")
	envTokenPath := filepath.Join(home, "docker-env-token")
	writeSudoFixture(t, bin, `#!/bin/sh
printf '%s\n' "$@" > "$FIXTURE_ARGV"
printf '%s' "$CF_DNS_API_TOKEN" > "$FIXTURE_ENV_TOKEN"
`)
	t.Setenv("PATH", bin)
	t.Setenv("FIXTURE_ARGV", argvPath)
	t.Setenv("FIXTURE_ENV_TOKEN", envTokenPath)
	t.Setenv("CF_DNS_API_TOKEN", "")

	previousRunAndLog := runAndLogFunc
	runAndLogFunc = nil
	defer func() { runAndLogFunc = previousRunAndLog }()
	logged := &bytes.Buffer{}
	previousErrWriter := Err.Writer()
	Err.SetOutput(logged)
	defer Err.SetOutput(previousErrWriter)

	cmd, err := certsIssueLegoCommand(
		"cloudflare",
		[]string{"*.edge.example.com", "edge.example.com"},
		"admin@example.com",
		filepath.Join(home, "lego"),
		home,
		token,
		certsIssueDefaultDnsResolvers(),
	)
	if err != nil {
		t.Fatal(err)
	}
	if err := runAndLog(cmd); err != nil {
		t.Fatalf("fixture docker: %v", err)
	}

	for _, arg := range cmd.Args {
		if strings.Contains(arg, token) {
			t.Errorf("the built argv carries the token in %q", strings.ReplaceAll(arg, token, "<token>"))
		}
	}
	argv, err := os.ReadFile(argvPath)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(argv, []byte(token)) {
		t.Error("docker's argv carries the token")
	}
	if !bytes.Contains(argv, []byte("\n-e\nCF_DNS_API_TOKEN\n")) {
		t.Errorf("docker's argv has no `-e CF_DNS_API_TOKEN` (name only) for lego: %q", argv)
	}
	envToken, err := os.ReadFile(envTokenPath)
	if err != nil {
		t.Fatal(err)
	}
	if string(envToken) != token {
		t.Error("the docker client's environment does not carry the token, so lego would get none")
	}

	logLines := logged.String()
	if strings.Contains(logLines, token) {
		t.Errorf("runAndLog logged the token: %q", strings.ReplaceAll(logLines, token, "<token>"))
	}
	if !strings.Contains(logLines, "[run]") || !strings.Contains(logLines, "(exited 0)") {
		t.Errorf("runAndLog wrote no [run] and exit lines: %q", logLines)
	}
}

// An exited container keeps the environment it ran with, the token included,
// in docker's store (docker inspect) until it is removed. lego writes its
// certificates to the bind-mounted lego home, so its container is removed
// when it exits.
func TestCertsIssueLegoRemovesItsContainer(t *testing.T) {
	for _, registrar := range []string{"cloudflare", "route53"} {
		cmd, err := certsIssueLegoCommand(
			registrar,
			[]string{"edge.example.com"},
			"admin@example.com",
			t.TempDir(),
			t.TempDir(),
			"synthetic-cloudflare-dns-api-token-7f3a9c",
			certsIssueDefaultDnsResolvers(),
		)
		if err != nil {
			t.Fatal(err)
		}
		runIndex := slices.Index(cmd.Args, "run")
		imageIndex := slices.Index(cmd.Args, legoImage)
		rmIndex := slices.Index(cmd.Args, "--rm")
		if rmIndex < 0 || rmIndex < runIndex || imageIndex < rmIndex {
			t.Errorf("%s: lego's docker run does not remove its container (--rm before the image): %v", registrar, cmd.Args)
		}
	}
}
