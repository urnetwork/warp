package main

import (
	"os"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// Every secret-style argument form the command log redacts, by name match
// (case-insensitive): NAME=VALUE after -e, --env, --build-arg and sudo,
// -eNAME=VALUE, --env=NAME=VALUE, -e=NAME=VALUE, --NAME=VALUE, and
// --NAME VALUE, whose value is redacted even when it starts with a dash.
func TestRedactSecretArgs(t *testing.T) {
	cases := []struct {
		args []string
		want []string
	}{
		{
			args: []string{"run", "-e", "CF_DNS_API_TOKEN=synthetic-v1", "image"},
			want: []string{"run", "-e", "CF_DNS_API_TOKEN=<redacted>", "image"},
		},
		{
			args: []string{"--env", "synthetic_db_password=synthetic-v2"},
			want: []string{"--env", "synthetic_db_password=<redacted>"},
		},
		{
			args: []string{"--env=SYNTHETIC_CLIENT_SECRET=synthetic-v3", "-e=SYNTHETIC_PASS=synthetic-v4"},
			want: []string{"--env=SYNTHETIC_CLIENT_SECRET=<redacted>", "-e=SYNTHETIC_PASS=<redacted>"},
		},
		{
			args: []string{"-eSYNTHETIC_API_KEY=synthetic-v5"},
			want: []string{"-eSYNTHETIC_API_KEY=<redacted>"},
		},
		{
			args: []string{"--build-arg", "SYNTHETIC_CREDENTIALS=synthetic-v6", "."},
			want: []string{"--build-arg", "SYNTHETIC_CREDENTIALS=<redacted>", "."},
		},
		{
			args: []string{"SYNTHETIC_TOKEN=synthetic-v7", "docker", "ps"},
			want: []string{"SYNTHETIC_TOKEN=<redacted>", "docker", "ps"},
		},
		{
			args: []string{"login", "--password", "synthetic-v8", "--Token=synthetic-v9", "--api-key=synthetic-v10"},
			want: []string{"login", "--password", "<redacted>", "--Token=<redacted>", "--api-key=<redacted>"},
		},
		{
			args: []string{"--client-secret", "-synthetic-v11", "--username", "synthetic-user"},
			want: []string{"--client-secret", "<redacted>", "--username", "synthetic-user"},
		},
		{
			args: []string{"--token"},
			want: []string{"--token"},
		},
	}
	for _, c := range cases {
		if got := redactSecretArgs(c.args); !slices.Equal(got, c.want) {
			t.Errorf("redactSecretArgs(%q) = %q, want %q", c.args, got, c.want)
		}
	}
}

// Arguments that name no secret keep their values: ordinary env vars, a
// secret passed by name only, mounts, filters, formats and sudo's -E.
func TestRedactSecretArgsKeepsOrdinaryArgs(t *testing.T) {
	args := []string{
		"-E", "docker", "run", "--rm",
		"-e", "WARP_ENV=test",
		"-e", "GOMEMLIMIT=1073741824B",
		"-e", "CF_DNS_API_TOKEN",
		"--mount", "type=bind,source=/srv/vault/test/secrets/synthetic.yml,target=/srv/warp/secrets/synthetic.yml,readonly",
		"--filter", "name=^/test-connect-g1-",
		"--format={{.ID}}",
		"--label", "warp.env=test",
		"goacme/lego:v4.35.2", "--dns", "cloudflare", "--domains", "*.edge.example.com",
	}
	if got := redactSecretArgs(args); !slices.Equal(got, args) {
		t.Errorf("redactSecretArgs changed ordinary arguments:\n got %q\nwant %q", got, args)
	}
}

// The log line is the resolved path and the redacted arguments.
func TestCommandLogLine(t *testing.T) {
	cmd := exec.Command("/bin/sh", "-c", "exit 0", "sh", "-e", "SYNTHETIC_TOKEN=synthetic-v1", "-e", "WARP_ENV=test")
	want := "/bin/sh -c exit 0 sh -e SYNTHETIC_TOKEN=<redacted> -e WARP_ENV=test"
	if got := commandLogLine(cmd); got != want {
		t.Errorf("commandLogLine = %q, want %q", got, want)
	}
	missing := exec.Command("synthetic-missing-command-7c1e", "--password=synthetic-v2")
	if want := "synthetic-missing-command-7c1e --password=<redacted>"; commandLogLine(missing) != want {
		t.Errorf("commandLogLine for an unresolved name = %q, want %q", commandLogLine(missing), want)
	}
}

// A direct command keeps its argv and gets the secrets appended to its
// environment, the last entry of a name winning over an inherited one.
func TestWithSecretEnvDirect(t *testing.T) {
	t.Setenv("SYNTHETIC_TOKEN", "synthetic-inherited")
	args := []string{"docker", "run", "-e", "SYNTHETIC_TOKEN", "image"}
	cmd := withSecretEnv(exec.Command(args[0], args[1:]...), map[string]string{"SYNTHETIC_TOKEN": "synthetic-v1"})
	if !slices.Equal(cmd.Args, args) {
		t.Errorf("argv = %q, want %q", cmd.Args, args)
	}
	if len(cmd.Env) == 0 || cmd.Env[len(cmd.Env)-1] != "SYNTHETIC_TOKEN=synthetic-v1" {
		t.Errorf("the secret is not the last SYNTHETIC_TOKEN entry of the environment")
	}
	if !slices.Contains(cmd.Env, "PATH="+os.Getenv("PATH")) {
		t.Error("the environment lost the inherited variables")
	}
}

// sudo resets the environment, so a sudo command runs with -E. The secrets'
// names and values never enter its argv, where sudo's own log would carry
// them (as --preserve-env would add ENV=NAME=VALUE to that log).
func TestWithSecretEnvSudo(t *testing.T) {
	cmd := withSecretEnv(
		sudo("docker", "run", "-e", "SYNTHETIC_TOKEN", "-e", "SYNTHETIC_SECRET", "image"),
		map[string]string{"SYNTHETIC_TOKEN": "synthetic-v1", "SYNTHETIC_SECRET": "synthetic-v2"},
	)
	want := []string{"sudo", "-E", "docker", "run", "-e", "SYNTHETIC_TOKEN", "-e", "SYNTHETIC_SECRET", "image"}
	if !slices.Equal(cmd.Args, want) {
		t.Errorf("argv = %q, want %q", cmd.Args, want)
	}
	if !slices.Contains(cmd.Env, "SYNTHETIC_TOKEN=synthetic-v1") || !slices.Contains(cmd.Env, "SYNTHETIC_SECRET=synthetic-v2") {
		t.Error("the environment does not carry both secrets")
	}
}

// No secrets: the command is unchanged and inherits the environment as before.
func TestWithSecretEnvNone(t *testing.T) {
	cmd := withSecretEnv(sudo("docker", "ps"), map[string]string{})
	if want := []string{"sudo", "docker", "ps"}; !slices.Equal(cmd.Args, want) || cmd.Env != nil {
		t.Errorf("argv = %q, env set = %v; want %q and no env", cmd.Args, cmd.Env != nil, want)
	}
}

// The child really gets the value from its environment.
func TestWithSecretEnvReachesChild(t *testing.T) {
	cmd := withSecretEnv(
		exec.Command("/bin/sh", "-c", `printf '%s' "$SYNTHETIC_TOKEN"`),
		map[string]string{"SYNTHETIC_TOKEN": "synthetic-v1"},
	)
	out, err := cmd.Output()
	if err != nil || string(out) != "synthetic-v1" {
		t.Fatalf("child read %q, err = %v", out, err)
	}
	if strings.Contains(strings.Join(cmd.Args, " "), "synthetic-v1") {
		t.Error("the value is in the argv")
	}
}
