package main

import (
	"bytes"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
)

// One lego run as the certsIssueFixture's docker records it: the run's first
// --domains name and its --dns.resolvers values, in order.
type certsIssueLegoRun struct {
	host      string
	resolvers []string
}

// `warpctl certs issue` against a test vault whose domains are example.com
// (route53, the primary), example.net and example.org (cloudflare, with
// synthetic tokens in ~/.cloudflare/credentials). docker stands in for lego:
// it records each run, fails every run whose first name is one of failHosts,
// and otherwise writes the files lego writes for a certificate into the
// mounted lego home. Nothing reaches a real docker, resolver or certificate
// authority.
type certsIssueFixture struct {
	env       string
	vaultHome string
	runsPath  string
}

func newCertsIssueFixture(t *testing.T, failHosts ...string) *certsIssueFixture {
	t.Helper()
	servicesYaml, err := os.ReadFile(filepath.Join("testdata", "services.yml"))
	if err != nil {
		t.Fatal(err)
	}
	domains := "domains:\n    example.com: route53\n"
	if !bytes.Contains(servicesYaml, []byte(domains)) {
		t.Fatalf("testdata/services.yml no longer lists %q", domains)
	}
	env := setupTestVault(t, []byte(strings.Replace(
		string(servicesYaml),
		domains,
		domains+"    example.net: cloudflare\n    example.org: cloudflare\n",
		1,
	)))

	home := t.TempDir()
	t.Setenv("HOME", home)
	if err := os.Mkdir(filepath.Join(home, ".cloudflare"), 0o700); err != nil {
		t.Fatal(err)
	}
	credentials := "cloudflare_dns_api_tokens:\n    example.net: synthetic-net-token\n    example.org: synthetic-org-token\n"
	if err := os.WriteFile(filepath.Join(home, ".cloudflare", "credentials"), []byte(credentials), 0o600); err != nil {
		t.Fatal(err)
	}

	bin := filepath.Join(home, "bin")
	if err := os.Mkdir(bin, 0o700); err != nil {
		t.Fatal(err)
	}
	runsPath := filepath.Join(home, "lego-runs")
	writeSudoFixture(t, bin, `#!/bin/sh
lego=
first=
resolvers=
previous=
for arg in "$@"; do
	case "$previous" in
	-v)
		case "$arg" in
		*:/.lego:Z) lego=${arg%:/.lego:Z} ;;
		esac
		;;
	--domains)
		if [ -z "$first" ]; then first=$arg; fi
		;;
	--dns.resolvers)
		resolvers="$resolvers $arg"
		;;
	esac
	previous=$arg
done
printf '%s%s\n' "$first" "$resolvers" >> "$FIXTURE_RUNS"
case " $FIXTURE_FAIL " in
*" $first "*) exit 1 ;;
esac
/bin/mkdir -p "$lego/certificates" || exit 1
printf 'certificate %s\n' "$first" > "$lego/certificates/$first.crt"
printf 'issuer\n' > "$lego/certificates/$first.issuer.crt"
printf 'key %s\n' "$first" > "$lego/certificates/$first.key"
`)
	t.Setenv("PATH", bin)
	t.Setenv("FIXTURE_RUNS", runsPath)
	t.Setenv("FIXTURE_FAIL", strings.Join(failHosts, " "))

	previousRunAndLog := runAndLogFunc
	runAndLogFunc = nil
	t.Cleanup(func() { runAndLogFunc = previousRunAndLog })

	return &certsIssueFixture{
		env:       env,
		vaultHome: getWarpState().warpSettings.RequireVaultHome(),
		runsPath:  runsPath,
	}
}

// run runs `warpctl certs issue <env>` with the given options and returns
// what it printed and what it panicked with, nil when it returned: warpctl
// exits non-zero by panicking.
func (self *certsIssueFixture) run(t *testing.T, options docopt.Opts) (out string, panicked any) {
	t.Helper()
	outBuffer := &bytes.Buffer{}
	previousOut := Out.Writer()
	Out.SetOutput(outBuffer)
	defer Out.SetOutput(previousOut)
	errBuffer := &bytes.Buffer{}
	previousErr := Err.Writer()
	Err.SetOutput(errBuffer)
	defer Err.SetOutput(previousErr)

	opts := docopt.Opts{"certs": true, "issue": true, "<env>": self.env}
	for key, value := range options {
		opts[key] = value
	}
	func() {
		defer func() { panicked = recover() }()
		certsIssue(opts)
	}()
	t.Logf("certs issue printed:\n%s", outBuffer.String())
	return outBuffer.String(), panicked
}

// The lego runs so far, in order.
func (self *certsIssueFixture) runs(t *testing.T) []certsIssueLegoRun {
	t.Helper()
	data, err := os.ReadFile(self.runsPath)
	if err != nil && !os.IsNotExist(err) {
		t.Fatal(err)
	}
	runs := []certsIssueLegoRun{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		if fields := strings.Fields(line); 0 < len(fields) {
			runs = append(runs, certsIssueLegoRun{host: fields[0], resolvers: fields[1:]})
		}
	}
	return runs
}

// The files the run wrote to the vault's tls.pending for host, by name.
func (self *certsIssueFixture) pendingFiles(t *testing.T, host string) map[string]string {
	t.Helper()
	paths, err := filepath.Glob(filepath.Join(self.vaultHome, "all", "tls.pending", "*", host, "*"))
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]string{}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		files[filepath.Base(path)] = string(data)
	}
	return files
}

// lego looks up each domain's zone and checks its dns challenge through the
// resolvers warpctl passes it (--dns.resolvers), trying them in order and
// moving to the next only when one fails or has no answer. Every run passed
// 1.1.1.1:53 alone, so while that one resolver was unreachable no domain
// could be issued, route53's included. A run without --dns-resolvers passes
// three resolvers of three operators: Quad9, Google, then Cloudflare.
func TestCertsIssueChecksChallengesThroughSeveralResolvers(t *testing.T) {
	f := newCertsIssueFixture(t)
	if _, panicked := f.run(t, docopt.Opts{"--names": "edge.example.com,edge.example.net"}); panicked != nil {
		t.Fatalf("certs issue failed: %v", panicked)
	}
	runs := f.runs(t)
	if len(runs) != 2 {
		t.Fatalf("lego ran %d times, want once per domain: %+v", len(runs), runs)
	}
	want := []string{"9.9.9.9:53", "8.8.8.8:53", "1.1.1.1:53"}
	for _, run := range runs {
		if !slices.Equal(run.resolvers, want) {
			t.Errorf("lego issued %s checking through --dns.resolvers %v; want %v, in that order", run.host, run.resolvers, want)
		}
	}
}

// A domain whose issuance fails must not stop the others. The run walked the
// domains in map order and panicked at the first that failed after its
// retries, so a failure at one registrar could keep every later domain,
// the primary one included, from being renewed. Now every domain is issued,
// the run reports each one, and it still exits non-zero naming the failed
// ones. Two domains fail here, so a run that stops at its first failure, in
// whatever order it walks them, never tries the other.
func TestCertsIssueContinuesPastAFailedDomain(t *testing.T) {
	f := newCertsIssueFixture(t, "edge.example.net", "edge.example.org")
	out, panicked := f.run(t, docopt.Opts{"--names": "edge.example.net,edge.example.com,edge.example.org"})

	tries := map[string]int{}
	for _, run := range f.runs(t) {
		tries[run.host] += 1
	}
	for _, host := range []string{"edge.example.net", "edge.example.org"} {
		if tries[host] == 0 {
			t.Errorf("%s was never tried: the run stopped at the other failed domain", host)
		}
		if files := f.pendingFiles(t, host); len(files) != 0 {
			t.Errorf("failed %s has files in tls.pending: %v", host, files)
		}
	}
	if tries["edge.example.com"] != 1 {
		t.Errorf("edge.example.com was tried %d times, want once", tries["edge.example.com"])
	}
	files := f.pendingFiles(t, "edge.example.com")
	for name, want := range map[string]string{
		"edge.example.com.crt": "certificate edge.example.com\n",
		"ca.crt":               "issuer\n",
		"edge.example.com.key": "key edge.example.com\n",
		"edge.example.com.pem": "certificate edge.example.com\n\nissuer\n",
	} {
		if files[name] != want {
			t.Errorf("issued edge.example.com's %s = %q, want %q", name, files[name], want)
		}
	}

	if panicked == nil {
		t.Fatal("the run exited zero with two failed domains")
	}
	message := fmt.Sprint(panicked)
	if !strings.Contains(message, "example.net") || !strings.Contains(message, "example.org") || strings.Contains(message, "example.com") {
		t.Errorf("the run failed with %q; want the two failed domains named, and only them", message)
	}
	for _, line := range []string{
		"Issued: example.com",
		"Failed: example.net, example.org",
		"To issue the failed domains again: warpctl certs issue " + f.env + " --names='edge.example.net,edge.example.org'",
	} {
		if !slices.Contains(strings.Split(out, "\n"), line) {
			t.Errorf("the run's report lacks the line %q", line)
		}
	}
	// lego's home held the issued key too; the run removes it either way
	if leftover, _ := filepath.Glob(filepath.Join(f.vaultHome, ".lego", "lego.*")); len(leftover) != 0 {
		t.Errorf("the lego home is left behind: %v", leftover)
	}
}
