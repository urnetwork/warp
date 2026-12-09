package main

import (
	"slices"
	"strings"
	"testing"

	"github.com/docopt/docopt-go"
)

// --dns-resolvers replaces the default resolvers with its host:port list, in
// its order, and a value that is not such a list is refused before anything
// runs.
func TestCertsIssueDnsResolvers(t *testing.T) {
	defaults := []string{"9.9.9.9:53", "8.8.8.8:53", "1.1.1.1:53"}
	if got := certsIssueDefaultDnsResolvers(); !slices.Equal(got, defaults) {
		t.Fatalf("default resolvers = %v, want %v", got, defaults)
	}
	for _, value := range []string{"", "  "} {
		if got, err := certsIssueDnsResolvers(value); err != nil || !slices.Equal(got, defaults) {
			t.Errorf("--dns-resolvers=%q gives %v, %v; want the defaults", value, got, err)
		}
	}

	got, err := certsIssueDnsResolvers(" 192.0.2.53:53, [2001:db8::53]:5353,,192.0.2.53:53 ")
	if err != nil {
		t.Fatal(err)
	}
	if want := []string{"192.0.2.53:53", "[2001:db8::53]:5353"}; !slices.Equal(got, want) {
		t.Errorf("resolvers = %v, want %v", got, want)
	}

	for _, value := range []string{"192.0.2.53", ":53", "192.0.2.53:dns", "192.0.2.53:0", "192.0.2.53:65536", " , "} {
		if got, err := certsIssueDnsResolvers(value); err == nil {
			t.Errorf("--dns-resolvers=%q was accepted as %v", value, got)
		}
	}
}

// lego takes one resolver per --dns.resolvers flag and tries them in the
// order given. A run with no resolver would fall back to the docker-internal
// one, so the command is refused instead.
func TestCertsIssueLegoCommandPassesEveryResolverInOrder(t *testing.T) {
	resolvers := []string{"192.0.2.53:53", "198.51.100.53:53", "[2001:db8::53]:53"}
	for _, registrar := range []string{"route53", "cloudflare"} {
		cmd, err := certsIssueLegoCommand(registrar, []string{"edge.example.com"}, "admin@example.com", t.TempDir(), t.TempDir(), "synthetic-cloudflare-dns-api-token", resolvers)
		if err != nil {
			t.Fatal(err)
		}
		got := []string{}
		for i, arg := range cmd.Args {
			if arg == "--dns.resolvers" && i+1 < len(cmd.Args) {
				got = append(got, cmd.Args[i+1])
			}
		}
		if !slices.Equal(got, resolvers) {
			t.Errorf("the %s lego command passes --dns.resolvers %v; want %v", registrar, got, resolvers)
		}
		if imageIndex, resolverIndex := slices.Index(cmd.Args, legoImage), slices.Index(cmd.Args, "--dns.resolvers"); resolverIndex < imageIndex {
			t.Errorf("the %s lego command passes --dns.resolvers to docker, not lego: %v", registrar, cmd.Args)
		}
		if _, err := certsIssueLegoCommand(registrar, []string{"edge.example.com"}, "admin@example.com", t.TempDir(), t.TempDir(), "synthetic-cloudflare-dns-api-token", nil); err == nil {
			t.Errorf("the %s lego command was built with no resolver", registrar)
		}
	}
}

// `certs issue --dns-resolvers` reaches every lego run, and a failed run's
// line for issuing the failed domains again keeps it.
func TestCertsIssueRunsLegoWithTheGivenResolvers(t *testing.T) {
	f := newCertsIssueFixture(t, "edge.example.net")
	resolvers := []string{"192.0.2.53:53", "198.51.100.53:53"}
	out, panicked := f.run(t, docopt.Opts{"--names": "edge.example.com,edge.example.net", "--dns-resolvers": "192.0.2.53:53, 198.51.100.53:53"})
	if panicked == nil {
		t.Fatal("the run exited zero with a failed domain")
	}
	runs := f.runs(t)
	if len(runs) == 0 {
		t.Fatal("lego never ran")
	}
	for _, run := range runs {
		if !slices.Equal(run.resolvers, resolvers) {
			t.Errorf("lego issued %s checking through --dns.resolvers %v; want %v", run.host, run.resolvers, resolvers)
		}
	}
	again := "To issue the failed domains again: warpctl certs issue " + f.env + " --names='edge.example.net' --dns-resolvers=192.0.2.53:53,198.51.100.53:53"
	if !slices.Contains(strings.Split(out, "\n"), again) {
		t.Errorf("the run's report lacks the line %q", again)
	}
}

// The usage takes --dns-resolvers with certs issue and leaves it unset when
// it is not given, so the default comes from certsIssueDefaultDnsResolvers.
func TestCertsIssueUsageTakesDnsResolvers(t *testing.T) {
	parser := &docopt.Parser{HelpHandler: docopt.NoHelpHandler}
	opts, err := parser.ParseArgs(usage, []string{"certs", "issue", "main", "--names=api.example.com", "--dns-resolvers=192.0.2.53:53,198.51.100.53:53"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := opts.String("--dns-resolvers"); got != "192.0.2.53:53,198.51.100.53:53" {
		t.Errorf("--dns-resolvers = %q", got)
	}
	opts, err = parser.ParseArgs(usage, []string{"certs", "issue", "main"}, "")
	if err != nil {
		t.Fatal(err)
	}
	if got, _ := opts.String("--dns-resolvers"); got != "" {
		t.Errorf("the usage defaults --dns-resolvers to %q", got)
	}
}
