package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/go-playground/assert/v2"
)

// fakeDnsEdgeVaults is the lb hosts and the vault as the preflight sees them:
// the services.yml bytes each host holds (none for a host without the file),
// the hosts the read does not reach, and the vault's revisions by sha1.
type fakeDnsEdgeVaults struct {
	hostFiles   map[string][]byte
	unreachable map[string]bool
	vault       map[string]dnsVaultServices
	// how many times the hosts were read
	reads int
}

func (f *fakeDnsEdgeVaults) ServicesFiles(hosts []string) (map[string]dnsEdgeServicesFile, error) {
	f.reads++
	files := map[string]dnsEdgeServicesFile{}
	for _, host := range hosts {
		data, ok := f.hostFiles[host]
		switch {
		case f.unreachable[host]:
			files[host] = dnsEdgeServicesFile{Err: "UNREACHABLE!: synthetic"}
		case !ok:
			files[host] = dnsEdgeServicesFile{Exists: false}
		default:
			files[host] = dnsEdgeServicesFile{Exists: true, Sha1: dnsSha1(data), Owner: "root", Group: "root", Mode: "0600"}
		}
	}
	return files, nil
}

func (f *fakeDnsEdgeVaults) VaultServices(sha1s []string) (map[string]dnsVaultServices, error) {
	found := map[string]dnsVaultServices{}
	for _, sha1 := range sha1s {
		if vault, ok := f.vault[sha1]; ok {
			found[sha1] = vault
		}
	}
	return found, nil
}

func (f *fakeDnsEdgeVaults) DeliverCommand(hosts []string, file dnsEdgeServicesFile) string {
	return fmt.Sprintf("deliver to %s as %s:%s %s", strings.Join(hosts, ":"), file.Owner, file.Group, file.Mode)
}

// The dns fixture with one more lb host, edge-9, whose interface the zone
// does not hold yet.
func dnsFixtureWithNewEdge(servicesYaml string) string {
	edge := "            edge-9.example.com:\n" +
		"                ens2:\n" +
		"                    docker_network: warpens2\n" +
		"                    concurrent_clients: 786432\n" +
		"                    cores: 24\n" +
		"                    rate_limit: *default_rate_limit\n" +
		"                    dns_weight: 10\n" +
		"                    ipv4: 198.51.100.63\n" +
		"                    ipv6: \"2001:db8:a1:53:200:5eff:fe00:531b\"\n"
	fern := "            fern.example.com:\n                ens1np0:\n                    transparent: true\n"
	return strings.Replace(servicesYaml, fern, edge+fern, 1)
}

func dnsPreflightFixtures(t *testing.T) (before string, after string) {
	t.Helper()
	servicesYaml, err := os.ReadFile(filepath.Join("testdata", "services-vyos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	before = dnsFixtureWithDns(string(servicesYaml))
	after = dnsFixtureWithNewEdge(before)
	if after == before {
		t.Fatal("the fixture has no place for edge-9")
	}
	return before, after
}

// The zone's address values, canonical.
func fakeRoute53Addresses(fake *fakeRoute53) map[string]bool {
	addresses := map[string]bool{}
	for _, set := range fake.rrsets {
		for _, record := range set.ResourceRecords {
			addresses[dnsCanonicalAddress(aws.ToString(record.Value))] = true
		}
	}
	return addresses
}

// The root cause of 2026-12-17: a sync published a new edge from the
// controller's vault, which named it, while every other lb host still held a
// services.yml from before it, whose lb interfaces the hosts' services read
// (the taskworker's dns watch flagged the new edge's addresses, connect did
// not place clients on it). A sync that would publish an lb address no zone
// holds yet is refused, and changes nothing, not even a health check, while
// any lb host holds a services.yml without it; once the file is delivered to
// every lb host, the same sync publishes the edge.
func TestDnsSyncRefusesAnEdgeTheOtherLbHostsDoNotKnow(t *testing.T) {
	before, after := dnsPreflightFixtures(t)
	env := setupTestVault(t, []byte(before))
	beforeInput := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}

	// the zone as a sync of the services.yml before edge-9 left it
	fake := &fakeRoute53{zone: "Z1", checkAliasTargets: true}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	beforeDomains, err := dnsDerive(beforeInput)
	assert.Equal(t, err, nil)
	_, err = provider.Apply(beforeDomains[0], beforeInput)
	assert.Equal(t, err, nil)
	assert.Equal(t, fakeRoute53Addresses(fake)["203.0.113.84"], true)

	// the controller's vault names edge-9 now; edge-9 got it with its own
	// units, every other lb host holds the file from before
	vaultFile := filepath.Join(os.Getenv("WARP_HOME"), "vault", env, "services.yml")
	if err := os.WriteFile(vaultFile, []byte(after), 0644); err != nil {
		t.Fatal(err)
	}
	input := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}
	edges := &fakeDnsEdgeVaults{
		hostFiles: map[string][]byte{},
		vault: map[string]dnsVaultServices{
			dnsSha1([]byte(before)): {Rev: "vault 1111111", Data: []byte(before)},
			dnsSha1([]byte(after)):  {Rev: "the controller's vault", Data: []byte(after)},
		},
	}
	runner := &dnsRunner{
		input:      input,
		onlyDomain: "example.com",
		provider:   func(registrar string) (dnsProvider, error) { return provider, nil },
		edges:      func() (dnsEdgeVaults, error) { return edges, nil },
	}
	hosts := runner.lbHosts()
	assert.Equal(t, slices.Contains(hosts, "edge-9.example.com"), true)
	for _, host := range hosts {
		edges.hostFiles[host] = []byte(before)
	}
	edges.hostFiles["edge-9.example.com"] = []byte(after)

	batches, checks := len(fake.batches), len(fake.created)
	err = runner.run(true)
	if err == nil {
		t.Fatal("the sync published edge-9 while the other lb hosts hold a services.yml without it")
	}
	for _, host := range hosts {
		if host == "edge-9.example.com" {
			assert.Equal(t, strings.Contains(err.Error(), host), false)
		} else if !strings.Contains(err.Error(), host) {
			t.Errorf("the refusal does not name %s: %s", host, err)
		}
	}
	assert.Equal(t, len(fake.batches), batches)
	assert.Equal(t, len(fake.created), checks)
	assert.Equal(t, fakeRoute53Addresses(fake)["198.51.100.63"], false)

	// a plan shows the same verdict and fails nothing
	assert.Equal(t, runner.run(false), nil)
	assert.Equal(t, len(fake.batches), batches)

	// delivered: every lb host holds the controller's services.yml
	for _, host := range hosts {
		edges.hostFiles[host] = []byte(after)
	}
	assert.Equal(t, runner.run(true), nil)
	addresses := fakeRoute53Addresses(fake)
	assert.Equal(t, addresses["198.51.100.63"], true)
	assert.Equal(t, addresses["2001:db8:a1:53:200:5eff:fe00:531b"], true)
}

// A sync that publishes no address the zone lacks (here a weight change)
// reads no lb host, so stale copies elsewhere never hold it up.
func TestDnsSyncWithoutNewAddressesReadsNoLbHost(t *testing.T) {
	before, _ := dnsPreflightFixtures(t)
	env := setupTestVault(t, []byte(before))
	beforeInput := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}
	fake := &fakeRoute53{zone: "Z1", checkAliasTargets: true}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	beforeDomains, err := dnsDerive(beforeInput)
	assert.Equal(t, err, nil)
	_, err = provider.Apply(beforeDomains[0], beforeInput)
	assert.Equal(t, err, nil)

	// edge-0's weight 10 -> 50 in the controller's vault
	reweighted := strings.Replace(before, "                    dns_weight: 10\n                    ipv4: 198.51.100.42\n", "                    dns_weight: 50\n                    ipv4: 198.51.100.42\n", 1)
	assert.NotEqual(t, reweighted, before)
	vaultFile := filepath.Join(os.Getenv("WARP_HOME"), "vault", env, "services.yml")
	if err := os.WriteFile(vaultFile, []byte(reweighted), 0644); err != nil {
		t.Fatal(err)
	}
	input := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}
	// every lb host unreachable: a read would refuse
	edges := &fakeDnsEdgeVaults{unreachable: map[string]bool{}}
	runner := &dnsRunner{
		input:      input,
		onlyDomain: "example.com",
		provider:   func(registrar string) (dnsProvider, error) { return provider, nil },
		edges:      func() (dnsEdgeVaults, error) { return edges, nil },
	}
	for _, host := range runner.lbHosts() {
		edges.unreachable[host] = true
	}
	batches := len(fake.batches)
	assert.Equal(t, runner.run(true), nil)
	assert.Equal(t, edges.reads, 0)
	assert.Equal(t, len(fake.batches) > batches, true)
	weighted := false
	for _, change := range fake.changes {
		set := change.ResourceRecordSet
		if aws.ToString(set.SetIdentifier) == "edge-0-ens2" && aws.ToInt64(set.Weight) == 50 {
			weighted = true
		}
	}
	assert.Equal(t, weighted, true)
}

// Every way a host fails to show it knows an address refuses: unreachable,
// no file, a file that is no revision of the vault, a revision without the
// address. A host on an older revision that lists it passes. The delivery
// command names only the refusing hosts, with the hosts' owner and mode.
func TestDnsPreflightRefusesEveryHostThatDoesNotShowTheAddress(t *testing.T) {
	before, after := dnsPreflightFixtures(t)
	// an older revision that already lists edge-9, before a later edit
	older := after + "\n# an older revision\n"
	edges := &fakeDnsEdgeVaults{
		hostFiles: map[string][]byte{
			"edge-0.example.com":   []byte(after),
			"edge-3.example.com":   []byte(older),
			"edge-5.example.com":   []byte(before),
			"fern.example.com":     []byte("versions: []\n# hand edited\n"),
			"legacy-0.example.com": []byte(after),
		},
		unreachable: map[string]bool{"legacy-0.example.com": true},
		vault: map[string]dnsVaultServices{
			dnsSha1([]byte(before)): {Rev: "vault 1111111", Data: []byte(before)},
			dnsSha1([]byte(older)):  {Rev: "vault 2222222", Data: []byte(older)},
			dnsSha1([]byte(after)):  {Rev: "the controller's vault", Data: []byte(after)},
		},
	}
	hosts := []string{"edge-0.example.com", "edge-3.example.com", "edge-5.example.com", "edge-9.example.com", "fern.example.com", "legacy-0.example.com"}
	result, err := dnsPreflight(edges, hosts, []string{"198.51.100.63", "2001:db8:a1:53:200:5eff:fe00:531b"})
	assert.Equal(t, err, nil)
	assert.Equal(t, result.Refused(), true)
	assert.Equal(t, result.Stale, []string{"edge-5.example.com", "edge-9.example.com", "fern.example.com", "legacy-0.example.com"})
	lines := strings.Join(result.Lines, "\n")
	for _, want := range []string{
		"edge-0.example.com: holds the services.yml of the controller's vault, which lists them",
		"edge-3.example.com: holds the services.yml of vault 2222222, which lists them",
		"edge-5.example.com: holds the services.yml of vault 1111111, whose lb interfaces lack 198.51.100.63 2001:db8:a1:53:200:5eff:fe00:531b",
		"edge-9.example.com: holds no services.yml",
		"fern.example.com: holds a services.yml (sha1 ",
		"legacy-0.example.com: not read: UNREACHABLE!: synthetic",
	} {
		if !strings.Contains(lines, want) {
			t.Errorf("the preflight lacks %q:\n%s", want, lines)
		}
	}
	assert.Equal(t, result.Deliver, "deliver to edge-5.example.com:edge-9.example.com:fern.example.com:legacy-0.example.com as root:root 0600")
	if message := result.Error(); !strings.Contains(message, result.Deliver) || !strings.Contains(message, "198.51.100.63") {
		t.Errorf("the refusal lacks the addresses or the delivery: %s", message)
	}

	// every host on a revision that lists them: no refusal
	for _, host := range hosts {
		edges.hostFiles[host] = []byte(older)
	}
	edges.unreachable = nil
	result, err = dnsPreflight(edges, hosts, []string{"198.51.100.63"})
	assert.Equal(t, err, nil)
	assert.Equal(t, result.Refused(), false)
}

// ansible's one line stat output (-o) as the preflight reads it: metadata
// only, a line per host, and a host with no line is not read.
func TestDnsParseAnsibleStat(t *testing.T) {
	output := strings.Join([]string{
		`edge-0 | SUCCESS => {"changed": false,"stat": {"checksum": "AB12cd","exists": true,"gr_name": "root","mode": "0600","pw_name": "root","size": 10}}`,
		`edge-3 | UNREACHABLE!: Failed to connect to the host via ssh: synthetic`,
		`edge-5 | FAILED! => {"changed": false,"msg": "Timeout (92s) waiting for privilege escalation prompt: "}`,
		`An exception occurred during task execution. To see the full traceback, use -vvv.`,
		`fern | SUCCESS => {"changed": false,"stat": {"exists": false}}`,
		`legacy-0 | SUCCESS => {"changed": false,"stat": {"exists": true}}`,
		`other | SUCCESS => {"changed": false,"stat": {"exists": true,"checksum": "ff"}}`,
	}, "\n")
	byInventoryHost := map[string]string{
		"edge-0": "edge-0.example.com", "edge-3": "edge-3.example.com", "edge-5": "edge-5.example.com",
		"fern": "fern.example.com", "legacy-0": "legacy-0.example.com", "edge-9": "edge-9.example.com",
	}
	files := dnsParseAnsibleStat([]byte(output), byInventoryHost)
	assert.Equal(t, files["edge-0.example.com"], dnsEdgeServicesFile{Exists: true, Sha1: "ab12cd", Owner: "root", Group: "root", Mode: "0600"})
	assert.Equal(t, files["edge-3.example.com"], dnsEdgeServicesFile{Err: "UNREACHABLE!: Failed to connect to the host via ssh: synthetic"})
	assert.Equal(t, files["edge-5.example.com"], dnsEdgeServicesFile{Err: "FAILED!: Timeout (92s) waiting for privilege escalation prompt:"})
	assert.Equal(t, files["fern.example.com"], dnsEdgeServicesFile{Exists: false})
	assert.Equal(t, files["legacy-0.example.com"], dnsEdgeServicesFile{Err: "the stat returned no checksum"})
	_, ok := files["edge-9.example.com"]
	assert.Equal(t, ok, false)
	assert.Equal(t, len(files), 5)
}

// The vault's services.yml by sha1: the controller's file, uncommitted edits
// and all, then each revision of its history; a sha1 of no revision is not
// found.
func TestDnsVaultServicesFromGitHistory(t *testing.T) {
	if _, err := exec.LookPath("git"); err != nil {
		t.Skip("no git")
	}
	root := t.TempDir()
	git := func(args ...string) {
		t.Helper()
		cmd := exec.Command("git", append([]string{"-C", root, "-c", "user.name=test", "-c", "user.email=test@example.com", "-c", "commit.gpgsign=false"}, args...)...)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("git %v: %s: %s", args, err, out)
		}
	}
	git("init", "-q")
	vaultFile := filepath.Join(root, "test", "services.yml")
	if err := os.MkdirAll(filepath.Dir(vaultFile), 0755); err != nil {
		t.Fatal(err)
	}
	revisions := []string{"versions:\n  - {}\n# one\n", "versions:\n  - {}\n# two\n"}
	for _, revision := range revisions {
		if err := os.WriteFile(vaultFile, []byte(revision), 0644); err != nil {
			t.Fatal(err)
		}
		git("add", "test/services.yml")
		git("commit", "-q", "-m", "services.yml")
	}
	working := "versions:\n  - {}\n# uncommitted\n"
	if err := os.WriteFile(vaultFile, []byte(working), 0644); err != nil {
		t.Fatal(err)
	}
	unknown := dnsSha1([]byte("versions: []\n"))
	found, err := dnsVaultServicesFromGit(vaultFile, []string{dnsSha1([]byte(revisions[0])), dnsSha1([]byte(working)), unknown})
	assert.Equal(t, err, nil)
	assert.Equal(t, len(found), 2)
	assert.Equal(t, string(found[dnsSha1([]byte(working))].Data), working)
	assert.Equal(t, found[dnsSha1([]byte(working))].Rev, "the controller's vault")
	first := found[dnsSha1([]byte(revisions[0]))]
	assert.Equal(t, string(first.Data), revisions[0])
	assert.Equal(t, strings.HasPrefix(first.Rev, "vault "), true)
	_, ok := found[unknown]
	assert.Equal(t, ok, false)
}
