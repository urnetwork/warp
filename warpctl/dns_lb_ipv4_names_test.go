package main

// Tests of the dns lb_ipv4_names (dns.go, dns_cloudflare.go, dns_route53.go)
// and of --names (dns_cmd.go): a dns-only name of the lb set's IPv4
// addresses on any registrar domain, never proxied, such as the H3DnsPump
// host whodis.ww.dev, and a cloudflare run limited to such a name, which
// takes over records kept by hand without the zone's other changes.

import (
	"fmt"
	"net/http"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The dns fixture with lb_ipv4_names whodis.example.net (cloudflare) and
// whodis.example.com (route53, given in another spelling), and extra names.
func dnsFixtureWithLbIpv4Names(extra ...string) func(string) string {
	return func(servicesYaml string) string {
		return dnsWithLbIpv4Names(dnsFixtureWithDns(servicesYaml), extra...)
	}
}

// A services yaml already in the dns fixture's shape with the lb_ipv4_names
// of dnsFixtureWithLbIpv4Names.
func dnsWithLbIpv4Names(servicesYaml string, extra ...string) string {
	names := "    lb_ipv4_names:\n        - whodis.example.net\n        - Whodis.Example.com.\n"
	for _, name := range extra {
		names += "        - " + name + "\n"
	}
	return strings.Replace(servicesYaml, "    other_domain_services:\n        - web\n", "    other_domain_services:\n        - web\n"+names, 1)
}

// The IPv4 addresses of the env's lb set on a domain, sorted.
func dnsLbSetIpv4s(t *testing.T, domain *dnsDomain, env string) []string {
	t.Helper()
	ipv4s := []string{}
	for _, member := range findDnsName(t, domain, env+"-lb."+domain.Domain).Members {
		ipv4s = append(ipv4s, member.Ipv4)
	}
	sort.Strings(ipv4s)
	return ipv4s
}

// A dns lb_ipv4_names name is a dns-only alias of its domain's lb set with
// the A family alone, never proxied: on cloudflare the lb set's IPv4
// addresses, unproxied and with no AAAA or cname; on route53 an A alias of
// `<env>-lb` and no AAAA. Before, no derivation produced it.
func TestDnsLbIpv4NamesCarryTheLbSetIpv4Addresses(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithLbIpv4Names())
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	env := input.Env
	net := findDnsDomain(t, domains, "example.net")
	com := findDnsDomain(t, domains, "example.com")
	lbIpv4s := dnsLbSetIpv4s(t, net, env)

	for _, check := range []struct {
		domain *dnsDomain
		name   string
	}{{net, "whodis.example.net"}, {com, "whodis.example.com"}} {
		derived := findDnsName(t, check.domain, check.name)
		if derived.Kind != dnsAliasTo || derived.Target != env+"-lb."+check.domain.Domain || !derived.HasIpv4 || derived.HasIpv6 || !derived.NeverProxied || 0 < len(derived.Ipv6) {
			t.Fatalf("%s = %+v, want a never proxied A alias of the lb set", check.name, derived)
		}
		if got := sortedCopy(derived.Ipv4); !reflect.DeepEqual(got, lbIpv4s) {
			t.Fatalf("%s carries %v, want the lb set's %v", check.name, got, lbIpv4s)
		}
	}

	whodis := []string{}
	for _, record := range cloudflareDesired(net, input) {
		if record.Name != "whodis.example.net" {
			continue
		}
		if record.Type != "A" || record.Proxied || record.Ttl != 120 {
			t.Errorf("whodis.example.net is rendered with %s, want unproxied A records at the dns ttl", record)
		}
		whodis = append(whodis, record.Content)
	}
	if sort.Strings(whodis); !reflect.DeepEqual(whodis, lbIpv4s) {
		t.Fatalf("whodis.example.net carries %v, want the lb set's %v", whodis, lbIpv4s)
	}

	byKey := lbAltRoute53Desired(t, com, input)
	if a := byKey["whodis.example.com|A|"]; a == nil || a.AliasTarget != env+"-lb.example.com" {
		t.Fatalf("whodis.example.com's A record = %+v, want an alias of the lb set", a)
	}
	if byKey["whodis.example.com|AAAA|"] != nil {
		t.Fatal("whodis.example.com carries AAAA")
	}
}

// A dns lb_ipv4_names name has one owner: a name the lb serves, a name
// another derivation produces and one under no registrar domain are refused,
// and an unmanaged one is left alone, noted.
func TestDnsLbIpv4NamesRefuseNamesWithAnotherOwner(t *testing.T) {
	for name, want := range map[string]string{
		// the lb serves it, though no derivation of this domain produces it
		"test-web.example.net": "test-web.example.net is a dns-only name (dns lb_ipv4_names), but the lb also serves it",
		// the web service's alias, which the lb serves too
		"www.example.net": "www.example.net is derived both as service web alias and as dns lb_ipv4_names, and a dns-only name has one owner",
		// the alt service's dns alias
		"alt.example.com":    "alt.example.com is derived both as service alt dns alias and as dns lb_ipv4_names, and a dns-only name has one owner",
		"whodis.example.org": "dns lb_ipv4_names: whodis.example.org is under no registrar domain",
	} {
		input := newDnsTestInput(t, dnsFixtureWithLbIpv4Names(name))
		if _, err := dnsDerive(input); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("%s: %v, want a refusal containing %q", name, err, want)
		}
	}

	input := newDnsTestInput(t, func(servicesYaml string) string {
		servicesYaml = dnsFixtureWithLbIpv4Names()(servicesYaml)
		return strings.Replace(servicesYaml, "    unmanaged:\n", "    unmanaged:\n        - whodis.example.net\n", 1)
	})
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	net := findDnsDomain(t, domains, "example.net")
	if slices.Contains(dnsNameList(net), "whodis.example.net") || !slices.Contains(net.Notes, "whodis.example.net: unmanaged (dns lb_ipv4_names)") {
		t.Fatalf("an unmanaged whodis.example.net: names %v, notes %v", dnsNameList(net), net.Notes)
	}
}

// --names takes over a name whose records were kept by hand: here the lb
// set's IPv4 addresses but one, with their own comment, one of them proxied.
// The run changes nothing at any other name of the zone, which a full run
// would (the lb set and the web aliases are not in it), reports each kept
// record's comment change, adds the missing address, and leaves the name
// unproxied, noted. Before, no flag limited a cloudflare run.
func TestDnsCloudflareNamesRunTakesOverAHandKeptName(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithLbIpv4Names())
	input, err := input.limitingNames("Whodis.example.NET.")
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(input.OnlyNames, []string{"whodis.example.net"}) || input.scope() != "--names=whodis.example.net" || input.scopeRegistrar() != "cloudflare" {
		t.Fatalf("input = %v, scope %q %q", input.OnlyNames, input.scope(), input.scopeRegistrar())
	}
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	selected, err := dnsDomainsOfNames(domains, input.OnlyNames)
	if err != nil {
		t.Fatal(err)
	}
	if len(selected) != 1 || selected[0].Domain != "example.net" {
		t.Fatalf("--names selects %d domains, want example.net alone", len(selected))
	}
	net := selected[0]
	env := input.Env
	lbIpv4s := dnsLbSetIpv4s(t, net, env)
	missing := lbIpv4s[len(lbIpv4s)-1]

	zone := []map[string]any{
		{"id": "lb-1", "type": "A", "name": env + "-lb.example.net", "content": "198.51.100.1", "ttl": 120, "proxied": false},
		{"id": "www", "type": "CNAME", "name": "www.example.net", "content": env + "-lb.example.com", "ttl": 1, "proxied": true},
	}
	for i, ipv4 := range lbIpv4s[:len(lbIpv4s)-1] {
		zone = append(zone, map[string]any{"id": fmt.Sprintf("w-%d", i), "type": "A", "name": "whodis.example.net", "content": ipv4, "ttl": 120, "proxied": i == 0, "comment": "by hand"})
	}
	provider, requests := newFakeCloudflareZoneOf(t, "example.net", "zone-net", zone)
	planned, err := provider.Plan(net, input)
	if err != nil {
		t.Fatal(err)
	}
	want := []string{fmt.Sprintf("+ A whodis.example.net %s ttl=120", missing)}
	for i, ipv4 := range lbIpv4s[:len(lbIpv4s)-1] {
		proxied := ""
		if i == 0 {
			proxied = " proxied"
		}
		want = append(want, fmt.Sprintf(`~ A whodis.example.net %s ttl=120 (was A whodis.example.net %s ttl=120%s, comment "by hand")`, ipv4, ipv4, proxied))
	}
	got := []string{}
	for _, change := range planned {
		got = append(got, change.String())
	}
	sort.Strings(got)
	sort.Strings(want)
	if !reflect.DeepEqual(got, want) {
		t.Fatalf("plan =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(want, "\n"))
	}
	if !slices.Contains(net.Notes, "whodis.example.net: never proxied, but its A record is proxied: the sync leaves the name unproxied") {
		t.Errorf("no note reports the proxied whodis.example.net; notes are %v", net.Notes)
	}
	for _, note := range net.Notes {
		if strings.HasPrefix(note, env+"-lb.example.net:") {
			t.Errorf("a --names run notes another name: %s", note)
		}
	}

	*requests = nil
	if _, err := provider.Apply(net, input); err != nil {
		t.Fatal(err)
	}
	puts, posts := 0, 0
	for _, r := range *requests {
		switch r.method {
		case http.MethodGet:
			continue
		case http.MethodPut:
			puts++
		case http.MethodPost:
			posts++
		}
		if r.method == http.MethodDelete || (r.body["name"] != "whodis.example.net") || r.body["proxied"] != false || r.body["comment"] != "warpctl dns "+env || r.body["type"] != "A" {
			t.Errorf("the --names sync sent %s %s %v", r.method, r.path, r.body)
		}
	}
	if puts != len(lbIpv4s)-1 || posts != 1 {
		t.Fatalf("the --names sync sent %d updates and %d creates, want %d and 1", puts, posts, len(lbIpv4s)-1)
	}
}

// --names names cloudflare names the derivation produces, and limits a full
// run only: a name no domain derives, a route53 name, and a combination with
// --host, --country or --skip-host are refused.
func TestDnsNamesRefusals(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithLbIpv4Names())
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	for names, want := range map[string]string{
		"whodis.example.net,absent.example.net": "absent.example.net is not a name the derivation produces",
		"whodis.example.com":                    "whodis.example.com is under a route53 domain, and --names changes cloudflare zones only",
	} {
		limited, err := input.limitingNames(names)
		if err != nil {
			t.Fatal(err)
		}
		if _, err := dnsDomainsOfNames(domains, limited.OnlyNames); err == nil || !strings.Contains(err.Error(), want) {
			t.Errorf("--names=%s: %v, want %q", names, err, want)
		}
	}
	for _, limited := range []dnsPlanInput{{OnlyHost: "fern.example.com"}, {OnlyCountry: "RU"}, {SkipHost: "fern.example.com"}} {
		if _, err := limited.limitingNames("whodis.example.net"); err == nil {
			t.Errorf("--names with %s was taken", limited.scope())
		}
	}
	if unlimited, err := input.limitingNames(" "); err != nil || unlimited.OnlyNames != nil || unlimited.scopeRegistrar() != "" {
		t.Errorf("no --names: %v, %v", unlimited.OnlyNames, err)
	}
}

// A --names run plans and syncs the cloudflare zones only, and runs the
// preflight on exactly the addresses it would add at those names that the
// zone does not hold there. Here whodis.example.net holds every lb IPv4
// address of the services.yml before edge-9; the controller's vault names
// edge-9 now, so the run would add edge-9's address: it is refused, writing
// nothing, while the other lb hosts hold the file from before, and once the
// file is delivered it adds that one record and touches no other name. The
// route53 zones are skipped, and the provider never asked for them.
func TestDnsNamesSyncRunsThePreflightOnTheNamesNewAddresses(t *testing.T) {
	before, after := dnsPreflightFixtures(t)
	before = dnsWithLbIpv4Names(before)
	after = dnsWithLbIpv4Names(after)
	env := setupTestVault(t, []byte(after))
	input, err := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}.limitingNames("whodis.example.net")
	if err != nil {
		t.Fatal(err)
	}
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	// the lb set's IPv4 addresses but edge-9's
	zone := []map[string]any{}
	for i, address := range dnsLbSetIpv4s(t, findDnsDomain(t, domains, "example.net"), env) {
		if address != "198.51.100.63" {
			zone = append(zone, map[string]any{"id": fmt.Sprintf("w-%d", i), "type": "A", "name": "whodis.example.net", "content": address, "ttl": 120, "proxied": false, "comment": "warpctl dns " + env})
		}
	}
	if len(zone) == 0 || len(zone) == len(dnsLbSetIpv4s(t, findDnsDomain(t, domains, "example.net"), env)) {
		t.Fatalf("the zone holds %d addresses; want the lb set's but edge-9's", len(zone))
	}
	cloudflare, requests := newFakeCloudflareZoneOf(t, "example.net", "zone-net", zone)
	registrars := []string{}
	edges := &fakeDnsEdgeVaults{
		hostFiles: map[string][]byte{},
		vault: map[string]dnsVaultServices{
			dnsSha1([]byte(before)): {Rev: "vault 1111111", Data: []byte(before)},
			dnsSha1([]byte(after)):  {Rev: "the controller's vault", Data: []byte(after)},
		},
	}
	runner := &dnsRunner{
		input: input,
		provider: func(registrar string) (dnsProvider, error) {
			registrars = append(registrars, registrar)
			return cloudflare, nil
		},
		edges: func() (dnsEdgeVaults, error) { return edges, nil },
	}
	for _, host := range runner.lbHosts() {
		edges.hostFiles[host] = []byte(before)
	}
	edges.hostFiles["edge-9.example.com"] = []byte(after)
	writes := func() []fakeCloudflareRequest {
		found := []fakeCloudflareRequest{}
		for _, r := range *requests {
			if r.method != http.MethodGet {
				found = append(found, r)
			}
		}
		return found
	}

	err = runner.run(true)
	if err == nil || !strings.Contains(err.Error(), "dns sync refused") {
		t.Fatalf("the --names sync = %v, want the preflight's refusal of edge-9's address", err)
	}
	if edges.reads != 1 || 0 < len(writes()) {
		t.Fatalf("the refused sync read the hosts %d times and wrote %v", edges.reads, writes())
	}

	for host := range edges.hostFiles {
		edges.hostFiles[host] = []byte(after)
	}
	*requests = nil
	if err := runner.run(true); err != nil {
		t.Fatal(err)
	}
	got := writes()
	if len(got) != 1 || got[0].method != http.MethodPost || got[0].body["name"] != "whodis.example.net" || got[0].body["content"] != "198.51.100.63" || got[0].body["type"] != "A" {
		t.Fatalf("the delivered --names sync wrote %v, want edge-9's A record at whodis.example.net alone", got)
	}
	for _, registrar := range registrars {
		if registrar != "cloudflare" {
			t.Fatalf("a --names run asked for the %s provider", registrar)
		}
	}
}
