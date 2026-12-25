package main

// The names of an exposed service that the fronts of only some lb set members
// serve: an lb fronts only the services on its own host, so a member on a
// host that does not run the service answers its names with the default
// server's 404.

import (
	"context"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/go-playground/assert/v2"
)

// The dns fixture with edge-5 running only svc-c (host_services), so its
// front serves no web name. The other members run every service.
func dnsFixtureWithoutWebOnEdge5(servicesYaml string) string {
	servicesYaml = dnsFixtureWithDns(servicesYaml)
	// the first host_services block is the latest version's
	return strings.Replace(servicesYaml, "    host_services:\n        fern.example.com:\n",
		"    host_services:\n        edge-5.example.com:\n            - svc-c\n        fern.example.com:\n", 1)
}

// edge-5's lb interface addresses in the fixture
var dnsEdge5Addresses = []string{"203.0.113.91", "2001:db8:a0:5930:200:5eff:fe00:5317"}

// The lb set members of the fixture whose fronts serve web: all but edge-5's.
var dnsWebMembers = []dnsMember{
	{Id: "edge-0-ens2", Ipv4: "198.51.100.42", Ipv6: "2001:db8:a1:5200:200:5eff:fe00:531a", Weight: 10},
	{Id: "edge-3-ens1np0", Ipv4: "203.0.113.84", Ipv6: "2001:db8:a0:5880:200:5eff:fe00:5320", Weight: 100},
	{Id: "edge-3-ens2np1", Ipv4: "203.0.113.85", Ipv6: "2001:db8:a0:5860:200:5eff:fe00:5321", Weight: 100},
	{Id: "legacy-0-ens2", Ipv4: "198.51.100.62", Ipv6: "2001:db8:a1:52:200:5eff:fe00:531a", Weight: 100},
}

// The root cause of 2026-12-17: a new edge joined the lb set without one
// exposed service (host_services), and every name of that service, an alias
// of the whole lb set, resolved to the new edge's front for its share of the
// answers, which served none of them and answered 404. Every name of a
// service the fronts of only some members serve now resolves only to those
// members: `<env>-<service>` (and each env alias's) is a set of them, with
// their weights, and the service's aliases alias it, one family per -v4/-v6
// name, on the primary domain and on another domain alike. The lb set and the
// names of the services every member serves are as before.
func TestDnsServiceNamesResolveOnlyToMembersWhoseFrontServesTheService(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithoutWebOnEdge5)
	input.EnvAliases = []string{"prod"}
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	env := input.Env
	if len(domains) != 2 {
		t.Fatalf("domains = %d", len(domains))
	}

	webIpv4s, webIpv6s := []string{}, []string{}
	for _, member := range dnsWebMembers {
		webIpv4s = append(webIpv4s, member.Ipv4)
		webIpv6s = append(webIpv6s, member.Ipv6)
	}
	sort.Strings(webIpv4s)
	sort.Strings(webIpv6s)

	webNames := 0
	for _, domain := range domains {
		byName := map[string]*dnsName{}
		for _, name := range domain.Names {
			byName[name.Name] = name
		}
		for _, name := range domain.Names {
			if !strings.HasPrefix(name.Source, "service web") {
				continue
			}
			webNames++
			ipv4s, ipv6s := dnsResolve(name, byName, 0)
			for _, address := range append(append([]string{}, ipv4s...), ipv6s...) {
				if slices.Contains(dnsEdge5Addresses, address) {
					t.Errorf("%s (%s) resolves to %s, edge-5's front, which serves no web name", name.Name, name.Source, address)
				}
			}
			ipv4s = append([]string{}, ipv4s...)
			ipv6s = append([]string{}, ipv6s...)
			sort.Strings(ipv4s)
			sort.Strings(ipv6s)
			if name.HasIpv4 && !slices.Equal(ipv4s, webIpv4s) {
				t.Errorf("%s ipv4 = %v, want every member whose front serves web %v", name.Name, ipv4s, webIpv4s)
			}
			if name.HasIpv6 && !slices.Equal(ipv6s, webIpv6s) {
				t.Errorf("%s ipv6 = %v, want every member whose front serves web %v", name.Name, ipv6s, webIpv6s)
			}
		}
	}
	// env-web, prod-web and four aliases on the primary domain (two are
	// unmanaged), and env-web and three aliases on the other domain
	if webNames != 10 {
		t.Errorf("%d web names derived, want 10", webNames)
	}

	com, net := domains[0], domains[1]
	for _, name := range []*dnsName{
		findDnsName(t, com, env+"-web.example.com"),
		findDnsName(t, com, "prod-web.example.com"),
		findDnsName(t, net, env+"-web.example.net"),
	} {
		if name.Kind != dnsLbSet || !name.HasIpv4 || !name.HasIpv6 {
			t.Errorf("%s = %+v, want a set of both families", name.Name, name)
		}
		assert.Equal(t, name.Members, dnsWebMembers)
	}
	for name, want := range map[string]struct {
		target  string
		hasIpv4 bool
		hasIpv6 bool
	}{
		"api.example.com":       {env + "-web.example.com", true, true},
		"api-v4.example.com":    {env + "-web.example.com", true, false},
		"api-v6.example.com":    {env + "-web.example.com", false, true},
		"*.connect.example.com": {env + "-web.example.com", true, true},
		"www.example.net":       {env + "-web.example.net", true, true},
		"www-v6.example.net":    {env + "-web.example.net", false, true},
	} {
		domain := com
		if strings.HasSuffix(name, ".example.net") {
			domain = net
		}
		derived := findDnsName(t, domain, name)
		if derived.Kind != dnsAliasTo || derived.Target != want.target || derived.HasIpv4 != want.hasIpv4 || derived.HasIpv6 != want.hasIpv6 {
			t.Errorf("%s = %+v, want an alias of %s with families %v/%v", name, derived, want.target, want.hasIpv4, want.hasIpv6)
		}
	}

	// the lb set keeps every member, and the services every member serves,
	// or none does (proxy, only on the transparent host), keep its alias
	assert.Equal(t, len(findDnsName(t, com, env+"-lb.example.com").Members), 5)
	assert.Equal(t, len(findDnsName(t, net, env+"-lb.example.net").Members), 5)
	for _, name := range []string{env + "-svc-c.example.com", env + "-proxy.example.com", "prod-svc-c.example.com"} {
		derived := findDnsName(t, com, name)
		if derived.Kind != dnsAliasTo || !strings.HasSuffix(derived.Target, "-lb.example.com") {
			t.Errorf("%s = %+v, want an alias of the lb set", name, derived)
		}
	}
}

// The route53 records of such a service: `<env>-<service>` as one weighted
// set per serving member, each with the health check its lb set member has
// (the same check, not a new one), and the cloudflare records of another
// domain's alias without the member that does not serve it.
func TestDnsServiceSetRecordsReuseTheLbSetHealthChecks(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithoutWebOnEdge5)
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	env := input.Env
	rrsets, err := route53Desired(domains[0], input)
	if err != nil {
		t.Fatal(err)
	}
	lbChecks := map[string]string{}
	for _, rrset := range rrsets {
		if rrset.Name == env+"-lb.example.com" {
			lbChecks[rrset.Type+"|"+rrset.SetId] = rrset.HealthCheck.key()
		}
	}
	webSets := []string{}
	for _, rrset := range rrsets {
		if rrset.Name != env+"-web.example.com" {
			continue
		}
		webSets = append(webSets, rrset.Type+"|"+rrset.SetId)
		if rrset.HealthCheck == nil || rrset.HealthCheck.key() != lbChecks[rrset.Type+"|"+rrset.SetId] {
			t.Errorf("%s %s set %s health check = %+v, want the lb set member's", rrset.Name, rrset.Type, rrset.SetId, rrset.HealthCheck)
		}
	}
	sort.Strings(webSets)
	assert.Equal(t, webSets, []string{
		"AAAA|edge-0-ens2", "AAAA|edge-3-ens1np0", "AAAA|edge-3-ens2np1", "AAAA|legacy-0-ens2",
		"A|edge-0-ens2", "A|edge-3-ens1np0", "A|edge-3-ens2np1", "A|legacy-0-ens2",
	})

	for _, record := range cloudflareDesired(domains[1], input) {
		if slices.Contains(dnsEdge5Addresses, record.Content) && record.Name != env+"-lb.example.net" {
			t.Errorf("cloudflare %s %s holds edge-5's address", record.Type, record.Name)
		}
	}
}

// A sync after a service leaves one member's host: the zone, in sync with
// the lb set aliases, gets the service's weighted sets in place of its
// aliases, deletes first in the same batch, with the members' existing health
// checks and no new one; the aliases of the service's name follow once the
// sets are in, and a second sync changes nothing.
func TestDnsRoute53SyncMovesAServiceNameOffAMemberThatDoesNotServeIt(t *testing.T) {
	servicesYaml, err := os.ReadFile(filepath.Join("testdata", "services-vyos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	env := setupTestVault(t, []byte(dnsFixtureWithDns(string(servicesYaml))))
	beforeInput := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}
	fake := &fakeRoute53{zone: "Z1", checkAliasTargets: true}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	beforeDomains, err := dnsDerive(beforeInput)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := provider.Apply(beforeDomains[0], beforeInput); err != nil {
		t.Fatal(err)
	}
	checksBefore := len(fake.created)
	webName := env + "-web.example.com."
	for _, set := range fake.rrsets {
		if aws.ToString(set.Name) == webName && (set.AliasTarget == nil || aws.ToString(set.AliasTarget.DNSName) != env+"-lb.example.com.") {
			t.Fatalf("before: %s %s is not an alias of the lb set", webName, set.Type)
		}
	}

	vaultFile := filepath.Join(os.Getenv("WARP_HOME"), "vault", env, "services.yml")
	if err := os.WriteFile(vaultFile, []byte(dnsFixtureWithoutWebOnEdge5(string(servicesYaml))), 0644); err != nil {
		t.Fatal(err)
	}
	input := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	fake.batches = nil
	if _, err := provider.Apply(domains[0], input); err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, len(fake.created), checksBefore)

	webSets := []string{}
	for _, set := range fake.rrsets {
		if aws.ToString(set.Name) != webName {
			continue
		}
		if set.SetIdentifier == nil || set.HealthCheckId == nil || set.AliasTarget != nil {
			t.Errorf("after: %s %s = %+v, want a weighted member set with a health check", webName, set.Type, set)
			continue
		}
		webSets = append(webSets, string(set.Type)+"|"+aws.ToString(set.SetIdentifier))
	}
	sort.Strings(webSets)
	assert.Equal(t, webSets, []string{
		"AAAA|edge-0-ens2", "AAAA|edge-3-ens1np0", "AAAA|edge-3-ens2np1", "AAAA|legacy-0-ens2",
		"A|edge-0-ens2", "A|edge-3-ens1np0", "A|edge-3-ens2np1", "A|legacy-0-ens2",
	})
	for _, set := range fake.rrsets {
		if aws.ToString(set.Name) == "api.example.com." && (set.AliasTarget == nil || aws.ToString(set.AliasTarget.DNSName) != webName) {
			t.Errorf("after: api.example.com %s = %+v, want an alias of %s", set.Type, set, webName)
		}
	}
	// the alias deletes go in the first batch with the sets that replace them
	batchOf := route53BatchOf(fake)
	assert.Equal(t, batchOf[webName+"|A|DELETE"], 0)
	assert.Equal(t, batchOf[webName+"|A|UPSERT"], 0)
	assert.Equal(t, batchOf["api.example.com.|A|UPSERT"], 1)

	again, err := provider.Plan(domains[0], input)
	if err != nil {
		t.Fatal(err)
	}
	assert.Equal(t, len(again), 0)
}
