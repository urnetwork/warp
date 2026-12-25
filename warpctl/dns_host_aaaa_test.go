package main

import (
	"context"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

// When an interface's ipv6 is dropped from services.yml while its ipv4 stays
// (an address the upstream does not route yet), `dns sync --host` deletes the
// host's AAAA sets at that interface's name and lb set member, and holds every
// other delete: an AAAA member whose A member the derivation no longer has is
// part of the reviewed plan, not of this run.
func TestDnsRoute53HostDeletesADroppedIpv6(t *testing.T) {
	input := newDnsTestInput(t, func(servicesYaml string) string {
		servicesYaml = dnsFixtureWithDns(servicesYaml)
		return strings.Replace(servicesYaml, "                    ipv6: \"2001:db8:a0:5860:200:5eff:fe00:5321\"\n", "", 1)
	})
	input.OnlyHost = "edge-3"
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	lbHost := input.Env + "-lb.example.com"
	statusPath := "/synthetic-lb-hidden-prefix/status"
	aaaa := func(name string, setId string, value string) types.ResourceRecordSet {
		rrset := types.ResourceRecordSet{Name: aws.String(name + "."), Type: types.RRTypeAaaa, TTL: aws.Int64(120),
			ResourceRecords: []types.ResourceRecord{{Value: aws.String(value)}}}
		if setId != "" {
			rrset.SetIdentifier = aws.String(setId)
			rrset.Weight = aws.Int64(50)
		}
		return rrset
	}
	fake := &fakeRoute53{
		zone: "Z1",
		rrsets: []types.ResourceRecordSet{
			{Name: aws.String("edge-3-ens2np1.example.com."), Type: types.RRTypeA, TTL: aws.Int64(120), ResourceRecords: []types.ResourceRecord{{Value: aws.String("203.0.113.85")}}},
			aaaa("edge-3-ens2np1.example.com", "", "2001:db8:a0:5860:200:5eff:fe00:5321"),
			aaaa(lbHost, "edge-3-ens2np1", "2001:db8:a0:5860:200:5eff:fe00:5321"),
			// a member of an interface the derivation no longer has: held
			aaaa(lbHost, "edge-3-ens7np7", "2001:db8:a0:5870:200:5eff:fe00:5399"),
		},
		healthChecks: []types.HealthCheck{route53HealthCheckFixture("hc-keep", types.HealthCheckTypeHttp, "203.0.113.85", statusPath, lbHost)},
	}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	planned, err := provider.Plan(domains[0], input)
	if err != nil {
		t.Fatal(err)
	}
	deletes := []string{}
	for _, change := range planned {
		if change.Op == "-" {
			deletes = append(deletes, change.What)
		}
	}
	if len(deletes) != 2 {
		t.Fatalf("deletes = %v, want the two AAAA sets of edge-3 ens2np1", deletes)
	}
	for _, what := range deletes {
		if !strings.HasPrefix(what, "AAAA ") || !strings.Contains(what, "2001:db8:a0:5860:200:5eff:fe00:5321") {
			t.Fatalf("unexpected delete %s", what)
		}
		if strings.Contains(what, "edge-3-ens7np7") || strings.Contains(what, "5870:") {
			t.Fatalf("the member of a removed interface was deleted: %s", what)
		}
	}
	if !strings.Contains(strings.Join(domains[0].Notes, "\n"), "--host=edge-3:") {
		t.Fatalf("no held note: %v", domains[0].Notes)
	}

	if _, err := provider.Apply(domains[0], input); err != nil {
		t.Fatal(err)
	}
	deleted := 0
	for _, change := range fake.changes {
		if change.Action == types.ChangeActionDelete {
			deleted++
			if change.ResourceRecordSet.Type != types.RRTypeAaaa || !strings.HasPrefix(aws.ToString(change.ResourceRecordSet.Name), "edge-3-ens2np1.") && aws.ToString(change.ResourceRecordSet.SetIdentifier) != "edge-3-ens2np1" {
				t.Fatalf("deleted %s %s set=%s", change.ResourceRecordSet.Type, aws.ToString(change.ResourceRecordSet.Name), aws.ToString(change.ResourceRecordSet.SetIdentifier))
			}
		}
	}
	if deleted != 2 || len(fake.deleted) != 0 {
		t.Fatalf("applied %d set deletes and %d health check deletes, want 2 and 0", deleted, len(fake.deleted))
	}
}
