package main

import (
	"context"
	"errors"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/go-playground/assert/v2"
)

// route53BatchOf maps each name|type|action the fake was sent to the batch
// that carried it.
func route53BatchOf(fake *fakeRoute53) map[string]int {
	batchOf := map[string]int{}
	for i, batch := range fake.batches {
		for _, change := range batch {
			set := change.ResourceRecordSet
			batchOf[aws.ToString(set.Name)+"|"+string(set.Type)+"|"+string(change.Action)] = i
		}
	}
	return batchOf
}

// The first `--host` publish of an edge's proxy names (2026-11-30): the
// expose alias name and its wildcard, which aliases the name, are both new.
// route53 refuses an alias whose target is created in the same batch
// ("Tried to create an alias that targets ... but that target was not
// found"), so the wildcard goes in a later batch, once the name is INSYNC.
func TestDnsRoute53WritesAnAliasAfterItsNewTarget(t *testing.T) {
	input := newDnsTestInput(t, func(servicesYaml string) string {
		servicesYaml = vyosFixtureWithProxyBesideEdge3(dnsFixtureWithDns(servicesYaml))
		return strings.Replace(servicesYaml, "expose_aliases:\n    - fern.example.com\n",
			"expose_aliases:\n    - edge-3.example.com\n    - \"*.edge-3.example.com\"\n    - fern.example.com\n", 1)
	})
	input.OnlyHost = "edge-3"
	domains, err := dnsDerive(input)
	assert.Equal(t, err, nil)
	fake := newFakeRoute53InManualState("/synthetic-lb-hidden-prefix/status", input.Env+"-lb.example.com")
	fake.checkAliasTargets = true
	provider := &route53Provider{api: fake, ctx: context.Background()}

	_, err = provider.Apply(domains[0], input)
	assert.Equal(t, err, nil)

	batchOf := route53BatchOf(fake)
	for _, rrType := range []string{"A", "AAAA"} {
		name, nameOk := batchOf["edge-3.example.com.|"+rrType+"|UPSERT"]
		wildcard, wildcardOk := batchOf["*.edge-3.example.com.|"+rrType+"|UPSERT"]
		assert.Equal(t, nameOk, true)
		assert.Equal(t, wildcardOk, true)
		assert.Equal(t, name < wildcard, true)
	}
	assert.Equal(t, len(fake.batches), 2)
	assert.Equal(t, fake.holds("*.edge-3.example.com.", types.RRTypeA), true)
	assert.Equal(t, fake.holds("*.edge-3.example.com.", types.RRTypeAaaa), true)
	// the run waited for the first pass before sending the aliases
	assert.Equal(t, fake.getChanges, []string{"/change/C1"})
}

// The full sync from the manual state. An alias to a target the zone already
// holds goes with the first pass, even when the run changes the target: the
// api name trades its weighted set for a simple alias to the lb set in one
// batch, so it never goes missing. The lb set gets its first AAAA members, so
// the AAAA alias of the wildcard waits for them.
func TestDnsRoute53FullSyncWritesAliasesAfterTheirTargets(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithDns)
	domains, err := dnsDerive(input)
	assert.Equal(t, err, nil)
	lbHost := input.Env + "-lb.example.com"
	fake := newFakeRoute53InManualState("/synthetic-lb-hidden-prefix/status", lbHost)
	fake.checkAliasTargets = true
	provider := &route53Provider{api: fake, ctx: context.Background()}

	_, err = provider.Apply(domains[0], input)
	assert.Equal(t, err, nil)

	batchOf := route53BatchOf(fake)
	assert.Equal(t, batchOf["api.example.com.|A|DELETE"], 0)
	assert.Equal(t, batchOf["api.example.com.|A|UPSERT"], 0)
	assert.Equal(t, batchOf[lbHost+".|AAAA|UPSERT"], 0)
	assert.Equal(t, batchOf["*.connect.example.com.|AAAA|UPSERT"], 1)
	assert.Equal(t, len(fake.batches), 2)
}

// The fake refuses, as route53 does, an alias and its new target in one batch.
func TestDnsRoute53FakeRefusesAnAliasWithItsTargetInOneBatch(t *testing.T) {
	fake := &fakeRoute53{zone: "Z1", checkAliasTargets: true}
	upserts := []*route53Rrset{
		{Name: "edge-3.example.com", Type: "A", Ttl: 60, Values: []string{"203.0.113.85"}},
		{Name: "*.edge-3.example.com", Type: "A", AliasTarget: "edge-3.example.com"},
	}
	changes := []types.Change{}
	for _, rrset := range upserts {
		changes = append(changes, types.Change{Action: types.ChangeActionUpsert, ResourceRecordSet: route53RecordSet(rrset, "Z1", nil)})
	}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	_, err := provider.changeRecordSets("Z1", "main", changes)
	var invalid *types.InvalidChangeBatch
	assert.Equal(t, errors.As(err, &invalid), true)
	assert.Equal(t, len(fake.rrsets), 0)
}

// Passes: a chain of new aliases takes one pass per link; every non-alias
// set, an alias whose target the run does not write, and one whose target
// the zone keeps, go first; an alias waits for all the weighted members of a
// new target; a cycle goes last.
func TestDnsRoute53UpsertPasses(t *testing.T) {
	a := &route53Rrset{Name: "a.example.com", Type: "A", Values: []string{"203.0.113.1"}}
	b := &route53Rrset{Name: "b.example.com", Type: "A", AliasTarget: "a.example.com"}
	c := &route53Rrset{Name: "c.example.com", Type: "A", AliasTarget: "b.example.com"}
	d := &route53Rrset{Name: "d.example.com", Type: "A", AliasTarget: "existing.example.com"}
	member1 := &route53Rrset{Name: "lb.example.com", Type: "A", SetId: "m1", Weight: 10, Values: []string{"203.0.113.2"}}
	member2 := &route53Rrset{Name: "lb.example.com", Type: "A", SetId: "m2", Weight: 10, Values: []string{"203.0.113.3"}}
	e := &route53Rrset{Name: "e.example.com", Type: "A", AliasTarget: "lb.example.com"}
	// an AAAA alias to a name this run writes only as A
	f := &route53Rrset{Name: "f.example.com", Type: "AAAA", AliasTarget: "a.example.com"}

	// an alias to a target the zone holds before the run, which the run
	// changes, and one to a target whose only set the run deletes
	kept := &route53Rrset{Name: "kept.example.com", Type: "A", Values: []string{"203.0.113.4"}}
	g := &route53Rrset{Name: "g.example.com", Type: "A", AliasTarget: "kept.example.com"}
	replaced := &route53Rrset{Name: "replaced.example.com", Type: "A", SetId: "new", Weight: 10, Values: []string{"203.0.113.5"}}
	h := &route53Rrset{Name: "h.example.com", Type: "A", AliasTarget: "replaced.example.com"}

	passes := route53UpsertPasses([]*route53Rrset{c, b, e, a, d, member1, f, member2, g, kept, h, replaced}, map[string]bool{"kept.example.com|A": true})
	assert.Equal(t, len(passes), 3)
	assert.Equal(t, passes[0], []*route53Rrset{a, d, member1, f, member2, g, kept, replaced})
	assert.Equal(t, passes[1], []*route53Rrset{b, e, h})
	assert.Equal(t, passes[2], []*route53Rrset{c})

	x := &route53Rrset{Name: "x.example.com", Type: "A", AliasTarget: "y.example.com"}
	y := &route53Rrset{Name: "y.example.com", Type: "A", AliasTarget: "x.example.com"}
	cycle := route53UpsertPasses([]*route53Rrset{a, x, y}, nil)
	assert.Equal(t, len(cycle), 2)
	assert.Equal(t, cycle[0], []*route53Rrset{a})
	assert.Equal(t, cycle[1], []*route53Rrset{x, y})

	assert.Equal(t, len(route53UpsertPasses(nil, nil)), 0)
}

// Deletes go aliases first, so a delete split across batches never removes
// a target before an alias to it.
func TestDnsRoute53DeleteOrder(t *testing.T) {
	target := &route53Rrset{Name: "edge-3.example.com", Type: "A", Values: []string{"203.0.113.85"}}
	other := &route53Rrset{Name: "edge-3-ens1np0.example.com", Type: "A", Values: []string{"203.0.113.84"}}
	alias := &route53Rrset{Name: "*.edge-3.example.com", Type: "A", AliasTarget: "edge-3.example.com"}
	alias6 := &route53Rrset{Name: "*.edge-3.example.com", Type: "AAAA", AliasTarget: "edge-3.example.com"}
	ordered := route53DeleteOrder([]*route53Rrset{target, alias, other, alias6})
	assert.Equal(t, ordered, []*route53Rrset{alias, alias6, target, other})
}
