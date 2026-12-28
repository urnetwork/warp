package main

import (
	"context"
	"fmt"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
	"github.com/go-playground/assert/v2"
)

// --skip-host is a full run that holds one host out: a new edge already in
// services.yml whose front does not serve yet. Nothing of edge-3 is written or
// deleted, not even its legacy member, which is named for its router and
// carries no address, but references a health check of edge-3's address; that
// check stays too. Every other change of the full run applies.
func TestDnsRoute53SkipHostHoldsOneHost(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithDns)
	statusPath := "/synthetic-lb-hidden-prefix/status"
	lbHost := input.Env + "-lb.example.com"

	// the whole plan, to count what --skip-host holds back
	allDomains, err := dnsDerive(input)
	assert.Equal(t, err, nil)
	allProvider := &route53Provider{api: newFakeRoute53InManualState(statusPath, lbHost), ctx: context.Background()}
	all, err := allProvider.Plan(allDomains[0], input)
	assert.Equal(t, err, nil)

	input, err = input.skippingHost("edge-3")
	assert.Equal(t, err, nil)
	domains, err := dnsDerive(input)
	assert.Equal(t, err, nil)
	fake := newFakeRoute53InManualState(statusPath, lbHost)
	provider := &route53Provider{api: fake, ctx: context.Background()}
	planned, err := provider.Plan(domains[0], input)
	assert.Equal(t, err, nil)

	plan := []string{}
	for _, change := range planned {
		plan = append(plan, change.String())
		for _, held := range []string{"edge-3", "203.0.113.84", "203.0.113.85", "2001:db8:a0:5880:", "2001:db8:a0:5860:", "hc-legacy"} {
			if strings.Contains(change.What, held) {
				t.Errorf("--skip-host=edge-3 changes edge-3's record: %s", change)
			}
		}
	}
	planText := strings.Join(plan, "\n")
	// the rest of the full run: the service alias normalized, the other
	// hosts' members, and a stale check of no host
	for _, want := range []string{
		"- A api.example.com -> " + lbHost + " set=main-lb weight=100",
		"+ A api.example.com -> " + lbHost,
		"+ A " + lbHost + " 198.51.100.42 ttl=120 set=edge-0-ens2 weight=10 health-check",
		"+ A " + lbHost + " 203.0.113.91 ttl=120 set=edge-5-enp10s0f1np1",
		"- health check hc-stale http://[203.0.113.99]:80" + statusPath,
	} {
		if !strings.Contains(planText, want) {
			t.Errorf("plan lacks %q:\n%s", want, planText)
		}
	}
	held := len(all) - len(planned)
	assert.Equal(t, held > 0, true)
	notes := strings.Join(domains[0].Notes, "\n")
	assert.Equal(t, strings.Contains(notes, fmt.Sprintf("--skip-host=edge-3: %d other changes held back", held)), true)

	applied, err := provider.Apply(domains[0], input)
	assert.Equal(t, err, nil)
	assert.Equal(t, len(applied), len(planned))
	for _, change := range fake.changes {
		set := change.ResourceRecordSet
		name := aws.ToString(set.Name)
		setId := aws.ToString(set.SetIdentifier)
		if strings.HasPrefix(name, "edge-3") || strings.Contains(setId, "edge-3") {
			t.Errorf("--skip-host=edge-3 sent %s %s set=%s", change.Action, name, setId)
		}
		for _, record := range set.ResourceRecords {
			if v := aws.ToString(record.Value); v == "203.0.113.84" || v == "203.0.113.85" {
				t.Errorf("--skip-host=edge-3 wrote edge-3's address in %s", name)
			}
		}
	}
	for _, config := range fake.created {
		if a := aws.ToString(config.IPAddress); a == "203.0.113.84" || a == "203.0.113.85" {
			t.Errorf("--skip-host=edge-3 created a health check of %s", a)
		}
	}
	assert.Equal(t, fake.deleted, []string{"hc-stale"})
	assert.Equal(t, fake.holds(lbHost+".", types.RRTypeA), true)
}

// --skip-host limits a full run only, so it combines with neither --host nor
// --country, and it skips the cloudflare zones like they do.
func TestDnsSkipHostLimitsAFullRunOnly(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithDns)
	full, err := newDnsRunInput(input.Env, nil, input.ServicesConfig, "", "", "")
	assert.Equal(t, err, nil)
	skipping, err := full.skippingHost("edge-3")
	assert.Equal(t, err, nil)
	assert.Equal(t, skipping.SkipHost, "edge-3")
	assert.Equal(t, skipping.scope(), "--skip-host=edge-3")
	unchanged, err := full.skippingHost("")
	assert.Equal(t, err, nil)
	assert.Equal(t, unchanged.scope(), "")

	host, err := newDnsRunInput(input.Env, nil, input.ServicesConfig, "edge-0", "", "")
	assert.Equal(t, err, nil)
	if _, err := host.skippingHost("edge-3"); err == nil {
		t.Error("--host with --skip-host is accepted")
	}
	country, err := newDnsRunInput(input.Env, nil, input.ServicesConfig, "", "ru", "")
	if err != nil {
		// the fixture derives no multi answer: build the country input by hand
		country = dnsPlanInput{Env: input.Env, ServicesConfig: input.ServicesConfig, OnlyCountry: "RU"}
	}
	if _, err := country.skippingHost("edge-3"); err == nil {
		t.Error("--country with --skip-host is accepted")
	}
}
