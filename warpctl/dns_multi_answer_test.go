package main

// Tests of the multi answer (dns.go, dns_route53.go): to resolvers in a
// multi-answer country, route53 answers the names the platform's clients dial
// with the heaviest lb fronts at once, up to eight (a multivalue answer, each
// front with its own health check), and with the weighted lb set everywhere
// else. A --country run changes that answer and nothing else, and its undo
// puts back what the names held.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

// The dns fixture (dnsFixtureWithDns) with the services whose names clients
// dial: api and connect, each exposed under its own names, which the web
// service carries in the plain fixture.
func dnsMultiAnswerServicesYaml(t *testing.T, servicesYaml string) string {
	t.Helper()
	servicesYaml = dnsFixtureWithDns(servicesYaml)
	servicesYaml = lbAltEdgeReplace(t, servicesYaml,
		"                - api.example.com\n                - api-v4.example.com\n                - api-v6.example.com\n                - \"*.connect.example.com\"\n",
		"",
	)
	// the web service of the latest version, then api and connect beside it
	return lbAltEdgeReplace(t, servicesYaml,
		"                - www-v6.example.net\n            ports:\n                - 80\n            blocks:\n                - g1: 1\n        svc-c:\n",
		"                - www-v6.example.net\n            ports:\n                - 80\n            blocks:\n                - g1: 1\n"+
			"        api:\n            expose_aliases:\n                - api.example.com\n                - api-v4.example.com\n                - api-v6.example.com\n                - auth.example.com\n            ports:\n                - 80\n            blocks:\n                - g1: 1\n"+
			"        connect:\n            websocket: true\n            expose_aliases:\n                - connect.example.com\n                - \"*.connect.example.com\"\n                - connect-v4.example.com\n                - connect-v6.example.com\n            ports:\n                - 80\n            blocks:\n                - g1: 1\n"+
			"        svc-c:\n",
	)
}

// The names of dnsMultiAnswerServicesYaml whose A answer the multi answer
// splits: the api and connect expose aliases that carry A. The -v6 names
// carry none, and the services' own <env>- names are not expose aliases.
var dnsMultiAnswerSplitNames = []string{
	"*.connect.example.com",
	"api-v4.example.com",
	"api.example.com",
	"auth.example.com",
	"connect-v4.example.com",
	"connect.example.com",
}

// The derivation of dnsMultiAnswerServicesYaml with the given multi-answer
// countries.
func newDnsMultiAnswerTestInput(t *testing.T, countries []string) (dnsPlanInput, *dnsDomain) {
	t.Helper()
	input := newDnsTestInput(t, func(servicesYaml string) string {
		return dnsMultiAnswerServicesYaml(t, servicesYaml)
	})
	input.MultiAnswerCountries = countries
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	if !domains[0].Primary || domains[0].Registrar != "route53" {
		t.Fatalf("domains = %+v", domains)
	}
	return input, domains[0]
}

// The route53 sets of a domain by key.
func dnsMultiAnswerDesired(t *testing.T, domain *dnsDomain, input dnsPlanInput) map[string]*route53Rrset {
	t.Helper()
	rrsets, err := route53Desired(domain, input)
	if err != nil {
		t.Fatal(err)
	}
	byKey := map[string]*route53Rrset{}
	for _, rrset := range rrsets {
		if _, ok := byKey[rrset.key()]; ok {
			t.Fatalf("%s is rendered twice", rrset.key())
		}
		byKey[rrset.key()] = rrset
	}
	return byKey
}

// The RU answer of every name clients dial is one multivalue answer of the lb
// fronts, here all five (dnsMultiAnswerMembers keeps the eight heaviest): one
// A set per front, each with its front's address and the very health check
// its weighted lb member has, so route53 answers with every healthy one. Every
// other location keeps the alias of the weighted lb set.
func TestDnsMultiAnswerGivesRussiaTheLbFrontsInOneAnswer(t *testing.T) {
	input, com := newDnsMultiAnswerTestInput(t, []string{"ru"})
	env := input.Env
	lbName := env + "-lb.example.com"
	multiName := env + "-lb-multi.example.com"

	lb := findDnsName(t, com, lbName)
	multi := findDnsName(t, com, multiName)
	if multi.Kind != dnsMultiAnswer || !reflect.DeepEqual(multi.Members, lb.Members) || !multi.HasIpv4 || multi.HasIpv6 {
		t.Fatalf("multi answer = %+v, want the lb members %+v, A only", multi, lb.Members)
	}
	for _, name := range dnsMultiAnswerSplitNames {
		derived := findDnsName(t, com, name)
		if derived.Kind != dnsAliasTo || derived.Target != lbName || !reflect.DeepEqual(derived.MultiAnswerCountries, []string{"RU"}) || derived.MultiAnswerTarget != multiName {
			t.Errorf("%s = %+v, want an alias of %s with RU -> %s", name, derived, lbName, multiName)
		}
	}
	// neither names without A, nor the services' own names, nor names of
	// other services, nor the host-pinned alt names
	for _, name := range []string{"api-v6.example.com", "connect-v6.example.com", env + "-api.example.com", env + "-connect.example.com", env + "-web.example.com", "alt.example.com", "alt-v4.example.com", env + "-lb-v4.example.com"} {
		if derived := findDnsName(t, com, name); 0 < len(derived.MultiAnswerCountries) || derived.MultiAnswerTarget != "" {
			t.Errorf("%s = %+v, want no multi answer", name, derived)
		}
	}

	byKey := dnsMultiAnswerDesired(t, com, input)
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		t.Fatal(err)
	}
	multiAddresses := []string{}
	for _, member := range lb.Members {
		multiSet := byKey[multiName+"|A|"+member.Id]
		lbSet := byKey[lbName+"|A|"+member.Id]
		if multiSet == nil || lbSet == nil {
			t.Fatalf("member %s: multi %v, lb %v", member.Id, multiSet, lbSet)
		}
		if !multiSet.MultiValue || multiSet.Weight != 0 || multiSet.GeoLocation != "" || multiSet.AliasTarget != "" || multiSet.Ttl != 120 || !reflect.DeepEqual(multiSet.Values, []string{member.Ipv4}) {
			t.Errorf("multi member %s = %s, want %s alone, multivalue, ttl 120", member.Id, multiSet, member.Ipv4)
		}
		// the health check of the front, the one its weighted member has:
		// HTTPS with SNI on 443, as the sync makes every lb member's
		wantCheck := route53HealthCheckConfig{Type: route53HealthCheckType, Address: member.Ipv4, Port: route53HealthCheckPort, Path: statusPath, Host: lbName, EnableSni: true, Name: "A-" + member.Id}
		if multiSet.HealthCheck == nil || *multiSet.HealthCheck != wantCheck || *lbSet.HealthCheck != wantCheck {
			t.Errorf("multi member %s checks %+v, lb member %+v, want both %+v", member.Id, multiSet.HealthCheck, lbSet.HealthCheck, wantCheck)
		}
		multiAddresses = append(multiAddresses, multiSet.Values[0])
	}
	sort.Strings(multiAddresses)
	if len(multiAddresses) != 5 || len(lb.Members) != 5 {
		t.Fatalf("the RU answer has %d addresses %v, want the 5 lb fronts", len(multiAddresses), multiAddresses)
	}
	for key, rrset := range byKey {
		if rrset.Name == multiName && (rrset.Type != "A" || !slices.Contains(multiAddresses, rrset.Values[0])) {
			t.Errorf("%s = %s, want only the A sets of the lb fronts", key, rrset)
		}
	}

	for _, name := range dnsMultiAnswerSplitNames {
		ru := byKey[name+"|A|ru"]
		if ru == nil || ru.GeoLocation != "RU" || ru.AliasTarget != multiName || ru.Weight != 0 || ru.MultiValue || ru.HealthCheck != nil {
			t.Errorf("%s RU = %v, want an alias of %s for RU", name, ru, multiName)
		}
		geoDefault := byKey[name+"|A|default"]
		if geoDefault == nil || geoDefault.GeoLocation != "*" || geoDefault.AliasTarget != lbName || geoDefault.Weight != 0 || geoDefault.HealthCheck != nil {
			t.Errorf("%s default = %v, want an alias of %s for every other location", name, geoDefault, lbName)
		}
		if byKey[name+"|A|"] != nil {
			t.Errorf("%s keeps a simple A set beside its geolocation sets", name)
		}
		// the AAAA answer is not split
		if aaaa := byKey[name+"|AAAA|"]; aaaa != nil && (aaaa.AliasTarget != lbName || aaaa.GeoLocation != "") {
			t.Errorf("%s AAAA = %s, want the plain alias of %s", name, aaaa, lbName)
		}
	}
}

// Without the multi answer the derivation is as it was, and with it every set
// but the A sets of the split names is unchanged: the lb set, its health
// checks, the AAAA answers, every other name, and the other domain. A split
// name's default location aliases what its A set aliased.
func TestDnsMultiAnswerLeavesEveryOtherAnswerUnchanged(t *testing.T) {
	plainInput, plainCom := newDnsMultiAnswerTestInput(t, nil)
	for _, derived := range plainCom.Names {
		if derived.Kind == dnsMultiAnswer || 0 < len(derived.MultiAnswerCountries) {
			t.Fatalf("with no multi-answer country %s = %+v", derived.Name, derived)
		}
	}
	plain := dnsMultiAnswerDesired(t, plainCom, plainInput)

	input, com := newDnsMultiAnswerTestInput(t, []string{"RU"})
	split := dnsMultiAnswerDesired(t, com, input)
	multiName := input.Env + "-lb-multi.example.com"

	for key, plainSet := range plain {
		splitSet, ok := split[key]
		if slices.Contains(dnsMultiAnswerSplitNames, plainSet.Name) && plainSet.Type == "A" {
			if ok {
				t.Errorf("%s stays beside the geolocation sets", key)
			}
			if geoDefault := split[plainSet.Name+"|A|default"]; geoDefault == nil || geoDefault.AliasTarget != plainSet.AliasTarget {
				t.Errorf("%s default = %v, want the alias of %s", plainSet.Name, geoDefault, plainSet.AliasTarget)
			}
			continue
		}
		if !ok || !reflect.DeepEqual(splitSet, plainSet) {
			t.Errorf("%s = %v, want it unchanged: %v", key, splitSet, plainSet)
		}
	}
	for key, splitSet := range split {
		if _, ok := plain[key]; ok {
			continue
		}
		if splitSet.Name == multiName || ((splitSet.SetId == "default" || splitSet.SetId == "ru") && slices.Contains(dnsMultiAnswerSplitNames, splitSet.Name)) {
			continue
		}
		t.Errorf("%s = %s is new, and is neither the multi answer nor a split", key, splitSet)
	}

	// the other domain, on cloudflare, carries no multi answer
	plainDomains, err := dnsDerive(plainInput)
	if err != nil {
		t.Fatal(err)
	}
	splitDomains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(cloudflareDesired(splitDomains[1], input), cloudflareDesired(plainDomains[1], plainInput)) {
		t.Error("the multi answer changed the cloudflare domain")
	}
	for _, derived := range splitDomains[1].Names {
		if derived.Kind == dnsMultiAnswer || 0 < len(derived.MultiAnswerCountries) {
			t.Errorf("%s = %+v on cloudflare", derived.Name, derived)
		}
	}
}

// connect is the lb_alt service with every front lb_alt: its alt names alias
// the lb set, and clients dial them, so their A answer is split too. With
// lb_alt on one interface only, an alt name is a weighted set of its own
// (TestDnsLbAltMixedHostGetsAWeightedSet), which the multi answer leaves
// alone.
func TestDnsMultiAnswerSplitsTheAltNamesThatAliasTheLbSet(t *testing.T) {
	for _, allLbAlt := range []bool{true, false} {
		interfaces := lbAltVyosInterfaces{ens1np0: true}
		if allLbAlt {
			interfaces = lbAltVyosInterfaces{connectDefault: true}
		}
		input := newDnsTestInput(t, func(servicesYaml string) string {
			return lbAltDnsServicesYaml(t, servicesYaml, interfaces)
		})
		input.MultiAnswerCountries = []string{"RU"}
		domains, err := dnsDerive(input)
		if err != nil {
			t.Fatal(err)
		}
		com := domains[0]
		for _, name := range []string{"alt.example.com", "alt-v4.example.com"} {
			derived := findDnsName(t, com, name)
			if split := 0 < len(derived.MultiAnswerCountries); split != allLbAlt {
				t.Errorf("all lb_alt %v: %s = %+v, want split %v", allLbAlt, name, derived, allLbAlt)
			}
		}
		if alt6 := findDnsName(t, com, "alt-v6.example.com"); 0 < len(alt6.MultiAnswerCountries) {
			t.Errorf("all lb_alt %v: alt-v6 = %+v carries no A to split", allLbAlt, alt6)
		}
		hasMulti := false
		for _, derived := range com.Names {
			hasMulti = hasMulti || derived.Kind == dnsMultiAnswer
		}
		// the fixture's web service carries no client names, so the alt names
		// are the only split
		if hasMulti != allLbAlt {
			t.Errorf("all lb_alt %v: multi answer derived %v", allLbAlt, hasMulti)
		}
	}
}

// The multi answer carries the fronts at least as heavy as the eighth
// heaviest, in the lb set's order. Main's twelve (two of 150, six of 50, four
// 1G links of 10 behind an EdgeRouter 4) give the eight heavy ones, so every
// answer holds all eight and the lowest address of an answer, which takes
// connect's first dial, is never a 1G link. Ties at the cut all stay, and a
// set of eight or fewer is kept whole.
func TestDnsMultiAnswerMembersAreTheHeaviestFronts(t *testing.T) {
	members := func(weights ...int) []dnsMember {
		lbMembers := []dnsMember{}
		for i, weight := range weights {
			lbMembers = append(lbMembers, dnsMember{Id: fmt.Sprintf("m%02d", i), Ipv4: fmt.Sprintf("192.0.2.%d", i+1), Weight: weight})
		}
		return lbMembers
	}
	ids := func(lbMembers []dnsMember) []string {
		memberIds := []string{}
		for _, member := range lbMembers {
			memberIds = append(memberIds, member.Id)
		}
		return memberIds
	}
	mainFronts := members(10, 10, 150, 150, 10, 10, 50, 50, 50, 50, 50, 50)
	if got := ids(dnsMultiAnswerMembers(mainFronts)); !reflect.DeepEqual(got, []string{"m02", "m03", "m06", "m07", "m08", "m09", "m10", "m11"}) {
		t.Errorf("main's fronts give %v, want the eight of weight 50 and 150", got)
	}
	if got := ids(dnsMultiAnswerMembers(members(100, 100, 100, 100, 100, 100, 100, 100, 100, 10))); len(got) != 9 || slices.Contains(got, "m09") {
		t.Errorf("nine tied at the cut give %v, want all nine of 100", got)
	}
	if got := ids(dnsMultiAnswerMembers(members(10, 100, 100))); !reflect.DeepEqual(got, []string{"m00", "m01", "m02"}) {
		t.Errorf("three fronts give %v, want all three", got)
	}
	if got := dnsMultiAnswerMembers(nil); len(got) != 0 {
		t.Errorf("no fronts give %v", got)
	}
}

// The multi answer's countries are ISO 3166-1 alpha-2 codes, upper case and
// each once; anything else, the default location `*` included, is refused.
func TestDnsMultiAnswerCountryCodes(t *testing.T) {
	countryCodes, err := dnsMultiAnswerCountryCodes([]string{" ru", "RU", "ir"})
	if err != nil || !reflect.DeepEqual(countryCodes, []string{"IR", "RU"}) {
		t.Fatalf("country codes = %v, %v", countryCodes, err)
	}
	for _, bad := range []string{"*", "RUS", "R", "", "r1"} {
		if _, err := dnsMultiAnswerCountryCodes([]string{bad}); err == nil {
			t.Errorf("%q is accepted", bad)
		}
	}
	if !reflect.DeepEqual(dnsDefaultMultiAnswerCountries(), []string{"RU"}) {
		t.Errorf("default countries = %v, want RU (owner 2026-12-07)", dnsDefaultMultiAnswerCountries())
	}

	input := newDnsTestInput(t, func(servicesYaml string) string {
		return dnsMultiAnswerServicesYaml(t, servicesYaml)
	})
	runInput, err := newDnsRunInput(input.Env, nil, input.ServicesConfig, "", "ru", "/tmp/undo.json")
	if err != nil || runInput.OnlyCountry != "RU" || !reflect.DeepEqual(runInput.MultiAnswerCountries, []string{"RU"}) || runInput.UndoOut != "/tmp/undo.json" {
		t.Fatalf("run input = %+v, %v", runInput, err)
	}
	if runInput, err = newDnsRunInput(input.Env, nil, input.ServicesConfig, "", "", ""); err != nil || runInput.OnlyCountry != "" || !reflect.DeepEqual(runInput.MultiAnswerCountries, []string{"RU"}) {
		t.Fatalf("a plain run's input = %+v, %v", runInput, err)
	}
	for _, flags := range [][3]string{
		// not a multi-answer country
		{"", "ir", ""},
		{"", "russia", ""},
		// one limit at a time
		{"edge-3", "ru", ""},
		// an undo needs a country run
		{"", "", "/tmp/undo.json"},
		{"edge-3", "", "/tmp/undo.json"},
	} {
		if _, err := newDnsRunInput(input.Env, nil, input.ServicesConfig, flags[0], flags[1], flags[2]); err == nil {
			t.Errorf("--host=%q --country=%q --undo-out=%q is accepted", flags[0], flags[1], flags[2])
		}
	}
}

// exactRoute53 is the fake zone with route53's checks on each batch: a delete
// names the set exactly as the zone holds it, and after the batch every name
// and type holds one routing policy (one simple set, or sets that are all
// weighted, all multivalue or all geolocation) and a CNAME holds its name
// alone. Each batch applies whole or not at all.
type exactRoute53 struct {
	*fakeRoute53
}

func (self *exactRoute53) ChangeResourceRecordSets(ctx context.Context, params *route53.ChangeResourceRecordSetsInput, optFns ...func(*route53.Options)) (*route53.ChangeResourceRecordSetsOutput, error) {
	zone := append([]types.ResourceRecordSet{}, self.rrsets...)
	// route53 takes a wildcard as `*` and returns it as `\052`
	nameOf := func(set types.ResourceRecordSet) string {
		return route53Name(aws.ToString(set.Name))
	}
	sameKey := func(a types.ResourceRecordSet, b types.ResourceRecordSet) bool {
		return nameOf(a) == nameOf(b) && a.Type == b.Type && aws.ToString(a.SetIdentifier) == aws.ToString(b.SetIdentifier)
	}
	sameSet := func(a types.ResourceRecordSet, b types.ResourceRecordSet) bool {
		a.Name = aws.String(nameOf(a))
		b.Name = aws.String(nameOf(b))
		return reflect.DeepEqual(a, b)
	}
	for _, change := range params.ChangeBatch.Changes {
		set := *change.ResourceRecordSet
		kept := []types.ResourceRecordSet{}
		found := false
		for _, existing := range zone {
			if !sameKey(existing, set) {
				kept = append(kept, existing)
				continue
			}
			found = true
			if change.Action == types.ChangeActionDelete && !sameSet(existing, set) {
				return nil, &types.InvalidChangeBatch{Message: aws.String(fmt.Sprintf("Tried to delete resource record set [name='%s', type='%s', set-identifier='%s'] but the values provided do not match the current values", aws.ToString(set.Name), set.Type, aws.ToString(set.SetIdentifier)))}
			}
		}
		if change.Action == types.ChangeActionDelete && !found {
			return nil, &types.InvalidChangeBatch{Message: aws.String(fmt.Sprintf("Tried to delete resource record set [name='%s', type='%s'] but it was not found", aws.ToString(set.Name), set.Type))}
		}
		if change.Action != types.ChangeActionDelete {
			kept = append(kept, set)
		}
		zone = kept
	}
	namePolicyCounts := map[string]map[string]int{}
	nameRrTypes := map[string]map[types.RRType]bool{}
	for _, set := range zone {
		policy := "simple"
		switch {
		case set.Weight != nil:
			policy = "weighted"
		case aws.ToBool(set.MultiValueAnswer):
			policy = "multivalue"
		case set.GeoLocation != nil:
			policy = "geolocation"
		}
		key := nameOf(set) + "|" + string(set.Type)
		if namePolicyCounts[key] == nil {
			namePolicyCounts[key] = map[string]int{}
		}
		namePolicyCounts[key][policy]++
		if nameRrTypes[nameOf(set)] == nil {
			nameRrTypes[nameOf(set)] = map[types.RRType]bool{}
		}
		nameRrTypes[nameOf(set)][set.Type] = true
	}
	for key, policyCounts := range namePolicyCounts {
		if 1 < len(policyCounts) || 1 < policyCounts["simple"] {
			return nil, &types.InvalidChangeBatch{Message: aws.String(fmt.Sprintf("%s would hold the routing policies %v", key, policyCounts))}
		}
	}
	for name, rrTypes := range nameRrTypes {
		if rrTypes[types.RRTypeCname] && 1 < len(rrTypes) {
			return nil, &types.InvalidChangeBatch{Message: aws.String(fmt.Sprintf("RRSet of type CNAME with DNS name %s is not permitted as it conflicts with other records", name))}
		}
	}
	out, err := self.fakeRoute53.ChangeResourceRecordSets(ctx, params, optFns...)
	if err != nil {
		return nil, err
	}
	self.rrsets = zone
	return out, nil
}

// The zone in the shape main's has before a --country run, on top of the
// manual state (newFakeRoute53InManualState): the client names as the manual
// setup left them, single member weighted aliases of the lb set (one that
// evaluates the target's health, one through the api's own name) or plain
// aliases, a name that is a CNAME, and AAAA sets beside them.
func newExactRoute53InMainShape(statusPath string, env string) *exactRoute53 {
	lbHost := env + "-lb.example.com"
	fake := newFakeRoute53InManualState(statusPath, lbHost)
	fake.checkAliasTargets = true
	alias := func(name string, rrType types.RRType, setId string, target string, evaluateTargetHealth bool) types.ResourceRecordSet {
		set := types.ResourceRecordSet{Name: aws.String(name + "."), Type: rrType, AliasTarget: &types.AliasTarget{DNSName: aws.String(target + "."), HostedZoneId: aws.String("Z1"), EvaluateTargetHealth: evaluateTargetHealth}}
		if setId != "" {
			set.SetIdentifier = aws.String(setId)
			set.Weight = aws.Int64(100)
		}
		return set
	}
	fake.rrsets = append(fake.rrsets,
		alias("api.example.com", types.RRTypeAaaa, "main-lb", lbHost, false),
		alias(env+"-api.example.com", types.RRTypeA, "main-lb", lbHost, false),
		alias("api-v4.example.com", types.RRTypeA, "api-v4", env+"-api.example.com", false),
		alias("connect.example.com", types.RRTypeA, "main-lb", lbHost, true),
		alias("connect.example.com", types.RRTypeAaaa, "main-lb", lbHost, false),
		alias("connect-v4.example.com", types.RRTypeA, "", lbHost, false),
		types.ResourceRecordSet{Name: aws.String("auth.example.com."), Type: types.RRTypeCname, TTL: aws.Int64(300), ResourceRecords: []types.ResourceRecord{{Value: aws.String("api.example.com")}}},
	)
	return &exactRoute53{fakeRoute53: fake}
}

// The A sets the zone holds at the split names, normalized and sorted.
func dnsMultiAnswerSplitSets(t *testing.T, fake *exactRoute53) []string {
	t.Helper()
	provider := &route53Provider{api: fake, ctx: context.Background()}
	rrsets, err := provider.observed(fake.zone, func(name string, recordType string) bool {
		return slices.Contains(dnsMultiAnswerSplitNames, name)
	})
	if err != nil {
		t.Fatal(err)
	}
	sets := []string{}
	for _, rrset := range rrsets {
		if rrset.Type == "A" || rrset.Type == "CNAME" {
			sets = append(sets, rrset.String()+" zone="+rrset.AliasZoneId)
		}
	}
	sort.Strings(sets)
	return sets
}

// A --country=RU run against main's shape changes the RU answer and nothing
// else: the multi answer with the health checks it lacks, and at each client
// name the A set it holds traded for the geolocation sets in one batch, so the
// name never goes unanswered, then the RU sets once the multi answer is in.
// Every other change a full sync would make is held, the CNAME name is left
// to follow the api's answer, nothing is deleted but the traded A sets, and a
// rerun changes nothing.
func TestDnsCountryRunChangesOnlyTheCountrysAnswer(t *testing.T) {
	input, com := newDnsMultiAnswerTestInput(t, []string{"RU"})
	env := input.Env
	lbName := env + "-lb.example.com"
	multiName := env + "-lb-multi.example.com"
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		t.Fatal(err)
	}

	// what a full sync would change, to count what the country run holds
	_, fullCom := newDnsMultiAnswerTestInput(t, []string{"RU"})
	fullProvider := &route53Provider{api: newExactRoute53InMainShape(statusPath, env), ctx: context.Background()}
	full, err := fullProvider.Plan(fullCom, input)
	if err != nil {
		t.Fatal(err)
	}

	input.OnlyCountry = "RU"
	fake := newExactRoute53InMainShape(statusPath, env)
	before := slices.Clone(fake.rrsets)
	provider := &route53Provider{api: fake, ctx: context.Background()}
	planned, err := provider.Plan(com, input)
	if err != nil {
		t.Fatal(err)
	}
	if len(fake.changes) != 0 || len(fake.created) != 0 {
		t.Fatal("plan must not change anything")
	}
	plan := []string{}
	for _, change := range planned {
		plan = append(plan, change.String())
	}
	planText := strings.Join(plan, "\n")
	lb := findDnsName(t, com, lbName)
	for _, member := range lb.Members {
		want := fmt.Sprintf("+ A %s %s ttl=120 set=%s multivalue health-check", multiName, member.Ipv4, member.Id)
		if !strings.Contains(planText, want) {
			t.Errorf("plan lacks %q:\n%s", want, planText)
		}
	}
	for _, want := range []string{
		// the fronts whose check is missing, or a string match check: HTTPS with SNI on 443
		"+ health check A-edge-3-ens1np0 https://[203.0.113.84]:443" + statusPath,
		"+ health check A-edge-0-ens2 https://[198.51.100.42]:443" + statusPath,
		"- A api.example.com -> " + lbName + " set=main-lb weight=100",
		"- A api-v4.example.com -> " + env + "-api.example.com set=api-v4 weight=100",
		"- A connect.example.com -> " + lbName + " set=main-lb weight=100 evaluate-target-health",
		"- A connect-v4.example.com -> " + lbName,
		"- A *.connect.example.com -> " + lbName,
		"+ A api.example.com -> " + lbName + " set=default geo=*",
		"+ A api.example.com -> " + multiName + " set=ru geo=RU",
		"+ A *.connect.example.com -> " + multiName + " set=ru geo=RU",
	} {
		if !strings.Contains(planText, want) {
			t.Errorf("plan lacks %q:\n%s", want, planText)
		}
	}
	// the reusable check of edge-3 ens2np1 serves its multi member too
	if strings.Contains(planText, "A-edge-3-ens2np1") {
		t.Errorf("plan creates a second check for edge-3 ens2np1:\n%s", planText)
	}
	for _, change := range planned {
		what := change.What
		touchesSplit := false
		for _, name := range dnsMultiAnswerSplitNames {
			touchesSplit = touchesSplit || strings.HasPrefix(what, "A "+name+" ")
		}
		switch {
		case strings.HasPrefix(what, "health check "):
			if change.Op != "+" {
				t.Errorf("a country run deletes a health check: %s", change)
			}
		case strings.HasPrefix(what, "A "+multiName+" "):
		case touchesSplit:
		default:
			t.Errorf("a country run changes %s", change)
		}
		if strings.HasPrefix(what, "A auth.example.com ") {
			t.Errorf("a country run changes the CNAME name: %s", change)
		}
	}
	notes := strings.Join(com.Notes, "\n")
	// what the country run holds: the full sync's changes that are not its
	// own. A full sync before the multi answer is published leaves the RU
	// answer to this run and keeps each split name's one A answer, so its A
	// changes at the split names are not the country run's to hold. A name
	// the country run holds whole (here the CNAME name, which holds no A set)
	// it holds with the A sets of its split: the default location's and one
	// per country.
	held := 0
	for _, change := range full {
		atSplitName := false
		for _, name := range dnsMultiAnswerSplitNames {
			atSplitName = atSplitName || strings.HasPrefix(change.What, "A "+name+" ")
		}
		if !atSplitName && !slices.Contains(plan, change.String()) {
			held++
		}
	}
	for _, name := range com.Names {
		if 0 < len(name.MultiAnswerCountries) && strings.Contains(notes, "--country=RU: "+name.Name+" ") {
			held += 1 + len(name.MultiAnswerCountries)
		}
	}
	if held <= 0 || !strings.Contains(notes, fmt.Sprintf("--country=RU: %d other changes held back", held)) {
		t.Errorf("held %d; notes:\n%s", held, notes)
	}
	if !strings.Contains(notes, "--country=RU: auth.example.com holds CNAME auth.example.com api.example.com") {
		t.Errorf("notes lack the CNAME name:\n%s", notes)
	}

	input, com = newDnsMultiAnswerTestInput(t, []string{"RU"})
	input.OnlyCountry = "RU"
	applied, err := provider.Apply(com, input)
	if err != nil {
		t.Fatal(err)
	}
	if len(applied) != len(planned) {
		t.Fatalf("applied %d changes, planned %d", len(applied), len(planned))
	}
	if len(fake.deleted) != 0 {
		t.Errorf("deleted health checks %v", fake.deleted)
	}
	if len(fake.batches) != 2 {
		t.Fatalf("%d batches, want the trade and then the RU sets", len(fake.batches))
	}
	// name|action|set id -> the batch that carried it
	batchOf := map[string]int{}
	for i, batch := range fake.batches {
		for _, change := range batch {
			set := change.ResourceRecordSet
			batchOf[route53Name(aws.ToString(set.Name))+"|"+string(set.Type)+"|"+string(change.Action)+"|"+aws.ToString(set.SetIdentifier)] = i
		}
	}
	for name, oldSetId := range map[string]string{"api.example.com": "main-lb", "api-v4.example.com": "api-v4", "connect.example.com": "main-lb", "connect-v4.example.com": "", "*.connect.example.com": ""} {
		deleteBatch, deleted := batchOf[name+"|A|DELETE|"+oldSetId]
		defaultBatch, written := batchOf[name+"|A|UPSERT|default"]
		ruBatch, ruWritten := batchOf[name+"|A|UPSERT|ru"]
		if !deleted || !written || deleteBatch != 0 || defaultBatch != 0 {
			t.Errorf("%s: delete in batch %d (%v), default set in batch %d (%v), want both in the first", name, deleteBatch, deleted, defaultBatch, written)
		}
		if !ruWritten || ruBatch != 1 {
			t.Errorf("%s: RU set in batch %d (%v), want the second", name, ruBatch, ruWritten)
		}
	}
	// per batch: the RU sets after the multi answer they alias
	for i, batch := range fake.batches {
		for _, change := range batch {
			set := change.ResourceRecordSet
			name := strings.TrimSuffix(aws.ToString(set.Name), ".")
			if set.Type != types.RRTypeA || !(name == multiName || slices.Contains(dnsMultiAnswerSplitNames, name)) || name == "auth.example.com" {
				t.Errorf("batch %d changes %s %s", i, aws.ToString(set.Name), set.Type)
			}
			if change.Action != types.ChangeActionUpsert {
				continue
			}
			isRu := set.GeoLocation != nil && aws.ToString(set.GeoLocation.CountryCode) == "RU"
			if isRu != (i == 1) {
				t.Errorf("batch %d writes %s set=%s", i, aws.ToString(set.Name), aws.ToString(set.SetIdentifier))
			}
			switch {
			case name == multiName:
				if !aws.ToBool(set.MultiValueAnswer) || set.Weight != nil || set.GeoLocation != nil || aws.ToString(set.HealthCheckId) == "" {
					t.Errorf("multi member %s = %+v", aws.ToString(set.SetIdentifier), set)
				}
			default:
				if set.GeoLocation == nil || set.Weight != nil || set.MultiValueAnswer != nil || set.HealthCheckId != nil || set.AliasTarget == nil || set.AliasTarget.EvaluateTargetHealth {
					t.Errorf("geolocation set %s %s = %+v", name, aws.ToString(set.SetIdentifier), set)
				}
			}
		}
	}

	// the health checks: each multi member references its front's check,
	// which the weighted member of a full sync would reference too
	checkIds := map[string]string{}
	for _, check := range fake.healthChecks {
		config := check.HealthCheckConfig
		if aws.ToString(config.ResourcePath) == statusPath && aws.ToString(config.FullyQualifiedDomainName) == lbName && config.Type == types.HealthCheckTypeHttps {
			if _, ok := checkIds[aws.ToString(config.IPAddress)]; ok {
				t.Errorf("two checks of %s", aws.ToString(config.IPAddress))
			}
			checkIds[aws.ToString(config.IPAddress)] = aws.ToString(check.Id)
		}
	}
	if checkIds["203.0.113.85"] != "hc-keep" || len(fake.created) != 4 {
		t.Errorf("checks %v, created %d, want hc-keep reused and four created", checkIds, len(fake.created))
	}
	for _, set := range fake.rrsets {
		if strings.TrimSuffix(aws.ToString(set.Name), ".") != multiName {
			continue
		}
		address := aws.ToString(set.ResourceRecords[0].Value)
		if want := checkIds[address]; want == "" || aws.ToString(set.HealthCheckId) != want {
			t.Errorf("multi member %s checks %s, want %s", address, aws.ToString(set.HealthCheckId), want)
		}
	}

	// everything else as it was
	changedNames := map[string]bool{multiName: true}
	for _, name := range dnsMultiAnswerSplitNames {
		changedNames[name] = true
	}
	for _, set := range before {
		if changedNames[route53Name(aws.ToString(set.Name))] && set.Type == types.RRTypeA {
			continue
		}
		if !slices.ContainsFunc(fake.rrsets, func(after types.ResourceRecordSet) bool { return reflect.DeepEqual(after, set) }) {
			t.Errorf("%s %s set=%s changed", aws.ToString(set.Name), set.Type, aws.ToString(set.SetIdentifier))
		}
	}

	// a rerun has nothing to change
	input, com = newDnsMultiAnswerTestInput(t, []string{"RU"})
	input.OnlyCountry = "RU"
	again, err := provider.Plan(com, input)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != 0 {
		t.Errorf("a rerun plans %v", again)
	}
}

// The undo of a --country run, written before the run changes anything, is
// one batch that puts the split names back as the zone held them: the
// geolocation sets go, and the traded sets come back exactly, the one that
// evaluates its target's health included. The plan writes the same undo, and
// a rerun that changes nothing leaves it alone.
func TestDnsCountryRunUndoRestoresTheNames(t *testing.T) {
	input, com := newDnsMultiAnswerTestInput(t, []string{"RU"})
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	fake := newExactRoute53InMainShape(statusPath, input.Env)
	beforeSets := dnsMultiAnswerSplitSets(t, fake)
	provider := &route53Provider{api: fake, ctx: context.Background()}

	input.OnlyCountry = "RU"
	input.UndoOut = filepath.Join(dir, "plan-undo.json")
	if _, err := provider.Plan(com, input); err != nil {
		t.Fatal(err)
	}
	planUndo, err := os.ReadFile(input.UndoOut)
	if err != nil {
		t.Fatal(err)
	}
	// five names traded (the CNAME name is held): their ten geolocation sets
	// go, their five sets come back
	if notes := strings.Join(com.Notes, "\n"); !strings.Contains(notes, "undo (15 changes): aws route53 change-resource-record-sets --hosted-zone-id Z1 --change-batch file://"+input.UndoOut) {
		t.Errorf("notes lack the undo command:\n%s", notes)
	}

	input, com = newDnsMultiAnswerTestInput(t, []string{"RU"})
	input.OnlyCountry = "RU"
	input.UndoOut = filepath.Join(dir, "undo.json")
	if _, err := provider.Apply(com, input); err != nil {
		t.Fatal(err)
	}
	undo, err := os.ReadFile(input.UndoOut)
	if err != nil {
		t.Fatal(err)
	}
	if string(undo) != string(planUndo) {
		t.Errorf("the sync's undo differs from the plan's:\n%s\n%s", undo, planUndo)
	}
	if afterSets := dnsMultiAnswerSplitSets(t, fake); reflect.DeepEqual(afterSets, beforeSets) {
		t.Fatal("the run changed nothing at the split names")
	}

	// the batch the aws cli would send
	var batch struct {
		Comment string
		Changes []struct {
			Action            string
			ResourceRecordSet map[string]any
		}
	}
	if err := json.Unmarshal(undo, &batch); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(batch.Comment, "--country=RU") || len(batch.Changes) != 15 {
		t.Fatalf("undo = %s", undo)
	}
	changes := []types.Change{}
	for i, change := range batch.Changes {
		set := change.ResourceRecordSet
		name := strings.TrimSuffix(set["Name"].(string), ".")
		if !slices.Contains(dnsMultiAnswerSplitNames, name) || name == "auth.example.com" || set["Type"] != "A" {
			t.Errorf("undo change %d touches %v", i, set)
		}
		// deletes first, of the geolocation sets
		if (change.Action == "DELETE") != (i < 10) {
			t.Errorf("undo change %d is a %s", i, change.Action)
		}
		if change.Action == "DELETE" && set["GeoLocation"] == nil {
			t.Errorf("undo deletes %v, not a geolocation set", set)
		}
		for _, absent := range []string{"TTL", "ResourceRecords", "HealthCheckId", "MultiValueAnswer"} {
			if _, ok := set[absent]; ok {
				t.Errorf("undo change %d carries %s: %v", i, absent, set)
			}
		}
		setJson, err := json.Marshal(set)
		if err != nil {
			t.Fatal(err)
		}
		var resourceRecordSet types.ResourceRecordSet
		if err := json.Unmarshal(setJson, &resourceRecordSet); err != nil {
			t.Fatal(err)
		}
		changes = append(changes, types.Change{Action: types.ChangeAction(change.Action), ResourceRecordSet: &resourceRecordSet})
	}
	if _, err := fake.ChangeResourceRecordSets(context.Background(), &route53.ChangeResourceRecordSetsInput{HostedZoneId: aws.String("Z1"), ChangeBatch: &types.ChangeBatch{Changes: changes}}); err != nil {
		t.Fatal(err)
	}
	if afterUndo := dnsMultiAnswerSplitSets(t, fake); !reflect.DeepEqual(afterUndo, beforeSets) {
		t.Errorf("after the undo the split names hold\n%s\nwant\n%s", strings.Join(afterUndo, "\n"), strings.Join(beforeSets, "\n"))
	}

	// the run again, then a rerun, which leaves the undo of the run alone
	input, com = newDnsMultiAnswerTestInput(t, []string{"RU"})
	input.OnlyCountry = "RU"
	input.UndoOut = filepath.Join(dir, "undo.json")
	if _, err := provider.Apply(com, input); err != nil {
		t.Fatal(err)
	}
	input, com = newDnsMultiAnswerTestInput(t, []string{"RU"})
	input.OnlyCountry = "RU"
	input.UndoOut = filepath.Join(dir, "undo.json")
	if changed, err := provider.Apply(com, input); err != nil || len(changed) != 0 {
		t.Fatalf("rerun = %v, %v", changed, err)
	}
	if rerunUndo, err := os.ReadFile(input.UndoOut); err != nil || string(rerunUndo) != string(undo) {
		t.Errorf("the rerun replaced the undo (%v):\n%s", err, rerunUndo)
	}
	if notes := strings.Join(com.Notes, "\n"); !strings.Contains(notes, "--undo-out: no changes at the names --country=RU splits") {
		t.Errorf("notes:\n%s", notes)
	}
}

// A --country run changes no other location's answer, so it splits only the
// names whose A answer in the zone today is the lb set's. A name with no A
// set (the run would publish it), one that is a CNAME, one that holds
// addresses of its own and one that aliases a name that is not the lb set's
// are each held whole with a note; the rest are traded as usual.
func TestDnsCountryRunSplitsOnlyNamesThatAnswerTheLbSetToday(t *testing.T) {
	input, com := newDnsMultiAnswerTestInput(t, []string{"RU"})
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		t.Fatal(err)
	}
	fake := newExactRoute53InMainShape(statusPath, input.Env)
	kept := []types.ResourceRecordSet{}
	for _, set := range fake.rrsets {
		switch name := route53Name(aws.ToString(set.Name)); {
		case name == "connect-v4.example.com":
			// no A set
		case name == "connect.example.com" && set.Type == types.RRTypeA:
			kept = append(kept, types.ResourceRecordSet{Name: set.Name, Type: types.RRTypeA, TTL: aws.Int64(300), ResourceRecords: []types.ResourceRecord{{Value: aws.String("192.0.2.7")}}})
		case name == "api-v4.example.com":
			kept = append(kept, types.ResourceRecordSet{Name: set.Name, Type: types.RRTypeA, AliasTarget: &types.AliasTarget{DNSName: aws.String("vpn-0.example.com."), HostedZoneId: aws.String("Z1")}})
		default:
			kept = append(kept, set)
		}
	}
	fake.rrsets = kept
	provider := &route53Provider{api: fake, ctx: context.Background()}
	input.OnlyCountry = "RU"
	planned, err := provider.Plan(com, input)
	if err != nil {
		t.Fatal(err)
	}
	notes := strings.Join(com.Notes, "\n")
	for _, want := range []string{
		"--country=RU: connect-v4.example.com holds no A set, so the run would publish it; held for a full sync",
		"--country=RU: auth.example.com holds CNAME auth.example.com api.example.com ttl=300, so its answer follows that name's; held for a full sync",
		"--country=RU: connect.example.com answers otherwise today (A connect.example.com 192.0.2.7 ttl=300); held for a full sync",
		"--country=RU: api-v4.example.com answers otherwise today (A api-v4.example.com -> vpn-0.example.com); held for a full sync",
	} {
		if !strings.Contains(notes, want) {
			t.Errorf("notes lack %q:\n%s", want, notes)
		}
	}
	traded := map[string]bool{}
	for _, change := range planned {
		for _, name := range dnsMultiAnswerSplitNames {
			if strings.HasPrefix(change.What, "A "+name+" ") {
				traded[name] = true
			}
		}
	}
	if !reflect.DeepEqual(traded, map[string]bool{"api.example.com": true, "*.connect.example.com": true}) {
		t.Errorf("traded %v, want the api name and the wildcard alone", traded)
	}
}

// Only a --country run publishes the multi answer (the owner's step, after
// connect's address shuffle ships). Before it, a full sync (as for the ECH
// records) plans exactly what a run without the multi answer plans, with a
// note, and a --host run makes no multi member for its host. After it, a full
// sync keeps the RU answer: it removes and rewrites none of its sets.
func TestDnsFullRunLeavesTheMultiAnswerToItsCountryRun(t *testing.T) {
	input, com := newDnsMultiAnswerTestInput(t, []string{"RU"})
	env := input.Env
	multiName := env + "-lb-multi.example.com"
	statusPath, err := dnsStatusPath(input.ServicesConfig)
	if err != nil {
		t.Fatal(err)
	}
	changeLines := func(changes []dnsChange) []string {
		lines := []string{}
		for _, change := range changes {
			lines = append(lines, change.String())
		}
		sort.Strings(lines)
		return lines
	}
	unpublishedNote := multiName + " is not in the zone: the multi answer waits for its --country run, so this run splits no name's A answer"

	plainInput, plainCom := newDnsMultiAnswerTestInput(t, nil)
	plain, err := (&route53Provider{api: newExactRoute53InMainShape(statusPath, env), ctx: context.Background()}).Plan(plainCom, plainInput)
	if err != nil {
		t.Fatal(err)
	}
	fake := newExactRoute53InMainShape(statusPath, env)
	provider := &route53Provider{api: fake, ctx: context.Background()}
	full, err := provider.Plan(com, input)
	if err != nil {
		t.Fatal(err)
	}
	if !reflect.DeepEqual(changeLines(full), changeLines(plain)) {
		t.Errorf("a full sync before the country run plans\n%s\nwant what a run without the multi answer plans\n%s", strings.Join(changeLines(full), "\n"), strings.Join(changeLines(plain), "\n"))
	}
	if notes := strings.Join(com.Notes, "\n"); !strings.Contains(notes, unpublishedNote) {
		t.Errorf("notes lack %q:\n%s", unpublishedNote, notes)
	}

	hostInput, hostCom := newDnsMultiAnswerTestInput(t, []string{"RU"})
	hostInput.OnlyHost = "edge-3"
	hostPlanned, err := provider.Plan(hostCom, hostInput)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range hostPlanned {
		if strings.HasPrefix(change.What, "A "+multiName+" ") || strings.Contains(change.What, " geo=") {
			t.Errorf("a --host run before the country run changes %s", change)
		}
	}

	countryInput, countryCom := newDnsMultiAnswerTestInput(t, []string{"RU"})
	countryInput.OnlyCountry = "RU"
	if _, err := provider.Apply(countryCom, countryInput); err != nil {
		t.Fatal(err)
	}
	afterInput, afterCom := newDnsMultiAnswerTestInput(t, []string{"RU"})
	after, err := provider.Plan(afterCom, afterInput)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range after {
		if change.Op != "+" && (strings.HasPrefix(change.What, "A "+multiName+" ") || strings.Contains(change.What, " geo=")) {
			t.Errorf("a full sync after the country run changes the RU answer: %s", change)
		}
	}
	if notes := strings.Join(afterCom.Notes, "\n"); strings.Contains(notes, unpublishedNote) {
		t.Errorf("a full sync after the country run still waits for it:\n%s", notes)
	}
}

// One routing policy per rendered set, and an observed set read back as
// route53 holds it: a multivalue member and a geolocation set carry no weight,
// and a delete of an observed alias names its zone and whether it evaluates
// its target's health.
func TestDnsRoute53RecordSetRendersOneRoutingPolicy(t *testing.T) {
	multi := route53RecordSet(&route53Rrset{Name: "m.example.com", Type: "A", SetId: "edge-3-ens1np0", MultiValue: true, Ttl: 60, Values: []string{"203.0.113.84"}}, "Z1", nil)
	if !aws.ToBool(multi.MultiValueAnswer) || multi.Weight != nil || multi.GeoLocation != nil || aws.ToString(multi.SetIdentifier) != "edge-3-ens1np0" || aws.ToInt64(multi.TTL) != 60 {
		t.Errorf("multivalue = %+v", multi)
	}
	for location, want := range map[string]types.GeoLocation{
		"*":            {CountryCode: aws.String("*")},
		"RU":           {CountryCode: aws.String("RU")},
		"US-CA":        {CountryCode: aws.String("US"), SubdivisionCode: aws.String("CA")},
		"continent:EU": {ContinentCode: aws.String("EU")},
	} {
		geo := route53RecordSet(&route53Rrset{Name: "a.example.com", Type: "A", SetId: "x", GeoLocation: location, AliasTarget: "t.example.com"}, "Z1", nil)
		if geo.Weight != nil || geo.MultiValueAnswer != nil || !reflect.DeepEqual(*geo.GeoLocation, want) || route53GeoLocationName(geo.GeoLocation) != location {
			t.Errorf("%s = %+v", location, geo)
		}
		if aws.ToString(geo.AliasTarget.HostedZoneId) != "Z1" || geo.AliasTarget.EvaluateTargetHealth {
			t.Errorf("%s alias = %+v", location, geo.AliasTarget)
		}
	}
	weighted := route53RecordSet(&route53Rrset{Name: "lb.example.com", Type: "A", SetId: "edge-3-ens1np0", Weight: 50, Ttl: 60, Values: []string{"203.0.113.84"}}, "Z1", nil)
	if aws.ToInt64(weighted.Weight) != 50 || weighted.MultiValueAnswer != nil || weighted.GeoLocation != nil {
		t.Errorf("weighted = %+v", weighted)
	}
	observedAlias := route53RecordSet(&route53Rrset{Name: "example.com", Type: "A", AliasTarget: "d1.cloudfront.net", AliasZoneId: "Z2FDTNDATAQYW2", EvaluateTargetHealth: true}, "Z1", nil)
	if aws.ToString(observedAlias.AliasTarget.HostedZoneId) != "Z2FDTNDATAQYW2" || !observedAlias.AliasTarget.EvaluateTargetHealth {
		t.Errorf("observed alias = %+v", observedAlias.AliasTarget)
	}

	// read back: the zone's multivalue and geolocation sets match what the
	// derivation renders, so a rerun writes nothing
	fake := &fakeRoute53{zone: "Z1", rrsets: []types.ResourceRecordSet{
		*route53RecordSet(&route53Rrset{Name: "m.example.com", Type: "A", SetId: "edge-3-ens1np0", MultiValue: true, Ttl: 60, Values: []string{"203.0.113.84"}, HealthCheckId: "hc-1"}, "Z1", nil),
		*route53RecordSet(&route53Rrset{Name: "a.example.com", Type: "A", SetId: "ru", GeoLocation: "RU", AliasTarget: "m.example.com"}, "Z1", nil),
	}}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	observed, err := provider.observed("Z1", func(string, string) bool { return true })
	if err != nil {
		t.Fatal(err)
	}
	checks := map[string]string{route53HealthCheckConfig{Address: "203.0.113.84", Port: 80, Path: "/p/status", Host: "lb.example.com"}.key(): "hc-1"}
	desiredMulti := &route53Rrset{Name: "m.example.com", Type: "A", SetId: "edge-3-ens1np0", MultiValue: true, Ttl: 60, Values: []string{"203.0.113.84"}, HealthCheck: &route53HealthCheckConfig{Address: "203.0.113.84", Port: 80, Path: "/p/status", Host: "lb.example.com"}}
	desiredGeo := &route53Rrset{Name: "a.example.com", Type: "A", SetId: "ru", GeoLocation: "RU", AliasTarget: "m.example.com"}
	if len(observed) != 2 || !route53Same(observed[0], desiredMulti, checks) || !route53Same(observed[1], desiredGeo, checks) {
		t.Errorf("observed %v %v", observed[0], observed[1])
	}
	// a weighted member with the same key is not the same set
	if route53Same(observed[0], &route53Rrset{Name: "m.example.com", Type: "A", SetId: "edge-3-ens1np0", Weight: 0, Ttl: 60, Values: []string{"203.0.113.84"}, HealthCheck: desiredMulti.HealthCheck}, checks) {
		t.Error("a multivalue member reads as the same as a weighted one")
	}
	if route53Same(observed[1], &route53Rrset{Name: "a.example.com", Type: "A", SetId: "ru", GeoLocation: "*", AliasTarget: "m.example.com"}, checks) {
		t.Error("a RU set reads as the same as a default one")
	}
}
