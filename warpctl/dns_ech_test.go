package main

// Tests of the HTTPS records of the dns ech_names (dns.go, dns_route53.go,
// dns_cloudflare.go, dns_ech.go): the advertised configs read from the
// vault's ech/ech.yml, the names that carry them, the plan against a zone
// that holds one in another spelling, and the removal once nothing is
// advertised.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"net/http"
	"os"
	"path/filepath"
	"reflect"
	"slices"
	"sort"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

// A synthetic ECHConfig: version 0xfe0d, its length, and contents that
// start with configId. Only its framing is read here.
func testDnsEchConfig(configId byte) []byte {
	contents := append([]byte{configId}, []byte("synthetic-ech-config-contents")...)
	config := make([]byte, 4, 4+len(contents))
	binary.BigEndian.PutUint16(config, 0xfe0d)
	binary.BigEndian.PutUint16(config[2:], uint16(len(contents)))
	return append(config, contents...)
}

// One key of a synthetic ech.yml.
type testDnsEchKey struct {
	config []byte
	retry  bool
}

// The synthetic private key text of the key at index i, which nothing may
// print.
func testDnsEchPrivateKey(i int) string {
	return base64.StdEncoding.EncodeToString([]byte("synthetic-private-key-" + string(rune('a'+i))))
}

// Writes <folder>/ech/ech.yml in the front's format with keys.
func writeTestDnsEchKeyFile(t *testing.T, folder string, keys ...testDnsEchKey) {
	t.Helper()
	var b strings.Builder
	b.WriteString("public_names:\n  - ech-outer.public.example\nkeys:\n")
	for i, key := range keys {
		b.WriteString("  - config: " + base64.StdEncoding.EncodeToString(key.config) + "\n")
		b.WriteString("    private_key: " + testDnsEchPrivateKey(i) + "\n")
		b.WriteString("    created: 2026-12-01T00:00:00Z\n")
		if key.retry {
			b.WriteString("    retry: true\n")
		} else {
			b.WriteString("    retry: false\n")
		}
	}
	if err := os.MkdirAll(filepath.Join(folder, "ech"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(folder, "ech", "ech.yml"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
}

// The standard base64 ECHConfigList of configs.
func testDnsEchConfigList(configs ...[]byte) string {
	list := []byte{0, 0}
	for _, config := range configs {
		list = append(list, config...)
	}
	binary.BigEndian.PutUint16(list, uint16(len(list)-2))
	return base64.StdEncoding.EncodeToString(list)
}

// The vault's ech/ech.yml gives the list of its advertised configs, in the
// file's order, the env's file before the shared one; without the file, or
// with no advertised key, there is none. A config that is not one ECHConfig,
// a file that does not parse and a locked vault are refused, and no error
// quotes a key.
func TestDnsEchConfigListReadsOnlyTheAdvertisedConfigs(t *testing.T) {
	vault := t.TempDir()
	if list, err := dnsEchConfigList(vault, "test"); err != nil || list != "" {
		t.Fatalf("without the file: %q, %v", list, err)
	}

	writeTestDnsEchKeyFile(t, filepath.Join(vault, "all"), testDnsEchKey{config: testDnsEchConfig(9), retry: true})
	if list, err := dnsEchConfigList(vault, "test"); err != nil || list != testDnsEchConfigList(testDnsEchConfig(9)) {
		t.Fatalf("the shared file: %q, %v", list, err)
	}
	first, accepted, second := testDnsEchConfig(1), testDnsEchConfig(2), testDnsEchConfig(3)
	writeTestDnsEchKeyFile(t, filepath.Join(vault, "test"),
		testDnsEchKey{config: first, retry: true},
		testDnsEchKey{config: accepted, retry: false},
		testDnsEchKey{config: second, retry: true},
	)
	if list, err := dnsEchConfigList(vault, "test"); err != nil || list != testDnsEchConfigList(first, second) {
		t.Fatalf("the env's file: %q, %v, want its two advertised configs", list, err)
	}

	writeTestDnsEchKeyFile(t, filepath.Join(vault, "test"), testDnsEchKey{config: accepted, retry: false})
	if list, err := dnsEchConfigList(vault, "test"); err != nil || list != "" {
		t.Fatalf("nothing advertised: %q, %v", list, err)
	}

	truncated := testDnsEchConfig(4)
	truncated = truncated[:len(truncated)-1]
	otherVersion := testDnsEchConfig(5)
	otherVersion[1] = 0x0c
	for _, config := range [][]byte{truncated, otherVersion, {0xfe}} {
		writeTestDnsEchKeyFile(t, filepath.Join(vault, "test"), testDnsEchKey{config: config, retry: true})
		_, err := dnsEchConfigList(vault, "test")
		if err == nil {
			t.Fatalf("config %x was taken", config)
		}
		if strings.Contains(err.Error(), testDnsEchPrivateKey(0)) || strings.Contains(err.Error(), base64.StdEncoding.EncodeToString(config)) {
			t.Fatalf("the error quotes the file: %s", err)
		}
	}

	path := filepath.Join(vault, "test", "ech", "ech.yml")
	if err := os.WriteFile(path, []byte("keys: [\n  private_key: "+testDnsEchPrivateKey(0)+"\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dnsEchConfigList(vault, "test"); err == nil || strings.Contains(err.Error(), testDnsEchPrivateKey(0)) {
		t.Fatalf("an unparsable file: %v", err)
	}
	if err := os.WriteFile(path, []byte("\x00GITCRYPT\x00locked"), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err := dnsEchConfigList(vault, "test"); err == nil || !strings.Contains(err.Error(), "encrypted") {
		t.Fatalf("a locked vault: %v", err)
	}
}

// The lb_alt dns fixture, every front interface lb_alt, with the api name
// and its -v4 name in dns ech_names.
func dnsEchServicesYaml(t *testing.T, servicesYaml string, interfaces lbAltVyosInterfaces, echNames ...string) string {
	t.Helper()
	servicesYaml = lbAltDnsServicesYaml(t, servicesYaml, interfaces)
	echNamesYaml := "    ech_names:\n"
	for _, echName := range echNames {
		echNamesYaml += "        - " + echName + "\n"
	}
	return lbAltEdgeReplace(t, servicesYaml, "    other_domain_services:\n        - web\n", "    other_domain_services:\n        - web\n"+echNamesYaml)
}

// With every lb set member lb_alt and keys advertised, each ech name, an
// alias of the lb set, carries an HTTPS record of the advertised list at
// the dns ttl, beside its unchanged address records. The plan leaves a
// record route53 holds in another spelling, creates a missing one, updates
// one with another list, and once nothing is advertised removes them.
func TestDnsEchNamesPublishTheAdvertisedConfigs(t *testing.T) {
	configList := testDnsEchConfigList(testDnsEchConfig(1))
	input := newDnsTestInput(t, func(servicesYaml string) string {
		return dnsEchServicesYaml(t, servicesYaml, lbAltVyosInterfaces{connectDefault: true}, "api.example.com", "API-v4.example.com.")
	})
	input.EchConfigList = configList
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	com := domains[0]
	for _, name := range []string{"api.example.com", "api-v4.example.com"} {
		if derived := findDnsName(t, com, name); derived.Ech != configList || derived.Kind != dnsAliasTo {
			t.Fatalf("%s = %+v, want an lb alias carrying the advertised list", name, derived)
		}
	}
	if derived := findDnsName(t, com, "api-v6.example.com"); derived.Ech != "" {
		t.Fatalf("api-v6, not an ech name, carries %q", derived.Ech)
	}
	wantValue := `1 . ech="` + configList + `"`
	byKey := lbAltRoute53Desired(t, com, input)
	https := byKey["api.example.com|HTTPS|"]
	if https == nil || https.Ttl != 120 || !reflect.DeepEqual(https.Values, []string{wantValue}) || https.AliasTarget != "" || https.SetId != "" {
		t.Fatalf("the api HTTPS record = %+v, want %s at ttl 120", https, wantValue)
	}
	if byKey["api.example.com|A|"] == nil || byKey["api.example.com|A|"].AliasTarget != input.Env+"-lb.example.com" || byKey["api-v4.example.com|AAAA|"] != nil {
		t.Fatal("the address records of the ech names changed")
	}

	// the zone holds the api record in another spelling, an old list at
	// api-v4's name, and an HTTPS record at a name that is no ech name
	zoneRecord := func(name string, value string) types.ResourceRecordSet {
		return types.ResourceRecordSet{Name: aws.String(name + "."), Type: types.RRTypeHttps, TTL: aws.Int64(120), ResourceRecords: []types.ResourceRecord{{Value: aws.String(value)}}}
	}
	oldList := testDnsEchConfigList(testDnsEchConfig(7))
	fake := &fakeRoute53{
		zone: "Z1",
		rrsets: []types.ResourceRecordSet{
			zoneRecord("api.example.com", "1   .   ECH="+configList),
			zoneRecord("api-v4.example.com", `1 . ech="`+oldList+`"`),
			zoneRecord("api-v6.example.com", `1 . ech="`+oldList+`"`),
		},
	}
	provider := &route53Provider{api: fake, ctx: context.Background()}
	planned, err := provider.Plan(com, input)
	if err != nil {
		t.Fatal(err)
	}
	httpsChanges := func(changes []dnsChange) []string {
		got := []string{}
		for _, change := range changes {
			if strings.HasPrefix(change.What, "HTTPS ") {
				got = append(got, change.String())
			}
		}
		return got
	}
	wantChanges := []string{
		`~ HTTPS api-v4.example.com ` + wantValue + ` ttl=120 (was HTTPS api-v4.example.com 1 . ech="` + oldList + `" ttl=120)`,
		`- HTTPS api-v6.example.com 1 . ech="` + oldList + `" ttl=120`,
	}
	if got := httpsChanges(planned); !reflect.DeepEqual(got, wantChanges) {
		t.Fatalf("HTTPS changes =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantChanges, "\n"))
	}

	// nothing advertised: no name carries a record, and the sync removes them
	input.EchConfigList = ""
	domains, err = dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	com = domains[0]
	if !strings.Contains(strings.Join(com.Notes, "\n"), "api.example.com: the vault's ech/ech.yml advertises no key: no HTTPS record") {
		t.Fatalf("notes lack the unadvertised api name:\n%s", strings.Join(com.Notes, "\n"))
	}
	applied, err := provider.Apply(com, input)
	if err != nil {
		t.Fatal(err)
	}
	if got := httpsChanges(applied); len(got) != 3 || !strings.HasPrefix(got[0], "- HTTPS ") || !strings.HasPrefix(got[1], "- HTTPS ") || !strings.HasPrefix(got[2], "- HTTPS ") {
		t.Fatalf("HTTPS changes with nothing advertised = %v, want the three removed", got)
	}
	deletes := 0
	for _, change := range fake.changes {
		if change.ResourceRecordSet.Type == types.RRTypeHttps {
			if change.Action != types.ChangeActionDelete {
				t.Fatalf("an HTTPS %s with nothing advertised", change.Action)
			}
			deletes++
		}
	}
	if deletes != 3 {
		t.Fatalf("%d HTTPS deletes, want 3", deletes)
	}
}

// An ech name must be a name the derivation produces on a route53 or
// cloudflare domain that resolves to the lb set: an unknown name on either,
// an interface's address record and one under no registrar domain are
// refused. While an lb set member is not lb_alt, nginx serves no ECH, so no
// name carries a record, noted.
func TestDnsEchNamesRefuseNamesTheEdgeCannotServe(t *testing.T) {
	for _, echName := range []string{"absent.example.com", "absent.example.net", "edge-3-ens1np0.example.com", "api.example.org"} {
		input := newDnsTestInput(t, func(servicesYaml string) string {
			return dnsEchServicesYaml(t, servicesYaml, lbAltVyosInterfaces{connectDefault: true}, echName)
		})
		input.EchConfigList = testDnsEchConfigList(testDnsEchConfig(1))
		if _, err := dnsDerive(input); err == nil || !strings.Contains(err.Error(), "dns ech_names: "+echName) {
			t.Fatalf("%s: %v, want a refusal", echName, err)
		}
	}

	mixed := newDnsTestInput(t, func(servicesYaml string) string {
		return dnsEchServicesYaml(t, servicesYaml, lbAltVyosInterfaces{ens1np0: true}, "api.example.com")
	})
	mixed.EchConfigList = testDnsEchConfigList(testDnsEchConfig(1))
	domains, err := dnsDerive(mixed)
	if err != nil {
		t.Fatal(err)
	}
	if derived := findDnsName(t, domains[0], "api.example.com"); derived.Ech != "" {
		t.Fatalf("api carries an HTTPS record while nginx fronts an lb set member: %+v", derived)
	}
	if !strings.Contains(strings.Join(domains[0].Notes, "\n"), "api.example.com: an lb set member is not lb_alt, and nginx serves no ECH: no HTTPS record") {
		t.Fatalf("notes lack the mixed lb set:\n%s", strings.Join(domains[0].Notes, "\n"))
	}
}

// Spellings of one HTTPS value compare equal, parameters in key order with
// their values quoted; a value that can't be read stays as it was.
func TestDnsRoute53NormalizeHttpsValue(t *testing.T) {
	want := `1 . alpn="h2,h3" ech="AEX+DQ=="`
	for _, value := range []string{
		`1 . alpn="h2,h3" ech="AEX+DQ=="`,
		`1 . ech=AEX+DQ== alpn=h2,h3`,
		"01\t.  ECH=\"AEX+DQ==\" ALPN=\"h2,h3\"",
	} {
		if got := route53NormalizeHttpsValue(value); got != want {
			t.Errorf("%q = %q, want %q", value, got, want)
		}
	}
	if got := route53NormalizeHttpsValue("1 Example.COM port=443"); got != `1 example.com. port="443"` {
		t.Errorf("a named target = %q", got)
	}
	for _, unreadable := range []string{"", "x .", `1 . ech="open`} {
		if got := route53NormalizeHttpsValue(unreadable); got != unreadable {
			t.Errorf("%q = %q, want it as it was", unreadable, got)
		}
	}
}

// The HTTPS changes of a plan or sync, as their lines.
func dnsHttpsChanges(changes []dnsChange) []string {
	got := []string{}
	for _, change := range changes {
		if strings.HasPrefix(change.What, "HTTPS ") {
			got = append(got, change.String())
		}
	}
	return got
}

// An HTTPS record as the cloudflare api lists it, with its fields and its
// content in the api's spelling, or with its content alone.
func dnsCloudflareHttpsRecord(id string, name string, value string, withData bool, comment string) map[string]any {
	record := map[string]any{"id": id, "type": "HTTPS", "name": name, "content": "1 . " + value, "ttl": 120, "proxied": false, "comment": comment}
	if withData {
		record["data"] = map[string]any{"priority": 1, "target": ".", "value": value}
	}
	return record
}

// On a cloudflare domain an ech name carries its HTTPS record like on
// route53: the advertised list at the dns ttl, beside address records. The
// name carries the lb set's addresses, not a cname, which no other record
// may share a name with; a name that is no ech name keeps its cname. The
// plan leaves a record cloudflare holds in another spelling, rewrites in
// place one with another list, removes one at a derived name that is no ech
// name and never looks at a name it does not derive; the sync writes the
// record by its fields, never proxied, and once nothing is advertised
// removes them. Before, the derivation refused every cloudflare ech name.
func TestDnsEchNamesPublishTheAdvertisedConfigsOnCloudflare(t *testing.T) {
	configList := testDnsEchConfigList(testDnsEchConfig(1))
	input := newDnsTestInput(t, func(servicesYaml string) string {
		return dnsEchServicesYaml(t, servicesYaml, lbAltVyosInterfaces{connectDefault: true}, "www.example.net", "WWW-v6.example.net.")
	})
	input.EchConfigList = configList
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	net := findDnsDomain(t, domains, "example.net")
	env := input.Env
	comment := "warpctl dns " + env
	for _, name := range []string{"www.example.net", "www-v6.example.net"} {
		if derived := findDnsName(t, net, name); derived.Ech != configList || derived.Kind != dnsAliasTo {
			t.Fatalf("%s = %+v, want an lb alias carrying the advertised list", name, derived)
		}
	}
	if derived := findDnsName(t, net, "example.net"); derived.Ech != "" {
		t.Fatalf("example.net, not an ech name, carries %q", derived.Ech)
	}

	wantValue := `1 . ech="` + configList + `"`
	lbAddresses := []string{}
	wwwAddresses := []string{}
	for _, record := range cloudflareDesired(net, input) {
		switch record.Name {
		case env + "-lb.example.net":
			lbAddresses = append(lbAddresses, record.Type+" "+record.Content)
		case "www.example.net":
			switch record.Type {
			case "A", "AAAA":
				wwwAddresses = append(wwwAddresses, record.Type+" "+record.Content)
			case "HTTPS":
				if record.Content != wantValue || record.Ttl != 120 || record.Proxied || record.Comment != comment || record.Data == nil || *record.Data != (cloudflareHttpsData{Priority: 1, Target: ".", Value: `ech="` + configList + `"`}) {
					t.Errorf("the www HTTPS record = %+v %+v, want %s at ttl 120", record, record.Data, wantValue)
				}
			default:
				t.Errorf("www.example.net is rendered with %s, want its addresses and an HTTPS record", record)
			}
		case "example.net":
			if record.Type != "CNAME" {
				t.Errorf("example.net, not an ech name, is rendered as %s; want its cname", record)
			}
		}
	}
	sort.Strings(lbAddresses)
	sort.Strings(wwwAddresses)
	if len(lbAddresses) == 0 || !slices.Equal(wwwAddresses, lbAddresses) {
		t.Fatalf("www.example.net carries %v; want the lb set's %v", wwwAddresses, lbAddresses)
	}

	// the zone holds the www record in another spelling and with no fields,
	// an old list at www-v6's name, one at the apex, which is no ech name,
	// and one at a name the derivation does not produce
	oldList := testDnsEchConfigList(testDnsEchConfig(7))
	zone := []map[string]any{
		dnsCloudflareHttpsRecord("h-www", "www.example.net", "ECH="+configList, false, comment),
		dnsCloudflareHttpsRecord("h-v6", "www-v6.example.net", `ech="`+oldList+`"`, true, comment),
		dnsCloudflareHttpsRecord("h-apex", "example.net", `alpn="h2"`, true, "by hand"),
		dnsCloudflareHttpsRecord("h-other", "other.example.net", `ech="`+oldList+`"`, true, "by hand"),
	}
	provider, requests := newFakeCloudflareZoneOf(t, "example.net", "zone-net", zone)
	planned, err := provider.Plan(net, input)
	if err != nil {
		t.Fatal(err)
	}
	wantChanges := []string{
		`- HTTPS example.net 1 . alpn="h2" ttl=120`,
		`~ HTTPS www-v6.example.net ` + wantValue + ` ttl=120 (was HTTPS www-v6.example.net 1 . ech="` + oldList + `" ttl=120)`,
	}
	if got := dnsHttpsChanges(planned); !reflect.DeepEqual(got, wantChanges) {
		t.Fatalf("HTTPS changes =\n%s\nwant\n%s", strings.Join(got, "\n"), strings.Join(wantChanges, "\n"))
	}
	for _, r := range *requests {
		if r.method != http.MethodGet {
			t.Fatalf("plan issued %s %s", r.method, r.path)
		}
	}

	*requests = nil
	if _, err := provider.Apply(net, input); err != nil {
		t.Fatal(err)
	}
	for _, r := range *requests {
		switch {
		case r.method == http.MethodGet:
		case strings.HasSuffix(r.path, "/h-www"), strings.HasSuffix(r.path, "/h-other"):
			t.Errorf("the sync sent %s %s", r.method, r.path)
		case r.method == http.MethodDelete && strings.HasSuffix(r.path, "/h-apex"):
		case r.method == http.MethodPut && strings.HasSuffix(r.path, "/h-v6"):
			data, _ := r.body["data"].(map[string]any)
			if r.body["type"] != "HTTPS" || r.body["name"] != "www-v6.example.net" || data["priority"] != float64(1) || data["target"] != "." || data["value"] != `ech="`+configList+`"` {
				t.Errorf("the www-v6 HTTPS update = %v", r.body)
			}
			if _, ok := r.body["proxied"]; ok {
				t.Errorf("the www-v6 HTTPS update sets proxied: %v", r.body)
			}
		case r.body["type"] == "HTTPS":
			t.Errorf("the sync sent %s %s %v", r.method, r.path, r.body)
		}
	}

	// nothing advertised: no name carries a record, and the sync removes
	// every HTTPS record at a derived name
	input.EchConfigList = ""
	domains, err = dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	net = findDnsDomain(t, domains, "example.net")
	if !strings.Contains(strings.Join(net.Notes, "\n"), "www.example.net: the vault's ech/ech.yml advertises no key: no HTTPS record") {
		t.Fatalf("notes lack the unadvertised www name:\n%s", strings.Join(net.Notes, "\n"))
	}
	*requests = nil
	if _, err := provider.Apply(net, input); err != nil {
		t.Fatal(err)
	}
	deletes := []string{}
	for _, r := range *requests {
		if r.method == http.MethodDelete {
			deletes = append(deletes, r.path)
		} else if r.body["type"] == "HTTPS" {
			t.Errorf("the sync sent %s %s %v with nothing advertised", r.method, r.path, r.body)
		}
	}
	sort.Strings(deletes)
	if want := []string{"/zones/zone-net/dns_records/h-apex", "/zones/zone-net/dns_records/h-v6", "/zones/zone-net/dns_records/h-www"}; !reflect.DeepEqual(deletes, want) {
		t.Fatalf("deletes with nothing advertised = %v, want %v", deletes, want)
	}
}

// A proxied ech name on cloudflare carries no HTTPS record: cloudflare
// answers its own for a proxied name, with its own ECH configs, so ours
// would send browsers to its edge with our config. The sync never changes a
// name's proxy flag, so it keeps the name's proxied cname as it is, writes
// no HTTPS record, removes one found there, and says why.
func TestDnsEchNamesOnCloudflareSkipAProxiedName(t *testing.T) {
	configList := testDnsEchConfigList(testDnsEchConfig(1))
	input := newDnsTestInput(t, func(servicesYaml string) string {
		return dnsEchServicesYaml(t, servicesYaml, lbAltVyosInterfaces{connectDefault: true}, "www.example.net")
	})
	input.EchConfigList = configList
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	net := findDnsDomain(t, domains, "example.net")
	env := input.Env
	comment := "warpctl dns " + env
	provider, requests := newFakeCloudflareZoneOf(t, "example.net", "zone-net", []map[string]any{
		{"id": "c-www", "type": "CNAME", "name": "www.example.net", "content": env + "-lb.example.net", "ttl": 1, "proxied": true, "comment": comment},
		dnsCloudflareHttpsRecord("h-www", "www.example.net", `ech="`+configList+`"`, true, comment),
	})
	changes, err := provider.Apply(net, input)
	if err != nil {
		t.Fatal(err)
	}
	for _, change := range changes {
		if strings.Contains(change.What, " www.example.net ") && change.String() != `- HTTPS www.example.net 1 . ech="`+configList+`" ttl=120` {
			t.Errorf("the sync changes the proxied ech name: %s", change)
		}
	}
	for _, r := range *requests {
		if strings.HasSuffix(r.path, "/c-www") || (r.method != http.MethodGet && r.body["name"] == "www.example.net") {
			t.Errorf("the sync sent %s %s %v", r.method, r.path, r.body)
		}
	}
	if !slices.Contains(net.Notes, "www.example.net: proxied, and cloudflare answers its own HTTPS record for a proxied name: no HTTPS record (dns ech_names); set it DNS only to publish one") {
		t.Errorf("no note reports the proxied ech name; notes are %v", net.Notes)
	}
}
