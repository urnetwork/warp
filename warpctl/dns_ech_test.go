package main

// Tests of the HTTPS records of the dns ech_names (dns.go, dns_route53.go,
// dns_ech.go): the advertised configs read from the vault's ech/ech.yml, the
// names that carry them, the plan against a zone that holds one in another
// spelling, and the removal once nothing is advertised.

import (
	"context"
	"encoding/base64"
	"encoding/binary"
	"os"
	"path/filepath"
	"reflect"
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

// An ech name must be a name the derivation produces on a route53 domain
// that resolves to the lb set: an unknown name, an interface's address
// record, a name of a cloudflare domain and one under no registrar domain
// are refused. While an lb set member is not lb_alt, nginx serves no ECH,
// so no name carries a record, noted.
func TestDnsEchNamesRefuseNamesTheEdgeCannotServe(t *testing.T) {
	for _, echName := range []string{"absent.example.com", "edge-3-ens1np0.example.com", "www.example.net", "api.example.org"} {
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
