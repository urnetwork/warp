package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"sort"
	"strings"
	"testing"
)

// The dns fixture with ur.io as a cloudflare domain, whose web aliases are
// the apex and, when sidecar, sidecar.ur.io.
func dnsFixtureWithUrIo(sidecar bool) func(string) string {
	return func(servicesYaml string) string {
		servicesYaml = dnsFixtureWithDns(servicesYaml)
		servicesYaml = strings.Replace(servicesYaml, "    example.net: cloudflare\n", "    example.net: cloudflare\n    ur.io: cloudflare\n", 1)
		aliases := "                - ur.io\n"
		if sidecar {
			aliases += "                - sidecar.ur.io\n"
		}
		return strings.Replace(servicesYaml, "                - www-v6.example.net\n", "                - www-v6.example.net\n"+aliases, 1)
	}
}

type fakeCloudflareRequest struct {
	method string
	path   string
	body   map[string]any
}

// A cloudflare v4 api holding one zone, zone-io for ur.io, with records, that
// records every request it is sent.
func newFakeCloudflareZone(t *testing.T, records []map[string]any) (*cloudflareProvider, *[]fakeCloudflareRequest) {
	t.Helper()
	return newFakeCloudflareZoneOf(t, "ur.io", "zone-io", records)
}

// A cloudflare v4 api holding the one zone zoneName, with id zoneId and
// records, that records every request it is sent.
func newFakeCloudflareZoneOf(t *testing.T, zoneName string, zoneId string, records []map[string]any) (*cloudflareProvider, *[]fakeCloudflareRequest) {
	t.Helper()
	requests := &[]fakeCloudflareRequest{}
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var body map[string]any
		if r.Body != nil {
			json.NewDecoder(r.Body).Decode(&body)
		}
		*requests = append(*requests, fakeCloudflareRequest{method: r.Method, path: r.URL.Path, body: body})
		switch {
		case r.Method == http.MethodGet && r.URL.Path == "/zones":
			data, _ := json.Marshal(map[string]any{"success": true, "errors": []any{}, "result": []map[string]any{{"id": zoneId, "name": zoneName}}})
			w.Write(data)
		case r.Method == http.MethodGet && r.URL.Path == "/zones/"+zoneId+"/dns_records":
			data, _ := json.Marshal(map[string]any{"success": true, "errors": []any{}, "result": records, "result_info": map[string]any{"page": 1, "total_pages": 1}})
			w.Write(data)
		default:
			fmt.Fprint(w, `{"success":true,"errors":[],"result":{"id":"new"}}`)
		}
	}))
	t.Cleanup(server.Close)
	return &cloudflareProvider{ctx: context.Background(), client: server.Client(), baseUrl: server.URL, token: "token-1"}, requests
}

func findDnsDomain(t *testing.T, domains []*dnsDomain, domain string) *dnsDomain {
	t.Helper()
	for _, derived := range domains {
		if derived.Domain == domain {
			return derived
		}
	}
	t.Fatalf("%s is not derived", domain)
	return nil
}

// sidecar.ur.io is served from the lb fronts under our own certificate, never
// through cloudflare's proxy. The sync kept whatever proxy flag a name had, so
// a sidecar.ur.io proxied by hand stayed proxied through every sync, and an
// alias of it followed a cname whose target's flag the sync also kept. The
// sync now never creates or keeps it proxied: it carries the lb set's
// addresses itself, unproxied, replaces a proxied record of it, and reports
// that, while other names keep their proxy flag.
func TestDnsCloudflareNeverProxiesListedNames(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithUrIo(true))
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	io := findDnsDomain(t, domains, "ur.io")
	env := input.Env
	lb := env + "-lb.ur.io"
	comment := "warpctl dns " + env

	lbAddresses := []string{}
	sidecarAddresses := []string{}
	for _, record := range cloudflareDesired(io, input) {
		switch record.Name {
		case lb:
			lbAddresses = append(lbAddresses, record.Type+" "+record.Content)
		case "sidecar.ur.io":
			if record.Type == "CNAME" || record.Proxied {
				t.Errorf("sidecar.ur.io is rendered as %s; want the lb set's addresses, unproxied", record)
			}
			sidecarAddresses = append(sidecarAddresses, record.Type+" "+record.Content)
		}
	}
	sort.Strings(lbAddresses)
	sort.Strings(sidecarAddresses)
	if len(lbAddresses) == 0 || !slices.Equal(sidecarAddresses, lbAddresses) {
		t.Errorf("sidecar.ur.io carries %v; want the lb set's %v", sidecarAddresses, lbAddresses)
	}

	// proxied by hand today: sidecar.ur.io, and the apex, which stays proxied
	provider, requests := newFakeCloudflareZone(t, []map[string]any{
		{"id": "r-apex", "type": "CNAME", "name": "ur.io", "content": lb, "ttl": 1, "proxied": true, "comment": comment},
		{"id": "r-sidecar", "type": "CNAME", "name": "sidecar.ur.io", "content": lb, "ttl": 1, "proxied": true, "comment": comment},
	})
	changes, err := provider.Apply(io, input)
	if err != nil {
		t.Fatal(err)
	}
	plan := []string{}
	for _, change := range changes {
		plan = append(plan, change.String())
	}
	t.Logf("sync:\n%s", strings.Join(plan, "\n"))

	sidecarKept := true
	for _, r := range *requests {
		name, _ := r.body["name"].(string)
		switch {
		case r.method == http.MethodDelete && r.path == "/zones/zone-io/dns_records/r-sidecar":
			sidecarKept = false
		case r.method == http.MethodPut && r.path == "/zones/zone-io/dns_records/r-sidecar" && r.body["proxied"] == false:
			sidecarKept = false
		case r.method == http.MethodDelete && r.path == "/zones/zone-io/dns_records/r-apex":
			t.Errorf("the sync deleted the proxied apex")
		}
		if r.method != http.MethodPost && r.method != http.MethodPut {
			continue
		}
		if name == "sidecar.ur.io" && r.body["proxied"] != false {
			t.Errorf("the sync wrote sidecar.ur.io with proxied=%v: %v", r.body["proxied"], r.body)
		}
		if name == "ur.io" && r.body["proxied"] != true {
			t.Errorf("the sync unproxied the apex: %v", r.body)
		}
	}
	if sidecarKept {
		t.Error("the sync kept sidecar.ur.io's proxied record")
	}
	if !slices.ContainsFunc(io.Notes, func(note string) bool {
		return strings.HasPrefix(note, "sidecar.ur.io: ") && strings.Contains(note, "never proxied")
	}) {
		t.Errorf("no note reports the proxied sidecar.ur.io; notes are %v", io.Notes)
	}
}

// A listed name is never left proxied in a zone the sync reconciles, even
// before any service serves it: a proxied record of it is set unproxied,
// with everything else about it kept, and reported. The sync looked only at
// the names it derives, so it never saw one. Other names it does not derive
// stay untouched, proxied or not.
func TestDnsCloudflareUnproxiesListedNamesItDoesNotDerive(t *testing.T) {
	input := newDnsTestInput(t, dnsFixtureWithUrIo(false))
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	io := findDnsDomain(t, domains, "ur.io")
	for _, name := range io.Names {
		if name.Name == "sidecar.ur.io" {
			t.Fatalf("the fixture derives sidecar.ur.io: %+v", name)
		}
	}

	provider, requests := newFakeCloudflareZone(t, []map[string]any{
		{"id": "r-sidecar", "type": "CNAME", "name": "sidecar.ur.io", "content": "origin.example.org", "ttl": 1, "proxied": true, "comment": "by hand"},
		{"id": "r-docs", "type": "CNAME", "name": "docs.ur.io", "content": "ur.io", "ttl": 1, "proxied": true},
	})
	planned, err := provider.Plan(io, input)
	if err != nil {
		t.Fatal(err)
	}
	plan := []string{}
	for _, change := range planned {
		plan = append(plan, change.String())
	}
	planText := strings.Join(plan, "\n")
	if want := "~ CNAME sidecar.ur.io origin.example.org ttl=1 (was CNAME sidecar.ur.io origin.example.org ttl=1 proxied)"; !strings.Contains(planText, want) {
		t.Errorf("plan lacks %q:\n%s", want, planText)
	}
	if strings.Contains(planText, "docs.ur.io") {
		t.Errorf("plan touches docs.ur.io, which the sync does not derive:\n%s", planText)
	}

	*requests = nil
	io.Notes = nil
	if _, err := provider.Apply(io, input); err != nil {
		t.Fatal(err)
	}
	var sidecarPuts []fakeCloudflareRequest
	for _, r := range *requests {
		switch {
		case strings.HasSuffix(r.path, "/r-sidecar") && r.method == http.MethodPut:
			sidecarPuts = append(sidecarPuts, r)
		case strings.HasSuffix(r.path, "/r-sidecar"), strings.HasSuffix(r.path, "/r-docs"):
			t.Errorf("the sync sent %s %s", r.method, r.path)
		}
	}
	if len(sidecarPuts) != 1 {
		t.Fatalf("the sync sent %d updates of sidecar.ur.io, want 1", len(sidecarPuts))
	}
	body := sidecarPuts[0].body
	for key, want := range map[string]any{"type": "CNAME", "name": "sidecar.ur.io", "content": "origin.example.org", "ttl": float64(1), "proxied": false, "comment": "by hand"} {
		if body[key] != want {
			t.Errorf("the update of sidecar.ur.io sets %s=%v, want %v", key, body[key], want)
		}
	}
	if !slices.ContainsFunc(io.Notes, func(note string) bool {
		return strings.HasPrefix(note, "sidecar.ur.io: ") && strings.Contains(note, "never proxied")
	}) {
		t.Errorf("no note reports the proxied sidecar.ur.io; notes are %v", io.Notes)
	}
}
