package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"

	"github.com/urnetwork/warp/services"
)

func TestPlacedStatusFrontAddresses(t *testing.T) {
	version := &services.ServicesConfigVersion{
		Lb: &services.LbConfig{
			Interfaces: map[string]map[string]*services.LbBlock{
				"a": {"one": {Ipv4: "192.0.2.1"}, "two": {Ipv4: "192.0.2.2"}},
				"b": {"one": {Ipv4: "192.0.2.3"}},
				"c": {"one": {Ipv4: "192.0.2.4", Transparent: true}},
				"d": {"one": {Ipv4: "192.0.2.5"}},
			},
		},
		Services: map[string]*services.ServiceConfig{"api": {}, "grafana": {}},
		HostServices: map[string][]string{
			"b": {"api"},
			"c": {"api"},
		},
	}

	if got := placedStatusFrontAddresses(version, "grafana"); !slices.Equal(got, []string{"192.0.2.1", "192.0.2.5"}) {
		t.Fatalf("Grafana status fronts = %v", got)
	}
	if got := placedStatusFrontAddresses(version, "api"); len(got) != 0 {
		t.Fatalf("API should sample via DNS, got pinned addresses %v", got)
	}
}

func TestStatusSamplingPreservesControlHostWhenDialingFront(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !strings.HasPrefix(r.Host, "main-lb.invalid:") || r.URL.Path != "/control/by/b/grafana/g1/status" {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"version":"1.2.3"}`)
	}))
	defer server.Close()

	statusURL := strings.Replace(server.URL, "127.0.0.1", "main-lb.invalid", 1) + "/control/by/b/grafana/g1/status"
	status := sampleStatusVersions("", 3, []string{statusURL}, "127.0.0.1")
	if len(status.errors) != 0 || len(status.versions) != 1 {
		t.Fatalf("versions = %v, errors = %v", status.versions, status.errors)
	}
	for version, count := range status.versions {
		if version.String() != "1.2.3" || count != 3 {
			t.Fatalf("version %s received %d samples", version, count)
		}
	}
}
