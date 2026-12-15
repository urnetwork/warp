package main

// Regression tests for Grafana's own process metrics on the public front.
// Grafana serves /metrics and /metrics/plugins/<id> without a login unless
// grafana.ini turns them off or sets basic auth, and the front sends every
// path it does not name to Grafana. Nothing reads these metrics: the services
// push theirs, and nothing scrapes Grafana.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// testFrontMux is the public front's mux with a stub behind every backend.
// reached names the stub the last request reached, "" for none.
func testFrontMux(reached *string) *http.ServeMux {
	stub := func(name string) http.Handler {
		return http.HandlerFunc(func(http.ResponseWriter, *http.Request) { *reached = name })
	}
	return newFrontMux(
		publishHandlers{
			users:            []*ServiceUser{{Name: "writer", Password: "test-secret", Roles: []string{"push"}}},
			lokiProxy:        stub("loki"),
			mimirProxy:       stub("mimir"),
			statsPushHandler: stub("stats-push"),
		},
		frontHandlers{
			status:       stub("status"),
			statsHtml:    stub("stats"),
			statsJson:    stub("stats.json"),
			grafanaProxy: stub("grafana"),
		},
	)
}

// The front answers 404 for Grafana's metrics paths itself, without a
// credential check, so an anonymous request never reaches Grafana there.
// Grafana reads the decoded path, so the escaped forms are closed too: the
// mux keeps an escaped slash inside one segment, which no /metrics/ pattern
// matches.
func TestFrontMuxAnswersGrafanaMetricsPathsWithNotFound(t *testing.T) {
	reached := ""
	mux := testFrontMux(&reached)
	for _, path := range []string{
		"/metrics",
		"/metrics/",
		"/metrics/plugins/",
		"/metrics/plugins/loki",
		"/metrics/plugins/prometheus",
		"/metrics/plugins/grafana-example-datasource",
		"/%6Detrics",
		"/%6detrics/plugins/loki",
		"/metrics%2Fplugins%2Floki",
		"/metrics%2fplugins%2fprometheus",
		"/metrics%2F",
		"/metrics%2Fjob%2Fexample",
	} {
		for _, method := range []string{http.MethodGet, http.MethodHead, http.MethodPost} {
			reached = ""
			response := httptest.NewRecorder()
			mux.ServeHTTP(response, httptest.NewRequest(method, path, nil))
			if response.Code != http.StatusNotFound || reached != "" {
				t.Errorf("%s %s: response = %d, backend = %q, want 404 from the front", method, path, response.Code, reached)
			}
		}
	}
}

// The stats push route under /metrics/ keeps working for a pusher with the
// push role, and stays closed to an anonymous caller.
func TestFrontMuxKeepsStatsPushUnderMetrics(t *testing.T) {
	reached := ""
	mux := testFrontMux(&reached)

	request := httptest.NewRequest(http.MethodPut, "/metrics/job/example", strings.NewReader("example_total 1\n"))
	request.SetBasicAuth("writer", "test-secret")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	if response.Code != http.StatusOK || reached != "stats-push" {
		t.Fatalf("authenticated push: response = %d, backend = %q", response.Code, reached)
	}

	reached = ""
	response = httptest.NewRecorder()
	mux.ServeHTTP(response, httptest.NewRequest(http.MethodPut, "/metrics/job/example", strings.NewReader("example_total 1\n")))
	if response.Code != http.StatusUnauthorized || reached != "" {
		t.Fatalf("anonymous push: response = %d, backend = %q", response.Code, reached)
	}
}

// Every other path still goes where it went before: Grafana's UI and API,
// and the front's own public routes.
func TestFrontMuxRoutesOtherPathsAsBefore(t *testing.T) {
	reached := ""
	mux := testFrontMux(&reached)
	for _, c := range []struct{ path, want string }{
		{"/", "grafana"},
		{"/login", "grafana"},
		{"/api/health", "grafana"},
		{"/public/dashboards/example", "grafana"},
		{"/metricsexample", "grafana"},
		{"/status", "status"},
		{"/stats", "stats"},
		{"/stats.json", "stats.json"},
	} {
		reached = ""
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, httptest.NewRequest(http.MethodGet, c.path, nil))
		if response.Code != http.StatusOK || reached != c.want {
			t.Errorf("GET %s: response = %d, backend = %q, want %q", c.path, response.Code, reached, c.want)
		}
	}
}

// grafana.ini turns Grafana's metrics endpoint off, so /metrics and
// /metrics/plugins/<id> are closed on Grafana itself, behind any front.
// Without a [metrics] section Grafana serves them to anyone (enabled
// defaults to true, basic auth to none).
func TestRenderGrafanaIniDisablesMetricsEndpoint(t *testing.T) {
	ini := parseIni(t, renderGrafanaIni(3000, "main-grafana.primary.example", "[database]\ntype = sqlite3", "", "", "password", "", ""))
	metrics, ok := ini["metrics"]
	if !ok {
		t.Fatal("grafana.ini has no [metrics] section; Grafana's default serves /metrics to anyone")
	}
	if metrics["enabled"] != "false" {
		t.Fatalf("[metrics] enabled = %q, want false", metrics["enabled"])
	}
}

// grafana.ini hides Grafana's version and commit from a caller who is not
// signed in: the anonymous /api/health answer and the login page's build info
// carry them otherwise. Anonymous access itself stays off.
func TestRenderGrafanaIniHidesVersionFromAnonymous(t *testing.T) {
	ini := parseIni(t, renderGrafanaIni(3000, "main-grafana.primary.example", "[database]\ntype = sqlite3", "", "", "password", "", ""))
	anonymous := ini["auth.anonymous"]
	if anonymous["hide_version"] != "true" {
		t.Fatalf("[auth.anonymous] hide_version = %q, want true", anonymous["hide_version"])
	}
	if enabled, ok := anonymous["enabled"]; ok && enabled != "false" {
		t.Fatalf("[auth.anonymous] enabled = %q: anonymous access must stay off", enabled)
	}
}
