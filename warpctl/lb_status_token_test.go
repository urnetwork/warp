package main

// The operator status token (services.yml lb_status_tokens): the lb's hidden
// `/by/` routes open to a request that carries one, and the hidden prefix
// alone opens nothing. Until services.yml lists a token, everything warpctl
// renders and sends is what it was before the setting.

import (
	"bytes"
	"context"
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
)

const (
	lbStatusTestTokenOne = "synthetic-status-token-one-0123456789"
	lbStatusTestTokenTwo = "synthetic-status-token-two-0123456789"

	lbStatusTestTokensYaml = "lb_status_tokens:\n    - " + lbStatusTestTokenOne + "\n    - " + lbStatusTestTokenTwo + "\n"
)

// The lb hidden prefix `control-one`, and svc-d, whose streamable_paths
// stream /upload/.*, with a body route of its own, so that a hidden route
// renders in each of its three shapes: the prefix location, the streamed
// regex location nested in it and the exact body location.
func lbStatusTestServicesYaml(t *testing.T, tokensYaml string) []byte {
	t.Helper()
	return routeRequestBodyServicesYaml(
		t,
		map[string]string{"svc-d": uploadArtifactRouteRequestBodies},
		"lb_hidden_prefixes:\n    - control-one\n"+tokensYaml,
	)
}

// The route file carries the hash of each token, never a token.
func TestLbAltRouteCarriesTheStatusTokenHashes(t *testing.T) {
	table, env, err := renderLbAltRouteFixture(t, lbAltRouteServicesYaml(
		t,
		"lb_hidden_prefixes:\n    - hidden-example\n",
		"lb_hidden_prefixes:\n    - hidden-example\n"+lbStatusTestTokensYaml,
	), nil)
	if err != nil {
		t.Fatal(err)
	}
	if want := getServicesConfig(env).LbStatusTokenSha256s(); len(want) != 2 || !slices.Equal(table.Lb.StatusTokenSha256, want) {
		t.Fatalf("lb.status_token_sha256 = %v, want %v", table.Lb.StatusTokenSha256, want)
	}
	data, err := encodeLbAltRouteTable(table)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("synthetic-status-token")) {
		t.Fatal("the route file holds a token")
	}
	for _, tokenSha256s := range [][]string{{"abc"}, {strings.ToUpper(table.Lb.StatusTokenSha256[0])}, {table.Lb.StatusTokenSha256[0], table.Lb.StatusTokenSha256[0]}} {
		refused := *table
		refused.Lb.StatusTokenSha256 = tokenSha256s
		if err := validateLbAltRouteTable(&refused); err == nil {
			t.Errorf("a route table with the token hashes %v is accepted", tokenSha256s)
		}
	}
}

// Before services.yml lists a token, the route file has the bytes of the
// shared example, which a connect from before the field parses, and so keeps
// the revision a running front reports.
func TestLbAltRouteWithoutStatusTokensKeepsItsBytes(t *testing.T) {
	table, _, err := renderLbAltRouteFixture(t, lbAltRouteServicesYaml(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	data, err := encodeLbAltRouteTable(table)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(data, []byte("status_token")) {
		t.Fatal("the route file has the token field without a token")
	}
	requireLbAltRouteBytes(t, data, readLbAltRouteExample(t))
}

// The requests a status test server took: the token header's values, by path.
type lbStatusTestRequests struct {
	stateLock sync.Mutex
	tokens    map[string][][]string
}

func (self *lbStatusTestRequests) add(r *http.Request) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.tokens == nil {
		self.tokens = map[string][][]string{}
	}
	self.tokens[r.URL.Path] = append(self.tokens[r.URL.Path], r.Header.Values(lbStatusTokenHeader))
}

func (self *lbStatusTestRequests) of(path string) [][]string {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	return slices.Clone(self.tokens[path])
}

// Trusts server in the status samples for the test.
func trustLbStatusTestServer(t *testing.T, server *httptest.Server) {
	t.Helper()
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	previous := sampleStatusTlsConfig
	sampleStatusTlsConfig = &tls.Config{RootCAs: roots}
	t.Cleanup(func() {
		sampleStatusTlsConfig = previous
	})
}

// A front that lists tokens answers a hidden route only to a request with
// one, so a deploy's poll sends it: with it the sample reads the version, and
// without it the 404.
func TestStatusSamplesCarryTheOperatorToken(t *testing.T) {
	requests := &lbStatusTestRequests{}
	server := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r)
		if r.Header.Get(lbStatusTokenHeader) != lbStatusTestTokenOne {
			http.NotFound(w, r)
			return
		}
		fmt.Fprint(w, `{"version":"1.2.3","status":"ok"}`)
	}))
	defer server.Close()
	trustLbStatusTestServer(t, server)

	statusUrl := server.URL + "/control-one/by/b/svc-a/beta/status"
	if status := sampleStatusVersions(lbStatusTestTokenOne, 1, []string{statusUrl}); len(status.versions) != 1 || len(status.errors) != 0 {
		t.Fatalf("with the token: versions=%v errors=%v", status.versions, status.errors)
	}
	if status := sampleStatusVersions("", 1, []string{statusUrl}); len(status.versions) != 0 || len(status.errors) != 1 {
		t.Fatalf("without a token: versions=%v errors=%v", status.versions, status.errors)
	}
	served := requests.of("/control-one/by/b/svc-a/beta/status")
	if len(served) != 2 || !slices.Equal(served[0], []string{lbStatusTestTokenOne}) || len(served[1]) != 0 {
		t.Fatalf("the front took token headers other than one for the poll with a token and none for the other")
	}
}

// Nobody but the front reads the token: a plain http poll leaves it out, and
// a poll follows no redirect, to which Go would copy the header.
func TestStatusSamplesKeepTheOperatorTokenToTheFront(t *testing.T) {
	requests := &lbStatusTestRequests{}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r)
		fmt.Fprint(w, `{"version":"1.2.3","status":"ok"}`)
	}))
	defer plain.Close()
	redirecting := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r)
		http.Redirect(w, r, plain.URL+"/elsewhere", http.StatusFound)
	}))
	defer redirecting.Close()
	trustLbStatusTestServer(t, redirecting)

	sampleStatusVersions(lbStatusTestTokenOne, 1, []string{plain.URL + "/plain"})
	if served := requests.of("/plain"); len(served) != 1 || len(served[0]) != 0 {
		t.Fatalf("a plain http poll was sent %d times, or carried the token", len(served))
	}
	status := sampleStatusVersions(lbStatusTestTokenOne, 1, []string{redirecting.URL + "/redirect"})
	if len(status.versions) != 0 || len(status.errors) != 1 {
		t.Fatalf("a redirected poll: versions=%v errors=%v, want one error", status.versions, status.errors)
	}
	if served := requests.of("/elsewhere"); len(served) != 0 {
		t.Fatal("a poll followed a redirect with the token")
	}
}

// A deploy's poll sends the first token the services config lists. A poll over
// plain http has none to send and opens no services config: a host or a test
// without a vault still polls.
func TestStatusPollsLoadTheOperatorTokenForHttpsOnly(t *testing.T) {
	requests := &lbStatusTestRequests{}
	answer := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests.add(r)
		fmt.Fprint(w, `{"version":"1.2.3","status":"ok"}`)
	})
	front := httptest.NewTLSServer(answer)
	defer front.Close()
	plain := httptest.NewServer(answer)
	defer plain.Close()
	trustLbStatusTestServer(t, front)

	env := setupTestVault(t, lbStatusTestServicesYaml(t, lbStatusTestTokensYaml))
	if err := pollStatusUntil(env, "svc-a", 1, []string{front.URL + "/front"}, "1.2.3", 0); err != nil {
		t.Fatal(err)
	}
	if served := requests.of("/front"); len(served) != 1 || !slices.Equal(served[0], []string{lbStatusTestTokenOne}) {
		t.Fatalf("the poll of the front made %d requests, or carried other than the first token", len(served))
	}

	t.Setenv("WARP_HOME", t.TempDir())
	t.Setenv("WARP_VAULT_HOME", t.TempDir())
	if err := pollStatusUntil(env, "svc-a", 1, []string{plain.URL + "/plain"}, "1.2.3", 0); err != nil {
		t.Fatal(err)
	}
	if served := requests.of("/plain"); len(served) != 1 || len(served[0]) != 0 {
		t.Fatalf("a plain http poll was sent %d times, or carried the token", len(served))
	}
}

// Every location of the generated config under the hidden prefix's `/by/`
// opens with the token check, whatever its shape, and none is served on port
// 80. The config, which is built into the lb image, holds no token.
func TestNginxConfigOpensHiddenRoutesToOperatorsOnly(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, lbStatusTestServicesYaml(t, lbStatusTestTokensYaml))
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	for blockName, config := range nginxConfig.Generate() {
		if strings.Contains(config, "synthetic-status-token") {
			t.Fatalf("block %s config holds a token", blockName)
		}
		lines := strings.Split(config, "\n")
		shapes := map[string]int{}
		for i, line := range lines {
			line = strings.TrimSpace(line)
			if !strings.HasPrefix(line, "location ") || !strings.Contains(line, "/by/") {
				continue
			}
			shape := strings.Fields(line)[1]
			if strings.HasPrefix(shape, "/") {
				shape = "prefix"
			}
			shapes[shape] += 1
			if guard := strings.TrimSpace(lines[i+1]); guard != "if ($lb_status_operator = 0) {" || strings.TrimSpace(lines[i+2]) != "return 404;" {
				t.Errorf("block %s: %q opens with %q, not the token check", blockName, line, guard)
			}
		}
		if len(shapes) != 3 || shapes["prefix"] == 0 || shapes["~"] == 0 || shapes["="] == 0 {
			t.Errorf("block %s has hidden route shapes %v, want each of the three", blockName, shapes)
		}
		for _, server := range nginxServerBlocks(config) {
			if strings.Contains(server, "listen 80;") && strings.Contains(server, "/by/") {
				t.Errorf("block %s serves a hidden route on port 80", blockName)
			}
		}
	}
}

// Before services.yml lists a token the generated config is what it was: the
// hidden routes stay open on both ports with no check and no token file to
// include. It only keeps the private response headers to itself.
func TestNginxConfigWithoutStatusTokensKeepsItsHiddenRoutes(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, lbStatusTestServicesYaml(t, ""))
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	for blockName, config := range nginxConfig.Generate() {
		for _, absent := range []string{"lb_status_operator", "lb-status-tokens", "return 404;", `return 200 '{"status":"ok"}';`} {
			if strings.Contains(config, absent) {
				t.Errorf("block %s config has %q without a token", blockName, absent)
			}
		}
		if len(nginxBlocks(config, "location =/control-one/by/b/svc-d/beta/status")) == 0 {
			t.Errorf("block %s lost the port 80 block status", blockName)
		}
		for _, header := range []string{lbAltFrontSocketsHeader, lbAltFrontGenerationHeader, lbAltFrontRouteRevisionHeader, lbAltFrontCertExpiryHeader, connectListenersReadyHeader, connectUdpListenersHeader} {
			if !strings.Contains(config, "proxy_hide_header "+header+";") {
				t.Errorf("block %s forwards %s", blockName, header)
			}
		}
		if strings.Contains(config, "proxy_hide_header "+lbAltFrontReadyHeader+";") {
			t.Errorf("block %s hides %s, which the monitor reads", blockName, lbAltFrontReadyHeader)
		}
	}
}

// A service that answers its path, with the private headers of connect's
// status, and reports a token header that reached it.
func lbStatusTestService() http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		for _, header := range []string{lbAltFrontSocketsHeader, lbAltFrontGenerationHeader, lbAltFrontRouteRevisionHeader, lbAltFrontCertExpiryHeader, connectListenersReadyHeader, connectUdpListenersHeader} {
			w.Header().Set(header, "private")
		}
		w.Header().Set(lbAltFrontReadyHeader, "1")
		if 0 < len(r.Header.Values(lbStatusTokenHeader)) {
			w.Header().Set("X-Test-Token-Forwarded", "1")
		}
		fmt.Fprintf(w, "service %s", r.URL.Path)
	})
}

// Sends a request to the test lb host over TLS with each of tokens in the
// token header, and returns the response and its body.
func lbStatusTestGet(t *testing.T, httpsPort int, path string, tokens ...string) (*http.Response, string) {
	t.Helper()
	client := &http.Client{
		Transport: &http.Transport{
			DialContext: func(ctx context.Context, network string, _ string) (net.Conn, error) {
				return (&net.Dialer{}).DialContext(ctx, network, fmt.Sprintf("127.0.0.1:%d", httpsPort))
			},
			TLSClientConfig:   &tls.Config{InsecureSkipVerify: true},
			DisableKeepAlives: true,
		},
		Timeout: 10 * time.Second,
	}
	r, err := http.NewRequest(http.MethodGet, "https://test-lb.example.com"+path, nil)
	if err != nil {
		t.Fatal(err)
	}
	for _, token := range tokens {
		r.Header.Add(lbStatusTokenHeader, token)
	}
	response, err := client.Do(r)
	if err != nil {
		t.Fatal(err)
	}
	defer response.Body.Close()
	body, err := io.ReadAll(response.Body)
	if err != nil {
		t.Fatal(err)
	}
	return response, string(body)
}

// Runs the generated lb with tokens in nginx. The token file is as the lb
// writes it at its start, or missing.
func runLbStatusTestNginx(t *testing.T, withTokenFile bool) int {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "status.json"), []byte(`{"version":"1.2.3","status":"ok"}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if withTokenFile {
		entries := "\"" + lbStatusTestTokenOne + "\" 1;\n\"" + lbStatusTestTokenTwo + "\" 1;\n"
		if err := os.WriteFile(filepath.Join(dir, "lb-status-tokens.map"), []byte(entries), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	httpsPort, _ := runRouteRequestBodyNginx(t, lbStatusTestServicesYaml(t, lbStatusTestTokensYaml), func(config string) string {
		if strings.Count(config, lbStatusTokenMapPattern) != 1 {
			t.Fatal("the generated config does not include the token file once")
		}
		config = strings.Replace(config, lbStatusTokenMapPattern, filepath.Join(dir, "lb-status-tokens*.map"), 1)
		return strings.ReplaceAll(config, "/srv/warp/status/status.json", filepath.Join(dir, "status.json"))
	}, lbStatusTestService())
	return httpsPort
}

var lbStatusTestHiddenPaths = map[string]string{
	"/control-one/by/service/svc-d/status":          "/status",
	"/control-one/by/service/svc-d/upload/object":   "/upload/object",
	"/control-one/by/service/svc-d/upload/artifact": "/upload/artifact",
	"/control-one/by/b/svc-d/beta/status":           "/status",
	"/control-one/by/b/svc-d/beta/upload/object":    "/upload/object",
	"/control-one/by/b/svc-d/beta/upload/artifact":  "/upload/artifact",
}

// nginx itself: with the prefix alone each shape of hidden route is a 404
// that no service sees, as it is with another token or two. Each listed token
// opens all of them, reaches no service, and the private headers stay back.
func TestNginxHiddenRoutesNeedMoreThanThePrefix(t *testing.T) {
	httpsPort := runLbStatusTestNginx(t, true)
	for path, servicePath := range lbStatusTestHiddenPaths {
		for name, tokens := range map[string][]string{
			"no token":      nil,
			"another token": {"synthetic-status-token-other-0123456789"},
			"an empty one":  {""},
			"two tokens":    {lbStatusTestTokenOne, lbStatusTestTokenTwo},
		} {
			if response, body := lbStatusTestGet(t, httpsPort, path, tokens...); response.StatusCode != http.StatusNotFound || strings.Contains(body, "service ") {
				t.Errorf("%s with %s: status %d, want nginx's 404", path, name, response.StatusCode)
			}
		}
		for i, token := range []string{lbStatusTestTokenOne, lbStatusTestTokenTwo} {
			response, body := lbStatusTestGet(t, httpsPort, path, token)
			if response.StatusCode != http.StatusOK || body != "service "+servicePath {
				t.Errorf("%s with token %d: status %d body %q", path, i, response.StatusCode, body)
			}
			if response.Header.Get("X-Test-Token-Forwarded") != "" {
				t.Errorf("%s with token %d: the token reached the service", path, i)
			}
			for _, header := range []string{lbAltFrontSocketsHeader, lbAltFrontGenerationHeader, lbAltFrontRouteRevisionHeader, lbAltFrontCertExpiryHeader, connectListenersReadyHeader, connectUdpListenersHeader} {
				if response.Header.Get(header) != "" {
					t.Errorf("%s with token %d: %s is forwarded", path, i, header)
				}
			}
			if response.Header.Get(lbAltFrontReadyHeader) != "1" {
				t.Errorf("%s with token %d: %s is not forwarded", path, i, lbAltFrontReadyHeader)
			}
		}
	}

	// the lb's own status is 200 for all, with the version for an operator
	if response, body := lbStatusTestGet(t, httpsPort, "/control-one/status"); response.StatusCode != http.StatusOK || body != `{"status":"ok"}` {
		t.Errorf("the lb status without a token: status %d body %q", response.StatusCode, body)
	}
	if response, body := lbStatusTestGet(t, httpsPort, "/control-one/status", lbStatusTestTokenOne); response.StatusCode != http.StatusOK || body != `{"version":"1.2.3","status":"ok"}` {
		t.Errorf("the lb status with a token: status %d body %q", response.StatusCode, body)
	}
}

// An lb that could not write its token file still starts and serves its
// status, and its hidden routes open to nobody.
func TestNginxHiddenRoutesStayShutWithoutTheTokenFile(t *testing.T) {
	httpsPort := runLbStatusTestNginx(t, false)
	for path := range lbStatusTestHiddenPaths {
		if response, _ := lbStatusTestGet(t, httpsPort, path, lbStatusTestTokenOne); response.StatusCode != http.StatusNotFound {
			t.Errorf("%s without the token file: status %d, want 404", path, response.StatusCode)
		}
	}
	if response, _ := lbStatusTestGet(t, httpsPort, "/control-one/status"); response.StatusCode != http.StatusOK {
		t.Errorf("the lb status without the token file: status %d", response.StatusCode)
	}
}
