package main

import (
	"regexp"
	"strings"
	"testing"
)

// The variables that carry a request's query: $request (the whole request
// line), $request_uri, $args, $query_string and each $arg_<name>.
var nginxQueryVariablePattern = regexp.MustCompile(`\$(request|request_uri|args|query_string|arg_[A-Za-z0-9_]+)([^A-Za-z0-9_]|$)`)

// The lb's access log wrote "$request", the request line with its query, and
// a query can carry anything a client sent: an OAuth code on /auth/*/callback,
// a token on /auth/email-change, an email. The access log format names the
// request's path without its query now, and the lb process hashes the
// identifiers in the path (warp nginx_log_scrub.go).
func TestNginxAccessLogWritesNoQuery(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	env, _ := setupTestVaultWithTLS(t, baseYaml)
	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	blockConfigs := nginxConfig.Generate()
	if len(blockConfigs) == 0 {
		t.Fatal("no nginx config generated")
	}
	for block, config := range blockConfigs {
		sawLogFormat := false
		statement := ""
		for _, line := range strings.Split(config, "\n") {
			trimmed := strings.TrimSpace(line)
			if statement == "" && !strings.HasPrefix(trimmed, "log_format ") {
				continue
			}
			statement += " " + trimmed
			if !strings.HasSuffix(trimmed, ";") {
				continue
			}
			sawLogFormat = true
			if match := nginxQueryVariablePattern.FindString(statement); match != "" {
				t.Errorf("block %s logs the request's query (%s): %q", block, strings.TrimSpace(match), strings.TrimSpace(statement))
			}
			if !strings.Contains(statement, "$warp_request_path") {
				t.Errorf("block %s logs no request path: %q", block, strings.TrimSpace(statement))
			}
			statement = ""
		}
		if !sawLogFormat {
			t.Errorf("block %s has no log_format", block)
		}
	}
}
