package main

import "testing"

// The rule reads the refusals of revoked keys alone (server
// session/by_jwt_revoked_key.go), pages on any of them, and is quiet on
// processes that don't export the cause yet.
func TestRevokedKeyTokensRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/revoked-key-tokens.yml")
	group, ok := groups["revoked-key-tokens"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 2 {
		t.Fatalf("revoked-key-tokens group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "revoked-key-tokens")
	if rule.Title != "RevokedKeyTokens" || rule.Labels["severity"] != "page" || rule.For != "0s" {
		t.Errorf("rule = %s, labels %v, for %s", rule.Title, rule.Labels, rule.For)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("noDataState/execErrState = %s/%s", rule.NoDataState, rule.ExecErrState)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatal("wants a mimir query and one threshold")
	}
	const want = `sum by (env, service) (increase(urnetwork_auth_jwt_rejections_total{cause="revoked_key"}[10m]))`
	if expr := rule.Data[0].Model.Expr; expr != want {
		t.Errorf("reads %s, want %s", expr, want)
	}
	if evaluator := rule.Data[1].Model.Conditions[0].Evaluator; evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0 {
		t.Errorf("threshold = %s %v, want gt 0", evaluator.Type, evaluator.Params)
	}
	if rule.Annotations["summary"] == "" {
		t.Error("no summary")
	}
}

// One token of a revoked key pages at the next evaluation and for 10 minutes.
// The refusals every day brings, other causes, a restart and a process without
// the cause stay quiet.
func TestRevokedKeyTokensRuleEvaluates(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/revoked-key-tokens.yml")
	rule := provisionedAlertRuleByUID(t, groups["revoked-key-tokens"], "revoked-key-tokens")
	process := func(service, instance, cause string) string {
		return `urnetwork_auth_jwt_rejections_total{env="main",service="` + service + `",block="g1",host="h1",instance="` + instance + `",job="` + service + `",cause="` + cause + `"}`
	}
	labels := func(service string) map[string]string {
		return map[string]string{"env": "main", "service": service}
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", labels("api"), []promtoolAlertCase{
		{name: "no token of a revoked key", series: map[string]string{process("api", "i1", "revoked_key"): "0x40"}, evalTime: "30m"},
		{name: "one at minute 20", series: map[string]string{process("api", "i1", "revoked_key"): "0x19 1x20"}, evalTime: "20m", evalTimes: []string{"25m"}, fires: true},
		{name: "10 minutes after the last", series: map[string]string{process("api", "i1", "revoked_key"): "0x19 1x20"}, evalTime: "35m"},
		{name: "forgeries of unknown keys", series: map[string]string{process("api", "i1", "signature"): "0+400x40", process("api", "i1", "revoked_key"): "0x40"}, evalTime: "30m"},
		{name: "a restart starts a new process at 0", series: map[string]string{process("api", "i1", "revoked_key"): "0x19", process("api", "i2", "revoked_key"): "_x20 0x20"}, evalTime: "30m"},
		{name: "a process that doesn't export the cause", series: map[string]string{process("api", "i1", "signature"): "0+3x40"}, evalTime: "30m"},
		{name: "one request through connect's front to the api", series: map[string]string{process("connect", "c1", "revoked_key"): "0x19 1x20", process("api", "i1", "revoked_key"): "0x19 1x20"}, evalTime: "25m", alerts: []map[string]string{labels("api"), labels("connect")}},
	})
}

// The rule reads the refused validator class tokens of held keys that may not
// sign one (server session/derived_key.go) and pages on any of them. Links of
// old emails never page.
func TestDerivedTokenKeyNotAllowedRule(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/revoked-key-tokens.yml")
	rule := provisionedAlertRuleByUID(t, groups["revoked-key-tokens"], "derived-token-key-not-allowed")
	if rule.Title != "DerivedTokenKeyNotAllowed" || rule.Labels["severity"] != "page" || rule.For != "0s" {
		t.Errorf("rule = %s, labels %v, for %s", rule.Title, rule.Labels, rule.For)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.Annotations["summary"] == "" {
		t.Errorf("noDataState/execErrState = %s/%s, summary %q", rule.NoDataState, rule.ExecErrState, rule.Annotations["summary"])
	}
	series := func(service, instance, purpose, key string) string {
		return `urnetwork_auth_derived_token_checks_total{env="main",service="` + service + `",block="g1",host="h1",instance="` + instance + `",job="` + service + `",purpose="` + purpose + `",key="` + key + `"}`
	}
	labels := map[string]string{"env": "main", "service": "connect"}
	evaluateAlertRuleWithPromtool(t, rule, "1m", labels, []promtoolAlertCase{
		{name: "none", series: map[string]string{series("connect", "i1", "validator_class", "not_allowed"): "0x40"}, evalTime: "30m"},
		{name: "one at minute 20", series: map[string]string{series("connect", "i1", "validator_class", "not_allowed"): "0x19 1x20"}, evalTime: "20m", evalTimes: []string{"25m"}, fires: true},
		{name: "10 minutes after the last", series: map[string]string{series("connect", "i1", "validator_class", "not_allowed"): "0x19 1x20"}, evalTime: "35m"},
		{name: "links of old emails", series: map[string]string{series("connect", "i1", "onboarding", "not_allowed"): "0+3x40", series("connect", "i1", "email_unsubscribe", "not_allowed"): "0+3x40"}, evalTime: "30m"},
		{name: "a process of a build without the counter", series: map[string]string{`urnetwork_auth_jwt_rejections_total{env="main",service="connect",block="g1",host="h1",instance="i1",job="connect",cause="signature"}`: "0+3x40"}, evalTime: "30m"},
		{name: "a new process beside one without the counter", series: map[string]string{`urnetwork_auth_jwt_rejections_total{env="main",service="connect",block="g1",host="h1",instance="i1",job="connect",cause="signature"}`: "0+3x40", series("connect", "i2", "validator_class", "not_allowed"): "_x20 0x20"}, evalTime: "30m"},
		{name: "accepted and unknown keys", series: map[string]string{series("connect", "i1", "validator_class", "signing"): "0+90x40", series("connect", "i1", "validator_class", "previous"): "0+9x40", series("connect", "i1", "validator_class", "none"): "0+9x40"}, evalTime: "30m"},
	})
}
