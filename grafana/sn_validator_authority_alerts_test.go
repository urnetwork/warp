package main

import (
	"fmt"
	"strings"
	"testing"
)

// The validator authority rules (server api/reserved_upload_authority_metrics.go;
// sn EPOCH-CLOSE-AUTONOMY.md B1 and B6) read only the api's series on main:
// the earliest treasury approval end any api process serves, warned 60 days
// and paged 14 days ahead, and whether any api process admits the live native
// runtime, paged after 5 minutes. All are quiet on missing data and name the
// validator's service.
func TestSnValidatorAuthorityRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/sn-validator-authority.yml")
	group, ok := groups["sn-validator-authority"]
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 3 {
		t.Fatalf("sn-validator-authority group = %+v", group)
	}
	const until = "min by (env) (urnetwork_api_reserved_upload_approval_valid_through_timestamp_seconds{env=\"main\",service=\"api\"}) - time()"
	const runtime = "max by (env, spec_version, transaction_version) (max_over_time(urnetwork_api_reserved_upload_native_runtime_admitted{env=\"main\",service=\"api\"}[10m]))"
	for _, c := range []struct {
		uid, title, severity, forDuration, expr string
		threshold                               float64
		summary                                 []string
	}{
		{"sn-treasury-approval-near", "SnTreasuryApprovalNear", "warn", "1h", until, 5184000,
			[]string{"60 days", "reserve mode", "safe default", "the close goes on", "12-month", "old pin", "EPOCH-CLOSE-AUTONOMY.md B1"}},
		{"sn-treasury-approval-critical", "SnTreasuryApprovalCritical", "page", "10m", until, 1209600,
			[]string{"14 days", "has lapsed", "reserve mode", "safe default", "old pin", "EPOCH-CLOSE-AUTONOMY.md B1"}},
		{"sn-validator-api-runtime-not-admitted", "SnValidatorApiRuntimeNotAdmitted", "page", "5m", runtime, 1,
			[]string{"{{ $labels.spec_version }}/{{ $labels.transaction_version }}", "refuses every SN25 validator upload", "reserve mode", "safe default", "validator and the api together", "state_getRuntimeVersion"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "sn-validator" || rule.Labels["severity"] != c.severity || len(rule.Labels) != 2 {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forDuration {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || rule.Data[1].Model.Expression != "A" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		if rule.Data[0].Model.Expr != c.expr {
			t.Errorf("%s reads %q, want %q", c.uid, rule.Data[0].Model.Expr, c.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "lt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.threshold {
			t.Errorf("%s threshold = %s %v, want lt %v", c.uid, evaluator.Type, evaluator.Params, c.threshold)
		}
		for _, want := range c.summary {
			if !strings.Contains(rule.Annotations["summary"], want) {
				t.Errorf("%s summary does not say %q: %q", c.uid, want, rule.Annotations["summary"])
			}
		}
	}
}

func snValidatorAuthorityLabels(instance string, extra string) string {
	labels := fmt.Sprintf(`env="main",service="api",block="g1",host="h1",instance="%s",job="api"`, instance)
	if extra != "" {
		labels += "," + extra
	}
	return labels
}

// Each api process's approval end, as promtool input: the end stays put while
// time() moves on, sampled every minute for 3 hours.
func snTreasuryApprovalSeries(endsBySecondsFrom map[string]int) map[string]string {
	series := map[string]string{}
	for instance, seconds := range endsBySecondsFrom {
		series[`urnetwork_api_reserved_upload_approval_valid_through_timestamp_seconds{`+snValidatorAuthorityLabels(instance, "")+`}`] = fmt.Sprintf("%dx180", seconds)
	}
	return series
}

// Both treasury rules evaluated at 120 minutes on 1-minute samples: the
// earliest end any process serves against 60 and 14 days, held for the rule's
// duration; a process left on an old, shorter pin keeps them firing.
func TestSnTreasuryApprovalEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-validator-authority.yml")
	near := provisionedAlertRuleByUID(t, groups["sn-validator-authority"], "sn-treasury-approval-near")
	critical := provisionedAlertRuleByUID(t, groups["sn-validator-authority"], "sn-treasury-approval-critical")
	const day = 86400
	main := map[string]string{"env": "main"}
	evaluateAlertRuleWithPromtool(t, near, "1m", main, []promtoolAlertCase{
		{name: "renewed for 300 days", series: snTreasuryApprovalSeries(map[string]int{"a1": 300 * day, "a2": 300 * day}), evalTime: "120m"},
		{name: "50 days left", series: snTreasuryApprovalSeries(map[string]int{"a1": 50 * day, "a2": 50 * day}), evalTime: "120m", fires: true},
		{name: "one process on the old pin", series: snTreasuryApprovalSeries(map[string]int{"a1": 300 * day, "a2": 2 * day}), evalTime: "120m", fires: true},
		{name: "50 days left, held only 30 minutes", series: snTreasuryApprovalSeries(map[string]int{"a1": 50 * day}), evalTime: "30m"},
	})
	evaluateAlertRuleWithPromtool(t, critical, "1m", main, []promtoolAlertCase{
		{name: "50 days left", series: snTreasuryApprovalSeries(map[string]int{"a1": 50 * day, "a2": 50 * day}), evalTime: "120m"},
		{name: "10 days left", series: snTreasuryApprovalSeries(map[string]int{"a1": 10 * day, "a2": 10 * day}), evalTime: "120m", fires: true},
		{name: "lapsed a day ago", series: snTreasuryApprovalSeries(map[string]int{"a1": -day}), evalTime: "120m", fires: true},
		{name: "one process on the old pin", series: snTreasuryApprovalSeries(map[string]int{"a1": 300 * day, "a2": 2 * day}), evalTime: "120m", fires: true},
		{name: "10 days left, held only 5 minutes", series: snTreasuryApprovalSeries(map[string]int{"a1": 10 * day}), evalTime: "5m"},
	})
}

// The runtime rule on 1-minute samples. Finney enacts 501 at minute 10, which
// the processes' build refuses: the page comes 5 minutes after the first
// refusal, a process restart under a new instance in between does not reset
// it, a build that admits 501 clears it, and an admitted successor never
// pages.
func TestSnValidatorApiRuntimeNotAdmittedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-validator-authority.yml")
	rule := provisionedAlertRuleByUID(t, groups["sn-validator-authority"], "sn-validator-api-runtime-not-admitted")
	admitted := func(instance, spec string) string {
		return `urnetwork_api_reserved_upload_native_runtime_admitted{` + snValidatorAuthorityLabels(instance, fmt.Sprintf(`spec_version="%s",transaction_version="3"`, spec)) + `}`
	}
	refused501 := map[string]string{
		admitted("a1", "500"): "1x10", admitted("a1", "501"): "_x10 0x30",
		admitted("a2", "500"): "1x10", admitted("a2", "501"): "_x10 0x30",
	}
	restarted := map[string]string{
		admitted("a1", "500"): "1x10", admitted("a1", "501"): "_x10 0x2 stale",
		admitted("a1b", "501"): "_x15 0x25",
	}
	partial := map[string]string{
		admitted("a1", "500"): "1x10", admitted("a1", "501"): "_x10 0x30",
		admitted("a2", "500"): "1x10", admitted("a2", "501"): "_x10 0x2 1x28",
	}
	successor := map[string]string{
		admitted("a1", "500"): "1x10", admitted("a1", "501"): "_x10 1x30",
	}
	fired := []map[string]string{{"env": "main", "spec_version": "501", "transaction_version": "3"}}
	evaluateAlertRuleWithPromtool(t, rule, "1m", nil, []promtoolAlertCase{
		{name: "before 501", series: refused501, evalTime: "9m"},
		{name: "501 refused for 3 minutes", series: refused501, evalTime: "13m", alerts: []map[string]string{}},
		{name: "501 refused for 6 minutes", series: refused501, evalTime: "16m", evalTimes: []string{"30m"}, alerts: fired},
		{name: "the refusing process restarted under a new instance", series: restarted, evalTime: "16m", evalTimes: []string{"20m"}, alerts: fired},
		{name: "one process on a build that admits 501", series: partial, evalTime: "16m", evalTimes: []string{"30m"}, alerts: []map[string]string{}},
		{name: "501 is an admitted successor", series: successor, evalTime: "16m", alerts: []map[string]string{}},
	})
}
