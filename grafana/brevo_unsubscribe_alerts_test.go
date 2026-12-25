package main

import (
	"strings"
	"testing"
)

func TestBrevoUnsubscribePassHeldRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/brevo-unsubscribes.yml")
	group, ok := groups["brevo-unsubscribes"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "10m" || len(group.Rules) != 1 {
		t.Fatalf("brevo-unsubscribes group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "brevo-unsubscribe-pass-held")
	if rule.Title != "BrevoUnsubscribePassHeld" || rule.Labels["service"] != "taskworker" || rule.Labels["severity"] != "warn" {
		t.Errorf("title and labels = %s %v", rule.Title, rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "0s" {
		t.Errorf("noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	if expr := rule.Data[0].Model.Expr; !strings.Contains(expr, `urnetwork_brevo_unsubscribe_sync_passes_total{service="taskworker",result="held"}`) {
		t.Errorf("the rule does not read the held passes: %s", expr)
	}
}

// The rule on synthetic histories with a sample every 10 minutes, read after
// 50 hours: a day has 144 samples.
func TestBrevoUnsubscribePassHeldEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/brevo-unsubscribes.yml")
	rule := provisionedAlertRuleByUID(t, groups["brevo-unsubscribes"], "brevo-unsubscribe-pass-held")
	passes := func(instance string, result string) string {
		return `urnetwork_brevo_unsubscribe_sync_passes_total{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker",result="` + result + `"}`
	}
	held := []map[string]string{{"env": "main"}}
	none := []map[string]string{}
	evaluateAlertRuleWithPromtool(t, rule, "10m", nil, []promtoolAlertCase{
		{name: "a pass was held 10 hours ago", series: map[string]string{passes("i1", "held"): "0x239 1x80"}, evalTime: "50h", alerts: held},
		{name: "in a process that ended since", series: map[string]string{passes("i1", "held"): "0x239 1x5"}, evalTime: "50h", alerts: held},
		{name: "a pass was held 25 hours ago, and none since", series: map[string]string{passes("i1", "held"): "0x149 1x170"}, evalTime: "50h", alerts: held},
		{name: "the last held pass is 30 hours old", series: map[string]string{passes("i1", "held"): "0x119 1x200"}, evalTime: "50h", alerts: none},
		{name: "every pass wrote", series: map[string]string{
			passes("i1", "held"):    "0x320",
			passes("i1", "written"): "0x100 1x143 2x80",
		}, evalTime: "50h", alerts: none},
	})
}
