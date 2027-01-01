package main

import (
	"strings"
	"testing"
)

// One rule for the api and the hosted proxies, on the reads they count.
func TestPayoutGroupReadsRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/payout-group-reads.yml")
	group, ok := groups["payout-group-reads"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 1 {
		t.Fatalf("payout-group-reads group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "payout-group-reads-failing")
	if rule.Title != "PayoutGroupReadsFailing" || rule.Labels["severity"] != "warn" {
		t.Errorf("title and labels = %s %v", rule.Title, rule.Labels)
	}
	// a service label of the rule would take the place of the query's
	if _, ok := rule.Labels["service"]; ok {
		t.Errorf("the rule's service label hides the service that fails: %v", rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "15m" {
		t.Errorf("noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	expr := rule.Data[0].Model.Expr
	for _, outcomes := range []string{"unavailable|budget", "ok|unavailable|budget"} {
		if !strings.Contains(expr, `outcome=~"`+outcomes+`"}[30m]`) {
			t.Errorf("the rule doesn't count %s over 30 minutes: %s", outcomes, expr)
		}
	}
	if summary := rule.Annotations["summary"]; !strings.Contains(summary, "{{ $labels.service }}") {
		t.Errorf("summary = %q", summary)
	}
}

// The rule on synthetic histories with a sample every 5 minutes, read after 3
// hours. A process makes 600 reads in 5 minutes.
func TestPayoutGroupReadsEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/payout-group-reads.yml")
	rule := provisionedAlertRuleByUID(t, groups["payout-group-reads"], "payout-group-reads-failing")
	reads := func(service, outcome string) string {
		return `urnetwork_findproviders2_payout_group_reads{env="main",service="` + service + `",block="g1",host="h1",instance="i1",job="` + service + `",outcome="` + outcome + `"}`
	}
	alert := func(services ...string) []map[string]string {
		alerts := []map[string]string{}
		for _, service := range services {
			alerts = append(alerts, map[string]string{"env": "main", "service": service})
		}
		return alerts
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", nil, []promtoolAlertCase{
		{name: "every read fails for an hour", series: map[string]string{
			reads("api", "ok"):          "0+600x24 14400x20",
			reads("api", "unavailable"): "0x24 0+600x20",
		}, evalTime: "3h", alerts: alert("api")},
		{name: "half of the reads fail for an hour, only the service that fails is named", series: map[string]string{
			reads("api", "ok"):            "0+600x44",
			reads("api", "unavailable"):   "0x44",
			reads("proxy", "ok"):          "0+600x24 14400+300x20",
			reads("proxy", "unavailable"): "0x24 0+300x20",
		}, evalTime: "3h", alerts: alert("proxy")},
		{name: "a stall fails every read of 5 minutes", series: map[string]string{
			reads("api", "ok"):          "0+600x32 19200 19800+600x11",
			reads("api", "unavailable"): "0x32 600 600x11",
		}, evalTime: "3h", alerts: alert()},
		{name: "one read in ten fails all the time", series: map[string]string{
			reads("api", "ok"):          "0+540x44",
			reads("api", "unavailable"): "0+60x44",
		}, evalTime: "3h", alerts: alert()},
		{name: "clients that leave and fresh answers are no failed reads", series: map[string]string{
			reads("api", "ok"):       "0+60x44",
			reads("api", "canceled"): "0+600x44",
			reads("api", "fresh"):    "0+6000x44",
		}, evalTime: "3h", alerts: alert()},
		{name: "the reads failed and work again since an hour", series: map[string]string{
			reads("api", "ok"):          "0x24 0+600x20",
			reads("api", "unavailable"): "0+600x24 14400x20",
		}, evalTime: "3h5m", alerts: alert()},
	})
}
