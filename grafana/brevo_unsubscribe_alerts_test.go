package main

import (
	"strings"
	"testing"
)

func TestBrevoUnsubscribeRuleShapes(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/brevo-unsubscribes.yml")
	group, ok := groups["brevo-unsubscribes"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "10m" || len(group.Rules) != 3 {
		t.Fatalf("brevo-unsubscribes group = %+v", group)
	}
	for _, want := range []struct {
		uid, title, wait, reads string
	}{
		{"brevo-unsubscribe-pass-held", "BrevoUnsubscribePassHeld", "0s", `urnetwork_brevo_unsubscribe_sync_passes_total{service="taskworker",result="held"}`},
		{"brevo-unsubscribe-pass-stopped", "BrevoUnsubscribePassStopped", "3h", `urnetwork_brevo_unsubscribe_sync_timestamp_seconds{service="taskworker"}`},
		{"brevo-unsubscribe-webhook-leaves", "BrevoUnsubscribeWebhookLeaves", "0s", `urnetwork_brevo_unsubscribe_sync_recent_total{service="taskworker"}`},
	} {
		rule := provisionedAlertRuleByUID(t, group, want.uid)
		if rule.Title != want.title || rule.Labels["service"] != "taskworker" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s: title and labels = %s %v", want.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != want.wait {
			t.Errorf("%s: noDataState/execErrState/for = %s/%s/%s", want.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if expr := rule.Data[0].Model.Expr; !strings.Contains(expr, want.reads) {
			t.Errorf("%s does not read %s: %s", want.uid, want.reads, expr)
		}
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

// Synthetic histories with a sample every 10 minutes: an hour has 6, a day 144.
// The clock starts at zero, so a pass that ended at hour 40 has the time
// 144000.
func TestBrevoUnsubscribePassStoppedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/brevo-unsubscribes.yml")
	rule := provisionedAlertRuleByUID(t, groups["brevo-unsubscribes"], "brevo-unsubscribe-pass-stopped")
	ended := func(instance string) string {
		return `urnetwork_brevo_unsubscribe_sync_timestamp_seconds{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"}`
	}
	stopped := []map[string]string{{"env": "main"}}
	none := []map[string]string{}
	evaluateAlertRuleWithPromtool(t, rule, "10m", nil, []promtoolAlertCase{
		{name: "the last pass ended 52 hours ago", series: map[string]string{ended("i1"): "0x239 144000x400"}, evalTime: "92h", alerts: stopped},
		{name: "and 47 hours ago", series: map[string]string{ended("i1"): "0x239 144000x400"}, evalTime: "87h", alerts: none},
		{name: "and 49 hours ago, within the wait", series: map[string]string{ended("i1"): "0x239 144000x400"}, evalTime: "89h", alerts: none},
		{name: "a pass each day, by whichever process", series: map[string]string{
			ended("i1"): "0x239 144000x400",
			ended("i2"): "0x383 230400x300",
			ended("i3"): "0x640",
		}, evalTime: "100h", alerts: none},
		{name: "the process of the last pass ended, and new ones have not passed for a day", series: map[string]string{
			ended("i1"): "0x239 144000x100",
			ended("i2"): "_x345 0x300",
		}, evalTime: "80h", alerts: none},
		{name: "the same, for three days", series: map[string]string{
			ended("i1"): "0x239 144000x100",
			ended("i2"): "_x345 0x500",
		}, evalTime: "112h", alerts: stopped},
		{name: "a process without a pass that reports for the first time", series: map[string]string{ended("i1"): "_x599 0x100"}, evalTime: "102h", alerts: none},
	})
}

func TestBrevoUnsubscribeWebhookLeavesEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/brevo-unsubscribes.yml")
	rule := provisionedAlertRuleByUID(t, groups["brevo-unsubscribes"], "brevo-unsubscribe-webhook-leaves")
	recent := func(instance string) string {
		return `urnetwork_brevo_unsubscribe_sync_recent_total{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"}`
	}
	leaves := []map[string]string{{"env": "main"}}
	none := []map[string]string{}
	evaluateAlertRuleWithPromtool(t, rule, "10m", nil, []promtoolAlertCase{
		{name: "a pass 10 hours ago found three", series: map[string]string{recent("i1"): "0x239 3x80"}, evalTime: "50h", alerts: leaves},
		{name: "in a process that ended since", series: map[string]string{recent("i1"): "0x239 3x5"}, evalTime: "50h", alerts: leaves},
		{name: "a pass 10 hours ago found two", series: map[string]string{recent("i1"): "0x239 2x80"}, evalTime: "50h", alerts: none},
		{name: "the pass that found them is 30 hours old", series: map[string]string{recent("i1"): "0x119 9x200"}, evalTime: "50h", alerts: none},
		{name: "no pass found any", series: map[string]string{recent("i1"): "0x320"}, evalTime: "50h", alerts: none},
	})
}
