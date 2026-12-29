package main

import (
	"strings"
	"testing"
)

// The minimum version rule is one warning, quiet on missing data, over the
// connect processes only.
func TestConnectMinimumVersionRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/connect-minimum-version.yml")
	group, ok := groups["connect-minimum-version"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 1 {
		t.Fatalf("connect-minimum-version group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "connect-minimum-version-off")
	if rule.Title != "ConnectMinimumVersionOff" || rule.Labels["service"] != "connect" || rule.Labels["severity"] != "warn" {
		t.Errorf("title and labels = %s %v", rule.Title, rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "30m" {
		t.Errorf("noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatal("the rule wants a mimir query and one threshold")
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0 {
		t.Errorf("threshold = %s %v, want gt 0", evaluator.Type, evaluator.Params)
	}
	for _, want := range []string{"{{ $labels.env }}", "{{ $values.A }}", "keyExchangeMinVersion"} {
		if !strings.Contains(rule.Annotations["summary"], want) {
			t.Errorf("the summary does not name %s: %q", want, rule.Annotations["summary"])
		}
	}
}

// The rule on synthetic gauges at 1-minute samples: quiet while every process
// has a minimum, through a roll and a short read without one, for a process of
// another service, and with no process at all; firing once a process ran 30
// minutes without one, or without the gauge.
func TestConnectMinimumVersionOffEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/connect-minimum-version.yml")["connect-minimum-version"], "connect-minimum-version-off")
	series := func(metric string, service string, block string, instance string) string {
		return metric + `{env="main",service="` + service + `",block="` + block + `",host="h1",instance="` + instance + `",job="` + service + `"}`
	}
	started := func(block string, instance string) string {
		return series("process_start_time_seconds", "connect", block, instance)
	}
	enabled := func(block string, instance string) string {
		return series("urnetwork_connect_key_exchange_refusal_enabled", "connect", block, instance)
	}
	cases := []promtoolAlertCase{
		{name: "every process has a minimum", series: map[string]string{started("g1", "i-1"): "1x120", enabled("g1", "i-1"): "1x120", started("g2", "i-2"): "1x120", enabled("g2", "i-2"): "1x120"}, evalTime: "90m"},
		{name: "one process has none", series: map[string]string{started("g1", "i-1"): "1x120", enabled("g1", "i-1"): "1x120", started("g2", "i-2"): "1x120", enabled("g2", "i-2"): "0x120"}, evalTime: "90m", fires: true},
		{name: "one process has none for 20 minutes", series: map[string]string{started("g1", "i-1"): "1x120", enabled("g1", "i-1"): "1x69 0x50", started("g2", "i-2"): "1x120", enabled("g2", "i-2"): "1x120"}, evalTime: "90m"},
		{name: "one process lacks the gauge", series: map[string]string{started("g1", "i-1"): "1x120", enabled("g1", "i-1"): "1x120", started("g2", "i-2"): "1x120"}, evalTime: "90m", fires: true},
		{name: "every process lacks the gauge", series: map[string]string{started("g1", "i-1"): "1x120", started("g2", "i-2"): "1x120"}, evalTime: "90m", fires: true},
		{name: "a roll from one process to the next", series: map[string]string{started("g1", "i-1"): "1x70 _x50", enabled("g1", "i-1"): "1x70 _x50", started("g1", "i-3"): "_x60 1x60", enabled("g1", "i-3"): "_x60 1x60"}, evalTime: "90m"},
		{name: "another service that links the code", series: map[string]string{started("g1", "i-1"): "1x120", enabled("g1", "i-1"): "1x120", series("process_start_time_seconds", "api", "g1", "i-4"): "1x120", series("urnetwork_connect_key_exchange_refusal_enabled", "api", "g1", "i-4"): "0x120"}, evalTime: "90m"},
		{name: "no connect process", series: map[string]string{series("process_start_time_seconds", "api", "g1", "i-4"): "1x120"}, evalTime: "90m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}
