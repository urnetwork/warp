package main

import (
	"strings"
	"testing"
)

// The latency split test's stop rules (server model/subnet_latency_split_ab.go)
// are three warnings in one group, each a mimir query comparing the treated
// arm with the control and one threshold, quiet on missing data.
func TestSubnetLatencySplitRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/subnet-latency-split.yml")
	group, ok := groups["subnet-latency-split"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 3 {
		t.Fatalf("subnet-latency-split group = %+v", group)
	}
	for _, c := range []struct {
		uid   string
		title string
		value float64
	}{
		{uid: "subnet-latency-split-success", title: "SubnetLatencySplitSuccessDrop", value: 5},
		{uid: "subnet-latency-split-latency", title: "SubnetLatencySplitLatencyRise", value: 0},
		{uid: "subnet-latency-split-capacity", title: "SubnetLatencySplitOverCapacity", value: 2},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "subnet-latency-split" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "2h" {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.value {
			t.Errorf("%s threshold = %s %v, want gt %v", c.uid, evaluator.Type, evaluator.Params, c.value)
		}
		expr := rule.Data[0].Model.Expr
		for _, part := range []string{`arm="treated"`, `arm="control"`, "urnetwork_subnet_latency_shadow_measured_timestamp_seconds"} {
			if !strings.Contains(expr, part) {
				t.Errorf("%s query does not read %s: %s", c.uid, part, expr)
			}
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.env }}") || !strings.Contains(rule.Annotations["summary"], "revert") {
			t.Errorf("%s summary does not name the env and the stop: %q", c.uid, rule.Annotations["summary"])
		}
	}
}

// One taskworker's series of a latency split metric, as its stats push labels
// it.
func subnetLatencySplitAlertSeries(name string, instance string, labels string) string {
	series := name + `{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"`
	if labels != "" {
		series += "," + labels
	}
	return series + "}"
}

// The stop rules at 1-minute samples, read from the process with the newest
// computation: quiet while the arms agree and from an older process's
// figures, warning by env once the treated arm is past the threshold for 2
// hours.
func TestSubnetLatencySplitRulesEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, "alerting/subnet-latency-split.yml")["subnet-latency-split"]
	newest := subnetLatencySplitAlertSeries("urnetwork_subnet_latency_shadow_measured_timestamp_seconds", "i-1", "")
	older := subnetLatencySplitAlertSeries("urnetwork_subnet_latency_shadow_measured_timestamp_seconds", "i-2", "")
	success := func(instance string, arm string) string {
		return subnetLatencySplitAlertSeries("urnetwork_subnet_latency_split_arm_url_success_ratio", instance, `arm="`+arm+`"`)
	}
	latency := func(instance string, arm string) string {
		return subnetLatencySplitAlertSeries("urnetwork_subnet_latency_split_arm_latency_ms", instance, `arm="`+arm+`",signal="url_tcp"`)
	}
	over := func(instance string, arm string) string {
		return subnetLatencySplitAlertSeries("urnetwork_subnet_latency_split_arm_over_capacity_providers", instance, `arm="`+arm+`"`)
	}
	providers := func(instance string, arm string) string {
		return subnetLatencySplitAlertSeries("urnetwork_subnet_latency_split_arm_providers", instance, `arm="`+arm+`"`)
	}
	firing := map[string]string{"env": "main"}

	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "subnet-latency-split-success"), "1m", firing, []promtoolAlertCase{
		{name: "arms agree", series: map[string]string{newest: "2000x200", success("i-1", "treated"): "0.92x200", success("i-1", "control"): "0.93x200"}, evalTime: "180m"},
		{name: "treated 8 points down", series: map[string]string{newest: "2000x200", success("i-1", "treated"): "0.85x200", success("i-1", "control"): "0.93x200"}, evalTime: "180m", fires: true},
		{name: "8 points down for an hour", series: map[string]string{newest: "2000x200", success("i-1", "treated"): "0.93x120 0.85x80", success("i-1", "control"): "0.93x200"}, evalTime: "180m"},
		{name: "an older process's drop", series: map[string]string{newest: "2000x200", older: "1000x200", success("i-1", "treated"): "0.92x200", success("i-1", "control"): "0.93x200", success("i-2", "treated"): "0.5x200", success("i-2", "control"): "0.93x200"}, evalTime: "180m"},
		{name: "no test", series: map[string]string{}, evalTime: "180m"},
	})
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "subnet-latency-split-latency"), "1m", firing, []promtoolAlertCase{
		{name: "treated lower", series: map[string]string{newest: "2000x200", latency("i-1", "treated"): "180x200", latency("i-1", "control"): "360x200"}, evalTime: "180m"},
		{name: "treated higher", series: map[string]string{newest: "2000x200", latency("i-1", "treated"): "400x200", latency("i-1", "control"): "360x200"}, evalTime: "180m", fires: true},
	})
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "subnet-latency-split-capacity"), "1m", firing, []promtoolAlertCase{
		{name: "one point more", series: map[string]string{newest: "2000x200", over("i-1", "treated"): "20x200", providers("i-1", "treated"): "1000x200", over("i-1", "control"): "10x200", providers("i-1", "control"): "1000x200"}, evalTime: "180m"},
		{name: "five points more", series: map[string]string{newest: "2000x200", over("i-1", "treated"): "60x200", providers("i-1", "treated"): "1000x200", over("i-1", "control"): "10x200", providers("i-1", "control"): "1000x200"}, evalTime: "180m", fires: true},
	})
}
