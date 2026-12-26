package main

import (
	"strings"
	"testing"
)

// The weekly pay-in sweep's rules: one for no successful run in 30 minutes, one
// for more than 2 failed runs in an hour, both from the runs every taskworker
// counts.
func TestPayinSweepRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/payin-sweep.yml")
	group, ok := groups["payin-sweep"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 2 {
		t.Fatalf("payin-sweep group = %+v", group)
	}
	for _, want := range []struct {
		uid, title, outcome, offset string
		threshold                   float64
	}{
		{"payin-sweep-stalled", "PayinSweepStalled", "succeeded", "offset 30m", 0},
		{"payin-sweep-failing", "PayinSweepFailing", "failed", "offset 1h", 2},
	} {
		rule := provisionedAlertRuleByUID(t, group, want.uid)
		if rule.Title != want.title || rule.Labels["severity"] != "warn" || rule.For != "5m" {
			t.Errorf("%s title, severity and for = %s %s %s", want.uid, rule.Title, rule.Labels["severity"], rule.For)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s", want.uid, rule.NoDataState, rule.ExecErrState)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", want.uid)
		}
		expr := rule.Data[0].Model.Expr
		reads := strings.Count(expr, "urnetwork_taskworker_executions_total{")
		if reads == 0 || reads != strings.Count(expr, `{task="work.PayinSweep",outcome="`+want.outcome+`"}`) || !strings.Contains(expr, want.offset) {
			t.Errorf("%s reads %s", want.uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", want.uid, evaluator.Type, evaluator.Params, want.threshold)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.env }}") {
			t.Errorf("%s summary = %q", want.uid, rule.Annotations["summary"])
		}
	}
}

// Synthetic histories at 1-minute samples. The runs move between the
// processes, and each process's counter starts at its first run, at 1: a rule
// that read increase() would miss every one of those first runs.
func TestPayinSweepRulesEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/payin-sweep.yml")
	counter := func(instance, outcome string) string {
		return `urnetwork_taskworker_executions_total{env="main",service="taskworker",block="g1",host="h-` + instance + `",instance="` + instance + `",job="taskworker",task="work.PayinSweep",attribution="system",outcome="` + outcome + `"}`
	}
	firing := map[string]string{"env": "main"}
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["payin-sweep"], "payin-sweep-stalled"), "1m", firing, []promtoolAlertCase{
		{name: "a run every 5 minutes, on two processes in turn", series: map[string]string{
			counter("t1", "succeeded"): "1x9 2x9 3x9 4x9 5x9 6x9 7x9 8x9",
			counter("t2", "succeeded"): "_x4 1x9 2x9 3x9 4x9 5x9 6x9 7x9 8x4",
		}, evalTime: "40m", evalTimes: []string{"60m", "75m"}},
		{name: "after a roll every process's first run is all there is", series: map[string]string{
			counter("t1", "succeeded"): "9x100",
			counter("t2", "succeeded"): "_x20 1x80",
			counter("t3", "succeeded"): "_x40 1x60",
			counter("t4", "succeeded"): "_x60 1x40",
		}, evalTime: "45m", evalTimes: []string{"65m", "85m"}},
		{name: "20 minutes without a run", series: map[string]string{counter("t1", "succeeded"): "1x20 2x20 3x30"}, evalTime: "40m", evalTimes: []string{"60m"}},
		{name: "the last run at minute 40, 30 minutes later", series: map[string]string{counter("t1", "succeeded"): "0+1x40 40x60"}, evalTime: "70m"},
		{name: "the last run at minute 40, 40 minutes later", series: map[string]string{counter("t1", "succeeded"): "0+1x40 40x60"}, evalTime: "80m", fires: true},
		{name: "every run fails since minute 40", series: map[string]string{
			counter("t1", "succeeded"): "0+1x40 40x60",
			counter("t1", "failed"):    "_x40 1+1x59",
		}, evalTime: "80m", fires: true},
		{name: "it runs again", series: map[string]string{counter("t1", "succeeded"): "0+1x40 40x45 41x30"}, evalTime: "95m"},
		{name: "another task succeeds and the sweep has never run", series: map[string]string{
			strings.Replace(counter("t1", "succeeded"), "PayinSweep", "Other", 1): "0+1x90",
		}, evalTime: "80m"},
	})
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["payin-sweep"], "payin-sweep-failing"), "1m", firing, []promtoolAlertCase{
		{name: "no run ever failed", series: map[string]string{counter("t1", "succeeded"): "0+1x90"}, evalTime: "80m"},
		{name: "two failed runs, each its process's first", series: map[string]string{
			counter("t1", "failed"): "_x20 1x70",
			counter("t2", "failed"): "_x25 1x65",
		}, evalTime: "40m"},
		{name: "three failed runs, each its process's first", series: map[string]string{
			counter("t1", "failed"): "_x20 1x70",
			counter("t2", "failed"): "_x25 1x65",
			counter("t3", "failed"): "_x30 1x60",
		}, evalTime: "40m", fires: true},
		{name: "three failed runs an hour ago", series: map[string]string{
			counter("t1", "failed"): "_x20 1x90",
			counter("t2", "failed"): "_x25 1x85",
			counter("t3", "failed"): "_x30 1x80",
		}, evalTime: "95m"},
		{name: "old failures and one new one", series: map[string]string{counter("t1", "failed"): "7x70 8x30"}, evalTime: "80m"},
		{name: "one host fails while another succeeds", series: map[string]string{
			counter("t1", "failed"):    "0x60 0+0.2x40",
			counter("t2", "succeeded"): "0+0.2x100",
		}, evalTime: "90m", fires: true},
	})
}
