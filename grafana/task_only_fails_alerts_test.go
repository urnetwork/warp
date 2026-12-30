package main

import (
	"strings"
	"testing"
)

// One rule for every task, by name, on the executions the taskworkers count.
func TestTaskOnlyFailsRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/task-only-fails.yml")
	group, ok := groups["task-only-fails"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "10m" || len(group.Rules) != 1 {
		t.Fatalf("task-only-fails group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "task-only-fails")
	if rule.Title != "TaskOnlyFails" || rule.Labels["service"] != "taskworker" || rule.Labels["severity"] != "warn" {
		t.Errorf("title and labels = %s %v", rule.Title, rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "1h" {
		t.Errorf("noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	expr := rule.Data[0].Model.Expr
	for _, outcome := range []string{"failed", "succeeded"} {
		selector := `urnetwork_taskworker_executions_total{service="taskworker",outcome="` + outcome + `"}`
		if strings.Count(expr, "last_over_time("+selector+"[24h])") != 2 || strings.Count(expr, selector+" offset 24h") != 1 {
			t.Errorf("the rule doesn't count the %s runs of 24 hours: %s", outcome, expr)
		}
	}
	if strings.Contains(expr, "task=") {
		t.Errorf("the rule names tasks, want every task: %s", expr)
	}
	if summary := rule.Annotations["summary"]; !strings.Contains(summary, "{{ $labels.task }}") || !strings.Contains(summary, "24 hours") {
		t.Errorf("summary = %q", summary)
	}
}

// The rule on synthetic histories with a sample every 10 minutes, read after
// 50 hours: a day has 144 samples.
func TestTaskOnlyFailsEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/task-only-fails.yml")
	rule := provisionedAlertRuleByUID(t, groups["task-only-fails"], "task-only-fails")
	counter := func(instance, task, outcome string) string {
		return `urnetwork_taskworker_executions_total{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker",attribution="system",task="` + task + `",outcome="` + outcome + `"}`
	}
	const hourly = "1x5 2x5 3x5 4x5 5x5 6x5 7x5 8x5 9x5 10x5 11x5 12x5 13x5 14x5 15x5 16x5 17x5 18x5 19x5 20x5 21x5 22x5 23x5 24x5 25x5 26x5 27x5 28x5 29x5 30x5 31x5 32x5 33x5 34x5 35x5 36x5 37x5 38x5 39x5 40x5 41x5 42x5 43x5 44x5 45x5 46x5 47x5 48x5 49x5 50x5 51x5 52x5"
	alert := func(tasks ...string) []map[string]string {
		alerts := []map[string]string{}
		for _, task := range tasks {
			alerts = append(alerts, map[string]string{"env": "main", "task": task})
		}
		return alerts
	}
	evaluateAlertRuleWithPromtool(t, rule, "10m", nil, []promtoolAlertCase{
		{name: "a task that fails every hour", series: map[string]string{counter("i1", "work.A", "failed"): hourly}, evalTime: "50h", alerts: alert("work.A")},
		{name: "only the failing task of two is named", series: map[string]string{
			counter("i1", "work.A", "failed"):    hourly,
			counter("i1", "work.B", "failed"):    hourly,
			counter("i1", "work.B", "succeeded"): hourly,
		}, evalTime: "50h", alerts: alert("work.A")},
		{name: "its last success is 30 hours old, in a process that still runs", series: map[string]string{
			counter("i1", "work.A", "failed"):    hourly,
			counter("i1", "work.A", "succeeded"): "0+1x120 120x200",
		}, evalTime: "50h", alerts: alert("work.A")},
		{name: "its last success is 20 hours old", series: map[string]string{
			counter("i1", "work.A", "failed"):    hourly,
			counter("i1", "work.A", "succeeded"): "0+1x180 180x140",
		}, evalTime: "50h", alerts: alert()},
		{name: "a daily task's one success creates the counter, 10 hours ago", series: map[string]string{
			counter("i1", "work.A", "failed"):    hourly,
			counter("i1", "work.A", "succeeded"): "_x240 1x80",
		}, evalTime: "50h", alerts: alert()},
		{name: "the process with the success ended 5 hours ago", series: map[string]string{
			counter("i1", "work.A", "succeeded"): "_x240 1x30",
			counter("i2", "work.A", "failed"):    "_x270 1+1x50",
		}, evalTime: "50h", alerts: alert()},
		{name: "the failures are spread over processes that each failed once", series: map[string]string{
			counter("i1", "work.A", "failed"): "_x180 1x140",
			counter("i2", "work.A", "failed"): "_x190 1x130",
			counter("i3", "work.A", "failed"): "_x200 1x120",
		}, evalTime: "50h", alerts: alert("work.A")},
		{name: "a rare task failed twice", series: map[string]string{counter("i1", "work.A", "failed"): "_x240 1 2x80"}, evalTime: "50h", alerts: alert()},
		{name: "a rare task began to fail 30 minutes ago", series: map[string]string{counter("i1", "work.A", "failed"): "_x297 5+1x20"}, evalTime: "50h", alerts: alert()},
		{name: "the failures ended 30 hours ago", series: map[string]string{counter("i1", "work.A", "failed"): "0+1x120 120x200"}, evalTime: "50h", alerts: alert()},
		{name: "runs cut off by a drain and unknown tasks during a roll", series: map[string]string{
			counter("i1", "work.A", "drained"):                hourly,
			counter("i1", "unregistered", "target_not_found"): hourly,
		}, evalTime: "50h", alerts: alert()},
	})
}
