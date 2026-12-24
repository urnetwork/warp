package main

import (
	"strconv"
	"strings"
	"testing"
)

// The SES watch rules (server taskworker/work/ses_watch.go) are four warnings
// in one group, each a mimir query and one threshold, quiet on missing data.
// The rate rules compare in the query, at or over their lines.
func TestSesWatchRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/ses-watch.yml")
	group, ok := groups["ses-watch"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 4 {
		t.Fatalf("ses-watch group = %+v", group)
	}
	for _, c := range []struct {
		uid        string
		title      string
		threshold  string
		value      float64
		forValue   string
		comparison string
	}{
		{uid: "ses-bounce-rate-high", title: "SesBounceRateHigh", threshold: "gt", value: 0, forValue: "10m", comparison: "urnetwork_taskworker_ses_watch_bounce_rate) >= 0.04"},
		{uid: "ses-complaint-rate-high", title: "SesComplaintRateHigh", threshold: "gt", value: 0, forValue: "10m", comparison: "urnetwork_taskworker_ses_watch_complaint_rate) >= 0.0008"},
		{uid: "ses-watch-stale", title: "SesWatchStale", threshold: "gt", value: 1, forValue: "10m", comparison: "urnetwork_taskworker_ses_watch_success_timestamp_seconds"},
		{uid: "ses-watch-stopped", title: "SesWatchStopped", threshold: "gt", value: 0, forValue: "1h", comparison: `absent(urnetwork_taskworker_ses_watch_run_timestamp_seconds{env="main"})`},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "ses-watch" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		if !strings.Contains(rule.Data[0].Model.Expr, c.comparison) {
			t.Errorf("%s query %q does not contain %q", c.uid, rule.Data[0].Model.Expr, c.comparison)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != c.threshold || len(evaluator.Params) != 1 || evaluator.Params[0] != c.value {
			t.Errorf("%s threshold = %s %v, want %s %v", c.uid, evaluator.Type, evaluator.Params, c.threshold, c.value)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.env }}") {
			t.Errorf("%s summary does not name the env: %q", c.uid, rule.Annotations["summary"])
		}
	}
}

// One taskworker's series of an SES watch metric, as its stats push labels it.
func sesWatchAlertSeries(name string, instance string) string {
	return name + `{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"}`
}

// The bounce rule at 1-minute samples: quiet on a clean rate, just under the
// line, without the watch, and for a rate over the line for less than ten
// minutes; warning for a rate on the line for ten minutes, and for one
// taskworker's view over the line while another's is clean.
func TestSesBounceRateHighEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ses-watch.yml")["ses-watch"], "ses-bounce-rate-high")
	rate := sesWatchAlertSeries("urnetwork_taskworker_ses_watch_bounce_rate", "i-1")
	otherRate := sesWatchAlertSeries("urnetwork_taskworker_ses_watch_bounce_rate", "i-2")
	cases := []promtoolAlertCase{
		{name: "clean", series: map[string]string{rate: "0.0004x30"}, evalTime: "25m"},
		{name: "no watch", series: map[string]string{}, evalTime: "25m"},
		{name: "just under the line", series: map[string]string{rate: "0.0399x30"}, evalTime: "25m"},
		{name: "over the line for 4 minutes", series: map[string]string{rate: "0.01x20 0.06x10"}, evalTime: "25m"},
		{name: "on the line for 14 minutes", series: map[string]string{rate: "0.01x10 0.04x20"}, evalTime: "25m", fires: true},
		{name: "one view over the line", series: map[string]string{rate: "0.01x30", otherRate: "0.05x30"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The complaint rule at 1-minute samples, as the bounce rule at its own line.
func TestSesComplaintRateHighEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ses-watch.yml")["ses-watch"], "ses-complaint-rate-high")
	rate := sesWatchAlertSeries("urnetwork_taskworker_ses_watch_complaint_rate", "i-1")
	cases := []promtoolAlertCase{
		{name: "clean", series: map[string]string{rate: "0.0002x30"}, evalTime: "25m"},
		{name: "no watch", series: map[string]string{}, evalTime: "25m"},
		{name: "just under the line", series: map[string]string{rate: "0.00079x30"}, evalTime: "25m"},
		{name: "over the line for 4 minutes", series: map[string]string{rate: "0.0002x20 0.002x10"}, evalTime: "25m"},
		{name: "on the line for 14 minutes", series: map[string]string{rate: "0.0002x10 0.0008x20"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The stale rule at 1-minute samples: quiet for a success 20 minutes ago and
// for one 65 minutes ago, past the hour for less than ten minutes; warning
// for one 75 minutes ago.
func TestSesWatchStaleEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ses-watch.yml")["ses-watch"], "ses-watch-stale")
	successTimestamp := sesWatchAlertSeries("urnetwork_taskworker_ses_watch_success_timestamp_seconds", "i-1")
	// evaluated at 10 hours, from 600 minute samples
	evalSeconds := 10 * 3600
	succeededMinutesBefore := func(minutes int) string {
		return strconv.Itoa(evalSeconds-minutes*60) + "x600"
	}
	cases := []promtoolAlertCase{
		{name: "read 20 minutes ago", series: map[string]string{successTimestamp: succeededMinutesBefore(20)}, evalTime: "10h"},
		{name: "not read for 65 minutes", series: map[string]string{successTimestamp: succeededMinutesBefore(65)}, evalTime: "10h"},
		{name: "not read for 75 minutes", series: map[string]string{successTimestamp: succeededMinutesBefore(75)}, evalTime: "10h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The stopped rule warns once main has had no run for an hour.
func TestSesWatchStoppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ses-watch.yml")["ses-watch"], "ses-watch-stopped")
	runTimestamp := sesWatchAlertSeries("urnetwork_taskworker_ses_watch_run_timestamp_seconds", "i-1")
	cases := []promtoolAlertCase{
		{name: "running", series: map[string]string{runTimestamp: "0+60x120"}, evalTime: "115m"},
		{name: "stopped 50 minutes ago", series: map[string]string{runTimestamp: "0+60x65"}, evalTime: "115m"},
		{name: "stopped 80 minutes ago", series: map[string]string{runTimestamp: "0+60x35"}, evalTime: "115m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}
