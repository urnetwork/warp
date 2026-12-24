package main

import (
	"strconv"
	"strings"
	"testing"
)

// The platform-auth rules (server taskworker/work/platform_auth_watch.go) are
// three in one group, each a mimir query and one threshold, quiet on missing
// data; an unscheduled issue pages.
func TestPlatformAuthRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/platform-auth.yml")
	group, ok := groups["platform-auth"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 3 {
		t.Fatalf("platform-auth group = %+v", group)
	}
	for _, c := range []struct {
		uid       string
		title     string
		severity  string
		threshold string
		value     float64
		forValue  string
		labels    []string
	}{
		{uid: "platform-auth-unscheduled-issue", title: "PlatformAuthUnscheduledIssue", severity: "page", threshold: "gt", value: 0, forValue: "1m", labels: []string{"env"}},
		{uid: "platform-auth-key-ending", title: "PlatformAuthKeyEnding", severity: "warn", threshold: "lt", value: 24, forValue: "30m", labels: []string{"env", "front_host"}},
		{uid: "platform-auth-watch-stopped", title: "PlatformAuthWatchStopped", severity: "warn", threshold: "gt", value: 0, forValue: "1h", labels: []string{"env"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "platform-auth" || rule.Labels["severity"] != c.severity {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != c.threshold || len(evaluator.Params) != 1 || evaluator.Params[0] != c.value {
			t.Errorf("%s threshold = %s %v, want %s %v", c.uid, evaluator.Type, evaluator.Params, c.threshold, c.value)
		}
		for _, label := range c.labels {
			if !strings.Contains(rule.Annotations["summary"], "{{ $labels."+label+" }}") {
				t.Errorf("%s summary does not name the %s: %q", c.uid, label, rule.Annotations["summary"])
			}
		}
	}
}

// One taskworker's series of a platform-auth watch metric, as its stats push
// labels it.
func platformAuthAlertSeries(name string, labels string) string {
	series := name + `{env="main",service="taskworker",block="g1",host="h1",instance="i-1",job="taskworker"`
	if labels != "" {
		series += "," + labels
	}
	return series + "}"
}

// The unscheduled rule pages once an unscheduled issue is held for a minute,
// and is quiet with none and without the watch.
func TestPlatformAuthUnscheduledIssueEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/platform-auth.yml")["platform-auth"], "platform-auth-unscheduled-issue")
	unscheduled := platformAuthAlertSeries("urnetwork_taskworker_platform_auth_unscheduled_issues", "")
	cases := []promtoolAlertCase{
		{name: "none", series: map[string]string{unscheduled: "0x30"}, evalTime: "25m"},
		{name: "no watch", series: map[string]string{}, evalTime: "25m"},
		{name: "an unscheduled issue", series: map[string]string{unscheduled: "0x10 1x20"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The ending rule warns for a host whose newest key ends within a day, for
// half an hour; a host with two days left, and a host with no key (0), are
// quiet.
func TestPlatformAuthKeyEndingEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/platform-auth.yml")["platform-auth"], "platform-auth-key-ending")
	keyEnd := platformAuthAlertSeries("urnetwork_taskworker_platform_auth_key_end_timestamp_seconds", `front_host="test-edge-1"`)
	// evaluated at 10 hours, from 600 minute samples
	evalSeconds := 10 * 3600
	endsInHours := func(hours int) string {
		return strconv.Itoa(evalSeconds+hours*3600) + "x600"
	}
	cases := []promtoolAlertCase{
		{name: "two days left", series: map[string]string{keyEnd: endsInHours(48)}, evalTime: "10h"},
		{name: "no key", series: map[string]string{keyEnd: "0x600"}, evalTime: "10h"},
		{name: "twenty hours left", series: map[string]string{keyEnd: endsInHours(20)}, evalTime: "10h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "front_host": "test-edge-1"}, cases)
}

// The stopped rule warns once main has had no run for an hour.
func TestPlatformAuthWatchStoppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/platform-auth.yml")["platform-auth"], "platform-auth-watch-stopped")
	runTimestamp := platformAuthAlertSeries("urnetwork_taskworker_platform_auth_watch_run_timestamp_seconds", "")
	cases := []promtoolAlertCase{
		{name: "running", series: map[string]string{runTimestamp: "0+60x120"}, evalTime: "115m"},
		{name: "stopped 50 minutes ago", series: map[string]string{runTimestamp: "0+60x65"}, evalTime: "115m"},
		{name: "stopped 80 minutes ago", series: map[string]string{runTimestamp: "0+60x35"}, evalTime: "115m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}
