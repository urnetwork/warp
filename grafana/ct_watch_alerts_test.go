package main

import (
	"strconv"
	"strings"
	"testing"
)

// The CT watch rules (server taskworker/work/ct_watch.go) are three warnings
// in one group, each a mimir query and one threshold, quiet on missing data.
func TestCtWatchRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/ct-watch.yml")
	group, ok := groups["ct-watch"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 3 {
		t.Fatalf("ct-watch group = %+v", group)
	}
	for _, c := range []struct {
		uid       string
		title     string
		threshold string
		value     float64
		forValue  string
		labels    []string
	}{
		{uid: "ct-unexpected-certificate", title: "CtUnexpectedCertificate", threshold: "gt", value: 0, forValue: "1m", labels: []string{"env", "domain", "reason"}},
		{uid: "ct-watch-stale", title: "CtWatchStale", threshold: "gt", value: 6, forValue: "30m", labels: []string{"env", "domain"}},
		{uid: "ct-watch-stopped", title: "CtWatchStopped", threshold: "gt", value: 0, forValue: "1h", labels: []string{"env"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "ct-watch" || rule.Labels["severity"] != "warn" {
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

// One taskworker's series of a CT watch metric, as its stats push labels it.
func ctWatchAlertSeries(name string, instance string, labels string) string {
	series := name + `{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"`
	if labels != "" {
		series += "," + labels
	}
	return series + "}"
}

// The certificate rule at 1-minute samples: quiet with no unexpected
// certificate and without the watch, warning once one is held for a minute,
// by domain and reason.
func TestCtUnexpectedCertificateEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ct-watch.yml")["ct-watch"], "ct-unexpected-certificate")
	issuer := ctWatchAlertSeries("urnetwork_taskworker_ct_watch_unexpected_certificates", "i-1", `domain="ur.io",reason="issuer"`)
	name := ctWatchAlertSeries("urnetwork_taskworker_ct_watch_unexpected_certificates", "i-1", `domain="ur.io",reason="name"`)
	cases := []promtoolAlertCase{
		{name: "none", series: map[string]string{issuer: "0x30", name: "0x30"}, evalTime: "25m"},
		{name: "no watch", series: map[string]string{}, evalTime: "25m"},
		{name: "an unknown CA", series: map[string]string{issuer: "0x10 1x20", name: "0x30"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "ur.io", "reason": "issuer"}, cases)
}

// The stale rule at 1-minute samples: quiet for a domain read 2 hours ago,
// warning for one last read over 6 hours ago for half an hour.
func TestCtWatchStaleEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ct-watch.yml")["ct-watch"], "ct-watch-stale")
	readTimestamp := ctWatchAlertSeries("urnetwork_taskworker_ct_watch_read_timestamp_seconds", "i-1", `domain="bringyour.com"`)
	// evaluated at 10 hours, from 600 minute samples
	evalSeconds := 10 * 3600
	readHoursBefore := func(hours int) string {
		return strconv.Itoa(evalSeconds-hours*3600) + "x600"
	}
	cases := []promtoolAlertCase{
		{name: "read 2 hours ago", series: map[string]string{readTimestamp: readHoursBefore(2)}, evalTime: "10h"},
		{name: "not read for 6 hours and 10 minutes", series: map[string]string{readTimestamp: strconv.Itoa(evalSeconds-6*3600-600) + "x600"}, evalTime: "10h"},
		{name: "not read for 7 hours", series: map[string]string{readTimestamp: readHoursBefore(7)}, evalTime: "10h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "bringyour.com"}, cases)
}

// The stopped rule warns once main has had no run for an hour.
func TestCtWatchStoppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ct-watch.yml")["ct-watch"], "ct-watch-stopped")
	runTimestamp := ctWatchAlertSeries("urnetwork_taskworker_ct_watch_run_timestamp_seconds", "i-1", "")
	cases := []promtoolAlertCase{
		{name: "running", series: map[string]string{runTimestamp: "0+60x120"}, evalTime: "115m"},
		{name: "stopped 50 minutes ago", series: map[string]string{runTimestamp: "0+60x65"}, evalTime: "115m"},
		{name: "stopped 80 minutes ago", series: map[string]string{runTimestamp: "0+60x35"}, evalTime: "115m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}
