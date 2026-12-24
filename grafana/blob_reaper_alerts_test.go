package main

import (
	"strconv"
	"strings"
	"testing"
)

// The upload reaper rules (server controller/blob_reaper.go) are two warnings
// in one group, each a mimir query and one threshold, quiet on missing data.
func TestBlobReaperRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/blob-reaper.yml")
	group, ok := groups["blob-reaper"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 2 {
		t.Fatalf("blob-reaper group = %+v", group)
	}
	for _, c := range []struct {
		uid      string
		title    string
		value    float64
		forValue string
	}{
		{uid: "blob-reaper-overdue", title: "BlobReaperOverdue", value: 6, forValue: "30m"},
		{uid: "blob-reaper-stopped", title: "BlobReaperStopped", value: 0, forValue: "3h"},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "blob-reaper" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.value {
			t.Errorf("%s threshold = %s %v, want gt %v", c.uid, evaluator.Type, evaluator.Params, c.value)
		}
		for _, label := range []string{"env", "prefix"} {
			if !strings.Contains(rule.Annotations["summary"], "{{ $labels."+label+" }}") {
				t.Errorf("%s summary does not name the %s: %q", c.uid, label, rule.Annotations["summary"])
			}
		}
	}
}

// One taskworker's series of an upload reaper metric, as its stats push labels
// it.
func blobReaperAlertSeries(name string, instance string, prefix string) string {
	return name + `{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker",prefix="` + prefix + `"}`
}

// The overdue rule at 1-minute samples, in hours past the retention: quiet
// for a prefix whose oldest object is inside its retention or less than 6
// hours past it, and without the reaper; warning by env and prefix once a run
// left an object more than 6 hours past it for half an hour.
func TestBlobReaperOverdueEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/blob-reaper.yml")["blob-reaper"], "blob-reaper-overdue")
	const day = 86400
	logsAge := blobReaperAlertSeries("urnetwork_blob_reaper_oldest_object_age_seconds", "i-1", "logs")
	logsRetention := blobReaperAlertSeries("urnetwork_blob_reaper_retention_seconds", "i-1", "logs")
	crashAge := blobReaperAlertSeries("urnetwork_blob_reaper_oldest_object_age_seconds", "i-1", "crash")
	crashRetention := blobReaperAlertSeries("urnetwork_blob_reaper_retention_seconds", "i-1", "crash")
	constant := func(value int) string { return strconv.Itoa(value) + "x120" }
	cases := []promtoolAlertCase{
		{name: "inside the retention", series: map[string]string{logsAge: constant(6 * day), logsRetention: constant(7 * day)}, evalTime: "100m"},
		{name: "5 hours past", series: map[string]string{logsAge: constant(7*day + 5*3600), logsRetention: constant(7 * day)}, evalTime: "100m"},
		{name: "no reaper", series: map[string]string{}, evalTime: "100m"},
		{name: "crash reports inside their 30 days", series: map[string]string{crashAge: constant(29 * day), crashRetention: constant(30 * day)}, evalTime: "100m"},
		// the inventory of 2026-12-09: feedback logs from 11-10 left by a
		// lifecycle rule nothing applied
		{name: "29 days old under 7", series: map[string]string{logsAge: constant(29 * day), logsRetention: constant(7 * day)}, evalTime: "100m", fires: true},
		{name: "7 hours past for 20 minutes", series: map[string]string{logsAge: "518400x80 630000x40", logsRetention: constant(7 * day)}, evalTime: "100m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "prefix": "logs"}, cases)
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "prefix": "crash"}, []promtoolAlertCase{
		{name: "a crash report a day past 30 days", series: map[string]string{crashAge: constant(31 * day), crashRetention: constant(30 * day), logsAge: constant(day), logsRetention: constant(7 * day)}, evalTime: "100m", fires: true},
	})
}

// The stopped rule warns by prefix once env main has had no listing of it for
// three hours.
func TestBlobReaperStoppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/blob-reaper.yml")["blob-reaper"], "blob-reaper-stopped")
	logs := blobReaperAlertSeries("urnetwork_blob_reaper_run_timestamp_seconds", "i-1", "logs")
	crash := blobReaperAlertSeries("urnetwork_blob_reaper_run_timestamp_seconds", "i-1", "crash")
	cases := []promtoolAlertCase{
		{name: "both listed", series: map[string]string{logs: "0+60x300", crash: "0+60x300"}, evalTime: "290m"},
		{name: "logs stopped 2 hours ago", series: map[string]string{logs: "0+60x170", crash: "0+60x300"}, evalTime: "290m"},
		{name: "logs stopped 4 hours ago", series: map[string]string{logs: "0+60x50", crash: "0+60x300"}, evalTime: "290m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "service": "taskworker", "prefix": "logs"}, cases)
}
