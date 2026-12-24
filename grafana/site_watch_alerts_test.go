package main

import (
	"strconv"
	"strings"
	"testing"
)

// The site watch rules (server taskworker/work/site_watch.go) are one page
// and four warnings in one group, each a mimir query and one threshold, quiet
// on missing data. The down rules compare in the query, at or over their
// lines.
func TestSiteWatchRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/site-watch.yml")
	group, ok := groups["site-watch"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 5 {
		t.Fatalf("site-watch group = %+v", group)
	}
	failingMinutes := "(max by (env, target) (urnetwork_taskworker_site_watch_check_timestamp_seconds) - max by (env, target) (urnetwork_taskworker_site_watch_success_timestamp_seconds)) / 60"
	for _, c := range []struct {
		uid        string
		title      string
		severity   string
		threshold  string
		value      float64
		forValue   string
		expression string
		labels     []string
	}{
		{uid: "site-down", title: "SiteDown", severity: "warn", threshold: "gt", value: 0, forValue: "1m", expression: failingMinutes + " >= 10", labels: []string{"env", "target"}},
		{uid: "site-down-critical", title: "SiteDownCritical", severity: "page", threshold: "gt", value: 0, forValue: "1m", expression: failingMinutes + " >= 30", labels: []string{"env", "target"}},
		{uid: "site-cert-expiring", title: "SiteCertExpiring", severity: "warn", threshold: "lt", value: 14, forValue: "10m", expression: "max by (env, target) (urnetwork_taskworker_site_watch_certificate_expiry_days)", labels: []string{"env", "target"}},
		{uid: "site-watch-stale", title: "SiteWatchStale", severity: "warn", threshold: "gt", value: 15, forValue: "5m", expression: "(time() - max by (env, target) (urnetwork_taskworker_site_watch_check_timestamp_seconds)) / 60", labels: []string{"env", "target"}},
		{uid: "site-watch-stopped", title: "SiteWatchStopped", severity: "warn", threshold: "gt", value: 0, forValue: "30m", expression: `absent(urnetwork_taskworker_site_watch_run_timestamp_seconds{env="main"})`, labels: []string{"env"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "site-watch" || rule.Labels["severity"] != c.severity {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		if rule.Data[0].Model.Expr != c.expression {
			t.Errorf("%s query = %q, want %q", c.uid, rule.Data[0].Model.Expr, c.expression)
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

// One taskworker's series of a site watch metric, as its stats push labels
// it, for a target, or none when target is "".
func siteWatchAlertSeries(name string, instance string, target string) string {
	series := name + `{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"`
	if target != "" {
		series += `,target="` + target + `"`
	}
	return series + "}"
}

// One gauge sampled each minute from minute 0 to minute 59, valued by
// valueAt, which returns a negative value for a minute without a sample.
func siteWatchMinutes(valueAt func(minute int) int) string {
	values := []string{}
	for minute := range 60 {
		if value := valueAt(minute); value < 0 {
			values = append(values, "_")
		} else {
			values = append(values, strconv.Itoa(value))
		}
	}
	return strings.Join(values, " ")
}

// The time, in seconds, of the newest of the runs every 5 minutes from minute
// 0 up to lastRun, at minute: what a run's check or success timestamp reads.
func siteWatchRunAt(minute int, lastRun int) int {
	return 60 * min(minute-minute%5, lastRun)
}

// The down rules' series of one target at 1-minute samples: one taskworker's
// check and success timestamps, runs every 5 minutes, checks through minute
// lastCheck and successes through minute lastSuccess.
func siteWatchDownSeries(instance string, lastCheck int, lastSuccess int) map[string]string {
	return map[string]string{
		siteWatchAlertSeries("urnetwork_taskworker_site_watch_check_timestamp_seconds", instance, "www.example"): siteWatchMinutes(func(minute int) int {
			return siteWatchRunAt(minute, lastCheck)
		}),
		siteWatchAlertSeries("urnetwork_taskworker_site_watch_success_timestamp_seconds", instance, "www.example"): siteWatchMinutes(func(minute int) int {
			return siteWatchRunAt(minute, lastSuccess)
		}),
	}
}

func mergeSiteWatchSeries(seriesMaps ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, series := range seriesMaps {
		for name, values := range series {
			merged[name] = values
		}
	}
	return merged
}

// SiteDown at 1-minute samples, read at minute 44 after the run at minute 40:
// quiet for a passing target, without the watch, after one failed check, and
// once a pass follows failures; warning after two failed checks in a row (no
// success for 10 minutes as of the last check), whether or not an older
// taskworker's view still shows the target passing, and while the watch,
// stopped with the target failing, still exports. An older view that saw the
// target failing does not hold a newer pass.
func TestSiteDownEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/site-watch.yml")["site-watch"], "site-down")
	checkTimestamp := func(instance string) string {
		return siteWatchAlertSeries("urnetwork_taskworker_site_watch_check_timestamp_seconds", instance, "www.example")
	}
	successTimestamp := func(instance string) string {
		return siteWatchAlertSeries("urnetwork_taskworker_site_watch_success_timestamp_seconds", instance, "www.example")
	}
	cases := []promtoolAlertCase{
		{name: "passing", series: siteWatchDownSeries("i-1", 59, 59), evalTime: "44m"},
		{name: "no watch", series: map[string]string{}, evalTime: "44m"},
		{name: "one failed check", series: siteWatchDownSeries("i-1", 59, 35), evalTime: "44m"},
		{name: "two failed checks", series: siteWatchDownSeries("i-1", 59, 30), evalTime: "44m", fires: true},
		{name: "a pass after three failed checks", series: map[string]string{
			checkTimestamp("i-1"): siteWatchMinutes(func(minute int) int { return siteWatchRunAt(minute, 59) }),
			successTimestamp("i-1"): siteWatchMinutes(func(minute int) int {
				if minute < 40 {
					return siteWatchRunAt(minute, 20)
				}
				return siteWatchRunAt(minute, 59)
			}),
		}, evalTime: "44m"},
		{name: "the newest view failing, an older one passing", series: mergeSiteWatchSeries(
			siteWatchDownSeries("i-1", 30, 30),
			map[string]string{
				checkTimestamp("i-2"): siteWatchMinutes(func(minute int) int {
					if minute < 35 {
						return -1
					}
					return siteWatchRunAt(minute, 59)
				}),
				successTimestamp("i-2"): siteWatchMinutes(func(minute int) int {
					if minute < 35 {
						return -1
					}
					return 30 * 60
				}),
			},
		), evalTime: "44m", fires: true},
		{name: "the newest view passing, an older one failing", series: mergeSiteWatchSeries(
			siteWatchDownSeries("i-1", 35, 20),
			map[string]string{
				checkTimestamp("i-2"): siteWatchMinutes(func(minute int) int {
					if minute < 40 {
						return -1
					}
					return siteWatchRunAt(minute, 59)
				}),
				successTimestamp("i-2"): siteWatchMinutes(func(minute int) int {
					if minute < 40 {
						return -1
					}
					return siteWatchRunAt(minute, 59)
				}),
			},
		), evalTime: "44m"},
		{name: "stopped while failing", series: siteWatchDownSeries("i-1", 20, 10), evalTime: "44m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "target": "www.example"}, cases)
}

// SiteDownCritical at 1-minute samples, read at minute 44 after the run at
// minute 40: quiet with no success for 25 minutes, paging at 30; a watch
// stopped with the target failing for 10 minutes never pages, since the time
// without a success is read at the last check.
func TestSiteDownCriticalEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/site-watch.yml")["site-watch"], "site-down-critical")
	cases := []promtoolAlertCase{
		{name: "passing", series: siteWatchDownSeries("i-1", 59, 59), evalTime: "44m"},
		{name: "no success for 25 minutes", series: siteWatchDownSeries("i-1", 59, 15), evalTime: "44m"},
		{name: "no success for 30 minutes", series: siteWatchDownSeries("i-1", 59, 10), evalTime: "44m", fires: true},
		{name: "stopped while failing for 10 minutes", series: siteWatchDownSeries("i-1", 20, 10), evalTime: "59m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "target": "www.example"}, cases)
}

// SiteCertExpiring at 1-minute samples: quiet for a certificate 60 days or
// just over 14 days from its expiry, without the watch, and under the line
// for less than ten minutes; warning under the line for ten, and for an
// expired certificate. A renewed certificate is read from the newest view,
// though an older one still holds the old certificate.
func TestSiteCertExpiringEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/site-watch.yml")["site-watch"], "site-cert-expiring")
	days := siteWatchAlertSeries("urnetwork_taskworker_site_watch_certificate_expiry_days", "i-1", "www.example")
	otherDays := siteWatchAlertSeries("urnetwork_taskworker_site_watch_certificate_expiry_days", "i-2", "www.example")
	cases := []promtoolAlertCase{
		{name: "60 days", series: map[string]string{days: "60x59"}, evalTime: "44m"},
		{name: "no watch", series: map[string]string{}, evalTime: "44m"},
		{name: "just over 14 days", series: map[string]string{days: "14.01x59"}, evalTime: "44m"},
		{name: "under the line for 5 minutes", series: map[string]string{days: "20x38 13x20"}, evalTime: "44m"},
		{name: "under the line for 20 minutes", series: map[string]string{days: "20x23 13x35"}, evalTime: "44m", fires: true},
		{name: "expired", series: map[string]string{days: "-2x59"}, evalTime: "44m", fires: true},
		{name: "renewed", series: map[string]string{days: "5x59", otherDays: "89x59"}, evalTime: "44m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "target": "www.example"}, cases)
}

// SiteWatchStale at 1-minute samples: quiet for a target checked 4 minutes
// ago and for one unchecked for 18, past the line for less than five minutes;
// warning for one unchecked for 25.
func TestSiteWatchStaleEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/site-watch.yml")["site-watch"], "site-watch-stale")
	checkTimestamp := siteWatchAlertSeries("urnetwork_taskworker_site_watch_check_timestamp_seconds", "i-1", "www.example")
	// evaluated at 10 hours, from 600 minute samples
	evalSeconds := 10 * 3600
	checkedMinutesBefore := func(minutes int) string {
		return strconv.Itoa(evalSeconds-minutes*60) + "x600"
	}
	cases := []promtoolAlertCase{
		{name: "checked 4 minutes ago", series: map[string]string{checkTimestamp: checkedMinutesBefore(4)}, evalTime: "10h"},
		{name: "unchecked for 18 minutes", series: map[string]string{checkTimestamp: checkedMinutesBefore(18)}, evalTime: "10h"},
		{name: "unchecked for 25 minutes", series: map[string]string{checkTimestamp: checkedMinutesBefore(25)}, evalTime: "10h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "target": "www.example"}, cases)
}

// SiteWatchStopped warns once main has had no run exported for 30 minutes.
func TestSiteWatchStoppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/site-watch.yml")["site-watch"], "site-watch-stopped")
	runTimestamp := siteWatchAlertSeries("urnetwork_taskworker_site_watch_run_timestamp_seconds", "i-1", "")
	cases := []promtoolAlertCase{
		{name: "running", series: map[string]string{runTimestamp: "0+60x120"}, evalTime: "115m"},
		{name: "stopped 30 minutes ago", series: map[string]string{runTimestamp: "0+60x85"}, evalTime: "115m"},
		{name: "stopped 45 minutes ago", series: map[string]string{runTimestamp: "0+60x70"}, evalTime: "115m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}
