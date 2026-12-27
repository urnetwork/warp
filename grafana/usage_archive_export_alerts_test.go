package main

import (
	"fmt"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	usageArchiveExportSelector = `env="main",host="by-us-fmt-5-edge-6",archive="usage"`
	// a missing last success counts from here: 2026-12-14 01:00 UTC, when the
	// export is meant to run again after the fix of its batches
	usageArchiveExportFirstDue = "2026-12-14T01:00:00Z"
)

func usageArchiveExportFirstDueUnix(t *testing.T) int64 {
	t.Helper()
	due, err := time.Parse(time.RFC3339, usageArchiveExportFirstDue)
	if err != nil {
		t.Fatal(err)
	}
	return due.Unix()
}

// The export's rules (xops playbook-usage-archive-export.yml writes the
// textfile): page 33 hours after the last successful run, counting a missing
// last success from when the export is meant to run again, and warn on a run
// that did not succeed while none is in progress. Neither selects a job, and
// both select only edge-6's usage archive, beside the database archive's
// series of the same names.
func TestUsageArchiveExportAlertsWatchTheEdge6Export(t *testing.T) {
	const (
		lastSuccess = "urnetwork_backup_onsite_last_success_timestamp_seconds{" + usageArchiveExportSelector + "}"
		lastRun     = "urnetwork_backup_onsite_last_run_timestamp_seconds{" + usageArchiveExportSelector + "}"
		inProgress  = "urnetwork_backup_onsite_in_progress{" + usageArchiveExportSelector + "}"
	)
	groups := loadProvisionedAlertGroups(t, "alerting/usage-archive-export.yml")
	group, ok := groups["edge6-usage-archive-export"]
	if !ok || len(groups) != 1 {
		t.Fatalf("usage archive export alerts want one group edge6-usage-archive-export, got %d", len(groups))
	}
	if group.Interval != "5m" || group.Folder != "urnetwork alerts" || len(group.Rules) != 2 {
		t.Fatalf("group interval %s, folder %s, %d rules", group.Interval, group.Folder, len(group.Rules))
	}
	want := map[string]struct {
		title     string
		expr      string
		threshold float64
		severity  string
		forValue  string
	}{
		"usage-archive-export-stale": {
			title:     "UsageArchiveExportStale",
			expr:      fmt.Sprintf("time() - (max(%s) or vector(%d))", lastSuccess, usageArchiveExportFirstDueUnix(t)),
			threshold: 33 * 3600,
			severity:  "page",
			forValue:  "5m",
		},
		"usage-archive-export-failed": {
			title: "UsageArchiveExportFailed",
			expr: "(time() - max(" + lastRun + "))" +
				" and on() (max(" + lastRun + ") > (max(" + lastSuccess + ") or vector(0)))" +
				" and on() (max(" + inProgress + ") == 0)",
			threshold: 0,
			severity:  "warn",
			forValue:  "10m",
		},
	}
	for uid, expected := range want {
		rule := provisionedAlertRuleByUID(t, group, uid)
		if rule.Title != expected.title {
			t.Errorf("%s title = %s, want %s", uid, rule.Title, expected.title)
		}
		if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
			t.Errorf("%s wants a query and one threshold condition", uid)
			continue
		}
		if got := rule.Data[0].Model.Expr; got != expected.expr {
			t.Errorf("%s expr = %s, want %s", uid, got, expected.expr)
		}
		if strings.Contains(rule.Data[0].Model.Expr, "job=") {
			t.Errorf("%s selects a job label", uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != expected.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", uid, evaluator.Type, evaluator.Params, expected.threshold)
		}
		if rule.Labels["service"] != "usage-archive-export" || rule.Labels["severity"] != expected.severity || rule.Labels["archive"] != "usage" {
			t.Errorf("%s labels = %v, want service usage-archive-export, severity %s", uid, rule.Labels, expected.severity)
		}
		// the query is empty only when nothing is wrong
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != expected.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s, want OK/Error/%s", uid, rule.NoDataState, rule.ExecErrState, rule.For, expected.forValue)
		}
	}
	// the words say where to read, and that a hold on purpose is silenced
	summary := provisionedAlertRuleByUID(t, group, "usage-archive-export-stale").Annotations["summary"]
	for _, words := range []string{"journalctl -u usage-archive-export.service", "usage-archive-export.timer", "2026-12-14 01:00 UTC", "silence with an end and a reason"} {
		if !strings.Contains(summary, words) {
			t.Errorf("the stale rule's summary does not say %q", words)
		}
	}
}

// One run of usage-archive-export.service, in seconds from a history's zero:
// its start, its end, and whether it succeeded.
type usageArchiveExportRun struct {
	start     int
	end       int
	succeeded bool
}

// The export's textfile at 5-minute samples over hours from the history's
// zero, as usage-archive-metrics.sh writes it and Mimir holds it: no series
// before the first run's start; in progress from a run's start until its end;
// the last run's end under its result, and the last successful run's end,
// each carried until a run replaces it.
func usageArchiveExportSeries(hours int, runs []usageArchiveExportRun) map[string]string {
	const (
		labels = `archive="usage",env="main",host="by-us-fmt-5-edge-6",job="node"`
		step   = 300
	)
	steps := hours*3600/step + 1
	progress := make([]string, steps)
	success := make([]string, steps)
	lastRuns := map[string][]string{"success": make([]string, steps), "failed": make([]string, steps)}
	for k := range steps {
		now := k * step
		written := false
		inProgress := "0"
		lastSuccess, lastRun, lastResult := "_", "_", ""
		for _, run := range runs {
			if run.start <= now {
				written = true
			}
			if run.start <= now && now < run.end {
				inProgress = "1"
			}
			if run.end <= now {
				lastRun, lastResult = strconv.Itoa(run.end), "failed"
				if run.succeeded {
					lastResult = "success"
					lastSuccess = strconv.Itoa(run.end)
				}
			}
		}
		progress[k], success[k] = "_", "_"
		for _, values := range lastRuns {
			values[k] = "_"
		}
		if written {
			progress[k], success[k] = inProgress, lastSuccess
			if lastResult != "" {
				lastRuns[lastResult][k] = lastRun
			}
		}
	}
	series := map[string]string{
		`urnetwork_backup_onsite_in_progress{` + labels + `}`:                    promtoolValues(progress),
		`urnetwork_backup_onsite_last_success_timestamp_seconds{` + labels + `}`: promtoolValues(success),
	}
	for result, values := range lastRuns {
		series[`urnetwork_backup_onsite_last_run_timestamp_seconds{`+labels+`,result="`+result+`"}`] = promtoolValues(values)
	}
	return series
}

// The export's runs from 2026-11-29 to 12-13 as the textfile would have told
// them (the history's zero is 11-29 00:00 UTC): the last good run, 15:30 to
// 17:31; the run of 11-30, whose COPY was canceled at 16:48:18; the run of
// 12-01 stopped at 18:32:17; the batched run of 12-02 stopped at 15:38:17;
// then nothing, the timer stopped, until the disk check of 12-12 found it.
func usageArchiveExportReplay() map[string]string {
	at := func(day int, clock string) int {
		parsed, err := time.Parse("15:04:05", clock)
		if err != nil {
			panic(err)
		}
		return day*86400 + parsed.Hour()*3600 + parsed.Minute()*60 + parsed.Second()
	}
	return usageArchiveExportSeries(14*24+1, []usageArchiveExportRun{
		{start: at(0, "15:30:00"), end: at(0, "17:31:00"), succeeded: true},
		{start: at(1, "15:30:00"), end: at(1, "16:48:18")},
		{start: at(2, "15:30:00"), end: at(2, "18:32:17")},
		{start: at(3, "15:33:01"), end: at(3, "15:38:17")},
	})
}

// A run each day from 01:00 to 04:00 UTC for days days, from the history's
// zero at day 0 00:00, those of failed days not succeeding; with hung, the
// last day's run never ends (its stop never recorded, as after a crash).
func usageArchiveExportDaily(days int, failed map[int]bool, hung bool) map[string]string {
	runs := []usageArchiveExportRun{}
	for day := range days {
		run := usageArchiveExportRun{start: day*86400 + 3600, end: day*86400 + 4*3600, succeeded: !failed[day]}
		if hung && day == days-1 {
			run.end = days * 86400 * 10
		}
		runs = append(runs, run)
	}
	return usageArchiveExportSeries(days*24+48, runs)
}

// The stale rule (owner plan, 2026-12-13). On the replay of 11-29 to 12-13 it
// pages from 33 hours after the 11-29 success, 12-01 02:31 UTC (the 02:35
// evaluation sees it, and its 5 minutes pass at 02:40), and stays paging to
// 12-13 through the failed runs: the textfile would have paged 12 days before
// the disk check found the export stopped. Daily runs that succeed never page,
// nor does a run in progress, nor two good runs as far apart as they may be: one
// with nothing to do just after 01:00 and the next one ending at its stop, 09:00.
// A failed day pages 33 hours after the success before it, as does a run that
// hung.
func TestUsageArchiveExportStaleEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/usage-archive-export.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-usage-archive-export"], "usage-archive-export-stale")
	replay := usageArchiveExportReplay()
	daily := usageArchiveExportDaily(10, nil, false)
	failedDay := usageArchiveExportDaily(6, map[int]bool{3: true}, false)
	hung := usageArchiveExportDaily(4, nil, true)
	// 01:00 to 01:05, then 01:00 to 09:00 on the next day
	farApart := usageArchiveExportSeries(48, []usageArchiveExportRun{
		{start: 3600, end: 3900, succeeded: true},
		{start: 25 * 3600, end: 33 * 3600, succeeded: true},
	})
	cases := []promtoolAlertCase{
		{name: "the replay, 12-01 02:30, 32h59m after the success", series: replay, evalTime: "50h30m"},
		{name: "the replay, 12-01 02:35, pending", series: replay, evalTime: "50h35m"},
		{name: "the replay, 12-01 02:40", series: replay, evalTime: "50h40m", fires: true},
		{name: "the replay, the 12-01 run in progress", series: replay, evalTime: "65h", fires: true},
		{name: "the replay, 12-02 after its stopped run", series: replay, evalTime: "88h", fires: true},
		{name: "the replay, 12-13 01:00", series: replay, evalTime: "337h", fires: true},
		{name: "daily successes, a run in progress", series: daily, evalTime: "122h"},
		{name: "daily successes, before the next run", series: daily, evalTime: "144h55m"},
		{name: "daily successes, after the last", series: daily, evalTime: "232h"},
		{name: "a failed day, 32h55m after the success before it", series: failedDay, evalTime: "84h55m"},
		{name: "a failed day, 33h10m after the success before it", series: failedDay, evalTime: "85h10m", fires: true},
		{name: "a failed day, the next day's success", series: failedDay, evalTime: "100h5m"},
		{name: "a run that hung, 32h55m after the success before it", series: hung, evalTime: "84h55m"},
		{name: "a run that hung, 33h10m after the success before it", series: hung, evalTime: "85h10m", fires: true},
		{name: "a run near its stop, 31h50m after a short one", series: farApart, evalTime: "32h55m"},
		{name: "a run that ended at its stop, 32h after a short one", series: farApart, evalTime: "33h10m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// Before the first run that writes the textfile there is no series, and the
// stale rule counts from when the export is meant to run again: so it cannot
// page before 33 hours after 2026-12-14 01:00 UTC. A first run that succeeds
// starts the count from its end; one that fails leaves the count where it
// was. The rule's absolute first-due time is moved to the history's clock,
// whose zero is two days before it, as promtool's clock starts at 0.
func TestUsageArchiveExportStaleCountsFromTheFirstDueRun(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/usage-archive-export.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-usage-archive-export"], "usage-archive-export-stale")
	const zeroBeforeDue = 2 * 86400
	firstDue := fmt.Sprintf("vector(%d)", usageArchiveExportFirstDueUnix(t))
	if strings.Count(rule.Data[0].Model.Expr, firstDue) != 1 {
		t.Fatalf("the stale rule does not count a missing success from %s: %s", firstDue, rule.Data[0].Model.Expr)
	}
	rule.Data[0].Model.Expr = strings.Replace(rule.Data[0].Model.Expr, firstDue, fmt.Sprintf("vector(%d)", zeroBeforeDue), 1)
	none := usageArchiveExportSeries(5*24, nil)
	// 12-14 01:00 to 04:00 succeeds, on the history's clock
	succeeded := usageArchiveExportSeries(5*24, []usageArchiveExportRun{{start: zeroBeforeDue, end: zeroBeforeDue + 3*3600, succeeded: true}})
	failed := usageArchiveExportSeries(5*24, []usageArchiveExportRun{{start: zeroBeforeDue, end: zeroBeforeDue + 3*3600}})
	cases := []promtoolAlertCase{
		{name: "no textfile, 12-13", series: none, evalTime: "24h"},
		{name: "no textfile, 12-15 09:55", series: none, evalTime: "80h55m"},
		{name: "no textfile, 12-15 10:10", series: none, evalTime: "81h10m", fires: true},
		{name: "a first run that succeeded, 12-15 10:10", series: succeeded, evalTime: "81h10m"},
		{name: "a first run that succeeded, 12-15 13:10", series: succeeded, evalTime: "84h10m", fires: true},
		{name: "a first run that failed, 12-15 09:55", series: failed, evalTime: "80h55m"},
		{name: "a first run that failed, 12-15 10:10", series: failed, evalTime: "81h10m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The failed rule. On the replay it warns 10 minutes after the 11-30 run's
// cancel at 16:48:18 is first seen (the 16:50 sample, so from 17:00 at
// Grafana's 5-minute evaluations), is quiet while the 12-01 run is in
// progress, and warns again to 12-13 after the run stopped on 12-02. Daily
// runs that succeed never warn, nor does a run in progress after a failed
// one, which clears it, nor a run that hung, nor missing data.
func TestUsageArchiveExportFailedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/usage-archive-export.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-usage-archive-export"], "usage-archive-export-failed")
	replay := usageArchiveExportReplay()
	daily := usageArchiveExportDaily(10, nil, false)
	failedDay := usageArchiveExportDaily(6, map[int]bool{3: true}, false)
	hung := usageArchiveExportDaily(4, nil, true)
	cases := []promtoolAlertCase{
		{name: "the replay, the 11-30 run in progress", series: replay, evalTime: "40h"},
		{name: "the replay, 11-30 16:55, pending", series: replay, evalTime: "40h55m"},
		{name: "the replay, 11-30 17:00", series: replay, evalTime: "41h", fires: true},
		{name: "the replay, the 12-01 run in progress", series: replay, evalTime: "65h"},
		{name: "the replay, 12-01 after its stopped run", series: replay, evalTime: "67h", fires: true},
		{name: "the replay, 12-13 01:00", series: replay, evalTime: "337h", fires: true},
		{name: "daily successes, a run in progress", series: daily, evalTime: "122h"},
		{name: "daily successes, between runs", series: daily, evalTime: "130h"},
		{name: "a failed day, after its run", series: failedDay, evalTime: "76h15m", fires: true},
		{name: "a failed day, the next run in progress", series: failedDay, evalTime: "98h"},
		{name: "a failed day, the next run succeeded", series: failedDay, evalTime: "101h"},
		// the stale rule pages it
		{name: "a run that hung", series: hung, evalTime: "90h"},
		{name: "no textfile", series: usageArchiveExportSeries(48, nil), evalTime: "47h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}
