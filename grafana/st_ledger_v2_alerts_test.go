package main

import (
	"fmt"
	"strings"
	"testing"
)

// The settlement v2 commit window rules (2026-11-30, after epoch 7's root
// missed its window on 2026-11-27) read only taskworker series on main, page
// on a window at risk, an epoch step timeout, a missed window, an epoch read
// from its start again or a checkpoint store that cannot be read, warn on a
// lagging usage precompute, and are quiet on missing data.
func TestStLedgerV2RulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/st-ledger-v2.yml")
	group, ok := groups["st-ledger-v2"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 6 {
		t.Fatalf("st-ledger-v2 group = %+v", group)
	}
	for _, c := range []struct {
		uid, title, severity, forDuration string
		threshold                         float64
		parts                             []string
		summary                           []string
	}{
		{"st-ledger-v2-commit-window-at-risk", "StLedgerV2CommitWindowAtRisk", "page", "0s", 2700,
			[]string{"time() - max(", "urnetwork_st_ledger_v2_commit_window_open_timestamp_seconds{", "> 0)", "and on (env, service, block, host, instance)", "topk(1, urnetwork_st_ledger_v2_commit_window_sample_timestamp_seconds{"},
			[]string{"{{ $values.A }}", "with no root", "usage checkpoints"}},
		{"st-ledger-v2-epoch-step-timed-out", "StLedgerV2EpochStepTimedOut", "page", "0s", 0,
			[]string{"sum(increase(urnetwork_st_ledger_v2_step_timeouts_total{", `kind="epoch"`, "[30m]))"},
			[]string{"80-minute bound", "resumes from the usage checkpoints"}},
		{"st-ledger-v2-commit-window-missed", "StLedgerV2CommitWindowMissed", "page", "0s", 0,
			[]string{"sum(increase(urnetwork_st_ledger_v2_missed_commit_windows_total{", "[1h]))"},
			[]string{"v2_missed_commit_window", "next root"}},
		{"st-ledger-v2-usage-precompute-behind", "StLedgerV2UsagePrecomputeBehind", "warn", "1h", 43200,
			[]string{"urnetwork_st_ledger_v2_usage_checkpoint_lag_seconds{", `epoch_state="running"`, "and on (env, service, block, host, instance, epoch_state)", "topk(1, urnetwork_st_ledger_v2_usage_checkpoint_sample_timestamp_seconds{"},
			[]string{"{{ $values.A }}", "usage checkpoint through"}},
		{"st-ledger-v2-usage-read-from-start", "StLedgerV2UsageReadFromStart", "page", "0s", 0,
			[]string{"sum by (problem) (increase(urnetwork_st_ledger_v2_usage_checkpoint_problems_total{", `problem=~"missing|refused"`, "[1h])) > 0 or max by (problem) (max_over_time(urnetwork_st_ledger_v2_usage_checkpoint_problem_timestamp_seconds{", "> time() - 3600"},
			[]string{"{{ $labels.problem }}", "v2_usage_read_from_start", "commit window"}},
		{"st-ledger-v2-usage-checkpoint-store-unreadable", "StLedgerV2UsageCheckpointStoreUnreadable", "page", "0s", 2.5,
			[]string{"sum(increase(urnetwork_st_ledger_v2_usage_checkpoint_problems_total{", `problem="store_unreadable"`, "[15m]))"},
			[]string{"{{ $values.A }}", "usage checkpoints could not be read"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "sn-settlement-v2" || rule.Labels["severity"] != c.severity {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forDuration {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		expr := rule.Data[0].Model.Expr
		for _, part := range c.parts {
			if !strings.Contains(expr, part) {
				t.Errorf("%s does not read %s: %s", c.uid, part, expr)
			}
		}
		if count := strings.Count(expr, "{"); count != strings.Count(expr, `{env="main",service="taskworker"`) {
			t.Errorf("a %s selector is not env=main and service=taskworker: %s", c.uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", c.uid, evaluator.Type, evaluator.Params, c.threshold)
		}
		for _, want := range c.summary {
			if !strings.Contains(rule.Annotations["summary"], want) {
				t.Errorf("%s summary does not name %s: %q", c.uid, want, rule.Annotations["summary"])
			}
		}
	}
}

func stLedgerV2AlertLabels(service string, instance string, extra string) string {
	return fmt.Sprintf(`env="main",service="%s",block="g1",host="h1",instance="%s",job="%s"%s`, service, instance, service, extra)
}

// The window rule on synthetic taskworker series at 1-minute samples,
// evaluated at 70 minutes (4200 s): it pages once the newest sync turn finds a
// window open more than 45 minutes with no root, and is quiet at 20 minutes,
// once the newest turn finds the window committed, when only an older turn
// still holds an open window, for another service, and with no series.
func TestStLedgerV2CommitWindowAtRiskEvaluate(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/st-ledger-v2.yml")
	rule := provisionedAlertRuleByUID(t, groups["st-ledger-v2"], "st-ledger-v2-commit-window-at-risk")
	// one process's last sync turn: when it ran, and the window it found open
	// (0: none open with no root)
	turn := func(service string, instance string, sample int, opened int) map[string]string {
		return map[string]string{
			`urnetwork_st_ledger_v2_commit_window_open_timestamp_seconds{` + stLedgerV2AlertLabels(service, instance, "") + `}`:   fmt.Sprintf("%dx80", opened),
			`urnetwork_st_ledger_v2_commit_window_close_timestamp_seconds{` + stLedgerV2AlertLabels(service, instance, "") + `}`:  fmt.Sprintf("%dx80", map[bool]int{true: opened + 14400, false: 0}[0 < opened]),
			`urnetwork_st_ledger_v2_commit_window_sample_timestamp_seconds{` + stLedgerV2AlertLabels(service, instance, "") + `}`: fmt.Sprintf("%dx80", sample),
		}
	}
	join := func(maps ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range maps {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	cases := []promtoolAlertCase{
		{name: "no series: no taskworker with the gauges runs", series: map[string]string{
			`urnetwork_st_ledger_v2_step_timeouts_total{` + stLedgerV2AlertLabels("taskworker", "t1", `,kind="epoch"`) + `}`: "0x80",
		}, evalTime: "70m"},
		{name: "no window open with no root", series: turn("taskworker", "t1", 4100, 0), evalTime: "70m"},
		{name: "a window open 20 minutes with no root", series: turn("taskworker", "t1", 4100, 4200-1200), evalTime: "70m"},
		{name: "a window open 44 minutes with no root", series: turn("taskworker", "t1", 4100, 4200-2640), evalTime: "70m"},
		{name: "a window open 50 minutes with no root", series: turn("taskworker", "t1", 4100, 4200-3000), evalTime: "70m", fires: true},
		{name: "the newest turn found it committed; an older turn still holds it open", series: join(
			turn("taskworker", "t1", 1000, 600),
			turn("taskworker", "t2", 4100, 0),
		), evalTime: "70m"},
		{name: "the newest turn, on another process, holds it open", series: join(
			turn("taskworker", "t1", 1000, 0),
			turn("taskworker", "t2", 4100, 600),
		), evalTime: "70m", fires: true},
		{name: "another service pushes the gauges", series: join(
			turn("api", "a1", 4150, 600),
			turn("taskworker", "t1", 4100, 0),
		), evalTime: "70m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}

// The timeout and missed window rules on synthetic counters, evaluated at 70
// minutes: each counter starts at 0 when its process starts, so the first
// timeout or miss is an increase; a timeout pages for 30 minutes, a miss for an
// hour, and a finalize step's timeout pages no one.
func TestStLedgerV2TimeoutAndMissedEvaluate(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/st-ledger-v2.yml")
	// a counter of one process: 0, then 1 from minute at on (-1: never)
	counter := func(name string, instance string, extra string, at int) map[string]string {
		values := "0x80"
		if 0 <= at {
			values = fmt.Sprintf("0x%d 1x%d", at, 80-at)
		}
		return map[string]string{name + `{` + stLedgerV2AlertLabels("taskworker", instance, extra) + `}`: values}
	}
	timeouts := "urnetwork_st_ledger_v2_step_timeouts_total"
	timedOut := provisionedAlertRuleByUID(t, groups["st-ledger-v2"], "st-ledger-v2-epoch-step-timed-out")
	evaluateAlertRuleWithPromtool(t, timedOut, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "no timeouts", series: counter(timeouts, "t1", `,kind="epoch"`, -1), evalTime: "70m"},
		{name: "an epoch step timed out 10 minutes ago", series: counter(timeouts, "t1", `,kind="epoch"`, 60), evalTime: "70m", fires: true},
		{name: "an epoch step timed out 45 minutes ago", series: counter(timeouts, "t1", `,kind="epoch"`, 25), evalTime: "70m"},
		{name: "a finalize step timed out", series: counter(timeouts, "t1", `,kind="finalize"`, 60), evalTime: "70m"},
	})
	missed := "urnetwork_st_ledger_v2_missed_commit_windows_total"
	missedRule := provisionedAlertRuleByUID(t, groups["st-ledger-v2"], "st-ledger-v2-commit-window-missed")
	evaluateAlertRuleWithPromtool(t, missedRule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "no missed window", series: counter(missed, "t1", "", -1), evalTime: "70m"},
		{name: "a window missed 20 minutes ago", series: counter(missed, "t1", "", 50), evalTime: "70m", fires: true},
		{name: "a window missed 65 minutes ago", series: counter(missed, "t1", "", 5), evalTime: "70m"},
	})
}

// The precompute rule on synthetic series, evaluated at 100 minutes: it warns
// once the running epoch's newest precompute has been more than 12 hours
// behind for an hour, and is quiet at 6 hours, for 30 minutes, for an ended
// epoch, and when only an older process's precompute lags.
func TestStLedgerV2UsagePrecomputeBehindEvaluate(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/st-ledger-v2.yml")
	rule := provisionedAlertRuleByUID(t, groups["st-ledger-v2"], "st-ledger-v2-usage-precompute-behind")
	// one process's precompute of a state: its lag, and its sample time
	run := func(instance string, state string, lag string, sample int) map[string]string {
		extra := fmt.Sprintf(`,epoch_state="%s"`, state)
		return map[string]string{
			`urnetwork_st_ledger_v2_usage_checkpoint_lag_seconds{` + stLedgerV2AlertLabels("taskworker", instance, extra) + `}`:              lag,
			`urnetwork_st_ledger_v2_usage_checkpoint_sample_timestamp_seconds{` + stLedgerV2AlertLabels("taskworker", instance, extra) + `}`: fmt.Sprintf("%dx110", sample),
		}
	}
	join := func(maps ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range maps {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "six hours behind", series: run("t1", "running", "21600x110", 5000), evalTime: "100m"},
		{name: "thirteen hours behind for 30 minutes", series: run("t1", "running", "21600x70 46800x40", 5000), evalTime: "100m"},
		{name: "thirteen hours behind for 90 minutes", series: run("t1", "running", "21600x10 46800x100", 5000), evalTime: "100m", fires: true},
		{name: "an ended epoch thirteen hours behind", series: run("t1", "ended", "46800x110", 5000), evalTime: "100m"},
		{name: "only an older process lags", series: join(
			run("t1", "running", "46800x110", 1000),
			run("t2", "running", "3600x110", 5000),
		), evalTime: "100m"},
	})
}

// The checkpoint rules on synthetic counters, evaluated at 70 minutes. An epoch
// read from its start pages for an hour and names why; a checkpoint passed over
// pages no one. One counted before its process's first scrape, which is no
// increase of the count, pages by its date. A store that cannot be read pages
// at the third failure in 15 minutes, over every taskworker, and is quiet for
// one or two.
func TestStLedgerV2UsageCheckpointProblemsEvaluate(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/st-ledger-v2.yml")
	// one process's count of a problem: 0, then one more at each minute given
	counter := func(service string, instance string, problem string, at ...int) map[string]string {
		values, from := "", 0
		for count, minute := range append(at, 81) {
			values += fmt.Sprintf("%dx%d ", count, minute-from-1)
			from = minute
		}
		return map[string]string{`urnetwork_st_ledger_v2_usage_checkpoint_problems_total{` + stLedgerV2AlertLabels(service, instance, fmt.Sprintf(`,problem="%s"`, problem)) + `}`: values}
	}
	join := func(maps ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range maps {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	// a process whose first scrape, at minute from, already holds one problem,
	// met a minute before it, and whose last scrape is at minute to
	started := func(instance string, problem string, from int, to int) map[string]string {
		labels := "{" + stLedgerV2AlertLabels("taskworker", instance, fmt.Sprintf(`,problem="%s"`, problem)) + "}"
		return map[string]string{
			"urnetwork_st_ledger_v2_usage_checkpoint_problems_total" + labels:            fmt.Sprintf("_x%d 1x%d", from-1, to-from),
			"urnetwork_st_ledger_v2_usage_checkpoint_problem_timestamp_seconds" + labels: fmt.Sprintf("_x%d %dx%d", from-1, 60*(from-1), to-from),
		}
	}
	fromStart := provisionedAlertRuleByUID(t, groups["st-ledger-v2"], "st-ledger-v2-usage-read-from-start")
	evaluateAlertRuleWithPromtool(t, fromStart, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "no problem", series: join(counter("taskworker", "t1", "missing"), counter("taskworker", "t1", "refused")), evalTime: "70m"},
		{name: "none stored 20 minutes ago", series: join(counter("taskworker", "t1", "missing", 50), counter("taskworker", "t1", "refused")), evalTime: "70m",
			alerts: []map[string]string{{"problem": "missing"}}},
		{name: "none usable 20 minutes ago", series: join(counter("taskworker", "t1", "missing"), counter("taskworker", "t2", "refused", 50)), evalTime: "70m",
			alerts: []map[string]string{{"problem": "refused"}}},
		{name: "65 minutes ago", series: counter("taskworker", "t1", "missing", 5), evalTime: "70m"},
		{name: "one passed over, and the store away", series: join(counter("taskworker", "t1", "passed_over", 65), counter("taskworker", "t1", "store_unreadable", 60, 62, 64)), evalTime: "70m"},
		{name: "another service counts one", series: counter("api", "a1", "missing", 60), evalTime: "70m"},
		{name: "one before the first scrape", series: started("t3", "refused", 50, 80), evalTime: "70m",
			alerts: []map[string]string{{"problem": "refused"}}},
		{name: "one before the first scrape of a process that has ended", series: started("t3", "refused", 50, 55), evalTime: "70m",
			alerts: []map[string]string{{"problem": "refused"}}},
		{name: "one before the first scrape 65 minutes ago", series: started("t3", "refused", 6, 80), evalTime: "70m"},
		{name: "one passed over before the first scrape", series: started("t3", "passed_over", 50, 80), evalTime: "70m"},
	})
	away := provisionedAlertRuleByUID(t, groups["st-ledger-v2"], "st-ledger-v2-usage-checkpoint-store-unreadable")
	evaluateAlertRuleWithPromtool(t, away, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "never", series: counter("taskworker", "t1", "store_unreadable"), evalTime: "70m"},
		{name: "twice in 15 minutes", series: counter("taskworker", "t1", "store_unreadable", 60, 65), evalTime: "70m"},
		{name: "three times in 15 minutes", series: counter("taskworker", "t1", "store_unreadable", 60, 62, 64), evalTime: "70m", fires: true},
		{name: "three times over two taskworkers", series: join(counter("taskworker", "t1", "store_unreadable", 60, 64), counter("taskworker", "t2", "store_unreadable", 62)), evalTime: "70m", fires: true},
		{name: "three times in an hour", series: counter("taskworker", "t1", "store_unreadable", 10, 30, 60), evalTime: "70m"},
		{name: "three read from the start", series: counter("taskworker", "t1", "missing", 60, 62, 64), evalTime: "70m"},
	})
}
