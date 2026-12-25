package main

import (
	"fmt"
	"maps"
	"slices"
	"strings"
	"testing"
)

// The settlement draw driver's rules read only taskworker series on main, name
// the settlement route and are quiet on missing data. The two alert rules share
// one list, the one with = and the other with !, so every alert, a new one
// included, belongs to exactly one of them.
func TestStDrawRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	group, ok := groups["st-draw"]
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 8 {
		t.Fatalf("st-draw group = %+v", group)
	}
	lists := map[string]string{}
	for _, c := range []struct {
		uid, title, severity, forDuration, metric, label string
	}{
		{"st-draw-alert-with-deadline", "StDrawAlertWithDeadline", "page", "0s", "urnetwork_st_ctf_alerts_total", "alert"},
		{"st-draw-alert", "StDrawAlert", "warn", "0s", "urnetwork_st_ctf_alerts_total", "alert"},
		{"st-draw-step-failing", "StDrawStepFailing", "warn", "30m", "urnetwork_st_ctf_steps_total", "step"},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "sn-settlement" || rule.Labels["severity"] != c.severity || len(rule.Labels) != 2 {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forDuration {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		expr := strings.Join(strings.Fields(rule.Data[0].Model.Expr), " ")
		if !strings.HasPrefix(expr, "sum by ("+c.label+") (") || strings.Count(expr, "{") != 3 || strings.Count(expr, c.metric+`{env="main",service="taskworker",`) != 3 {
			t.Errorf("%s reads %s", c.uid, expr)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels."+c.label+" }}") {
			t.Errorf("%s summary does not name its %s: %q", c.uid, c.label, rule.Annotations["summary"])
		}
		if _, list, ok := strings.Cut(expr, `alert=~"`); ok {
			lists["="] = list[:strings.Index(list, `"`)]
		} else if _, list, ok := strings.Cut(expr, `alert!~"`); ok {
			lists["!"] = list[:strings.Index(list, `"`)]
		}
	}
	census := provisionedAlertRuleByUID(t, group, "st-draw-census-retrying")
	if census.Title != "StDrawCensusRetrying" || census.Labels["service"] != "sn-settlement" || census.Labels["severity"] != "page" || census.For != "10m" || census.NoDataState != "OK" || census.ExecErrState != "Error" {
		t.Errorf("the census rule = %+v", census)
	}
	if lists["="] == "" || lists["="] != lists["!"] {
		t.Errorf("the alert rules' lists differ: %v", lists)
	}
	// every alert the driver has (server controller/st_ctf_driver.go), and
	// whether a person can still put it right before a window closes
	pages := map[string]bool{
		"ctf_config":               true,
		"ctf_amendment":            true,
		"ctf_census_late":          true,
		"ctf_census_mismatch":      true,
		"ctf_census_unavailable":   true,
		"ctf_open_demand":          true,
		"ctf_root_not_finalized":   true,
		"ctf_drand":                true,
		"ctf_build":                true,
		"ctf_carry":                true,
		"ctf_census_missed":        false,
		"ctf_census_invalid":       false,
		"ctf_missed_close":         false,
		"ctf_missed_commit_window": false,
		"ctf_carry_late":           false,
		"ctf_carry_residual":       false,
		"ctf_pot_capture":          false,
		"ctf_mirror":               false,
	}
	listed := strings.Split(lists["="], "|")
	for _, alert := range listed {
		if !pages[alert] {
			t.Errorf("%s pages and should not", alert)
		}
	}
	for alert, page := range pages {
		if page && !slices.Contains(listed, alert) {
			t.Errorf("%s does not page", alert)
		}
	}
}

func stDrawSeries(metric string, instance string, extra string, values string) map[string]string {
	return map[string]string{fmt.Sprintf(`%s{env="main",service="taskworker",block="g1",host="h1",instance="%s",job="taskworker",%s}`, metric, instance, extra): values}
}

// The driver counts an alert once per process and subject, so its series
// begins at 1 and never moves: the rules fire on that first count, for an hour,
// and on a later count of the same process, and are quiet otherwise.
func TestStDrawAlertsFireOnTheFirstCount(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	for _, c := range []struct {
		uid, own, other string
	}{
		{"st-draw-alert-with-deadline", "ctf_census_late", "ctf_census_missed"},
		{"st-draw-alert", "ctf_census_missed", "ctf_census_late"},
	} {
		alerts := func(alert string, instance string, values string) map[string]string {
			return stDrawSeries("urnetwork_st_ctf_alerts_total", instance, `alert="`+alert+`"`, values)
		}
		both := alerts(c.own, "t1", "_x20 1x100")
		maps.Copy(both, alerts(c.own, "t2", "_x40 1x100"))
		unnamed := alerts("ctf_not_yet_written", "t1", "_x20 1x100")
		evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["st-draw"], c.uid), "1m", map[string]string{"alert": c.own}, []promtoolAlertCase{
			{name: "the first count of a process", series: alerts(c.own, "t1", "_x20 1x100"), evalTime: "25m", evalTimes: []string{"75m"}, fires: true},
			{name: "over an hour ago", series: alerts(c.own, "t1", "_x20 1x100"), evalTime: "85m"},
			{name: "a second count hours later", series: alerts(c.own, "t1", "1x200 2x100"), evalTime: "210m", fires: true},
			{name: "no new count for hours", series: alerts(c.own, "t1", "3x300"), evalTime: "200m"},
			{name: "two processes raise it", series: both, evalTime: "50m", fires: true},
			{name: "the other rule's", series: alerts(c.other, "t1", "_x20 1x100"), evalTime: "25m"},
			{name: "another environment", series: map[string]string{`urnetwork_st_ctf_alerts_total{env="beta",service="taskworker",alert="` + c.own + `"}`: "_x20 1x100"}, evalTime: "25m"},
		})
		// an alert that no list names yet warns; a committed census that is
		// not the one built pages
		named, mismatched := []map[string]string{}, []map[string]string{}
		if c.uid == "st-draw-alert" {
			named = append(named, map[string]string{"alert": "ctf_not_yet_written"})
		} else {
			mismatched = append(mismatched, map[string]string{"alert": "ctf_census_mismatch"})
		}
		evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["st-draw"], c.uid), "1m", nil, []promtoolAlertCase{
			{name: "an alert added later", series: unnamed, evalTime: "25m", alerts: named},
			{name: "a census that is not the committed one", series: alerts("ctf_census_mismatch", "t1", "_x20 1x100"), evalTime: "25m", alerts: mismatched},
		})
	}
}

// A step that keeps failing warns after half an hour; a fault that heals, a
// wait and a finished step do not.
func TestStDrawStepFailingEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	steps := func(status string, values string) map[string]string {
		return stDrawSeries("urnetwork_st_ctf_steps_total", "t1", `step="ctf_epoch",status="`+status+`"`, values)
	}
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["st-draw"], "st-draw-step-failing"), "1m", map[string]string{"step": "ctf_epoch"}, []promtoolAlertCase{
		{name: "failing every minute", series: steps("failed", "_x10 1+1x120"), evalTime: "45m", evalTimes: []string{"110m"}, fires: true},
		{name: "errors every ten minutes", series: steps("error", "1x9 2x9 3x9 4x9 5x9 6x9 7x9"), evalTime: "60m", fires: true},
		{name: "ten minutes of failures", series: steps("failed", "_x10 1+1x10 11x120"), evalTime: "35m", evalTimes: []string{"40m", "60m"}},
		{name: "waiting", series: steps("skipped", "1+1x120"), evalTime: "90m"},
		{name: "done", series: steps("confirmed", "1+1x120"), evalTime: "90m"},
	})
}

// A census that is still tried again after ten minutes pages, well within the 50
// minutes it can be built in. The few tries before its boundary is final do not.
func TestStDrawCensusRetryingEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	runs := func(result string, values string) map[string]string {
		return stDrawSeries("urnetwork_sn_ctf_census_runs_total", "t1", `result="`+result+`"`, values)
	}
	twoWorkers := runs("retry", "0x20 1x1 2x1 3x1 4x1 5x1 6x60")
	maps.Copy(twoWorkers, stDrawSeries("urnetwork_sn_ctf_census_runs_total", "t2", `result="retry"`, "0x30 1+1x60"))
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["st-draw"], "st-draw-census-retrying"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "tried every minute", series: runs("retry", "0x20 1+1x60"), evalTime: "35m", evalTimes: []string{"60m"}, fires: true},
		{name: "two workers take turns", series: twoWorkers, evalTime: "45m", fires: true},
		{name: "four tries until the boundary is final", series: runs("retry", "0x20 1+1x3 4x60"), evalTime: "25m", evalTimes: []string{"30m", "35m"}},
		{name: "built", series: runs("built", "0x20 1x60"), evalTime: "35m"},
		{name: "no census due", series: runs("retry", "0x120"), evalTime: "60m"},
	})
}

// An epoch that ended without a census pages while one can still be built, also
// when the step never ran and so counted no try.
func TestStDrawCensusAbsentEvaluates(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	rule := provisionedAlertRuleByUID(t, groups["st-draw"], "st-draw-census-absent")
	if rule.Title != "StDrawCensusAbsent" || rule.Labels["service"] != "sn-settlement" || rule.Labels["severity"] != "page" || rule.For != "10m" || rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("the absent census rule = %+v", rule)
	}
	// epoch 7 ends at minute 60
	input := func(epoch string, built string, retry string) map[string]string {
		all := stDrawSeries("urnetwork_st_epoch_step_epoch", "t1", `step="deposit"`, epoch)
		maps.Copy(all, stDrawSeries("urnetwork_sn_ctf_census_runs_total", "t1", `result="built"`, built))
		maps.Copy(all, stDrawSeries("urnetwork_sn_ctf_census_runs_total", "t1", `result="retry"`, retry))
		return all
	}
	lagging := input("7x59 8x90", "0x150", "0x150")
	maps.Copy(lagging, stDrawSeries("urnetwork_st_epoch_step_epoch", "t2", `step="deposit"`, "7x64 8x85"))
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "the step never runs", series: input("7x59 8x90", "0x150", "0x150"), evalTime: "72m", evalTimes: []string{"100m"}, fires: true},
		{name: "every try fails", series: input("7x59 8x90", "0x150", "0x60 1+1x89"), evalTime: "72m", fires: true},
		{name: "one worker learns of the end late", series: lagging, evalTime: "72m", fires: true},
		{name: "not yet 10 minutes", series: input("7x59 8x90", "0x150", "0x150"), evalTime: "67m"},
		{name: "built after four minutes", series: input("7x59 8x90", "0x63 1x86", "0x150"), evalTime: "80m", evalTimes: []string{"100m"}},
		{name: "within an epoch", series: input("8x150", "0x150", "0x150"), evalTime: "100m"},
		{name: "too late to build one", series: input("7x59 8x90", "0x150", "0x150"), evalTime: "115m"},
		{name: "a server without the census", series: stDrawSeries("urnetwork_st_epoch_step_epoch", "t1", `step="deposit"`, "7x59 8x90"), evalTime: "80m"},
	})
}

// The sync turn plans the census and moves the epoch, so one that stands still
// hides an epoch's end from every other rule.
func TestStDrawSyncStaleEvaluates(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	rule := provisionedAlertRuleByUID(t, groups["st-draw"], "st-draw-sync-stale")
	if rule.Title != "StDrawSyncStale" || rule.Labels["service"] != "sn-settlement" || rule.Labels["severity"] != "page" || rule.For != "3m" || rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("the stale sync rule = %+v", rule)
	}
	turns := func(instance string, values string) map[string]string {
		return map[string]string{`urnetwork_st_epoch_step_sample_timestamp_seconds{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"}`: values}
	}
	rolled := turns("t1", "0+60x60")
	maps.Copy(rolled, turns("t2", "_x64 3900+60x60"))
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "a turn every minute", series: turns("t1", "0+60x120"), evalTime: "110m"},
		{name: "the turns stop, the worker runs on", series: turns("t1", "0+60x59 3600x60"), evalTime: "75m", evalTimes: []string{"100m"}, fires: true},
		{name: "every worker is gone", series: turns("t1", "0+60x60"), evalTime: "75m", evalTimes: []string{"100m"}, fires: true},
		{name: "stopped for less than 10 minutes", series: turns("t1", "0+60x60"), evalTime: "69m"},
		{name: "a roll of the taskworker", series: rolled, evalTime: "66m", evalTimes: []string{"75m", "100m"}},
	})
}

// The capture the flag watcher's age rules use the settlement v2 watcher's limits
// and route; a watcher that never succeeded reports zero, which is an old success.
func TestStDrawWatcherAgesEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	for _, c := range []struct {
		uid, title, metric string
		before, after      string
	}{
		{"st-draw-watcher-no-run", "StDrawWatcherNoRun", "last_run", "119m", "122m"},
		{"st-draw-watcher-no-success", "StDrawWatcherNoSuccess", "last_success", "179m", "182m"},
	} {
		rule := provisionedAlertRuleByUID(t, groups["st-draw"], c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "sn-settlement-v2-watcher" || rule.Labels["severity"] != "page" || rule.For != "0s" || rule.NoDataState != "OK" {
			t.Errorf("%s = %+v", c.uid, rule)
		}
		recorded := func(values string) map[string]string {
			return map[string]string{`sn_settlement_v2_ctf_watcher_` + c.metric + `_timestamp_seconds{env="main",host="planetoid",job="node"}`: values}
		}
		evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
			{name: "just within its limit", series: recorded("0x300"), evalTime: c.before},
			{name: "past its limit", series: recorded("0x300"), evalTime: c.after, fires: true},
			{name: "every hour", series: recorded("0x59 3600x59 7200x59 10800x59 14400x59"), evalTime: "290m"},
			{name: "not started yet", series: map[string]string{`sn_settlement_v2_watcher_` + c.metric + `_timestamp_seconds{env="main",host="planetoid",job="node"}`: "0x300"}, evalTime: "290m"},
		})
	}
}

// Before a driver runs there is no series, and no rule fires.
func TestStDrawRulesQuietWithoutTheDriver(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/st-draw.yml")
	other := stDrawSeries("urnetwork_st_publish_step_sample_timestamp_seconds", "t1", `job2="x"`, "0+60x300")
	for _, rule := range groups["st-draw"].Rules {
		evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
			{name: "no driver", series: other, evalTime: "240m"},
		})
	}
}
