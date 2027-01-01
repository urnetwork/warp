package main

import (
	"fmt"
	"strings"
	"testing"
)

// The automatic make-up rules (server controller/st_makeup.go; owner decision
// D5) read only taskworker series on main, warn on the settlement route, and are
// quiet on missing data: one on every top-up, one while an owed item is the
// owner's (from the newest plan only) and for an hour after any is handed over,
// one on every record of the flag pool's share, one on repeated failures.
func TestSnMakeupRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/sn-makeup.yml")
	group, ok := groups["sn-makeup"]
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 4 {
		t.Fatalf("sn-makeup group = %+v", group)
	}
	for _, c := range []struct {
		uid, title, forDuration string
		parts                   []string
	}{
		{"sn-makeup-topped-up", "SnMakeupToppedUp", "0s", []string{`increase(urnetwork_st_makeup_topups_total{env="main",service="taskworker",outcome="topped_up"}[1h])`, "> 0"}},
		{"sn-makeup-needs-owner", "SnMakeupNeedsOwner", "10m", []string{`urnetwork_st_makeup_owed_rao{env="main",service="taskworker",verdict="owner"}`, "topk(1, urnetwork_st_makeup_sample_timestamp_seconds{", `> 0 or sum(increase(urnetwork_st_makeup_topups_total{env="main",service="taskworker",outcome="needs_owner"}[1h])) > 0`}},
		{"sn-makeup-flag-pool-unfunded", "SnMakeupFlagPoolUnfunded", "0s", []string{`increase(urnetwork_st_makeup_topups_total{env="main",service="taskworker",outcome="flag_pool_unfunded"}[1h])`, "> 0"}},
		{"sn-makeup-failing", "SnMakeupFailing", "30m", []string{"increase(urnetwork_st_makeup_failures_total{", "[2h])) >= 3"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "sn-settlement" || rule.Labels["severity"] != "warn" || len(rule.Labels) != 2 {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forDuration {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		expr := strings.Join(strings.Fields(rule.Data[0].Model.Expr), " ")
		for _, part := range c.parts {
			if !strings.Contains(expr, part) {
				t.Errorf("%s does not read %q: %s", c.uid, part, expr)
			}
		}
		if count := strings.Count(expr, "{"); count != strings.Count(expr, `{env="main",service="taskworker"`) {
			t.Errorf("a %s selector is not env=main and service=taskworker: %s", c.uid, expr)
		}
		if !strings.Contains(rule.Annotations["summary"], "st_demand_event") && c.uid != "sn-makeup-failing" {
			t.Errorf("%s summary does not name the journal: %q", c.uid, rule.Annotations["summary"])
		}
	}
}

func snMakeupLabels(instance string, extra string) string {
	labels := fmt.Sprintf(`env="main",service="taskworker",block="g1",host="h1",instance="%s",job="taskworker"`, instance)
	if extra != "" {
		labels += "," + extra
	}
	return labels
}

// Evaluated on 5-minute samples: a top-up alerts for the hour after it lands,
// including the first in a process (its counter starts at zero); the owner rule
// reads only the newest plan, and the hand-overs of the last hour; three failures in
// two hours warn.
func TestSnMakeupEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-makeup.yml")
	topped := provisionedAlertRuleByUID(t, groups["sn-makeup"], "sn-makeup-topped-up")
	owner := provisionedAlertRuleByUID(t, groups["sn-makeup"], "sn-makeup-needs-owner")
	failing := provisionedAlertRuleByUID(t, groups["sn-makeup"], "sn-makeup-failing")
	topUps := func(values string) map[string]string {
		return map[string]string{`urnetwork_st_makeup_topups_total{` + snMakeupLabels("t1", `outcome="topped_up"`) + `}`: values}
	}
	evaluateAlertRuleWithPromtool(t, topped, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "no top-up", series: topUps("0x30"), evalTime: "120m"},
		{name: "the first top-up in a process", series: topUps("0x20 1x10"), evalTime: "110m", fires: true},
		{name: "a top-up over an hour ago", series: topUps("0x10 1x20"), evalTime: "150m"},
	})
	flagRecords := func(values string) map[string]string {
		return map[string]string{`urnetwork_st_makeup_topups_total{` + snMakeupLabels("t1", `outcome="flag_pool_unfunded"`) + `}`: values}
	}
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["sn-makeup"], "sn-makeup-flag-pool-unfunded"), "5m", map[string]string{}, []promtoolAlertCase{
		{name: "none", series: flagRecords("0x30"), evalTime: "120m"},
		{name: "the first in a process", series: flagRecords("0x20 1x10"), evalTime: "110m", fires: true},
		{name: "over an hour ago", series: flagRecords("0x10 1x20"), evalTime: "150m"},
		{name: "a top-up is the other rule's", series: topUps("0x20 1x10"), evalTime: "110m"},
	})
	plan := func(instance string, sample string, owed string) map[string]string {
		return map[string]string{
			`urnetwork_st_makeup_sample_timestamp_seconds{` + snMakeupLabels(instance, "") + `}`: sample,
			`urnetwork_st_makeup_owed_rao{` + snMakeupLabels(instance, `verdict="owner"`) + `}`:  owed,
		}
	}
	merge := func(a, b map[string]string) map[string]string {
		for key, value := range b {
			a[key] = value
		}
		return a
	}
	handOvers := func(values string) map[string]string {
		return map[string]string{`urnetwork_st_makeup_topups_total{` + snMakeupLabels("t1", `outcome="needs_owner"`) + `}`: values}
	}
	evaluateAlertRuleWithPromtool(t, owner, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "nothing the owner's", series: plan("t1", "0+300x30", "0x30"), evalTime: "120m"},
		{name: "an item the owner's", series: plan("t1", "0+300x30", "10468000000000x30"), evalTime: "120m", fires: true},
		{name: "an older process still holds an item, the newest plan none", series: merge(plan("t1", "0+60x30", "10468000000000x30"), plan("t2", "0+300x30", "0x30")), evalTime: "120m"},
		{name: "an item handed over without an amount", series: merge(plan("t1", "0+300x40", "0x40"), handOvers("0x20 1x20")), evalTime: "120m", fires: true},
		{name: "an item handed over without an amount over an hour ago", series: merge(plan("t1", "0+300x40", "0x40"), handOvers("0x10 1x30")), evalTime: "150m"},
		{name: "an item handed over with its amount over an hour ago", series: merge(plan("t1", "0+300x40", "0x10 10300000000000x30"), handOvers("0x10 1x30")), evalTime: "150m", fires: true},
		{name: "a top-up is the other rule's", series: merge(plan("t1", "0+300x30", "0x30"), topUps("0x20 1x10")), evalTime: "120m"},
	})
	failures := func(values string) map[string]string {
		return map[string]string{`urnetwork_st_makeup_failures_total{` + snMakeupLabels("t1", `step="fund"`) + `}`: values}
	}
	evaluateAlertRuleWithPromtool(t, failing, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "two failures in two hours", series: failures("0x10 1x10 2x20"), evalTime: "180m"},
		{name: "a failure every half hour", series: failures("0+0.2x40"), evalTime: "180m", fires: true},
	})
}

// Before the server serves any make-up series no rule fires.
func TestSnMakeupRulesQuietBeforeTheServerShips(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-makeup.yml")
	other := map[string]string{`urnetwork_st_publish_step_sample_timestamp_seconds{` + snMakeupLabels("t1", "") + `}`: "0+300x100"}
	for _, rule := range groups["sn-makeup"].Rules {
		evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, []promtoolAlertCase{
			{name: "no make-up series", series: other, evalTime: "480m", evalTimes: []string{"10m", "120m"}},
		})
	}
}
