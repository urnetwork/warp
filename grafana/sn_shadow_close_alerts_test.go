package main

import (
	"fmt"
	"strings"
	"testing"
)

// The scheduled shadow close and usage statement rules (server
// controller/st_ledger_v2_shadow_schedule.go, st_publish_step_metrics.go; sn
// EPOCH-CLOSE-AUTONOMY.md A4.2) read only taskworker series on main, through the
// newest epoch step report, are quiet on missing data, and name service
// sn-settlement: a failing run and a missing statement page, an overdue run
// warns.
func TestSnShadowCloseRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/sn-shadow-close.yml")
	group, ok := groups["sn-shadow-close"]
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 4 {
		t.Fatalf("sn-shadow-close group = %+v", group)
	}
	const newest = "and on (env, service, block, host, instance) topk(1, urnetwork_st_publish_step_sample_timestamp_seconds{"
	for _, c := range []struct {
		uid, title, severity, forDuration, metric, by string
		summary                                       []string
	}{
		{"sn-shadow-close-failing", "SnShadowCloseFailing", "page", "1m", "urnetwork_st_ledger_v2_shadow_close_failing_since_timestamp_seconds{", "max by (epoch, offset)", []string{"{{ $labels.epoch }}", "{{ $labels.offset }}", "shadow_close_", "nightly"}},
		{"sn-shadow-close-overdue", "SnShadowCloseOverdue", "warn", "15m", "urnetwork_st_ledger_v2_shadow_close_overdue_since_timestamp_seconds{", "max by (epoch, offset)", []string{"{{ $labels.epoch }}", "{{ $labels.offset }}", "shadow close sync failed"}},
		{"sn-usage-statement-missing", "SnUsageStatementMissing", "page", "1m", "urnetwork_st_ledger_v2_usage_statement_missing_since_timestamp_seconds{", "max by (epoch)", []string{"{{ $labels.epoch }}", "/sn/evidence/history", "usage_statement"}},
		{"st-ledger-v2-rows-quarantined", "StLedgerV2RowsQuarantined", "page", "1m", "urnetwork_st_ledger_v2_quarantine_timestamp_seconds{", "> time() - 86400", []string{"{{ $labels.epoch }}", "v2quarantine", "validators'"}},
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
		for _, part := range []string{c.metric, c.by, newest} {
			if !strings.Contains(expr, part) {
				t.Errorf("%s does not read %q: %s", c.uid, part, expr)
			}
		}
		if count := strings.Count(expr, "{"); count != strings.Count(expr, `{env="main",service="taskworker"`) {
			t.Errorf("a %s selector is not env=main and service=taskworker: %s", c.uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0 {
			t.Errorf("%s threshold = %s %v", c.uid, evaluator.Type, evaluator.Params)
		}
		for _, want := range c.summary {
			if !strings.Contains(rule.Annotations["summary"], want) {
				t.Errorf("%s summary does not name %s: %q", c.uid, want, rule.Annotations["summary"])
			}
		}
	}
}

func snShadowCloseAlertLabels(instance string, extra string) string {
	labels := fmt.Sprintf(`env="main",service="taskworker",block="g1",host="h1",instance="%s",job="taskworker"`, instance)
	if extra != "" {
		labels += "," + extra
	}
	return labels
}

// Each rule evaluated at 30 minutes on 1-minute samples: it fires on its series
// from the newest report, held for its duration, and not on an older report's.
func TestSnShadowCloseEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-shadow-close.yml")
	group := groups["sn-shadow-close"]
	series := func(metric string, labels string, sample string, values string) map[string]string {
		return map[string]string{
			`urnetwork_st_publish_step_sample_timestamp_seconds{` + snShadowCloseAlertLabels("t1", "") + `}`: sample,
			metric + `{` + snShadowCloseAlertLabels("t1", labels) + `}`:                                      values,
		}
	}
	older := func(metric string, labels string) map[string]string {
		// t2 reported the series long ago; t1's newer report has none
		return map[string]string{
			`urnetwork_st_publish_step_sample_timestamp_seconds{` + snShadowCloseAlertLabels("t1", "") + `}`: "0+60x40",
			`urnetwork_st_publish_step_sample_timestamp_seconds{` + snShadowCloseAlertLabels("t2", "") + `}`: "0x40",
			metric + `{` + snShadowCloseAlertLabels("t2", labels) + `}`:                                      "100x40",
		}
	}
	failing := "urnetwork_st_ledger_v2_shadow_close_failing_since_timestamp_seconds"
	overdue := "urnetwork_st_ledger_v2_shadow_close_overdue_since_timestamp_seconds"
	statement := "urnetwork_st_ledger_v2_usage_statement_missing_since_timestamp_seconds"
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "sn-shadow-close-failing"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "a failing run", series: series(failing, `epoch="11",offset="B-72h"`, "0+60x40", "100x40"), evalTime: "30m", alerts: []map[string]string{{"epoch": "11", "offset": "B-72h"}}},
		{name: "no failing run", series: map[string]string{`urnetwork_st_publish_step_sample_timestamp_seconds{` + snShadowCloseAlertLabels("t1", "") + `}`: "0+60x40"}, evalTime: "30m"},
		{name: "only an older report's", series: older(failing, `epoch="11",offset="B-72h"`), evalTime: "30m"},
	})
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "sn-shadow-close-overdue"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "overdue for 20 minutes", series: series(overdue, `epoch="11",offset="B-24h"`, "0+60x40", "_x10 100x30"), evalTime: "30m", alerts: []map[string]string{{"epoch": "11", "offset": "B-24h"}}},
		{name: "overdue for 10 minutes", series: series(overdue, `epoch="11",offset="B-24h"`, "0+60x40", "_x20 100x20"), evalTime: "30m"},
	})
	quarantine := "urnetwork_st_ledger_v2_quarantine_timestamp_seconds"
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "st-ledger-v2-rows-quarantined"), "1m", map[string]string{}, []promtoolAlertCase{
		// recorded at 600 s: within the day at 30 minutes, past it a day later
		{name: "a record 20 minutes old", series: series(quarantine, `epoch="9"`, "0+60x40", "600x40"), evalTime: "30m", alerts: []map[string]string{{"epoch": "9"}}},
		{name: "a record two days old", series: series(quarantine, `epoch="9"`, "0+60x40", "-172800x40"), evalTime: "30m"},
	})
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "sn-usage-statement-missing"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "a missing statement", series: series(statement, `epoch="10"`, "0+60x40", "100x40"), evalTime: "30m", alerts: []map[string]string{{"epoch": "10"}}},
		{name: "only an older report's", series: older(statement, `epoch="10"`), evalTime: "30m"},
	})
}
