package main

import (
	"fmt"
	"strings"
	"testing"
)

// The freshness rule (2026-11-28) warns, per env and service, once a process
// serves a latest ARIN database built more than 10 days ago, and skips the 0
// a process without a database exports. Before it, only the canary was
// alerted: nothing noticed a served build that no refresh had replaced.
func TestArinDbServedBuildStaleRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/arindb-freshness.yml")
	group, ok := groups["arindb-freshness"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 1 {
		t.Fatalf("arindb-freshness group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "arindb-served-build-stale")
	// the query names the stale service; a rule label would replace it
	if rule.Title != "ArinDbServedBuildStale" || rule.Labels["severity"] != "warn" || rule.Labels["service"] != "" {
		t.Errorf("freshness rule title and labels = %s %v", rule.Title, rule.Labels)
	}
	// the age is the hold; missing data is a fleet without the gauge
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "0s" {
		t.Errorf("freshness rule noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatalf("freshness rule wants a mimir query and one threshold")
	}
	expr := rule.Data[0].Model.Expr
	for _, part := range []string{"max by (env, service)", "time() - (urnetwork_arin_database_build_epoch_seconds{env=\"main\"} > 0)"} {
		if !strings.Contains(expr, part) {
			t.Errorf("freshness rule does not read %s: %s", part, expr)
		}
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 864000 {
		t.Errorf("freshness rule threshold = %s %v, want gt 864000 (10 days)", evaluator.Type, evaluator.Params)
	}
	summary := rule.Annotations["summary"]
	for _, want := range []string{"10 days", "{{ $labels.service }}", "manifest.json", "ip-databases", "every process keeps its pair until it restarts"} {
		if !strings.Contains(summary, want) {
			t.Errorf("freshness summary does not name %s: %q", want, summary)
		}
	}
}

// The rule on synthetic processes at 1-hour samples, evaluated at hour 300,
// so time() is 1,080,000 s and each gauge is the build epoch that ages the
// process's database by the case's days. It fires for the one service whose
// process serves a build older than 10 days, from one stale process among
// fresh ones, and stays quiet at 9.9 days, for a process without a database
// (epoch 0) and with no gauge at all.
func TestArinDbServedBuildStaleEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/arindb-freshness.yml")
	rule := provisionedAlertRuleByUID(t, groups["arindb-freshness"], "arindb-served-build-stale")
	const now = 300 * 3600
	epoch := func(days float64) string {
		return fmt.Sprintf("%dx300", now-int(days*86400))
	}
	gauge := func(service string, instance string) string {
		return fmt.Sprintf(`urnetwork_arin_database_build_epoch_seconds{env="main",service="%s",block="g1",host="h1",instance="%s",job="%s"}`, service, instance, service)
	}
	fresh := map[string]string{
		gauge("api", "a1"): epoch(5), gauge("taskworker", "t1"): epoch(5), gauge("mcp", "m1"): epoch(5),
	}
	with := func(extra map[string]string) map[string]string {
		series := map[string]string{}
		for key, value := range fresh {
			series[key] = value
		}
		for key, value := range extra {
			series[key] = value
		}
		return series
	}
	evaluateAlertRuleWithPromtool(t, rule, "1h", map[string]string{"env": "main", "service": "connect"}, []promtoolAlertCase{
		{name: "every process within a week", series: with(map[string]string{gauge("connect", "c1"): epoch(5)}), evalTime: "300h"},
		{name: "connect at 9.9 days", series: with(map[string]string{gauge("connect", "c1"): epoch(9.9)}), evalTime: "300h"},
		{name: "connect at 10.1 days", series: with(map[string]string{gauge("connect", "c1"): epoch(10.1)}), evalTime: "300h", fires: true},
		{name: "one connect process left on an old pair", series: with(map[string]string{gauge("connect", "c1"): epoch(1), gauge("connect", "c2"): epoch(12)}), evalTime: "300h", fires: true},
		{name: "a process without a database exports 0", series: with(map[string]string{gauge("connect", "c1"): epoch(5), gauge("proxy", "p1"): "0x300"}), evalTime: "300h"},
		{name: "no gauge", series: map[string]string{`urnetwork_arin_lookups_total{env="main",service="connect",slot="latest"}`: "0+1x300"}, evalTime: "300h"},
	})
}
