package main

import (
	"strconv"
	"strings"
	"testing"
)

// The payment reconciliation budget rule (server
// controller/payment_reconcile_budget.go) warns, by store and leg, when a leg
// of the hourly payment reconciliation ran out of its store API budget on
// every run for three hours, read from every process's per-process counter.
func TestPaymentReconcileBudgetExhaustedRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/payment-reconcile-budget.yml")
	group, ok := groups["payment-reconcile-budget"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 1 {
		t.Fatalf("payment-reconcile-budget group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "payment-reconcile-budget-exhausted")
	if rule.Title != "PaymentReconcileBudgetExhausted" || rule.Labels["service"] != "payment-reconcile" || rule.Labels["severity"] != "warn" {
		t.Errorf("budget rule title and labels = %s %v", rule.Title, rule.Labels)
	}
	// fires at the third run out of budget; missing data is a process that
	// has not run the reconciliation
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "0s" {
		t.Errorf("budget rule noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatalf("budget rule wants a mimir query and one threshold")
	}
	if rule.Data[0].RelativeTimeRange.From < 3*3600+15*60 {
		t.Errorf("budget rule reads %d s, less than its 3h15m window", rule.Data[0].RelativeTimeRange.From)
	}
	want := `sum by (env, store, leg) (increase(urnetwork_payment_reconcile_leg_runs_total{instance!="",budget="exhausted"}[3h15m])) ` +
		`unless on (env, store, leg) ` +
		`(sum by (env, store, leg) (increase(urnetwork_payment_reconcile_leg_runs_total{instance!="",budget="within"}[3h15m])) > 0.5)`
	if rule.Data[0].Model.Expr != want {
		t.Errorf("budget rule reads %q, want %q", rule.Data[0].Model.Expr, want)
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 2.5 {
		t.Errorf("budget rule threshold = %s %v, want gt 2.5", evaluator.Type, evaluator.Params)
	}
	summary := rule.Annotations["summary"]
	for _, want := range []string{"{{ $labels.store }}", "{{ $labels.leg }}", "{{ $labels.env }}", "three hours", "payment reconciliation budgets row", "PaymentReconcileSettings"} {
		if !strings.Contains(summary, want) {
			t.Errorf("budget rule summary does not name %s: %q", want, summary)
		}
	}
}

// The rule on synthetic counters at 1-minute samples, with runs 65 minutes
// apart as the hourly task runs them. Every process registers each leg's
// exhausted and within series at zero. Quiet while the leg finishes within its
// budget, after two runs out of budget, and while a run within budget is in
// the last 3h15m; firing at the third run in a row out of budget, also across
// a taskworker restart, and for the leg that ran out only; resolved by the
// next run within budget. A series without a per-process instance is not read.
func TestPaymentReconcileBudgetExhaustedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/payment-reconcile-budget.yml")
	rule := provisionedAlertRuleByUID(t, groups["payment-reconcile-budget"], "payment-reconcile-budget-exhausted")
	runs := func(instance string, leg string, budget string) string {
		return `urnetwork_payment_reconcile_leg_runs_total{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker",store="stripe",leg="` + leg + `",budget="` + budget + `"}`
	}
	// a counter's 300 one-minute samples: "_" before from (no process yet),
	// then the runs of outcomes ("x" out of budget, "w" within) at minutes
	// 5, 70, 135, 200 and 265 that match budget, counted up to minute to
	counter := func(outcomes string, budget string, from int, to int) string {
		values := []string{}
		count := 0
		for minute := range 300 {
			for run, outcome := range outcomes {
				if minute == 5+65*run && string(outcome) == budget {
					count += 1
				}
			}
			switch {
			case minute < from || to < minute:
				values = append(values, "_")
			default:
				values = append(values, strconv.Itoa(count))
			}
		}
		return strings.Join(values, " ")
	}
	series := func(legOutcomes string, otherLegOutcomes string) map[string]string {
		return map[string]string{
			runs("i-1", "renewals", "exhausted"): counter(legOutcomes, "x", 0, 299),
			runs("i-1", "renewals", "within"):    counter(legOutcomes, "w", 0, 299),
			runs("i-1", "invoices", "exhausted"): counter(otherLegOutcomes, "x", 0, 299),
			runs("i-1", "invoices", "within"):    counter(otherLegOutcomes, "w", 0, 299),
		}
	}
	cases := []promtoolAlertCase{
		{name: "every run within budget", series: series("wwwww", "wwwww"), evalTime: "290m"},
		{name: "two runs out of budget", series: series("wxx", "www"), evalTime: "140m"},
		{name: "the third run in a row out of budget", series: series("xxx", "www"), evalTime: "140m", fires: true},
		{name: "four runs in a row out of budget", series: series("xxxx", "wwww"), evalTime: "210m", fires: true},
		{name: "a run within budget among the last three", series: series("xxwx", "wwww"), evalTime: "210m"},
		{name: "two out of budget after one within", series: series("wxxx", "wwww"), evalTime: "199m"},
		{name: "three out of budget after one within", series: series("wxxx", "wwww"), evalTime: "201m", fires: true},
		{name: "resolved by the next run within budget", series: series("xxxw", "wwww"), evalTime: "210m"},
		{name: "a series without an instance", series: map[string]string{
			`urnetwork_payment_reconcile_leg_runs_total{env="main",service="taskworker",store="stripe",leg="renewals",budget="exhausted"}`: counter("xxx", "x", 0, 299),
		}, evalTime: "140m"},
		{name: "across a taskworker restart", series: map[string]string{
			// two runs out of budget on the old process, which stops at
			// minute 99; its successor registers at zero and runs out once
			runs("i-1", "renewals", "exhausted"): counter("xx", "x", 0, 99),
			runs("i-1", "renewals", "within"):    counter("xx", "w", 0, 99),
			runs("i-2", "renewals", "exhausted"): counter("__x", "x", 100, 299),
			runs("i-2", "renewals", "within"):    counter("__x", "w", 100, 299),
		}, evalTime: "140m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "store": "stripe", "leg": "renewals"}, cases)
}
