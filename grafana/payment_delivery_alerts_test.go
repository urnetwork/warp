package main

import (
	"strconv"
	"strings"
	"testing"
)

// The newest subscriptions snapshot: one refreshed in the last 20 minutes and
// not from the future, as the subscriptions dashboard selects it.
const paymentDeliveryFreshSnapshot = `topk(1, (urnetwork_subscription_snapshot_timestamp_seconds{env="main",service="taskworker"} > time() - 1200) ` +
	`and (urnetwork_subscription_snapshot_timestamp_seconds{env="main",service="taskworker"} <= time() + 30))`

// The payment delivery rules (owner, 2026-12-08) warn by store or rail from
// the newest snapshot: a paid payment no network can be credited for in the
// last day, a received payment not credited, and a store whose reconciliation
// failed on 3 or more runs in the last day. Each names what it means for the
// customer, where its evidence is, and support's case list.
func TestPaymentDeliveryRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/payment-delivery.yml")
	group, ok := groups["payment-delivery"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 3 {
		t.Fatalf("payment-delivery group = %+v", group)
	}
	for _, c := range []struct {
		uid       string
		title     string
		expr      string
		threshold float64
		summary   []string
	}{
		{
			uid:   "payment-unfulfillable",
			title: "PaymentUnfulfillable",
			expr: `max by (store) (urnetwork_subscription_reconciliation_events{env="main",service="taskworker",action="credit_unfulfillable",window="24h"} ` +
				`and on (env, service, block, host, instance) ` + paymentDeliveryFreshSnapshot + `)`,
			threshold: 0,
			summary:   []string{"{{ $labels.store }}", "last 24 hours", "someone paid and may have no Pro", "payment_reconciliation_event", "credit_unfulfillable", "`support unfulfillable` in factury"},
		},
		{
			uid:   "payments-uncredited",
			title: "PaymentsUncredited",
			expr: `max by (rail) (urnetwork_subscription_payments_uncredited{env="main",service="taskworker"} ` +
				`and on (env, service, block, host, instance) ` + paymentDeliveryFreshSnapshot + `)`,
			threshold: 0,
			summary:   []string{"{{ $labels.rail }}", "30 minutes", "someone paid and may have no Pro", "solana_unfulfilled_payment", "crypto_payment_receipt", "gamma_charge", "`support unfulfillable` in factury"},
		},
		{
			uid:   "payment-reconcile-store-errors",
			title: "PaymentReconcileStoreErrors",
			expr: `max by (store) (urnetwork_subscription_reconciliation_error_runs{env="main",service="taskworker",window="24h"} ` +
				`and on (env, service, block, host, instance) ` + paymentDeliveryFreshSnapshot + `)`,
			threshold: 2.5,
			summary:   []string{"{{ $labels.store }}", "runs in the last 24 hours", "65 minutes", "someone may have paid and have no Pro", "payment_reconciliation_event", "action error", "`support unfulfillable` in factury"},
		},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "payment-delivery" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		// a stale or missing snapshot is quiet, never a false zero or a page
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "0s" {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		if rule.Data[0].Model.Expr != c.expr {
			t.Errorf("%s reads %q, want %q", c.uid, rule.Data[0].Model.Expr, c.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", c.uid, evaluator.Type, evaluator.Params, c.threshold)
		}
		summary := rule.Annotations["summary"]
		for _, want := range c.summary {
			if !strings.Contains(summary, want) {
				t.Errorf("%s summary does not say %s: %q", c.uid, want, summary)
			}
		}
	}
}

// The labels of one exporting process.
func paymentDeliveryProcess(service string, instance string) string {
	return `env="main",service="` + service + `",block="g1",host="h1",instance="` + instance + `",job="` + service + `"`
}

// The 300 one-minute samples of a series a process publishes from its
// snapshots: refreshed every 15 minutes from minute from (no sample before)
// until minute last, then the last one held, as a taskworker keeps exporting
// its last snapshot. value gives the series at the snapshot made at a minute.
func paymentDeliveryPublished(from int, last int, value func(snapshot int) int) string {
	values := []string{}
	for minute := range 300 {
		if minute < from {
			values = append(values, "_")
			continue
		}
		snapshot := from + 15*((min(minute, last)-from)/15)
		values = append(values, strconv.Itoa(value(snapshot)))
	}
	return strings.Join(values, " ")
}

// A process's snapshot time and one series of its snapshots.
func paymentDeliverySeries(instance string, from int, last int, series string, value func(snapshot int) int) map[string]string {
	return map[string]string{
		`urnetwork_subscription_snapshot_timestamp_seconds{` + paymentDeliveryProcess("taskworker", instance) + `}`: paymentDeliveryPublished(from, last, func(snapshot int) int {
			return 60 * snapshot
		}),
		strings.Replace(series, "{", "{"+paymentDeliveryProcess("taskworker", instance)+",", 1): paymentDeliveryPublished(from, last, value),
	}
}

// The series of several processes or series names, as one input.
func paymentDeliveryMerge(series ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, s := range series {
		for name, values := range s {
			merged[name] = values
		}
	}
	return merged
}

// A count that is n from the snapshot at minute at on, 0 before.
func paymentDeliveryFrom(at int, n int) func(snapshot int) int {
	return func(snapshot int) int {
		if at <= snapshot {
			return n
		}
		return 0
	}
}

// The rule on synthetic snapshots at 1-minute samples, refreshed every 15
// minutes. A Stripe invoice no network can be credited for is recorded at
// minute 40 and credited at minute 100: the rule fires from the first
// snapshot that counts it and resolves at the first that no longer does. It
// is quiet with nothing recorded, with a payment only in the 7-day window,
// on another action, when only an older process's snapshot counts one, on a
// snapshot that stopped refreshing or one from the future, on another
// service's series, and with no snapshot at all; it fires when the newest
// snapshot, on another process, counts one.
func TestPaymentUnfulfillableEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/payment-delivery.yml")
	rule := provisionedAlertRuleByUID(t, groups["payment-delivery"], "payment-unfulfillable")
	unfulfillable := func(window string) string {
		return `urnetwork_subscription_reconciliation_events{store="stripe",action="credit_unfulfillable",window="` + window + `"}`
	}
	recordedThenCredited := func(snapshot int) int {
		if 40 <= snapshot && snapshot < 100 {
			return 1
		}
		return 0
	}
	cases := []promtoolAlertCase{
		{name: "nothing recorded", series: paymentDeliverySeries("i-1", 0, 299, unfulfillable("24h"), paymentDeliveryFrom(0, 0)), evalTime: "200m"},
		{name: "before the snapshot that counts it", series: paymentDeliverySeries("i-1", 0, 299, unfulfillable("24h"), recordedThenCredited), evalTime: "44m"},
		{name: "the snapshot that counts it", series: paymentDeliverySeries("i-1", 0, 299, unfulfillable("24h"), recordedThenCredited), evalTime: "46m", fires: true},
		{name: "still uncredited", series: paymentDeliverySeries("i-1", 0, 299, unfulfillable("24h"), recordedThenCredited), evalTime: "99m", fires: true},
		{name: "credited", series: paymentDeliverySeries("i-1", 0, 299, unfulfillable("24h"), recordedThenCredited), evalTime: "106m"},
		{name: "only in the 7-day window", series: paymentDeliveryMerge(
			paymentDeliverySeries("i-1", 0, 299, unfulfillable("24h"), paymentDeliveryFrom(0, 0)),
			paymentDeliverySeries("i-1", 0, 299, unfulfillable("7d"), paymentDeliveryFrom(0, 2)),
		), evalTime: "200m"},
		{name: "another action", series: paymentDeliverySeries("i-1", 0, 299, `urnetwork_subscription_reconciliation_events{store="stripe",action="credited",window="24h"}`, paymentDeliveryFrom(0, 5)), evalTime: "200m"},
		{name: "a snapshot that stopped refreshing", series: paymentDeliverySeries("i-1", 0, 150, unfulfillable("24h"), paymentDeliveryFrom(0, 1)), evalTime: "200m"},
		{name: "only an older process's snapshot counts one", series: paymentDeliveryMerge(
			paymentDeliverySeries("i-1", 0, 150, unfulfillable("24h"), paymentDeliveryFrom(0, 1)),
			paymentDeliverySeries("i-2", 140, 299, unfulfillable("24h"), paymentDeliveryFrom(0, 0)),
		), evalTime: "160m"},
		{name: "the newest snapshot, on another process, counts one", series: paymentDeliveryMerge(
			paymentDeliverySeries("i-1", 0, 150, unfulfillable("24h"), paymentDeliveryFrom(0, 0)),
			paymentDeliverySeries("i-2", 140, 299, unfulfillable("24h"), paymentDeliveryFrom(0, 1)),
		), evalTime: "160m", fires: true},
		{name: "a snapshot from the future", series: map[string]string{
			`urnetwork_subscription_snapshot_timestamp_seconds{` + paymentDeliveryProcess("taskworker", "i-1") + `}`:                                                      "3600+60x299",
			`urnetwork_subscription_reconciliation_events{` + paymentDeliveryProcess("taskworker", "i-1") + `,store="stripe",action="credit_unfulfillable",window="24h"}`: "1x299",
		}, evalTime: "200m"},
		{name: "another service pushes the series", series: map[string]string{
			`urnetwork_subscription_snapshot_timestamp_seconds{` + paymentDeliveryProcess("api", "a-1") + `}`:                                                      "0+60x299",
			`urnetwork_subscription_reconciliation_events{` + paymentDeliveryProcess("api", "a-1") + `,store="stripe",action="credit_unfulfillable",window="24h"}`: "1x299",
		}, evalTime: "200m"},
		{name: "no snapshot yet", series: map[string]string{
			`urnetwork_payment_reconcile_run_timestamp_seconds{` + paymentDeliveryProcess("taskworker", "i-1") + `}`: "0+60x299",
		}, evalTime: "200m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"store": "stripe"}, cases)
}

// The rule on synthetic snapshots at 1-minute samples, refreshed every 15
// minutes. Four USDC payments into a Solana receiver bought nothing (the
// count already leaves out payments younger than 30 minutes): the rule fires
// while the newest snapshot counts them and resolves once none waits. It is
// quiet at zero, when only an older process's snapshot counts them, on a
// snapshot that stopped refreshing, with only the oldest age series, and with
// no snapshot at all.
func TestPaymentsUncreditedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/payment-delivery.yml")
	rule := provisionedAlertRuleByUID(t, groups["payment-delivery"], "payments-uncredited")
	uncredited := `urnetwork_subscription_payments_uncredited{rail="usdc_solana"}`
	waitingThenCredited := func(snapshot int) int {
		if snapshot < 120 {
			return 4
		}
		return 0
	}
	cases := []promtoolAlertCase{
		{name: "none waits", series: paymentDeliverySeries("i-1", 0, 299, uncredited, paymentDeliveryFrom(0, 0)), evalTime: "200m"},
		{name: "four wait", series: paymentDeliverySeries("i-1", 0, 299, uncredited, waitingThenCredited), evalTime: "60m", fires: true},
		{name: "resolved once credited", series: paymentDeliverySeries("i-1", 0, 299, uncredited, waitingThenCredited), evalTime: "125m"},
		{name: "a snapshot that stopped refreshing", series: paymentDeliverySeries("i-1", 0, 150, uncredited, paymentDeliveryFrom(0, 4)), evalTime: "200m"},
		{name: "only an older process's snapshot counts them", series: paymentDeliveryMerge(
			paymentDeliverySeries("i-1", 0, 150, uncredited, paymentDeliveryFrom(0, 4)),
			paymentDeliverySeries("i-2", 140, 299, uncredited, paymentDeliveryFrom(0, 0)),
		), evalTime: "160m"},
		{name: "the newest snapshot, on another process, counts them", series: paymentDeliveryMerge(
			paymentDeliverySeries("i-1", 0, 150, uncredited, paymentDeliveryFrom(0, 0)),
			paymentDeliverySeries("i-2", 140, 299, uncredited, paymentDeliveryFrom(0, 4)),
		), evalTime: "160m", fires: true},
		{name: "only the oldest age", series: paymentDeliveryMerge(
			paymentDeliverySeries("i-1", 0, 299, uncredited, paymentDeliveryFrom(0, 0)),
			paymentDeliverySeries("i-1", 0, 299, `urnetwork_subscription_payments_uncredited_oldest_age_seconds{rail="usdc_solana"}`, paymentDeliveryFrom(0, 7200)),
		), evalTime: "200m"},
		{name: "no snapshot yet", series: map[string]string{
			`urnetwork_payment_reconcile_run_timestamp_seconds{` + paymentDeliveryProcess("taskworker", "i-1") + `}`: "0+60x299",
		}, evalTime: "200m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"rail": "usdc_solana"}, cases)
}

// The rule on synthetic snapshots at 1-minute samples, refreshed every 15
// minutes, of a store whose reconciliation runs at minutes 10, 75, 140, 205
// and 270 (65 minutes apart): "x" a run that recorded an error, "." a clean
// one. The snapshot counts the failing runs at or before it. Quiet after two
// failing runs, firing from the snapshot after the third, also with a clean
// run between failing ones (a leg failing on most runs), and on a day that
// already holds three. One bad run that wrote forty error rows is quiet, as
// are failing runs only in the 7-day window, a snapshot that stopped
// refreshing, and no snapshot at all.
func TestPaymentReconcileStoreErrorsEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/payment-delivery.yml")
	rule := provisionedAlertRuleByUID(t, groups["payment-delivery"], "payment-reconcile-store-errors")
	errorRuns := func(window string) string {
		return `urnetwork_subscription_reconciliation_error_runs{store="google",window="` + window + `"}`
	}
	failingRuns := func(outcomes string) func(snapshot int) int {
		return func(snapshot int) int {
			count := 0
			for run, outcome := range outcomes {
				if outcome == 'x' && 10+65*run <= snapshot {
					count += 1
				}
			}
			return count
		}
	}
	runs := func(outcomes string) map[string]string {
		return paymentDeliverySeries("i-1", 0, 299, errorRuns("24h"), failingRuns(outcomes))
	}
	cases := []promtoolAlertCase{
		{name: "every run clean", series: runs("....."), evalTime: "290m"},
		{name: "two failing runs", series: runs("xxx"), evalTime: "149m"},
		{name: "the snapshot after the third failing run", series: runs("xxx"), evalTime: "151m", fires: true},
		{name: "a clean run between failing ones", series: runs("xx.x"), evalTime: "216m", fires: true},
		{name: "two failing runs around a clean one", series: runs("x.x.."), evalTime: "290m"},
		{name: "a day that already holds three", series: paymentDeliverySeries("i-1", 0, 299, errorRuns("24h"), paymentDeliveryFrom(0, 3)), evalTime: "5m", fires: true},
		{name: "one bad run with forty error rows", series: paymentDeliveryMerge(
			runs("x...."),
			paymentDeliverySeries("i-1", 0, 299, `urnetwork_subscription_reconciliation_events{store="google",action="error",window="24h"}`, paymentDeliveryFrom(15, 40)),
		), evalTime: "290m"},
		{name: "failing runs only in the 7-day window", series: paymentDeliveryMerge(
			runs("....."),
			paymentDeliverySeries("i-1", 0, 299, errorRuns("7d"), paymentDeliveryFrom(0, 9)),
		), evalTime: "290m"},
		{name: "a snapshot that stopped refreshing", series: paymentDeliverySeries("i-1", 0, 150, errorRuns("24h"), paymentDeliveryFrom(0, 5)), evalTime: "200m"},
		{name: "no snapshot yet", series: map[string]string{
			`urnetwork_payment_reconcile_run_timestamp_seconds{` + paymentDeliveryProcess("taskworker", "i-1") + `}`: "0+60x299",
		}, evalTime: "200m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"store": "google"}, cases)
}
