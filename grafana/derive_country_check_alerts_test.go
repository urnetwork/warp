package main

import (
	"fmt"
	"strings"
	"testing"
)

// The country check's rules (alerting/derive-country-check.yml): verdicts that
// are held because too many providers newly disagreed in one run, a check that
// can judge less than half its usual number of providers, and too many whose
// pings fit no country. The numbers below are synthetic.
const deriveCountryCheckAlertsFile = "alerting/derive-country-check.yml"

// The group's evaluation interval.
const deriveCountryCheckAlertInterval = "1m"

// The rule with a uid, after the group's own checks and those all rules
// share: they warn, and they are quiet while no taskworker has the metrics.
func deriveCountryCheckRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	groups := loadProvisionedAlertGroups(t, deriveCountryCheckAlertsFile)
	group, ok := groups["derive-country-check"]
	if !ok || len(groups) != 1 || len(group.Rules) != 3 {
		t.Fatalf("%s wants one group derive-country-check with three rules", deriveCountryCheckAlertsFile)
	}
	if group.Folder != "urnetwork alerts" || group.Interval != deriveCountryCheckAlertInterval {
		t.Errorf("folder/interval = %q/%q, want urnetwork alerts/%s", group.Folder, group.Interval, deriveCountryCheckAlertInterval)
	}
	rule := provisionedAlertRuleByUID(t, group, uid)
	if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 || rule.Data[0].DatasourceUID != "warp-mimir" {
		t.Fatalf("%s wants a warp-mimir query and one threshold condition", uid)
	}
	if rule.Labels["service"] != "derive-country-check" || rule.Labels["severity"] != "warn" {
		t.Errorf("%s labels = %v, want service derive-country-check and severity warn", uid, rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("%s noDataState/execErrState = %s/%s, want OK/Error", uid, rule.NoDataState, rule.ExecErrState)
	}
	return rule
}

// What each rule asks, its threshold and its pending period. Runs without
// promtool.
func TestDeriveCountryCheckAlertsShape(t *testing.T) {
	measured := func(offset string) string {
		return `sum by (env) (max by (env, verdict) (urnetwork_stats_derive_country_check_providers{verdict=~"agrees|moved|dropped|unexplained"}` + offset + `))`
	}
	days := []string{}
	for day := 1; day <= 7; day++ {
		days = append(days, fmt.Sprintf(`label_replace(%s, "day", "%d", "", "")`, measured(fmt.Sprintf(" offset %dd", day)), day))
	}
	for _, c := range []struct {
		uid, title, expr, evaluator string
		threshold                   float64
		pending                     string
	}{
		{
			uid: "derive-country-check-held", title: "DeriveCountryCheckHeld",
			expr:      `max by (env) (urnetwork_stats_derive_country_check_held)`,
			evaluator: "gt", threshold: 0, pending: "5m",
		},
		{
			uid: "derive-country-check-measured-halved", title: "DeriveCountryCheckMeasuredHalved",
			expr:      measured("") + ` / (quantile by (env) (0.5, ` + strings.Join(days, " or ") + `) > 200)`,
			evaluator: "lt", threshold: 0.5, pending: "15m",
		},
		{
			uid: "derive-country-check-unexplained-high", title: "DeriveCountryCheckUnexplainedHigh",
			expr:      `max by (env) (urnetwork_stats_derive_country_check_providers{verdict="unexplained"}) / (` + measured("") + ` > 200)`,
			evaluator: "gt", threshold: 0.33, pending: "15m",
		},
	} {
		rule := deriveCountryCheckRule(t, c.uid)
		if rule.Title != c.title || rule.For != c.pending {
			t.Errorf("%s title/for = %s/%s, want %s/%s", c.uid, rule.Title, rule.For, c.title, c.pending)
		}
		if expr := rule.Data[0].Model.Expr; expr != c.expr {
			t.Errorf("%s expr = %s\nwant %s", c.uid, expr, c.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != c.evaluator || len(evaluator.Params) != 1 || evaluator.Params[0] != c.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", c.uid, evaluator.Type, evaluator.Params, c.evaluator, c.threshold)
		}
	}
}

// Two taskworkers' gauge over hours of history, one sample a minute.
func deriveCountryCheckSamples(hours int, value func(hour int) float64) string {
	values := make([]float64, hours*60+1)
	for minute := range values {
		values[minute] = value(minute / 60)
	}
	return egressSamples(values)
}

func deriveCountryCheckGauge(name string, labels string, samples string) map[string]string {
	series := map[string]string{}
	for _, host := range []string{"a", "b"} {
		series[name+`{env="main",service="taskworker",host="`+host+`"`+labels+`}`] = samples
	}
	return series
}

// Verdicts that are held warn while they wait, and no longer.
func TestDeriveCountryCheckHeldEvaluate(t *testing.T) {
	t.Parallel()
	rule := deriveCountryCheckRule(t, "derive-country-check-held")
	held := func(from int, to int) map[string]string {
		return deriveCountryCheckGauge("urnetwork_stats_derive_country_check_held", "", deriveCountryCheckSamples(24, func(hour int) float64 {
			if from <= hour && hour < to {
				return 1
			}
			return 0
		}))
	}
	evaluateAlertRuleWithPromtool(t, rule, deriveCountryCheckAlertInterval, map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "nothing held", series: held(0, 0), evalTime: "24h"},
		{name: "confirmed or gone since", series: held(4, 20), evalTime: "24h"},
		{name: "held now", series: held(20, 25), evalTime: "24h", fires: true},
	})
}

// The measured providers against the median of the same hour of the days
// before, at most 7: 45 % of it warns, 40 % also when two of five days before
// were as low, and a check that judges none does. 60 %, a first day without a
// measure and an environment that measures a hundred are quiet, and the
// unmeasured do not count. The histories are as short as each case allows:
// promtool evaluates the rule at every minute of them.
func TestDeriveCountryCheckMeasuredHalvedEvaluate(t *testing.T) {
	t.Parallel()
	rule := deriveCountryCheckRule(t, "derive-country-check-measured-halved")
	// share is the part of the usual providers measured in an hour; the case
	// is judged at the end of the last
	check := func(hours int, scale float64, share func(hour int) float64) map[string]string {
		series := map[string]string{}
		for verdict, count := range map[string]float64{"agrees": 700, "unexplained": 200, "moved": 50, "dropped": 50, "moved_confirmed": 50} {
			for name, samples := range deriveCountryCheckGauge("urnetwork_stats_derive_country_check_providers", `,verdict="`+verdict+`"`, deriveCountryCheckSamples(hours, func(hour int) float64 {
				return count * scale * share(hour)
			})) {
				series[name] = samples
			}
		}
		for name, samples := range deriveCountryCheckGauge("urnetwork_stats_derive_country_check_providers", `,verdict="unmeasured"`, deriveCountryCheckSamples(hours, func(hour int) float64 {
			return 1000 * scale * (2 - share(hour))
		})) {
			series[name] = samples
		}
		return series
	}
	// the usual number until the last two hours
	lastRun := func(hours int, share float64) func(hour int) float64 {
		return func(hour int) float64 {
			if hours-2 <= hour {
				return share
			}
			return 1
		}
	}
	evaluateAlertRuleWithPromtool(t, rule, deriveCountryCheckAlertInterval, map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "a usual day", series: check(26, 1, lastRun(26, 1)), evalTime: "26h"},
		{name: "60 % of the usual", series: check(26, 1, lastRun(26, 0.6)), evalTime: "26h"},
		{name: "40 % on the first day", series: check(20, 1, lastRun(20, 0.4)), evalTime: "20h"},
		{name: "a small environment", series: check(26, 0.1, lastRun(26, 0)), evalTime: "26h"},
		{name: "45 % of the usual", series: check(26, 1, lastRun(26, 0.45)), evalTime: "26h", fires: true},
		{name: "none measured", series: check(26, 1, lastRun(26, 0)), evalTime: "26h", fires: true},
		{name: "40 % again after two such days", series: check(122, 1, func(hour int) float64 {
			if day := hour / 24; 120 <= hour || day == 3 || day == 4 {
				return 0.4
			}
			return 1
		}), evalTime: "122h", fires: true},
	})
}

// The providers whose pings fit no country: more than a third of the measured
// ones warns, a quarter does not, and a small environment is quiet at any
// share.
func TestDeriveCountryCheckUnexplainedHighEvaluate(t *testing.T) {
	t.Parallel()
	rule := deriveCountryCheckRule(t, "derive-country-check-unexplained-high")
	check := func(verdictCounts map[string]float64) map[string]string {
		series := map[string]string{}
		for verdict, count := range verdictCounts {
			for name, samples := range deriveCountryCheckGauge("urnetwork_stats_derive_country_check_providers", `,verdict="`+verdict+`"`, deriveCountryCheckSamples(1, func(hour int) float64 {
				return count
			})) {
				series[name] = samples
			}
		}
		return series
	}
	evaluateAlertRuleWithPromtool(t, rule, deriveCountryCheckAlertInterval, map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "a quarter", series: check(map[string]float64{"agrees": 700, "unexplained": 250, "moved": 25, "dropped": 25, "unmeasured": 1000}), evalTime: "1h"},
		{name: "a small environment", series: check(map[string]float64{"agrees": 20, "unexplained": 80, "unmeasured": 40}), evalTime: "1h"},
		{name: "over a third", series: check(map[string]float64{"agrees": 600, "unexplained": 350, "moved": 25, "dropped": 25, "unmeasured": 1000}), evalTime: "1h", fires: true},
	})
}
