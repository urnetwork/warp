package main

import (
	"fmt"
	"strings"
	"testing"
)

// The dead-hop bench's rules (alerting/verify-dead-hop.yml): its cap, and the
// outage guard that stops it. The histories below are synthetic, one sample a
// minute.
const verifyDeadHopAlertsFile = "alerting/verify-dead-hop.yml"

func verifyDeadHopRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, verifyDeadHopAlertsFile)["verify-dead-hop"]
	if !ok {
		t.Fatalf("%s has no verify-dead-hop group", verifyDeadHopAlertsFile)
	}
	return provisionedAlertRuleByUID(t, group, uid)
}

// Each rule's query, threshold, pending period and severity, so a change to any
// of them is a change to this test as well as to the yaml.
func TestVerifyDeadHopRulesShape(t *testing.T) {
	group, ok := loadProvisionedAlertGroups(t, verifyDeadHopAlertsFile)["verify-dead-hop"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 2 {
		t.Fatalf("verify-dead-hop group = %+v", group)
	}
	for _, want := range []struct {
		uid, title, holdFor, read string
		threshold                 float64
	}{
		{"verify-dead-hop-cap-reached", "VerifyDeadHopCapReached", "30m", `sum(increase(urnetwork_verify_dead_hop_cap_held_total{env="main",service="api",instance!=""}[30m]))`, 0},
		{"verify-dead-hop-outage-guard", "VerifyDeadHopOutageGuard", "2h", `avg(urnetwork_verify_dead_hop_outage_guard_active{env="main",service="api",instance!=""})`, 0.5},
	} {
		rule := verifyDeadHopRule(t, want.uid)
		if rule.Title != want.title || rule.Labels["severity"] != "warn" || rule.Labels["service"] != "sn-verify" || rule.For != want.holdFor {
			t.Errorf("%s title, severity, service and for = %s %s %s %s", want.uid, rule.Title, rule.Labels["severity"], rule.Labels["service"], rule.For)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s", want.uid, rule.NoDataState, rule.ExecErrState)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[0].Model.Expr != want.read || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants one mimir query and one threshold: %+v", want.uid, rule.Data)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", want.uid, evaluator.Type, evaluator.Params, want.threshold)
		}
		if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" {
			t.Errorf("%s has no summary or no description", want.uid)
		}
	}
	if summary := verifyDeadHopRule(t, "verify-dead-hop-cap-reached").Annotations["summary"]; !strings.Contains(summary, "$values.A") {
		t.Errorf("the cap's summary does not say how many it held: %s", summary)
	}
}

// A process's series by its env, service and instance.
func verifyDeadHopSeries(metric string, env string, service string, instance string) string {
	return fmt.Sprintf(`%s{env="%s",service="%s",block="g1",host="h1",instance="%s"}`, metric, env, service, instance)
}

// The cap holds three providers back at each refresh, every five minutes by
// whichever process takes it, for an hour; or at two refreshes only; or a
// process starts with the counter at zero; or the release is not there yet.
func TestVerifyDeadHopCapReachedEvaluates(t *testing.T) {
	t.Parallel()
	rule := verifyDeadHopRule(t, "verify-dead-hop-cap-reached")
	held := func(minutes int, refreshes func(minute int) float64) string {
		increments := make([]float64, minutes)
		for minute := range increments {
			increments[minute] = refreshes(minute)
		}
		return impactCounter(increments)
	}
	every := func(period int, offset int, from int, to int) func(int) float64 {
		return func(minute int) float64 {
			if from <= minute && minute < to && minute%period == offset {
				return 3
			}
			return 0
		}
	}
	metric := "urnetwork_verify_dead_hop_cap_held_total"
	two := map[string]string{
		verifyDeadHopSeries(metric, "main", "api", "i1"): held(240, every(10, 0, 60, 240)),
		verifyDeadHopSeries(metric, "main", "api", "i2"): held(240, every(10, 5, 60, 240)),
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "never reached", series: map[string]string{verifyDeadHopSeries(metric, "main", "api", "i1"): held(240, every(5, 0, 240, 240))}, evalTime: "3h"},
		{name: "reached for an hour, by turns", series: two, evalTime: "2h10m", fires: true},
		{name: "reached for twenty minutes", series: two, evalTime: "1h20m"},
		{name: "two refreshes of a passing refill", series: map[string]string{verifyDeadHopSeries(metric, "main", "api", "i1"): held(240, every(5, 0, 60, 70))}, evalTime: "2h10m"},
		{name: "over for an hour", series: map[string]string{verifyDeadHopSeries(metric, "main", "api", "i1"): held(300, every(5, 0, 60, 180))}, evalTime: "4h10m"},
		{name: "another environment", series: map[string]string{verifyDeadHopSeries(metric, "beta", "api", "i1"): held(240, every(5, 0, 60, 240))}, evalTime: "3h"},
		{name: "a release without the bench", series: map[string]string{}, evalTime: "3h"},
	})
}

// Every process reads the guard for two hours; or for a minute under it; or one
// process that no longer draws keeps the reading of an outage that is over.
func TestVerifyDeadHopOutageGuardEvaluates(t *testing.T) {
	t.Parallel()
	rule := verifyDeadHopRule(t, "verify-dead-hop-outage-guard")
	metric := "urnetwork_verify_dead_hop_outage_guard_active"
	gauges := func(processes ...[]float64) map[string]string {
		series := map[string]string{}
		for i, values := range processes {
			series[verifyDeadHopSeries(metric, "main", "api", fmt.Sprintf("i%d", i))] = impactGauge(values)
		}
		return series
	}
	outage := func(minutes int) []float64 {
		return append(append(impactHold(0, 30), impactHold(1, minutes)...), impactHold(0, 300)...)
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "trails work", series: gauges(impactHold(0, 400), impactHold(0, 400), impactHold(0, 400)), evalTime: "5h"},
		{name: "the guard for over two hours", series: gauges(outage(200), outage(200), outage(200)), evalTime: "2h40m", fires: true},
		{name: "the guard for under two hours", series: gauges(outage(200), outage(200), outage(200)), evalTime: "2h20m"},
		{name: "a pause of an hour and a half", series: gauges(outage(90), outage(90), outage(90)), evalTime: "2h40m"},
		{name: "over", series: gauges(outage(200), outage(200), outage(200)), evalTime: "4h10m"},
		{name: "one process that stopped drawing", series: gauges(impactHold(0, 400), impactHold(0, 400), impactHold(1, 400)), evalTime: "5h"},
		{name: "a release without the bench", series: map[string]string{}, evalTime: "5h"},
	})
}
