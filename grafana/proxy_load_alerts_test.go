package main

import (
	"fmt"
	"strings"
	"testing"
)

// The hosted proxy load rules (alerting/proxy-load.yml). Each compares with its
// own recent level, so the histories below are synthetic, with small round
// numbers: only the ratios matter.
const proxyLoadAlertsFile = "alerting/proxy-load.yml"

func proxyLoadGroup(t *testing.T) provisionedAlertGroup {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, proxyLoadAlertsFile)["proxy-load"]
	if !ok {
		t.Fatalf("%s has no proxy-load group", proxyLoadAlertsFile)
	}
	return group
}

// Each rule's query, threshold and pending period, so a change to any of them
// is a change to this test as well as to the yaml. The promtool tests below
// check what each expression does; this one also runs without promtool.
func TestProxyLoadRulesShape(t *testing.T) {
	group := proxyLoadGroup(t)
	if group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Errorf("group folder/interval = %q/%q, want urnetwork alerts/1m", group.Folder, group.Interval)
	}
	live := `sum by (env) (last_over_time(urnetwork_proxy_devices_live{job="proxy"}[45s]))`
	signups := func(offset string) string {
		return `sum by (env) (rate(urnetwork_seedphrase_signup_admissions_total{job="api",outcome!~"limited_.*"}[30m]` + offset + `))`
	}
	days := []string{}
	for day := 1; day <= 7; day += 1 {
		days = append(days, fmt.Sprintf(`label_replace(%s, "day", "%d", "", "")`, signups(fmt.Sprintf(" offset %dd", day)), day))
	}
	wantRules := []struct {
		uid       string
		title     string
		service   string
		severity  string
		forPeriod string
		threshold float64
		expr      string
	}{
		{
			uid: "hosted-proxies-live-high", title: "HostedProxiesLiveHigh",
			service: "proxy", severity: "page", forPeriod: "5m", threshold: 1.08,
			expr: live + ` / (max_over_time(` + live + `[14d:45m] offset 6h) > 200)`,
		},
		{
			uid: "hosted-proxies-live-rising", title: "HostedProxiesLiveRising",
			service: "proxy", severity: "page", forPeriod: "5m", threshold: 1.35,
			expr: live + ` / (max_over_time(` + live + `[30m:1m] offset 30m) > 200)`,
		},
		{
			uid: "seedphrase-signups-high", title: "SeedphraseSignupsHigh",
			service: "api", severity: "warn", forPeriod: "10m", threshold: 5,
			expr: signups("") + ` / (quantile by (env) (0.5, ` + strings.Join(days, " or ") + `) > 0.01)`,
		},
	}
	if len(group.Rules) != len(wantRules) {
		t.Errorf("group has %d rules, want %d", len(group.Rules), len(wantRules))
	}
	for _, want := range wantRules {
		rule := provisionedAlertRuleByUID(t, group, want.uid)
		if rule.Title != want.title {
			t.Errorf("%s title = %q, want %q", want.uid, rule.Title, want.title)
		}
		if rule.Labels["service"] != want.service || rule.Labels["severity"] != want.severity {
			t.Errorf("%s labels = %v, want service %s and severity %s", want.uid, rule.Labels, want.service, want.severity)
		}
		// a missing series is no rise, and a grafana roll leaves recent data
		// unreadable for minutes
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != want.forPeriod {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s, want OK/Error/%s", want.uid, rule.NoDataState, rule.ExecErrState, rule.For, want.forPeriod)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a warp-mimir query and one threshold", want.uid)
		}
		if expr := strings.TrimSpace(rule.Data[0].Model.Expr); expr != want.expr {
			t.Errorf("%s expr = %s, want %s", want.uid, expr, want.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", want.uid, evaluator.Type, evaluator.Params, want.threshold)
		}
		if rule.Annotations["summary"] == "" || !strings.HasPrefix(rule.Annotations["description"], "Look first") {
			t.Errorf("%s annotations = %v, want a summary and a description that says where to look first", want.uid, rule.Annotations)
		}
	}
}

// One proxy process's live proxies, a sample every 30 seconds. A negative
// value is a missing sample: before the process starts, after it exits, or in
// a pause in reporting.
type proxyLoadProcess struct {
	host     string
	instance string
	live     []float64
}

func proxyLoadSeries(processes ...proxyLoadProcess) map[string]string {
	series := map[string]string{}
	for _, process := range processes {
		values := make([]string, len(process.live))
		for i, value := range process.live {
			values[i] = impactValue(value)
			if value < 0 {
				values[i] = "_"
			}
		}
		labels := fmt.Sprintf(`{env="main",service="proxy",block="g1",host=%q,instance=%q,job="proxy"}`, process.host, process.instance)
		series["urnetwork_proxy_devices_live"+labels] = promtoolValues(values)
	}
	return series
}

// Two hosts that share one history of the total evenly.
func proxyLoadTotal(total []float64) map[string]string {
	half := make([]float64, len(total))
	for i, value := range total {
		half[i] = value
		if value > 0 {
			half[i] = value / 2
		}
	}
	return proxyLoadSeries(proxyLoadProcess{"host-a", "a1", half}, proxyLoadProcess{"host-b", "b1", half})
}

// After lead minutes at 1,000 live, a roll with 1,000 live before and after it:
// every process is replaced at once, and the old ones' proxies start again on
// the new ones within a minute. A second roll follows 4 minutes later, while a
// query still holds the last value of the first roll's stopped processes. The
// histories end 30 minutes after the first roll.
func proxyLoadRolls(lead int) map[string]string {
	none := func(count int) []float64 { return impactHold(-1, count) }
	first := 2 * lead
	processes := []proxyLoadProcess{}
	for _, host := range []string{"host-a", "host-b"} {
		processes = append(processes,
			proxyLoadProcess{host, host + "-1", impactJoin(impactHold(500, first), []float64{200}, none(59))},
			proxyLoadProcess{host, host + "-2", impactJoin(none(first-1), []float64{0, 300}, impactHold(500, 7), []float64{200}, none(51))},
			proxyLoadProcess{host, host + "-3", impactJoin(none(first+7), []float64{0, 300}, impactHold(500, 51))},
		)
	}
	return proxyLoadSeries(processes...)
}

// Every minute from first to last.
func proxyLoadMinutes(first int, last int) []string {
	times := []string{}
	for minute := first; minute <= last; minute += 1 {
		times = append(times, fmt.Sprintf("%dm", minute))
	}
	return times
}

// The level after 8 hours at 1,000. 7% more stays quiet, four minutes at 20%
// more too, and five minutes at 10% more page and keep paging for hours: the
// last 6 hours do not count to the highest level. A level seen before stays
// quiet, and so does twice the level where only a few proxies run. Two rolls in a row stay quiet at every minute: with a
// stopped process's last value counted for 5 minutes, the total would read 40%
// more from the first roll until 4 minutes after the second.
func TestHostedProxiesLiveHighAlertEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, proxyLoadGroup(t), "hosted-proxies-live-high")
	usual := impactHold(1000, 960)
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "7% more", series: proxyLoadTotal(impactJoin(usual, impactHold(1070, 120))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(400, 539)},
		{name: "four minutes at 20% more", series: proxyLoadTotal(impactJoin(usual, impactHold(1200, 10), impactHold(1000, 50))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(480, 509)},
		{name: "10% more, before five minutes", series: proxyLoadTotal(impactJoin(usual, impactHold(1100, 60))), seriesInterval: "30s", evalTime: "484m"},
		{name: "10% more for five minutes, and five hours later", series: proxyLoadTotal(impactJoin(usual, impactHold(1100, 720))), seriesInterval: "30s", evalTimes: []string{"485m", "500m", "780m"}, fires: true},
		{name: "a level of seven hours before", series: proxyLoadTotal(impactJoin(impactHold(1200, 120), impactHold(1000, 840), impactHold(1200, 60))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(480, 509)},
		{name: "twice as many of only a few", series: proxyLoadTotal(impactJoin(impactHold(10, 960), impactHold(20, 60))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(480, 509)},
		{name: "two rolls in a row", series: proxyLoadRolls(480), seriesInterval: "30s", evalTimes: proxyLoadMinutes(470, 509)},
	})
}

// The rise on synthetic histories. 30% more within four minutes, twice the
// level over two hours, rolls, a pause in reporting and the first minutes after
// it, when only some processes report, stay quiet, and so does twice the level
// where only a few proxies run. 40% more pages, also right after a pause.
func TestHostedProxiesLiveRisingAlertEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, proxyLoadGroup(t), "hosted-proxies-live-rising")
	usual := impactHold(1000, 120)
	pause := func(minutes int) []float64 { return impactHold(-1, 2*minutes) }
	// after a pause host-a reports 3 minutes before host-b
	partial := proxyLoadSeries(
		proxyLoadProcess{"host-a", "a1", impactJoin(impactHold(500, 120), pause(40), impactHold(500, 160))},
		proxyLoadProcess{"host-b", "b1", impactJoin(impactHold(500, 120), pause(43), impactHold(500, 154))},
	)
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "30% more within four minutes", series: proxyLoadTotal(impactJoin(usual, impactRamp(1000, 1300, 8), impactHold(1300, 112))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(60, 119)},
		{name: "twice the level over two hours", series: proxyLoadTotal(impactJoin(usual, impactRamp(1000, 2000, 240))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(60, 179)},
		{name: "twice as many of only a few", series: proxyLoadTotal(impactJoin(impactHold(10, 120), impactHold(20, 120))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(60, 119)},
		{name: "two rolls in a row", series: proxyLoadRolls(90), seriesInterval: "30s", evalTimes: proxyLoadMinutes(60, 119)},
		{name: "a pause of 10 minutes", series: proxyLoadTotal(impactJoin(usual, pause(10), impactHold(1000, 160))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(60, 149)},
		{name: "a pause of 40 minutes, some processes back first", series: partial, seriesInterval: "30s", evalTimes: proxyLoadMinutes(60, 159)},
		{name: "40% more, before five minutes", series: proxyLoadTotal(impactJoin(usual, impactHold(1400, 120))), seriesInterval: "30s", evalTime: "64m"},
		{name: "40% more for five minutes", series: proxyLoadTotal(impactJoin(usual, impactHold(1400, 120))), seriesInterval: "30s", evalTime: "65m", evalTimes: proxyLoadMinutes(66, 89), fires: true},
		{name: "40% more right after a pause of 10 minutes", series: proxyLoadTotal(impactJoin(usual, pause(10), impactHold(1400, 120))), seriesInterval: "30s", evalTime: "75m", evalTimes: proxyLoadMinutes(76, 89), fires: true},
	})
}

// Two api processes sharing perHour[i] sign-ups an hour counted as outcome in
// minute i, beside refused ones and another service's.
func proxyLoadSignupSeries(outcome string, perHour []float64, refusedPerHour float64) map[string]string {
	series := map[string]string{}
	add := func(job string, instance string, outcome string, rates []float64) {
		increments := make([]float64, len(rates))
		for i, rate := range rates {
			increments[i] = rate / 60
		}
		labels := fmt.Sprintf(`{env="main",service=%q,block="g1",host="host-a",instance=%q,job=%q,family="4",outcome=%q}`, job, instance, job, outcome)
		series["urnetwork_seedphrase_signup_admissions_total"+labels] = impactCounter(increments)
	}
	half := make([]float64, len(perHour))
	for i, rate := range perHour {
		half[i] = rate / 2
	}
	for _, instance := range []string{"a1", "a2"} {
		add("api", instance, outcome, half)
		add("api", instance, "limited_address", impactHold(refusedPerHour, len(perHour)))
	}
	add("connect", "c1", "allowed", impactHold(refusedPerHour, len(perHour)))
	return series
}

// The sign-ups after a day at 120 an hour. The usual rate with any number of
// refused sign-ups, two hours at four times it, five minutes far above it, and
// twenty times a rate of a few an hour stay quiet. Eight times the usual rate
// warns once it lasts, under any outcome that is not a refusal, and also when
// the day before was as high: the median of the days before is still the usual
// rate.
func TestSeedphraseSignupsHighAlertEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, proxyLoadGroup(t), "seedphrase-signups-high")
	const day = 24 * 60
	usual := impactHold(120, day)
	secondHigh := impactJoin(usual, usual, usual, impactHold(960, day), impactHold(960, 120))
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "the usual rate with many refused", series: proxyLoadSignupSeries("allowed", impactJoin(usual, impactHold(120, 120)), 6000), evalTimes: proxyLoadMinutes(day+31, day+119)},
		{name: "four times the usual rate", series: proxyLoadSignupSeries("allowed", impactJoin(usual, impactHold(480, 120)), 0), evalTimes: proxyLoadMinutes(day+31, day+119)},
		{name: "five minutes at twenty times", series: proxyLoadSignupSeries("allowed", impactJoin(usual, impactHold(120, 40), impactHold(2400, 5), impactHold(120, 75)), 0), evalTimes: proxyLoadMinutes(day+31, day+119)},
		{name: "twenty times a few an hour", series: proxyLoadSignupSeries("allowed", impactJoin(impactHold(12, day), impactHold(240, 120)), 0), evalTimes: proxyLoadMinutes(day+31, day+119)},
		{name: "eight times, 20 minutes in", series: proxyLoadSignupSeries("allowed", impactJoin(usual, impactHold(120, 40), impactHold(960, 80)), 0), evalTime: fmt.Sprintf("%dm", day+60)},
		{name: "eight times, an hour in", series: proxyLoadSignupSeries("allowed", impactJoin(usual, impactHold(120, 40), impactHold(960, 80)), 0), evalTime: fmt.Sprintf("%dm", day+100), fires: true},
		{name: "eight times, another outcome", series: proxyLoadSignupSeries("other", impactJoin(usual, impactHold(120, 40), impactHold(960, 80)), 0), evalTime: fmt.Sprintf("%dm", day+100), fires: true},
		{name: "eight times on a second day", series: proxyLoadSignupSeries("allowed", secondHigh, 0), evalTime: fmt.Sprintf("%dm", 4*day+60), fires: true},
	})
}
