package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
)

// The egress probe, extender and provider pool rules (alerting/egress-probe.yml)
// answer the 2026-12-02 dns break of the egress url probe: its pass rate fell
// from about 0.5 to 0.14 and the provider pools by 90%, and nothing alerted
// for three days. The histories below are synthetic, shaped like the Mimir
// readings the rule comments name, one sample every 5 minutes, the groups'
// own evaluation interval. Synthetic process, country and resolver labels
// stand in for the real ones.
const egressProbeAlertsFile = "alerting/egress-probe.yml"

// The groups' evaluation interval, and the samples' spacing.
const egressProbeAlertInterval = "5m"

// Seconds between two samples.
const egressProbeSampleSeconds = 300

// One rule of the file, by group and uid.
func egressProbeRule(t *testing.T, groupName string, uid string) provisionedAlertRule {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, egressProbeAlertsFile)[groupName]
	if !ok {
		t.Fatalf("%s has no %s group", egressProbeAlertsFile, groupName)
	}
	return provisionedAlertRuleByUID(t, group, uid)
}

// One stretch of a synthetic history: hours of samples, each at value. For a
// counter the value is a rate a second, for a gauge its level.
type egressStretch struct {
	hours float64
	value float64
}

// The samples of the stretches, one every egressProbeSampleSeconds. The first
// sample is the first stretch's.
func egressStretchSamples(stretches []egressStretch) []float64 {
	values := []float64{}
	for i, stretch := range stretches {
		count := int(math.Round(stretch.hours * 3600 / egressProbeSampleSeconds))
		if i == 0 {
			count++
		}
		for k := 0; k < count; k++ {
			values = append(values, stretch.value)
		}
	}
	return values
}

// A counter from 0 that grows, from one sample to the next, by the rate of
// the stretch the later sample is in, whole counts per sample.
func egressCounter(stretches ...egressStretch) string {
	rates := egressStretchSamples(stretches)
	values := make([]float64, len(rates))
	for k := 1; k < len(rates); k++ {
		values[k] = values[k-1] + math.Round(rates[k]*egressProbeSampleSeconds)
	}
	return egressSamples(values)
}

// A gauge at each stretch's level.
func egressGauge(stretches ...egressStretch) string {
	return egressSamples(egressStretchSamples(stretches))
}

// Samples in promtool's expanding notation: each run of equal steps is
// written once as start+step x count, so a 9-day history stays a few words.
func egressSamples(values []float64) string {
	format := func(value float64) string {
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
	parts := []string{}
	for i := 0; i < len(values); {
		if i+1 == len(values) {
			parts = append(parts, format(values[i]))
			break
		}
		step := values[i+1] - values[i]
		j := i + 1
		for j+1 < len(values) && values[j+1]-values[j] == step {
			j++
		}
		if step < 0 {
			parts = append(parts, fmt.Sprintf("%s-%sx%d", format(values[i]), format(-step), j-i))
		} else {
			parts = append(parts, fmt.Sprintf("%s+%sx%d", format(values[i]), format(step), j-i))
		}
		i = j + 1
	}
	return strings.Join(parts, " ")
}

// Stretches with each value scaled by share, as a counter of the share of a
// rate.
func egressShareOf(stretches []egressStretch, shares []float64) []egressStretch {
	scaled := make([]egressStretch, len(stretches))
	for i, stretch := range stretches {
		scaled[i] = egressStretch{hours: stretch.hours, value: stretch.value * shares[i]}
	}
	return scaled
}

// Each rule's group, query, threshold and pending period, so a change to any
// of them is a change to this test as well as to the yaml. The promtool tests
// below check what each expression does; this one also runs without
// promtool.
func TestEgressProbeRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, egressProbeAlertsFile)
	type wantRule struct {
		uid        string
		title      string
		service    string
		severity   string
		forPeriod  string
		comparison string
		threshold  float64
		exprParts  []string
	}
	wantGroups := map[string][]wantRule{
		"egress-probe": {
			{
				uid: "egress-probe-pass-rate-dropped", title: "EgressProbePassRateDropped", service: "egress-probe", severity: "page",
				forPeriod: "30m", comparison: "lt", threshold: 0.6,
				exprParts: []string{
					`rate(urnetwork_url_probe_outcomes_total{job="taskworker",outcome="success"}[2h])`,
					`rate(urnetwork_url_probe_outcomes_total{job="taskworker",outcome="success"}[7d] offset 1d)`,
					`and on (env) sum by (env) (rate(urnetwork_url_probe_outcomes_total{job="taskworker"}[2h])) > 5`,
				},
			},
			{
				uid: "egress-probe-turns-stalled", title: "EgressProbeTurnsStalled", service: "egress-probe", severity: "warn",
				forPeriod: "15m", comparison: "lt", threshold: 0.2,
				exprParts: []string{
					`avg_over_time((sum by (env) (rate(urnetwork_url_probe_turns_total{job="taskworker",outcome="accepted"}[10m])))[30m:5m])`,
					`quantile_over_time(0.5, (sum by (env) (rate(urnetwork_url_probe_turns_total{job="taskworker",outcome="accepted"}[10m])))[1d:10m] offset 1h)`,
				},
			},
			{
				uid: "egress-probe-dns-attempts-failing", title: "EgressProbeDnsAttemptsFailing", service: "egress-probe", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.5,
				exprParts: []string{
					`outcome=~"error|timeout|reset|unsent"}[1h]`,
					`outcome!="canceled"}[1h])) > 1)`,
				},
			},
			{
				uid: "egress-probe-dns-resolver-diverged", title: "EgressProbeDnsResolverDiverged", service: "egress-probe", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.25,
				exprParts: []string{
					`sum by (env, resolver) (rate(urnetwork_url_probe_dns_attempts_total{job="taskworker",resolver!~"none|plain|other",outcome=~"error|timeout|reset|unsent"}[1h]))`,
					`- on (env) group_left ()`,
				},
			},
			{
				uid: "egress-probe-h3-silent-rise", title: "EgressProbeHttp3SilentRise", service: "egress-probe", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.15,
				exprParts: []string{
					`transport="udp",family="ipv4",outcome="silent"}[2h]`,
					`transport="udp",family="ipv4",outcome="silent"}[7d] offset 1d`,
				},
			},
			{
				uid: "egress-probe-ipv6-legs-failing", title: "EgressProbeIpv6LegsFailing", service: "egress-probe", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.1,
				exprParts: []string{
					`sum by (env, transport) (rate(urnetwork_url_probe_transport_outcomes_total{job="taskworker",family="ipv6",outcome=~"error|silent"}[2h]))`,
					`- on (env, transport)`,
				},
			},
			{
				uid: "egress-probe-common-mode-held", title: "EgressProbeCommonModeHeld", service: "egress-probe", severity: "warn",
				forPeriod: "15m", comparison: "gt", threshold: 50,
				exprParts: []string{
					`increase({__name__=~"urnetwork_url_probe_(h3|ipv6)_common_mode_held_total",job="taskworker"}[1h])`,
				},
			},
			{
				uid: "egress-probe-step-failure-rise", title: "EgressProbeStepFailureRise", service: "egress-probe", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.15,
				exprParts: []string{
					`sum by (env, step) (rate(urnetwork_url_probe_failure_steps_total{job="taskworker",step=~"dns|connect|tls|first_byte"}[2h]))`,
					`/ on (env) group_left () (sum by (env) (rate(urnetwork_url_probe_outcomes_total{job="taskworker"}[2h])) > 5))`,
					// the baseline is the mean of hourly shares, so a week the
					// series only partly covers is not read as a low share
					`[7d:1h] offset 1d)`,
				},
			},
			{
				uid: "provider-full-test-behind", title: "ProviderFullTestBehind", service: "egress-probe", severity: "warn",
				forPeriod: "30m", comparison: "lt", threshold: 0.9,
				exprParts: []string{
					// identical in every taskworker: the largest copy, never the sum
					`max by (env) (urnetwork_stats_provider_full_test_target_age_share{job="taskworker"})`,
					// a schedule nobody advances counts as 0
					`< bool 3600)`,
					// the 8-hour stages by name, 10 hours after they began
					`max by (env, stage) (urnetwork_stats_provider_full_test_stage{job="taskworker",stage=~"offer_8h|all_8h"}) == 1`,
					`> 36000)`,
					// any other that has not ended after three days
					`0 * (max by (env, stage) (urnetwork_stats_provider_full_test_stage{job="taskworker",stage!~"offer_8h|all_8h"}) == 1)`,
					`> 259200)`,
				},
			},
			{
				uid: "provider-download-sites-at-rest", title: "ProviderDownloadSitesAtRest", service: "egress-probe", severity: "warn",
				forPeriod: "1h", comparison: "gt", threshold: 0.25,
				exprParts: []string{
					// a site rests when most taskworkers say so, and each site weighs the same
					`avg by (env) (avg by (env, site_host) (urnetwork_provider_download_site_at_rest{job="taskworker"}) > bool 0.5)`,
				},
			},
		},
		"extender-probe": {
			{
				uid: "extender-probe-failures-high", title: "ExtenderProbeFailuresHigh", service: "extender", severity: "warn",
				forPeriod: "15m", comparison: "gt", threshold: 0.3,
				exprParts: []string{
					`urnetwork_taskworker_extender_probe_results_total{job="taskworker",set="active",result="failed"}[1h]`,
				},
			},
			{
				uid: "extender-probe-no-results", title: "ExtenderProbeNoResults", service: "extender", severity: "warn",
				forPeriod: "15m", comparison: "lt", threshold: 1,
				exprParts: []string{
					`sum by (env, ip_version) (increase(urnetwork_taskworker_extender_probe_results_total{job="taskworker",set="active"}[30m]))`,
					// a counter that ended is at 0, not missing
					`or 0 * sum by (env, ip_version) (last_over_time(`, `[7d])))`,
					// an env without extenders has nothing to check
					`unless on (env) (max by (env) (max_over_time(urnetwork_stats_online_extenders{job="taskworker"}[30m])) == 0)`,
				},
			},
			{
				uid: "extenders-online-dropped", title: "ExtendersOnlineDropped", service: "extender", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.25,
				exprParts: []string{
					// identical in every taskworker: the largest copy, never the sum
					`max by (env) (urnetwork_stats_online_extenders{job="taskworker"})`,
					`[1d:10m] offset 1h) > 50)`,
				},
			},
		},
		"provider-pool": {
			{
				uid: "provider-pool-collapsed", title: "ProviderPoolCollapsed", service: "provider-pool", severity: "page",
				forPeriod: "30m", comparison: "gt", threshold: 0.5,
				exprParts: []string{
					`sum by (env, bucket) (max by (env, bucket, index) (urnetwork_stats_provider_egress_index{job="taskworker",bucket=~"online|speed",index!="none"}))`,
					`[1d:10m] offset 1h)`,
				},
			},
			{
				uid: "provider-quality-pool-collapsed", title: "ProviderQualityPoolCollapsed", service: "provider-pool", severity: "warn",
				forPeriod: "30m", comparison: "gt", threshold: 0.75,
				exprParts: []string{
					`sum by (env, bucket) (max by (env, bucket, index) (urnetwork_stats_provider_egress_index{job="taskworker",bucket="quality",index!="none"}))`,
				},
			},
			{
				uid: "country-exits-collapsed", title: "CountryExitsCollapsed", service: "provider-pool", severity: "warn",
				forPeriod: "1h", comparison: "lt", threshold: 0.33,
				exprParts: []string{
					// three taskworkers can publish a country: the largest copy, never the sum
					`max by (env, country) (urnetwork_client_score_admitted_providers{job="taskworker",ip_family="any"}) /`,
					// small countries are not judged
					`[3d:15m]) >= 50)`,
				},
			},
			{
				uid: "exits-failing-in-many-countries", title: "ExitsFailingInManyCountries", service: "provider-pool", severity: "warn",
				forPeriod: "20m", comparison: "gt", threshold: 2,
				exprParts: []string{
					`count by (env) (`,
					// degraded exits still work; only dead ones do not
					`sum by (env, country) (increase(urnetwork_egress_probe_health_results_total{state!="dead"}[30m]))`,
					// a country with checks and none that worked is at 0, not missing
					`or 0 * sum by (env, country) (increase(urnetwork_egress_probe_health_results_total[30m]))`,
					// each country against itself, small countries not judged
					`< 0.4 *`, `[24h:30m]) >= 300)`,
				},
			},
			{
				uid: "exits-failing-after-roll", title: "ExitsFailingAfterRoll", service: "provider-pool", severity: "warn",
				forPeriod: "5m", comparison: "gt", threshold: 3,
				exprParts: []string{
					`count by (env) (`,
					// most site checks fail, small countries not judged
					`{class="site",result="fail"}[15m]))`, `{class="site"}[15m])) >= 60) >= 0.7)`,
					// and more than usual in that country
					`[24h:30m]) >= 0.25)`,
					// a roll is known by its starts, not by a version
					`and on (env) count by (env, job) (process_start_time_seconds{job=~"connect|taskworker"} > time() - 10800)`,
					`/ count by (env, job) (process_start_time_seconds{job=~"connect|taskworker"}) >= 0.1`,
				},
			},
		},
	}
	for groupName, wantRules := range wantGroups {
		group, ok := groups[groupName]
		if !ok {
			t.Errorf("%s has no %s group", egressProbeAlertsFile, groupName)
			continue
		}
		if group.Folder != "urnetwork alerts" || group.Interval != egressProbeAlertInterval {
			t.Errorf("%s folder/interval = %q/%q, want urnetwork alerts/%s", groupName, group.Folder, group.Interval, egressProbeAlertInterval)
		}
		if len(group.Rules) != len(wantRules) {
			t.Errorf("%s has %d rules, want %d", groupName, len(group.Rules), len(wantRules))
		}
		for _, want := range wantRules {
			rule := provisionedAlertRuleByUID(t, group, want.uid)
			if rule.Title != want.title {
				t.Errorf("%s title = %q, want %q", want.uid, rule.Title, want.title)
			}
			if rule.Labels["service"] != want.service || rule.Labels["severity"] != want.severity {
				t.Errorf("%s labels = %v, want service %s severity %s", want.uid, rule.Labels, want.service, want.severity)
			}
			if rule.For != want.forPeriod {
				t.Errorf("%s for = %q, want %q", want.uid, rule.For, want.forPeriod)
			}
			if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
				t.Errorf("%s noDataState/execErrState = %s/%s, want OK/Error", want.uid, rule.NoDataState, rule.ExecErrState)
			}
			if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
				t.Errorf("%s wants a query and one threshold condition", want.uid)
				continue
			}
			if rule.Data[0].DatasourceUID != "warp-mimir" {
				t.Errorf("%s reads %q, want warp-mimir", want.uid, rule.Data[0].DatasourceUID)
			}
			evaluator := rule.Data[1].Model.Conditions[0].Evaluator
			if evaluator.Type != want.comparison || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
				t.Errorf("%s threshold = %s %v, want %s %v", want.uid, evaluator.Type, evaluator.Params, want.comparison, want.threshold)
			}
			expr := rule.Data[0].Model.Expr
			for _, part := range want.exprParts {
				if !strings.Contains(expr, part) {
					t.Errorf("%s expr does not contain %q: %s", want.uid, part, expr)
				}
			}
			if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" {
				t.Errorf("%s has no summary or description", want.uid)
			}
		}
	}
}

// One url probe process's success and error counters, loads a second at
// passShare.
func egressPassRateSeries(instance string, loads []egressStretch, passShares []float64) map[string]string {
	errorShares := make([]float64, len(passShares))
	for i, share := range passShares {
		errorShares[i] = 1 - share
	}
	labels := `env="main",job="taskworker",instance="` + instance + `"`
	return map[string]string{
		`urnetwork_url_probe_outcomes_total{` + labels + `,outcome="success"}`: egressCounter(egressShareOf(loads, passShares)...),
		`urnetwork_url_probe_outcomes_total{` + labels + `,outcome="error"}`:   egressCounter(egressShareOf(loads, errorShares)...),
	}
}

// Histories merged into one input.
func egressMerge(histories ...map[string]string) map[string]string {
	merged := map[string]string{}
	for _, history := range histories {
		for series, values := range history {
			merged[series] = values
		}
	}
	return merged
}

// The pass rate rule on histories of two processes sharing the load: 8 days
// and 20 hours at 0.6 before each case's last hours. The 12-02 break (0.6 to
// 0.14 over 45 minutes) pages once the 2-hour share has stood below 0.6 of
// the week's for 30 minutes, about 2 hours after it began; the 12-01 evening
// (3 hours at 0.31 with half the load) pages too. The normal dips (11-05's and
// 11-13's two thirds of the week's share for 6 hours) and a prober doing
// almost nothing do not.
func TestEgressProbePassRateDroppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-pass-rate-dropped")
	// the two processes' history: hours, loads a second each, pass share
	history := func(tail []egressStretch, tailShares []float64) map[string]string {
		loads := append([]egressStretch{{hours: 212, value: 30}}, tail...)
		shares := append([]float64{0.6}, tailShares...)
		return egressMerge(egressPassRateSeries("192.0.2.11", loads, shares), egressPassRateSeries("192.0.2.12", loads, shares))
	}
	// 12-02: a 45-minute fall from 0.6 to 0.14 at hour 212, then 0.14
	breakHistory := history(
		[]egressStretch{{0.25, 30}, {0.25, 30}, {0.25, 30}, {3.25, 30}},
		[]float64{0.45, 0.3, 0.2, 0.14},
	)
	cases := []promtoolAlertCase{
		{name: "the usual 0.6", series: history([]egressStretch{{4, 30}}, []float64{0.6}), evalTime: "216h"},
		{name: "11-05's dip: two thirds of the week's share for 6 hours", series: history([]egressStretch{{4, 30}}, []float64{0.4}), evalTime: "216h"},
		{name: "12-02's break, 1 hour in", series: breakHistory, evalTime: "213h"},
		{name: "12-02's break, 2.5 hours in", series: breakHistory, evalTime: "214h30m", fires: true},
		{name: "12-02's break, 4 hours in", series: breakHistory, evalTime: "216h", fires: true},
		{name: "12-01's evening: 0.31 at half the load for 3 hours", series: history([]egressStretch{{3, 16}, {1, 30}}, []float64{0.31, 0.31}), evalTime: "215h", fires: true},
		{name: "an idle prober: 4 loads a second, almost none passing", series: history([]egressStretch{{4, 2}}, []float64{0.05}), evalTime: "216h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The stall rule on a day and a half of 60 accepted turns a second. A prober
// that stops pages 15 minutes after its 30-minute rate is under a fifth of
// the day's; a roll's 10 minutes at half the rate, and 2 hours at a quarter
// (10-22 00:10Z's lowest), do not.
func TestEgressProbeTurnsStalledEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-turns-stalled")
	history := func(tail ...egressStretch) map[string]string {
		accepted := egressCounter(append([]egressStretch{{34, 60}}, tail...)...)
		return map[string]string{
			`urnetwork_url_probe_turns_total{env="main",job="taskworker",instance="192.0.2.11",outcome="accepted"}`: accepted,
			// attempted turns keep counting: the rule reads accepted ones
			`urnetwork_url_probe_turns_total{env="main",job="taskworker",instance="192.0.2.11",outcome="attempted"}`: egressCounter(egressStretch{hours: 36, value: 60}),
		}
	}
	stopped := history(egressStretch{hours: 2, value: 0})
	cases := []promtoolAlertCase{
		{name: "60 turns a second", series: history(egressStretch{hours: 2, value: 60}), evalTime: "36h"},
		{name: "a roll: 10 minutes at half the rate", series: history(egressStretch{hours: 1.5, value: 60}, egressStretch{hours: 1.0 / 6, value: 30}, egressStretch{hours: 1.0 / 3, value: 60}), evalTime: "36h"},
		{name: "2 hours at a quarter of the rate", series: history(egressStretch{hours: 2, value: 15}), evalTime: "36h"},
		{name: "stopped 20 minutes ago", series: stopped, evalTime: "34h20m"},
		{name: "stopped an hour ago", series: stopped, evalTime: "35h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// Dns attempt counters of one process: per country, per resolver, attempts a
// second by outcome. The share of failed attempts is (error, timeout, reset,
// unsent) over every outcome but canceled.
func egressDnsAttemptSeries(country string, resolver string, hours float64, rates map[string]float64) map[string]string {
	series := map[string]string{}
	for outcome, rate := range rates {
		labels := `env="main",job="taskworker",instance="192.0.2.11",country="` + country + `",resolver="` + resolver + `",outcome="` + outcome + `"`
		series[`urnetwork_url_probe_dns_attempts_total{`+labels+`}`] = egressCounter(egressStretch{hours: hours, value: rate})
	}
	return series
}

// The dns step rule on 3 hours of attempts from two countries. 12-04's
// failing state (0.77 of attempts unanswered) warns; the healthy level the
// probe's stored failure stages imply (0.3), canceled attempts and a near-idle
// prober do not.
func TestEgressProbeDnsAttemptsFailingEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-dns-attempts-failing")
	// attempts a second split over two countries and two resolvers
	attempts := func(rates map[string]float64) map[string]string {
		histories := []map[string]string{}
		for _, country := range []string{"aa", "zz"} {
			for _, resolver := range []string{"192.0.2.53", "198.51.100.53"} {
				quarter := map[string]float64{}
				for outcome, rate := range rates {
					quarter[outcome] = rate / 4
				}
				histories = append(histories, egressDnsAttemptSeries(country, resolver, 3, quarter))
			}
		}
		return egressMerge(histories...)
	}
	cases := []promtoolAlertCase{
		{name: "healthy: 0.3 unanswered", series: attempts(map[string]float64{"answer": 40, "beaten": 128, "error": 40, "timeout": 32}), evalTime: "3h"},
		{name: "12-04: 0.77 unanswered", series: attempts(map[string]float64{"answer": 17, "beaten": 39, "error": 112, "timeout": 75, "reset": 2}), evalTime: "3h", fires: true},
		{name: "canceled attempts are no answer either way", series: attempts(map[string]float64{"answer": 40, "beaten": 128, "error": 40, "timeout": 32, "canceled": 400}), evalTime: "3h"},
		{name: "a near-idle prober", series: attempts(map[string]float64{"answer": 0.04, "timeout": 0.4}), evalTime: "3h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The resolver rule on 3 hours of five default servers. Every server failing
// alike (12-04, 0.79) is the dns rule's, not this one's; one server failing
// where the others answer warns with its address. The plain resolvers are
// not a default server, and a server asked once in 20 seconds is not judged.
func TestEgressProbeDnsResolverDivergedEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-dns-resolver-diverged")
	servers := []string{"192.0.2.1", "192.0.2.2", "192.0.2.3", "192.0.2.4", "192.0.2.5"}
	// every server at rates, the last at its own
	attempts := func(rates map[string]float64, last string, lastRates map[string]float64) map[string]string {
		histories := []map[string]string{}
		for _, server := range servers {
			serverRates := rates
			if server == last {
				serverRates = lastRates
			}
			histories = append(histories, egressDnsAttemptSeries("aa", server, 3, serverRates))
		}
		return egressMerge(histories...)
	}
	failingAlike := map[string]float64{"answer": 2.6, "beaten": 7.5, "error": 22.4, "timeout": 15}
	healthy := map[string]float64{"answer": 8, "beaten": 26, "error": 8, "timeout": 6}
	plainFailing := egressMerge(attempts(healthy, "", nil), egressDnsAttemptSeries("aa", "plain", 3, map[string]float64{"timeout": 5}))
	cases := []promtoolAlertCase{
		{name: "12-04: every server failing alike", series: attempts(failingAlike, "", nil), evalTime: "3h"},
		{name: "every server healthy", series: attempts(healthy, "", nil), evalTime: "3h"},
		{name: "one server resets every lookup", series: attempts(healthy, "192.0.2.5", map[string]float64{"reset": 30, "timeout": 18, "beaten": 1}), evalTime: "3h", fires: true},
		{name: "the plain resolvers time out", series: plainFailing, evalTime: "3h"},
		{name: "one server asked once in 20 seconds, failing", series: attempts(healthy, "192.0.2.5", map[string]float64{"timeout": 0.05}), evalTime: "3h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "resolver": "192.0.2.5"}, cases)
}

// One process's leg counters by transport, family and outcome, legs a second.
func egressLegSeries(transport string, family string, stretches map[string][]egressStretch) map[string]string {
	series := map[string]string{}
	for outcome, rates := range stretches {
		labels := `env="main",job="taskworker",instance="192.0.2.11",transport="` + transport + `",family="` + family + `",outcome="` + outcome + `"`
		series[`urnetwork_url_probe_transport_outcomes_total{`+labels+`}`] = egressCounter(rates...)
	}
	return series
}

// The http/3 rule on 9 days of 24 measured ipv4 http/3 legs a second, 0.075
// silent. A fleet-wide udp break (0.6 silent for 3 hours) warns; 12-02's 0.06
// rise and the slow fall of the silent share as old builds left do not.
func TestEgressProbeHttp3SilentRiseEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-h3-silent-rise")
	// silent share before and over the last 3 hours, 24 legs a second
	legs := func(stretches []egressStretch) map[string]string {
		silent := make([]egressStretch, len(stretches))
		heard := make([]egressStretch, len(stretches))
		for i, stretch := range stretches {
			silent[i] = egressStretch{hours: stretch.hours, value: 24 * stretch.value}
			heard[i] = egressStretch{hours: stretch.hours, value: 24 * (1 - stretch.value)}
		}
		return egressMerge(
			egressLegSeries("udp", "ipv4", map[string][]egressStretch{"silent": silent, "success": heard}),
			// the https legs fail far more often, and are not this rule's
			egressLegSeries("tcp", "ipv4", map[string][]egressStretch{"error": {{216, 30}}, "success": {{216, 35}}}),
		)
	}
	cases := []promtoolAlertCase{
		{name: "0.075 silent", series: legs([]egressStretch{{216, 0.075}}), evalTime: "216h"},
		{name: "12-02: 0.135 silent for 6 hours", series: legs([]egressStretch{{210, 0.075}, {6, 0.135}}), evalTime: "216h"},
		{name: "old builds leaving: 0.29 to 0.07 over the week", series: legs([]egressStretch{{48, 0.29}, {48, 0.22}, {48, 0.15}, {72, 0.07}}), evalTime: "216h"},
		{name: "a fleet-wide udp break: 0.6 silent for 3 hours", series: legs([]egressStretch{{213, 0.075}, {3, 0.6}}), evalTime: "216h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The ipv6 rule on 9 days of dual-stack legs: the https leg at 1.5 a second
// (0.016 failing), the http/3 leg at 0.9 (0.002 silent). Either leg failing
// for half of the loads for 3 hours warns with its transport; the usual
// shares, and a near-idle leg, do not.
func TestEgressProbeIpv6LegsFailingEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-ipv6-legs-failing")
	// the legs' failing shares over the week and the last 3 hours
	legs := func(tcpShare float64, udpShare float64, tcpRate float64) map[string]string {
		tcpFailing := []egressStretch{{213, 1.5 * 0.016}, {3, tcpRate * tcpShare}}
		tcpPassing := []egressStretch{{213, 1.5 * (1 - 0.016)}, {3, tcpRate * (1 - tcpShare)}}
		udpSilent := []egressStretch{{213, 0.9 * 0.002}, {3, 0.9 * udpShare}}
		udpHeard := []egressStretch{{213, 0.9 * (1 - 0.002)}, {3, 0.9 * (1 - udpShare)}}
		return egressMerge(
			egressLegSeries("tcp", "ipv6", map[string][]egressStretch{"error": tcpFailing, "success": tcpPassing}),
			egressLegSeries("udp", "ipv6", map[string][]egressStretch{"silent": udpSilent, "success": udpHeard}),
		)
	}
	tcpCases := []promtoolAlertCase{
		{name: "the usual shares", series: legs(0.016, 0.002, 1.5), evalTime: "216h"},
		{name: "the https leg failing half the loads", series: legs(0.5, 0.002, 1.5), evalTime: "216h", fires: true},
		{name: "a near-idle https leg failing", series: legs(0.5, 0.002, 0.02), evalTime: "216h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "transport": "tcp"}, tcpCases)
	udpCases := []promtoolAlertCase{
		{name: "the http/3 leg silent for 4 in 10", series: legs(0.016, 0.4, 1.5), evalTime: "216h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "transport": "udp"}, udpCases)
}

// The common-mode rule on 3 hours of the guards' counters: none held is
// quiet, 24 an hour is quiet, and a broken quic or ipv6 path that holds 300
// or 120 turns an hour warns.
func TestEgressProbeCommonModeHeldEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-common-mode-held")
	held := func(h3PerHour float64, ipv6PerHour float64) map[string]string {
		labels := `env="main",job="taskworker",instance="192.0.2.11"`
		return map[string]string{
			`urnetwork_url_probe_h3_common_mode_held_total{` + labels + `}`:                   egressCounter(egressStretch{hours: 3, value: h3PerHour / 3600}),
			`urnetwork_url_probe_ipv6_common_mode_held_total{` + labels + `,transport="tcp"}`: egressCounter(egressStretch{hours: 3, value: ipv6PerHour / 3600}),
			`urnetwork_url_probe_ipv6_common_mode_held_total{` + labels + `,transport="udp"}`: egressCounter(egressStretch{hours: 3, value: 0}),
		}
	}
	cases := []promtoolAlertCase{
		{name: "none held", series: held(0, 0), evalTime: "3h"},
		{name: "24 an hour", series: held(12, 12), evalTime: "3h"},
		{name: "the quic path broken", series: held(300, 0), evalTime: "3h", fires: true},
		{name: "the ipv6 path broken", series: held(0, 120), evalTime: "3h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The extender rule on 3 hours of checks of both families, 14 a second. The
// usual 0.02 failing, one bad 10 minutes and a failing recovery set are
// quiet; an hour at 11-20's 0.47 warns.
func TestExtenderProbeFailuresHighEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "extender-probe", "extender-probe-failures-high")
	// active-set checks a second each family, failing share by stretch;
	// recovery-set checks a second failing at recoveryShare
	checks := func(perSecond float64, stretches []egressStretch, recoveryShare float64) map[string]string {
		series := map[string]string{}
		for _, ipVersion := range []string{"4", "6"} {
			labels := `env="main",job="taskworker",instance="192.0.2.11",ip_version="` + ipVersion + `"`
			failed := make([]egressStretch, len(stretches))
			ok := make([]egressStretch, len(stretches))
			for i, stretch := range stretches {
				failed[i] = egressStretch{hours: stretch.hours, value: perSecond * stretch.value}
				ok[i] = egressStretch{hours: stretch.hours, value: perSecond * (1 - stretch.value)}
			}
			series[`urnetwork_taskworker_extender_probe_results_total{`+labels+`,set="active",result="failed"}`] = egressCounter(failed...)
			series[`urnetwork_taskworker_extender_probe_results_total{`+labels+`,set="active",result="ok"}`] = egressCounter(ok...)
			series[`urnetwork_taskworker_extender_probe_results_total{`+labels+`,set="recovery",result="failed"}`] = egressCounter(egressStretch{hours: 3, value: 5 * recoveryShare})
			series[`urnetwork_taskworker_extender_probe_results_total{`+labels+`,set="recovery",result="ok"}`] = egressCounter(egressStretch{hours: 3, value: 5 * (1 - recoveryShare)})
		}
		return series
	}
	cases := []promtoolAlertCase{
		{name: "0.02 failing", series: checks(7, []egressStretch{{3, 0.02}}, 0.2), evalTime: "3h"},
		{name: "one bad 10 minutes", series: checks(7, []egressStretch{{2.5, 0.02}, {1.0 / 6, 0.6}, {1.0 / 3, 0.02}}, 0.2), evalTime: "3h"},
		{name: "the recovery set failing", series: checks(7, []egressStretch{{3, 0.02}}, 0.95), evalTime: "3h"},
		{name: "11-20: an hour at 0.47", series: checks(7, []egressStretch{{2, 0.02}, {1, 0.47}}, 0.2), evalTime: "3h", fires: true},
		{name: "a near-idle prober failing", series: checks(0.05, []egressStretch{{3, 0.6}}, 0.2), evalTime: "3h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The missing extender results on 6 hours of checks of both families. Every
// history starts with 4 usual hours. A prober that stopped warns whether its
// counters stand still or are gone, and so does one family alone; a roll, a
// pass whose failures are held and an env without extenders are quiet.
func TestExtenderProbeNoResultsEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "extender-probe", "extender-probe-no-results")
	// checks a second in process instance, after its first hours without a
	// series; the series ends with the last stretch
	results := func(instance string, ipVersion string, set string, result string, missingHours float64, stretches ...egressStretch) map[string]string {
		values := egressCounter(stretches...)
		if 0 < missingHours {
			values = fmt.Sprintf("_x%d ", int(math.Round(missingHours*3600/egressProbeSampleSeconds))) + values
		}
		return map[string]string{
			`urnetwork_taskworker_extender_probe_results_total{env="main",job="taskworker",instance="` + instance + `",ip_version="` + ipVersion + `",set="` + set + `",result="` + result + `"}`: values,
		}
	}
	both := func(stretches ...egressStretch) map[string]string {
		return egressMerge(
			results("192.0.2.11", "4", "active", "ok", 0, stretches...),
			results("192.0.2.11", "6", "active", "ok", 0, stretches...),
		)
	}
	online := func(stretches ...egressStretch) map[string]string {
		return egressStatsGauge("urnetwork_stats_online_extenders", "", stretches...)
	}
	usual := online(egressStretch{6, 100})
	family := func(ipVersion string) map[string]string {
		return map[string]string{"env": "main", "ip_version": ipVersion}
	}
	bothFamilies := []map[string]string{family("4"), family("6")}
	quiet := []map[string]string{}
	cases := []promtoolAlertCase{
		{name: "both families checked", series: egressMerge(usual, both(egressStretch{6, 1})), evalTime: "6h", alerts: quiet},
		{name: "the counters stand still", series: egressMerge(usual, both(egressStretch{4, 1}, egressStretch{2, 0})), evalTime: "5h", evalTimes: []string{"6h"}, alerts: bothFamilies},
		{name: "the counters are gone", series: egressMerge(usual, both(egressStretch{4, 1})), evalTime: "5h", evalTimes: []string{"6h"}, alerts: bothFamilies},
		{name: "every series is gone", series: egressMerge(online(egressStretch{4, 100}), both(egressStretch{4, 1})), evalTime: "5h", evalTimes: []string{"6h"}, alerts: bothFamilies},
		{name: "the last result is less than half an hour ago", series: egressMerge(usual, both(egressStretch{4, 1})), evalTime: "4h25m", alerts: quiet},
		{name: "one family alone stops", series: egressMerge(usual,
			results("192.0.2.11", "4", "active", "ok", 0, egressStretch{6, 1}),
			results("192.0.2.11", "6", "active", "ok", 0, egressStretch{4, 1}),
		), evalTime: "6h", alerts: []map[string]string{family("6")}},
		{name: "only the recovery set is checked", series: egressMerge(usual,
			results("192.0.2.11", "4", "active", "ok", 0, egressStretch{4, 1}),
			results("192.0.2.11", "4", "recovery", "ok", 0, egressStretch{6, 1}),
		), evalTime: "6h", alerts: []map[string]string{family("4")}},
		{name: "a pass whose failures are held", series: egressMerge(usual,
			results("192.0.2.11", "4", "active", "ok", 0, egressStretch{4, 1}, egressStretch{2, 0}),
			results("192.0.2.11", "4", "active", "held", 0, egressStretch{4, 0}, egressStretch{2, 1}),
		), evalTime: "6h", alerts: quiet},
		// the old process ends, and the new one's first results come 20 minutes
		// later
		{name: "a roll", series: egressMerge(usual,
			results("192.0.2.11", "4", "active", "ok", 0, egressStretch{4, 1}),
			results("192.0.2.12", "4", "active", "ok", 4+1.0/3, egressStretch{5.0 / 3, 1}),
		), evalTime: "4h20m", evalTimes: []string{"4h25m", "4h30m", "4h35m", "4h40m", "5h", "6h"}, alerts: quiet},
		{name: "no extender is online", series: egressMerge(online(egressStretch{4, 100}, egressStretch{2, 0}), both(egressStretch{4, 1}, egressStretch{2, 0})), evalTime: "6h", alerts: quiet},
		{name: "an env that never checked one", series: usual, evalTime: "6h", alerts: quiet},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, nil, cases)
}

// One stats gauge as three taskworkers publish it: identical copies.
func egressStatsGauge(name string, labels string, stretches ...egressStretch) map[string]string {
	series := map[string]string{}
	for _, instance := range []string{"192.0.2.11", "192.0.2.12", "192.0.2.13"} {
		series[name+`{env="main",job="taskworker",instance="`+instance+`"`+labels+`}`] = egressGauge(stretches...)
	}
	return series
}

// The online extender rule on 2 days of 6,000 extenders, each of three
// taskworkers publishing the same count. 12-02's spike to 9,641 and back to
// 5,850, and 12-03/04's 20% slide over 2 days, are quiet; half the extenders
// gone for an hour warns; a fleet of 30 losing 20 is not judged.
func TestExtendersOnlineDroppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "extender-probe", "extenders-online-dropped")
	online := func(stretches ...egressStretch) map[string]string {
		return egressStatsGauge("urnetwork_stats_online_extenders", "", stretches...)
	}
	cases := []promtoolAlertCase{
		{name: "6,000 online", series: online(egressStretch{48, 6000}), evalTime: "48h"},
		{name: "12-02: a spike to 9,641 and back to 5,850", series: online(egressStretch{40, 6300}, egressStretch{4, 9641}, egressStretch{4, 5850}), evalTime: "48h"},
		{name: "12-03/04: a 20% slide over 2 days", series: online(egressStretch{8, 6300}, egressStretch{8, 6100}, egressStretch{8, 5850}, egressStretch{8, 5600}, egressStretch{8, 5300}, egressStretch{8, 5050}), evalTime: "48h"},
		{name: "half gone for an hour", series: online(egressStretch{47, 6000}, egressStretch{1, 3000}), evalTime: "48h", fires: true},
		{name: "a fleet of 30 losing 20", series: online(egressStretch{47, 30}, egressStretch{1, 10}), evalTime: "48h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The provider pools as the stats gauges publish them: per bucket, per egress
// index, from three taskworkers. levels gives each bucket's providers over
// the stretches, split across indexes 0-2; index none holds 5,000 the rules
// leave out.
func egressPoolSeries(levels map[string][]egressStretch) map[string]string {
	histories := []map[string]string{}
	for bucket, stretches := range levels {
		for _, index := range []string{"0", "1", "2"} {
			third := make([]egressStretch, len(stretches))
			for i, stretch := range stretches {
				third[i] = egressStretch{hours: stretch.hours, value: math.Round(stretch.value / 3)}
			}
			histories = append(histories, egressStatsGauge("urnetwork_stats_provider_egress_index", `,bucket="`+bucket+`",index="`+index+`"`, third...))
		}
		hours := 0.0
		for _, stretch := range stretches {
			hours += stretch.hours
		}
		histories = append(histories, egressStatsGauge("urnetwork_stats_provider_egress_index", `,bucket="`+bucket+`",index="none"`, egressStretch{hours: hours, value: 5000}))
	}
	return egressMerge(histories...)
}

// The online and speed pool rule on 2 days of 40,000 online and speed
// providers and 2,400 quality ones. 11-05's 0.45 fall for 3 hours and a
// quality collapse are quiet; 12-02's fall of speed to 1,800 pages for the
// speed bucket.
func TestProviderPoolCollapsedEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "provider-pool", "provider-pool-collapsed")
	steady := func(level float64) []egressStretch { return []egressStretch{{48, level}} }
	cases := []promtoolAlertCase{
		{name: "the usual pools", series: egressPoolSeries(map[string][]egressStretch{"online": steady(40000), "speed": steady(39000), "quality": steady(2400)}), evalTime: "48h"},
		{name: "11-05: both down 0.45 for 3 hours", series: egressPoolSeries(map[string][]egressStretch{
			"online": {{45, 40000}, {3, 22000}}, "speed": {{45, 39000}, {3, 21450}}, "quality": steady(2400),
		}), evalTime: "48h"},
		{name: "the quality pool collapses", series: egressPoolSeries(map[string][]egressStretch{"online": steady(40000), "speed": steady(39000), "quality": {{45, 2400}, {3, 300}}}), evalTime: "48h"},
		{name: "12-02: speed falls to 1,800", series: egressPoolSeries(map[string][]egressStretch{
			"online": steady(40000), "speed": {{45, 39000}, {3, 1800}}, "quality": steady(2400),
		}), evalTime: "48h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "bucket": "speed"}, cases)
}

// The quality pool rule: 11-13's 0.68 fall for 6 hours is quiet; 12-02's 0.82
// warns.
func TestProviderQualityPoolCollapsedEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "provider-pool", "provider-quality-pool-collapsed")
	pools := func(quality ...egressStretch) map[string]string {
		return egressPoolSeries(map[string][]egressStretch{"online": {{48, 40000}}, "quality": quality})
	}
	cases := []promtoolAlertCase{
		{name: "2,400 quality providers", series: pools(egressStretch{48, 2400}), evalTime: "48h"},
		{name: "11-13: down 0.68 for 6 hours", series: pools(egressStretch{42, 2400}, egressStretch{6, 768}), evalTime: "48h"},
		{name: "12-02: down 0.82", series: pools(egressStretch{45, 2400}, egressStretch{3, 432}), evalTime: "48h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "bucket": "quality"}, cases)
}

// One country's admitted exits as the score export's taskworkers publish them:
// identical copies per ip family, with families v4 and v6 the rule leaves out.
func egressCountryExitSeries(country string, stretches ...egressStretch) map[string]string {
	name := "urnetwork_client_score_admitted_providers"
	return egressMerge(
		egressStatsGauge(name, `,country="`+country+`",ip_family="any"`, stretches...),
		egressStatsGauge(name, `,country="`+country+`",ip_family="v6"`, egressStretch{hours: 96, value: 0}),
	)
}

// The country rule on 4 days of synthetic countries: xa with 400 admitted
// exits, xb with 1,500, and xc with 10, under the floor. 12-22's fall of one
// country to 0.03 of its median warns for that country alone, and so does a
// country with none left. A fall that has not lasted an hour, a fall to 0.4,
// a fall that recovers inside the hour, the small country losing nine of ten
// (12-22 in canada: peaks of 100 over a median of 9, then back), and a lower
// level the median has caught up with are quiet.
func TestCountryExitsCollapsedEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "provider-pool", "country-exits-collapsed")
	countries := func(xa ...egressStretch) map[string]string {
		return egressMerge(
			egressCountryExitSeries("xa", xa...),
			egressCountryExitSeries("xb", egressStretch{96, 1500}),
			egressCountryExitSeries("xc", egressStretch{80, 10}, egressStretch{8, 100}, egressStretch{8, 1}),
		)
	}
	cases := []promtoolAlertCase{
		{name: "400 exits", series: countries(egressStretch{96, 400}), evalTime: "96h"},
		{name: "down to 0.4 for 6 hours", series: countries(egressStretch{90, 400}, egressStretch{6, 160}), evalTime: "96h"},
		{name: "down to 0.03 for 45 minutes", series: countries(egressStretch{95.25, 400}, egressStretch{0.75, 12}), evalTime: "96h"},
		{name: "down for 45 minutes, back for 15, down for 45", series: countries(egressStretch{94.25, 400}, egressStretch{0.75, 12}, egressStretch{0.25, 380}, egressStretch{0.75, 12}), evalTime: "96h"},
		{name: "at the lower level for 40 hours", series: countries(egressStretch{56, 400}, egressStretch{40, 12}), evalTime: "96h"},
		{name: "12-22: down to 0.03 for 2 hours", series: countries(egressStretch{94, 400}, egressStretch{2, 12}), evalTime: "96h", fires: true},
		{name: "none left for 2 hours", series: countries(egressStretch{94, 400}, egressStretch{2, 0}), evalTime: "96h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "country": "xa"}, cases)
}

// One country's check results as one taskworker counts them, a sample a
// minute as a scrape takes them: working of them every `minutes` minutes, a
// quarter degraded and the rest healthy, and dead, each spread evenly. nil
// leaves a state without a series, as before its first result.
func egressHealthResultSeries(country string, instance string, minutes int, working []int, dead []int) map[string]string {
	series := map[string]string{}
	add := func(state string, counts []int, share func(count int) int) {
		if len(counts) == 0 {
			return
		}
		total := 0
		parts := []string{}
		for _, count := range counts {
			step := strconv.FormatFloat(float64(share(count))/float64(minutes), 'f', -1, 64)
			parts = append(parts, fmt.Sprintf("%d+%sx%d", total, step, minutes-1))
			total += share(count)
		}
		parts = append(parts, strconv.Itoa(total))
		series[`urnetwork_egress_probe_health_results_total{env="main",job="taskworker",instance="`+instance+`",country="`+country+`",state="`+state+`"}`] = strings.Join(parts, " ")
	}
	add("healthy", working, func(count int) int { return count - count/4 })
	add("degraded", working, func(count int) int { return count / 4 })
	add("dead", dead, func(count int) int { return count })
	return series
}

// The rule over four made-up days, evaluated every 5 minutes once there is a
// day to compare with: eight countries of different sizes, each with a daily
// swing of 30 % at its own hours and 10 % of noise. On the third day exits
// begin to fail in four countries, one country 5 minutes after the other, and
// recover 5 hours later. The rule fires from an hour after the first until they
// recover, and is quiet at every other time: also while two countries are down
// for 2 hours the day before, and all eight for 10 minutes the day after.
func TestExitsFailingInManyCountriesOverDays(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "provider-pool", "exits-failing-in-many-countries")
	const samplesPerHour = 12
	const hours = 96
	within := func(k int, fromMinute int, toMinute int) bool {
		return fromMinute <= 5*k && 5*k < toMinute
	}
	series := map[string]string{}
	for i, perHalfHour := range []float64{2400, 2000, 1600, 1200, 1000, 800, 600, 200} {
		working := make([]int, hours*samplesPerHour)
		dead := make([]int, len(working))
		for k := range working {
			swing := 1 + 0.3*math.Sin(2*math.Pi*(float64(k)/(24*samplesPerHour)+float64(i)/8))
			noise := 1 + 0.01*float64((37*k+11*i)%21-10)
			count := perHalfHour / 6 * swing * noise
			if i < 4 && within(k, 60*60+5*i, 65*60) || i < 2 && within(k, 36*60, 38*60) || within(k, 84*60, 84*60+10) {
				count *= 0.1
			}
			working[k] = int(math.Round(count))
			dead[k] = 50
		}
		for name, values := range egressHealthResultSeries(fmt.Sprintf("x%c", 'a'+i), "192.0.2.11", 5, working, dead) {
			series[name] = values
		}
	}
	every5Minutes := func(fromHour int, toHour int) []string {
		evalTimes := []string{}
		for minute := 60 * fromHour; minute <= 60*toHour; minute += 5 {
			evalTimes = append(evalTimes, fmt.Sprintf("%dm", minute))
		}
		return evalTimes
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "before the exits begin to fail", series: series, seriesInterval: "1m", evalTimes: every5Minutes(24, 60)},
		{name: "from an hour after until they recover", series: series, seriesInterval: "1m", evalTimes: every5Minutes(61, 65), fires: true},
		{name: "after they recovered", series: series, seriesInterval: "1m", evalTimes: every5Minutes(66, hours)},
	})
}

// The rule's edges on 30 hours of five countries at 1,000 working results per
// half hour and three at 240, under the floor. Three countries down to 0.3, or
// with nothing but dead results since the taskworkers restarted, warn. One or
// two countries (CountryExitsCollapsed's), a fall to 0.5, a fall over in 15
// minutes, small countries, checks that stopped altogether, and a fall the
// median has followed after half a day are quiet.
func TestExitsFailingInManyCountriesEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "provider-pool", "exits-failing-in-many-countries")
	const sampleCount = 30 * 12
	level := func(perHalfHour int, share float64, fallMinutes int, backMinutes int) []int {
		samples := make([]int, sampleCount)
		for k := range samples {
			count := float64(perHalfHour) / 6
			if left := 5 * (sampleCount - k); left <= fallMinutes && backMinutes < left {
				count *= share
			}
			samples[k] = int(math.Round(count))
		}
		return samples
	}
	dead := level(300, 1, 0, 0)
	history := func(big func(i int) []int, small []int) map[string]string {
		series := map[string]string{}
		for i := range 5 {
			for name, values := range egressHealthResultSeries(fmt.Sprintf("x%c", 'a'+i), "192.0.2.11", 5, big(i), dead) {
				series[name] = values
			}
		}
		for i := range 3 {
			for name, values := range egressHealthResultSeries(fmt.Sprintf("y%c", 'a'+i), "192.0.2.11", 5, small, dead) {
				series[name] = values
			}
		}
		return series
	}
	// the first `count` of the big countries fall to share for the last minutes
	falling := func(count int, share float64, fallMinutes int, backMinutes int) map[string]string {
		return history(func(i int) []int {
			if i < count {
				return level(1000, share, fallMinutes, backMinutes)
			}
			return level(1000, 1, 0, 0)
		}, level(240, 1, 0, 0))
	}
	// the taskworkers restart an hour before the end: the old process's series
	// end, and in the first `count` countries the new one counts dead results
	// only, or, stopped, no country has a result of any kind
	restarted := func(count int, stopped bool) map[string]string {
		series := map[string]string{}
		const before = sampleCount - 12
		for i := range 5 {
			country := fmt.Sprintf("x%c", 'a'+i)
			for name, values := range egressHealthResultSeries(country, "192.0.2.11", 5, level(1000, 1, 0, 0)[:before], dead[:before]) {
				series[name] = values
			}
			if stopped {
				continue
			}
			working := level(1000, 1, 0, 0)[before:]
			if i < count {
				working = nil
			}
			for name, values := range egressHealthResultSeries(country, "192.0.2.12", 5, working, dead[before:]) {
				series[name] = fmt.Sprintf("_x%d %s", 5*before, values)
			}
		}
		return series
	}
	cases := []promtoolAlertCase{
		{name: "every country at its level", series: falling(0, 1, 0, 0), evalTime: "30h"},
		{name: "one country without working exits", series: falling(1, 0, 120, 0), evalTime: "30h"},
		{name: "two countries without working exits", series: falling(2, 0, 120, 0), evalTime: "30h"},
		{name: "all five down to half", series: falling(5, 0.5, 120, 0), evalTime: "30h"},
		{name: "all five down for 15 minutes", series: falling(5, 0, 45, 30), evalTime: "30h", evalTimes: []string{"1770m", "1775m", "1780m", "1785m", "1790m", "1795m"}},
		{name: "three small countries down", series: history(func(int) []int { return level(1000, 1, 0, 0) }, level(240, 0, 120, 0)), evalTime: "30h"},
		{name: "a restart, every country back at its level", series: restarted(0, false), evalTime: "30h", evalTimes: []string{"1750m", "1760m", "1770m", "1780m", "1790m"}},
		{name: "checks stopped altogether", series: restarted(0, true), evalTime: "30h", evalTimes: []string{"1750m", "1760m", "1770m", "1780m", "1790m"}},
		{name: "three countries at 0.35 for 14 hours: the median has followed", series: falling(3, 0.35, 14*60, 0), evalTime: "30h"},
		{name: "three countries down to 0.3", series: falling(3, 0.3, 90, 0), evalTime: "30h", fires: true},
		{name: "three countries at 0.35 for 11 hours", series: falling(3, 0.35, 11*60, 0), evalTime: "30h", fires: true},
		{name: "three countries with dead results only since a restart", series: restarted(3, false), evalTime: "30h", fires: true},
	}
	for i := range cases {
		cases[i].seriesInterval = "1m"
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// One country's site checks as one taskworker counts them, a sample a minute:
// perMinute checks, of which failShare(minute) fail.
func egressSiteCheckSeries(country string, minutes int, perMinute float64, failShare func(minute int) float64) map[string]string {
	ok := make([]float64, minutes+1)
	fail := make([]float64, minutes+1)
	for minute := 1; minute <= minutes; minute += 1 {
		failed := math.Round(perMinute * failShare(minute))
		ok[minute] = ok[minute-1] + perMinute - failed
		fail[minute] = fail[minute-1] + failed
	}
	labels := `env="main",job="taskworker",instance="192.0.2.11",country="` + country + `",class="site"`
	return map[string]string{
		`urnetwork_egress_probe_health_checks_by_country_total{` + labels + `,result="ok"}`:   egressSamples(ok),
		`urnetwork_egress_probe_health_checks_by_country_total{` + labels + `,result="fail"}`: egressSamples(fail),
	}
}

// The start times of a job's processes, by the minute of the history each
// starts at. One that starts at 0 is older than the history. All of them report
// one and the same version.
func egressProcessStartSeries(env string, job string, minutes int, startMinutes ...int) map[string]string {
	series := map[string]string{}
	for i, startMinute := range startMinutes {
		labels := fmt.Sprintf(`{env="%s",job="%s",instance="%s-%s-%d"`, env, job, env, job, i)
		before := ""
		if 0 < startMinute {
			before = fmt.Sprintf("_x%d ", startMinute)
		}
		series["process_start_time_seconds"+labels+"}"] = fmt.Sprintf("%s%d+0x%d", before, 60*startMinute, minutes-startMinute)
		series["urnetwork_build_info"+labels+`,version="1"}`] = fmt.Sprintf("%s1+0x%d", before, minutes-startMinute)
	}
	return series
}

// count processes that start at startMinute.
func egressStarts(startMinute int, count int) []int {
	startMinutes := make([]int, count)
	for i := range startMinutes {
		startMinutes[i] = startMinute
	}
	return startMinutes
}

// The roll rule on 32 hours of five countries at 20 site checks a minute, of
// which 0.3 usually fail, one at 0.6 and three small ones. At hour 26 a roll
// begins, a group of connect every 10 minutes, and the failed share of four
// countries rises to 0.5 and 20 minutes later to 0.85. The rule warns within 15
// minutes of that, whether the roll brings a version or only restarts, and as
// long as a start is less than 3 hours old. The roll without the rise, the rise
// without a roll, after one process's restart or with a roll in another env
// only, three countries, a country whose checks usually fail, small countries
// and a rise to 0.65 are quiet.
func TestExitsFailingAfterRollEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "provider-pool", "exits-failing-after-roll")
	const minutes = 32 * 60
	const roll = 26 * 60
	usual := func(share float64) func(minute int) float64 {
		return func(int) float64 { return share }
	}
	// the shape of a rise that begins with a roll: half fail, then most of them
	rise := func(share float64) func(minute int) float64 {
		return func(minute int) float64 {
			switch {
			case minute <= roll:
				return 0.3
			case minute <= roll+20:
				return 0.5
			default:
				return share
			}
		}
	}
	// the first count of the five countries rise
	checks := func(count int, share float64) map[string]string {
		histories := []map[string]string{
			egressSiteCheckSeries("usually-failing", minutes, 20, func(minute int) float64 {
				return max(0.6, rise(0.8)(minute))
			}),
		}
		for i := range 5 {
			failShare := usual(0.3)
			if i < count {
				failShare = rise(share)
			}
			histories = append(histories, egressSiteCheckSeries(fmt.Sprintf("x%c", 'a'+i), minutes, 20, failShare))
		}
		for i := range 3 {
			histories = append(histories, egressSiteCheckSeries(fmt.Sprintf("small-%c", 'a'+i), minutes, 3, func(minute int) float64 {
				if roll < minute {
					return 1
				}
				return 0
			}))
		}
		return egressMerge(histories...)
	}
	// ten connect processes and eleven taskworkers from before the history
	old := egressMerge(
		egressProcessStartSeries("main", "connect", minutes, egressStarts(0, 10)...),
		egressProcessStartSeries("main", "taskworker", minutes, egressStarts(0, 11)...),
	)
	starts := func(job string, startMinutes ...int) map[string]string {
		return egressMerge(old, egressProcessStartSeries("main", job, minutes, startMinutes...))
	}
	// two processes each 10 minutes from the roll's start, five times: the last
	// at roll+40
	connectRoll := starts("connect", roll, roll, roll+10, roll+10, roll+20, roll+20, roll+30, roll+30, roll+40, roll+40)
	at := func(fromMinute int, toMinute int) []string {
		evalTimes := []string{}
		for minute := fromMinute; minute <= toMinute; minute += 5 {
			evalTimes = append(evalTimes, fmt.Sprintf("%dm", minute))
		}
		return evalTimes
	}
	cases := []promtoolAlertCase{
		{name: "a rise in four countries with a roll, before most checks fail", series: egressMerge(checks(4, 0.85), connectRoll), evalTimes: at(25*60, roll+20)},
		{name: "a rise in four countries with a roll, from 15 minutes later to 3 hours after the last start", series: egressMerge(checks(4, 0.85), connectRoll), evalTimes: at(roll+35, roll+40+175), fires: true},
		{name: "the rule ends by itself 3 hours after the last start", series: egressMerge(checks(4, 0.85), connectRoll), evalTimes: at(roll+40+180, minutes)},
		{name: "a quiet roll", series: egressMerge(checks(0, 0), connectRoll), evalTimes: at(25*60, minutes)},
		{name: "the same rise without a roll", series: egressMerge(checks(4, 0.85), old), evalTimes: at(25*60, minutes)},
		{name: "one taskworker restarted by itself", series: egressMerge(checks(4, 0.85), starts("taskworker", roll)), evalTimes: at(25*60, minutes)},
		{name: "a roll in another env", series: egressMerge(checks(4, 0.85), old, egressProcessStartSeries("other", "connect", minutes, egressStarts(roll, 10)...)), evalTimes: at(25*60, minutes)},
		{name: "one group of connect", series: egressMerge(checks(4, 0.85), starts("connect", roll, roll)), evalTimes: at(roll+35, roll+175), fires: true},
		{name: "a roll of the taskworkers", series: egressMerge(checks(5, 0.85), starts("taskworker", egressStarts(roll, 4)...)), evalTimes: at(roll+35, roll+175), fires: true},
		{name: "three countries", series: egressMerge(checks(3, 0.85), connectRoll), evalTimes: at(25*60, minutes)},
		{name: "a rise to 0.65", series: egressMerge(checks(5, 0.65), connectRoll), evalTimes: at(25*60, minutes)},
	}
	for i := range cases {
		cases[i].seriesInterval = "1m"
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// One url probe process's failure step counters and its outcome counters:
// loads a second, the share of them passing, and each step's share of them
// failing there, over the stretches. A step missing from a stretch fails
// none; hours of the step counters before stepsSince are absent, as before
// the roll that brings them.
type egressStepStretch struct {
	hours      float64
	passShare  float64
	stepShares map[string]float64
}

func egressStepSeries(perSecond float64, stepsFrom float64, stretches ...egressStepStretch) map[string]string {
	labels := `env="main",job="taskworker",instance="192.0.2.11"`
	passing := []egressStretch{}
	failing := []egressStretch{}
	steps := map[string][]egressStretch{}
	for _, stretch := range stretches {
		passing = append(passing, egressStretch{hours: stretch.hours, value: perSecond * stretch.passShare})
		failing = append(failing, egressStretch{hours: stretch.hours, value: perSecond * (1 - stretch.passShare)})
	}
	stepNames := []string{"dns", "connect", "tls", "first_byte", "response", "h3", "ipv6", "other"}
	for _, step := range stepNames {
		elapsed := 0.0
		for _, stretch := range stretches {
			// the part of the stretch the step counters exist in
			from := max(elapsed, stepsFrom)
			to := elapsed + stretch.hours
			elapsed = to
			if to <= from {
				continue
			}
			steps[step] = append(steps[step], egressStretch{hours: to - from, value: perSecond * stretch.stepShares[step]})
		}
	}
	series := map[string]string{
		`urnetwork_url_probe_outcomes_total{` + labels + `,outcome="success"}`: egressCounter(passing...),
		`urnetwork_url_probe_outcomes_total{` + labels + `,outcome="error"}`:   egressCounter(failing...),
	}
	for step, stretches := range steps {
		samples := egressCounter(stretches...)
		if 0 < stepsFrom {
			// the counter's first sample is at stepsFrom
			gap := int(math.Round(stepsFrom * 3600 / egressProbeSampleSeconds))
			samples = fmt.Sprintf("_x%d %s", gap, samples)
		}
		series[`urnetwork_url_probe_failure_steps_total{`+labels+`,step="`+step+`"}`] = samples
	}
	return series
}

// The step rule on 9 days of 60 loads a second, 0.59 passing, with the dns
// step failing 0.26 of them, connect 0.05, tls 0.02, first byte 0.03,
// response 0.04 and other 0.01. 12-02's dns rise to 0.60 warns for dns, and a
// connect break for connect; a 0.1 rise, a rise in a step it does not judge,
// and the week after the counters first appear (the baseline is the hours
// they cover) are quiet.
func TestEgressProbeStepFailureRiseEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "egress-probe-step-failure-rise")
	usual := map[string]float64{"dns": 0.26, "connect": 0.05, "tls": 0.02, "first_byte": 0.03, "response": 0.04, "other": 0.01}
	with := func(changes map[string]float64) map[string]float64 {
		shares := map[string]float64{}
		for step, share := range usual {
			shares[step] = share
		}
		for step, share := range changes {
			shares[step] = share
		}
		return shares
	}
	// 213 usual hours, then 3 hours of tail
	history := func(stepsFrom float64, tailPass float64, tail map[string]float64) map[string]string {
		return egressStepSeries(60, stepsFrom,
			egressStepStretch{hours: 213, passShare: 0.59, stepShares: usual},
			egressStepStretch{hours: 3, passShare: tailPass, stepShares: tail},
		)
	}
	dnsCases := []promtoolAlertCase{
		{name: "the usual shares", series: history(0, 0.59, usual), evalTime: "216h"},
		{name: "dns up 0.1", series: history(0, 0.49, with(map[string]float64{"dns": 0.36})), evalTime: "216h"},
		{name: "response up 0.3: not a judged step", series: history(0, 0.29, with(map[string]float64{"response": 0.34})), evalTime: "216h"},
		{name: "the counters 30 hours old, at the usual shares", series: history(186, 0.59, usual), evalTime: "216h"},
		{name: "the counters 20 hours old, dns up: no baseline yet", series: history(196, 0.25, with(map[string]float64{"dns": 0.60})), evalTime: "216h"},
		{name: "12-02: dns at 0.60", series: history(0, 0.25, with(map[string]float64{"dns": 0.60})), evalTime: "216h", fires: true},
		{name: "12-02's dns rise in the counters' second day", series: history(170, 0.25, with(map[string]float64{"dns": 0.60})), evalTime: "216h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "step": "dns"}, dnsCases)
	connectCases := []promtoolAlertCase{
		{name: "connect at 0.4", series: history(0, 0.24, with(map[string]float64{"connect": 0.40})), evalTime: "216h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "step": "connect"}, connectCases)
}

// The full test's share within 8 hours is judged only in the 8-hour stages
// and from 10 hours after the stage began, and the alert names the stage. A
// status nobody renews is 0, and so is an earlier stage that does not end.
func TestProviderFullTestBehindEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "provider-full-test-behind")
	// a history of 96 hours, the stage begun at hour stageHour, the status
	// renewed until hour updatedHour
	history := func(stage string, stageHour float64, updatedHour float64, share ...egressStretch) map[string]string {
		series := egressStatsGauge("urnetwork_stats_provider_full_test_target_age_share", "", share...)
		for _, name := range []string{"offer_24h", "offer_8h", "all_8h"} {
			value := 0.0
			if name == stage {
				value = 1
			}
			series = egressMerge(series, egressStatsGauge("urnetwork_stats_provider_full_test_stage", `,stage="`+name+`"`, egressStretch{96, value}))
		}
		updated := []float64{}
		for i := 0; i <= 96*3600/egressProbeSampleSeconds; i++ {
			updated = append(updated, math.Min(float64(i*egressProbeSampleSeconds), updatedHour*3600))
		}
		series = egressMerge(series, egressStatsGauge("urnetwork_stats_provider_full_test_stage_start_timestamp_seconds", "", egressStretch{96, stageHour * 3600}))
		for key := range egressStatsGauge("urnetwork_stats_provider_full_test_updated_timestamp_seconds", "", egressStretch{96, 0}) {
			series[key] = egressSamples(updated)
		}
		return series
	}
	for stage, cases := range map[string][]promtoolAlertCase{
		"offer_8h": {
			{name: "nearly all", series: history("offer_8h", 1, 96, egressStretch{96, 0.95}), evalTime: "24h"},
			{name: "8 of 10 for an hour", series: history("offer_8h", 1, 96, egressStretch{23, 0.95}, egressStretch{73, 0.8}), evalTime: "24h", fires: true},
		},
		"all_8h": {
			{name: "the stage is 9 hours old", series: history("all_8h", 15, 96, egressStretch{96, 0.6}), evalTime: "24h"},
			{name: "short of it for 20 minutes", series: history("all_8h", 1, 96, egressStretch{23.75, 0.95}, egressStretch{72.25, 0.8}), evalTime: "24h"},
			{name: "the last stage as well", series: history("all_8h", 12, 96, egressStretch{96, 0.6}), evalTime: "24h", fires: true},
			{name: "nobody advances the schedule", series: history("all_8h", 1, 20, egressStretch{96, 0.95}), evalTime: "24h", fires: true},
		},
		"offer_24h": {
			{name: "the first stage tests less often", series: history("offer_24h", 1, 96, egressStretch{96, 0.3}), evalTime: "72h"},
			{name: "it does not end", series: history("offer_24h", 1, 96, egressStretch{96, 0.3}), evalTime: "74h", fires: true},
		},
	} {
		evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main", "stage": stage}, cases)
	}
}

// More than a quarter of the download sites at rest for an hour warns; a
// quarter, a shorter time, and one taskworker with an old pool do not.
func TestProviderDownloadSitesAtRestEvaluate(t *testing.T) {
	t.Parallel()
	rule := egressProbeRule(t, "egress-probe", "provider-download-sites-at-rest")
	// eight sites, the first count of them at rest for the last hours of six
	history := func(count int, hours float64) map[string]string {
		series := map[string]string{}
		for i := range 8 {
			stretches := []egressStretch{{6, 0}}
			if i < count {
				stretches = []egressStretch{{6 - hours, 0}, {hours, 1}}
			}
			series = egressMerge(series, egressStatsGauge("urnetwork_provider_download_site_at_rest", fmt.Sprintf(`,site_host="site%d.example"`, i), stretches...))
		}
		return series
	}
	oneOldPool := map[string]string{}
	for series, values := range history(0, 0) {
		if strings.Contains(series, `instance="192.0.2.11"`) {
			values = egressGauge(egressStretch{6, 1})
		}
		oneOldPool[series] = values
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "a quarter of the sites", series: history(2, 5), evalTime: "6h"},
		{name: "three of eight for 45 minutes", series: history(3, 0.75), evalTime: "6h"},
		{name: "one taskworker with an old pool", series: oneOldPool, evalTime: "6h"},
		{name: "three of eight for two hours", series: history(3, 2), evalTime: "6h", fires: true},
		{name: "every site", series: history(8, 2), evalTime: "6h", fires: true},
	})
}
