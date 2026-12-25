package main

import (
	"math"
	"strings"
	"testing"
)

// The modern provider evidence rules (alerting/modern-evidence.yml): every
// lookup answers only modern providers since 2026-12-09, so the evidence a
// provider is modern by must keep being written. The histories below are
// synthetic, shaped like the Mimir readings the rule comments name, one
// sample every 5 minutes, the group's own evaluation interval, from two
// taskworkers: the stats gauges are published alike by each, and the url
// probe's counters split between them. Synthetic process labels stand in for
// the real ones.
const modernEvidenceAlertsFile = "alerting/modern-evidence.yml"

// The two taskworkers of every history.
var modernEvidenceInstances = []string{"192.0.2.11", "192.0.2.12"}

// One rule of the file by uid.
func modernEvidenceRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, modernEvidenceAlertsFile)["modern-evidence"]
	if !ok {
		t.Fatalf("%s has no modern-evidence group", modernEvidenceAlertsFile)
	}
	return provisionedAlertRuleByUID(t, group, uid)
}

// Each rule's query, threshold and pending period, so a change to any of
// them is a change to this test as well as to the yaml. The promtool tests
// below check what each expression does; this one also runs without
// promtool.
func TestModernEvidenceRulesShape(t *testing.T) {
	group, ok := loadProvisionedAlertGroups(t, modernEvidenceAlertsFile)["modern-evidence"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != egressProbeAlertInterval || len(group.Rules) != 7 {
		t.Fatalf("modern-evidence group = %+v", group)
	}
	for _, want := range []struct {
		uid        string
		title      string
		severity   string
		forPeriod  string
		comparison string
		threshold  float64
		exprParts  []string
	}{
		{
			uid: "modern-evidence-positives-dropped", title: "ModernEvidencePositivesDropped", severity: "warn",
			forPeriod: "15m", comparison: "lt", threshold: 0.2,
			exprParts: []string{
				`sum by (env) (rate(urnetwork_url_probe_e2e_outcomes_total{job="taskworker",env="main",pq="positive"}[1h]))`,
				`quantile_over_time(0.5, (sum by (env) (rate(urnetwork_url_probe_e2e_outcomes_total{job="taskworker",env="main",pq="positive"}[10m])))[1d:10m] offset 1h)`,
			},
		},
		{
			uid: "modern-evidence-stalled", title: "ModernEvidenceStalled", severity: "warn",
			forPeriod: "10m", comparison: "lt", threshold: 1,
			exprParts: []string{
				// one refresh period of the provider's post-quantum outcome
				`sum by (env) (increase(urnetwork_url_probe_e2e_outcomes_total{job="taskworker",env="main",pq="positive"}[4h]))`,
			},
		},
		{
			uid: "modern-evidence-aging", title: "ModernEvidenceAging", severity: "warn",
			forPeriod: "30m", comparison: "lt", threshold: 0.8,
			exprParts: []string{
				`max by (env) (urnetwork_stats_provider_capability_evidence_age{job="taskworker",env="main",age="1d"})`,
				// stale evidence stays in the denominator
				`age=~"1d|3d|7d|stale"`,
			},
		},
		{
			uid: "modern-evidence-aging-critical", title: "ModernEvidenceAgingCritical", severity: "page",
			forPeriod: "30m", comparison: "lt", threshold: 0.5,
			exprParts: []string{
				`max by (env) (urnetwork_stats_provider_capability_evidence_age{job="taskworker",env="main",age="1d"})`,
				`age=~"1d|3d|7d|stale"`,
			},
		},
		{
			uid: "modern-share-dropped", title: "ModernShareDropped", severity: "warn",
			forPeriod: "30m", comparison: "lt", threshold: 0.7,
			exprParts: []string{
				`avg_over_time((max by (env) (urnetwork_stats_provider_post_quantum{job="taskworker",env="main",bucket="online",signal="positive"})`,
				`sum by (env) (max by (env, signal) (urnetwork_stats_provider_post_quantum{job="taskworker",env="main",bucket="online"}))`,
				`[1d:10m] offset 1h)`,
			},
		},
		{
			uid: "modern-share-collapsed", title: "ModernShareCollapsed", severity: "page",
			forPeriod: "30m", comparison: "lt", threshold: 0.5,
			exprParts: []string{
				`max by (env) (urnetwork_stats_provider_post_quantum{job="taskworker",env="main",bucket="online",signal="positive"})`,
			},
		},
		{
			uid: "fresh-evidence-dropped", title: "FreshEvidenceDropped", severity: "warn",
			forPeriod: "30m", comparison: "lt", threshold: 0.6,
			exprParts: []string{
				`avg_over_time((sum by (env) (max by (env, age) (urnetwork_stats_provider_capability_evidence_age{job="taskworker",env="main",age=~"1d|3d|7d"}))`,
				`[1d:10m] offset 1h)`,
			},
		},
	} {
		rule := provisionedAlertRuleByUID(t, group, want.uid)
		if rule.Title != want.title || rule.Labels["service"] != "modern-evidence" || rule.Labels["severity"] != want.severity {
			t.Errorf("%s title and labels = %s %v", want.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != want.forPeriod {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", want.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", want.uid)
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
		// the url probe runs in main alone: every series the rule reads names it
		if strings.Count(expr, `job="taskworker",`) != strings.Count(expr, `job="taskworker",env="main"`) {
			t.Errorf("%s reads a series outside env main: %s", want.uid, expr)
		}
		if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" || !strings.Contains(rule.Annotations["summary"], "{{ $labels.env }}") {
			t.Errorf("%s summary and description = %q %q", want.uid, rule.Annotations["summary"], rule.Annotations["description"])
		}
	}
}

// The url probe's e2e outcome counters of one taskworker, a pq outcome's
// rate a second in each stretch.
func modernEvidenceOutcomeSeries(env string, instance string, pq string, stretches ...egressStretch) map[string]string {
	labels := `env="` + env + `",job="taskworker",instance="` + instance + `",pq="` + pq + `"`
	return map[string]string{
		`urnetwork_url_probe_e2e_outcomes_total{` + labels + `}`: egressCounter(stretches...),
	}
}

// Both taskworkers' outcomes, the fleet's rate split between them: positive
// in positives, and unmeasured ones throughout, which keep the post-quantum
// marker set and never refresh evidence.
func modernEvidenceOutcomes(positives ...egressStretch) map[string]string {
	hours := 0.0
	halves := make([]egressStretch, len(positives))
	for i, stretch := range positives {
		hours += stretch.hours
		halves[i] = egressStretch{hours: stretch.hours, value: stretch.value / 2}
	}
	histories := []map[string]string{}
	for _, instance := range modernEvidenceInstances {
		histories = append(histories,
			modernEvidenceOutcomeSeries("main", instance, "positive", halves...),
			modernEvidenceOutcomeSeries("main", instance, "unmeasured", egressStretch{hours: hours, value: 1.5}),
		)
	}
	return egressMerge(histories...)
}

// The positives rule on 30 hours of the url probe at 4 positives a second,
// then the case's last hours. A stop warns about an hour in, and the dns
// break's 0.6 a second (0.15 of the median) after an hour; 40 minutes of a
// stop and an hour at half the rate do not. After half a day without a
// positive the median is zero and the rule is quiet, the stall rule's.
func TestModernEvidencePositivesDroppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "modern-evidence-positives-dropped")
	history := func(tail ...egressStretch) map[string]string {
		return modernEvidenceOutcomes(append([]egressStretch{{hours: 30, value: 4}}, tail...)...)
	}
	stopped := history(egressStretch{hours: 3, value: 0})
	cases := []promtoolAlertCase{
		{name: "4 a second", series: history(egressStretch{hours: 3, value: 4}), evalTime: "33h"},
		{name: "an hour at half the rate", series: history(egressStretch{hours: 2, value: 4}, egressStretch{hours: 1, value: 2}), evalTime: "33h"},
		{name: "a stop, 40 minutes in", series: stopped, evalTime: "30h40m"},
		{name: "a stop, 55 minutes in, pending", series: stopped, evalTime: "30h55m"},
		{name: "a stop, 80 minutes in", series: stopped, evalTime: "31h20m", fires: true},
		{name: "the dns break: 0.6 a second", series: history(egressStretch{hours: 3, value: 0.6}), evalTime: "32h", fires: true},
		{name: "half a day without a positive", series: modernEvidenceOutcomes(egressStretch{hours: 20, value: 4}, egressStretch{hours: 14, value: 0}), evalTime: "34h"},
		{name: "another env", series: modernEvidenceOutcomeSeries("beta", "192.0.2.31", "positive", egressStretch{hours: 33, value: 0}), evalTime: "33h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The stall rule on 12 hours of the url probe at 4 positives a second. A
// probe that measured no positive for 4 hours warns, ten minutes on, the
// unmeasured outcomes that keep the marker set notwithstanding; 3 hours
// without one (past the platform outages' 1 hour 50 minutes) do not, nor
// does a roll that restarts the counters, nor the hours after the positives
// resume.
func TestModernEvidenceStalledEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "modern-evidence-stalled")
	// 12-02's shape: 5 hours with none from hour 4, then 4 a second again.
	// The last positives count at the 4h sample, so the 4-hour window holds
	// none from 7h55m on.
	gap := modernEvidenceOutcomes(egressStretch{hours: 4, value: 4}, egressStretch{hours: 5, value: 0}, egressStretch{hours: 3, value: 4})
	// a roll at hour 6: the first process's series ends and a new one counts
	// from zero
	roll := map[string]string{
		`urnetwork_url_probe_e2e_outcomes_total{env="main",job="taskworker",instance="192.0.2.11",pq="positive"}`: "0+1200x72 _x72",
		`urnetwork_url_probe_e2e_outcomes_total{env="main",job="taskworker",instance="192.0.2.21",pq="positive"}`: "_x72 0+1200x72",
	}
	cases := []promtoolAlertCase{
		{name: "4 positives a second", series: modernEvidenceOutcomes(egressStretch{hours: 12, value: 4}), evalTime: "12h"},
		{name: "a roll", series: roll, evalTime: "12h"},
		{name: "none for 3 hours", series: modernEvidenceOutcomes(egressStretch{hours: 9, value: 4}, egressStretch{hours: 3, value: 0}), evalTime: "12h"},
		{name: "none for 4 hours, pending", series: gap, evalTime: "8h"},
		{name: "none for 4 hours 10 minutes", series: gap, evalTime: "8h10m", fires: true},
		{name: "none for 5 hours", series: gap, evalTime: "9h", fires: true},
		{name: "an hour after they resume", series: gap, evalTime: "10h"},
		// another env's probe that measures nothing is not read
		{name: "another env", series: modernEvidenceOutcomeSeries("beta", "192.0.2.31", "positive", egressStretch{hours: 12, value: 0}), evalTime: "12h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// One stretch of the evidence census: hours at providers by age.
type modernEvidenceCensus struct {
	hours                    float64
	day, three, seven, stale float64
	none                     float64
}

// The census gauges of both taskworkers, each publishing it alike.
func modernEvidenceCensusSeries(stretches ...modernEvidenceCensus) map[string]string {
	series := map[string]string{}
	for _, instance := range modernEvidenceInstances {
		for age, value := range map[string]func(modernEvidenceCensus) float64{
			"1d":    func(c modernEvidenceCensus) float64 { return c.day },
			"3d":    func(c modernEvidenceCensus) float64 { return c.three },
			"7d":    func(c modernEvidenceCensus) float64 { return c.seven },
			"stale": func(c modernEvidenceCensus) float64 { return c.stale },
			"none":  func(c modernEvidenceCensus) float64 { return c.none },
		} {
			gauge := make([]egressStretch, len(stretches))
			for i, stretch := range stretches {
				gauge[i] = egressStretch{hours: stretch.hours, value: value(stretch)}
			}
			series[`urnetwork_stats_provider_capability_evidence_age{env="main",job="taskworker",instance="`+instance+`",age="`+age+`"}`] = egressGauge(gauge...)
		}
	}
	return series
}

// The census of 12-10: 0.95 of the evidenced providers measured in the last
// day.
var modernEvidenceHealthyCensus = modernEvidenceCensus{day: 69400, three: 500, seven: 2100, stale: 800, none: 4000}

// The census with hours.
func modernEvidenceCensusFor(hours float64, census modernEvidenceCensus) modernEvidenceCensus {
	census.hours = hours
	return census
}

// 12-06's lowest census: 0.754 of the evidenced providers measured in the
// last day.
var modernEvidenceLowestCensus = modernEvidenceCensus{day: 42000, three: 11000, seven: 300, stale: 2400, none: 3600}

// A writer stopped about a day ago: most evidence has left the day for three
// days.
var modernEvidenceAgedCensus = modernEvidenceCensus{day: 20000, three: 50000, seven: 2000, stale: 800, none: 4000}

// Every evidence stale, which reads 0 rather than no data.
var modernEvidenceStaleCensus = modernEvidenceCensus{stale: 72800, none: 4000}

// The aging rule warns once under 0.8 of the evidenced providers were
// measured in the last day, for half an hour: 12-06's lowest (0.75) while the
// probe's positives ran low, and every evidence stale. 0.85, and 0.75 for 20
// minutes, do not.
func TestModernEvidenceAgingEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "modern-evidence-aging")
	healthy := modernEvidenceCensusFor(3, modernEvidenceHealthyCensus)
	cases := []promtoolAlertCase{
		{name: "12-10's census", series: modernEvidenceCensusSeries(modernEvidenceCensusFor(4, modernEvidenceHealthyCensus)), evalTime: "4h"},
		{name: "0.85", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensus{hours: 1, day: 62000, three: 8000, seven: 2000, stale: 900, none: 4000}), evalTime: "4h"},
		{name: "12-06's lowest, 0.75, 20 minutes in", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceLowestCensus)), evalTime: "3h20m"},
		{name: "12-06's lowest, 0.75, for an hour", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceLowestCensus)), evalTime: "4h", fires: true},
		{name: "every evidence stale", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceStaleCensus)), evalTime: "4h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The critical aging rule pages once under half of the evidenced providers
// were measured in the last day, for half an hour: a writer stopped a day
// ago, and every evidence stale. 12-06's lowest (0.75) does not, nor does a
// day just crossed 20 minutes ago.
func TestModernEvidenceAgingCriticalEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "modern-evidence-aging-critical")
	healthy := modernEvidenceCensusFor(3, modernEvidenceHealthyCensus)
	cases := []promtoolAlertCase{
		{name: "12-10's census", series: modernEvidenceCensusSeries(modernEvidenceCensusFor(4, modernEvidenceHealthyCensus)), evalTime: "4h"},
		{name: "12-06's lowest, 0.75", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceLowestCensus)), evalTime: "4h"},
		{name: "a day without writes, 20 minutes in", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceAgedCensus)), evalTime: "3h20m"},
		{name: "a day without writes", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceAgedCensus)), evalTime: "4h", fires: true},
		{name: "every evidence stale", series: modernEvidenceCensusSeries(healthy, modernEvidenceCensusFor(1, modernEvidenceStaleCensus)), evalTime: "4h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// One stretch of the post-quantum signal gauges: hours at an online bucket of
// total providers, share of them positive.
type modernEvidenceShare struct {
	hours float64
	total float64
	share float64
}

// The post-quantum signal gauges of both taskworkers, each publishing them
// alike: the online bucket, positive and the rest without a signal, and a
// quality bucket whose share falls to a third, which the rules do not read.
func modernEvidenceShareSeries(stretches ...modernEvidenceShare) map[string]string {
	series := map[string]string{}
	positive := make([]egressStretch, len(stretches))
	none := make([]egressStretch, len(stretches))
	negative := make([]egressStretch, len(stretches))
	qualityPositive := make([]egressStretch, len(stretches))
	for i, stretch := range stretches {
		count := math.Round(stretch.total * stretch.share)
		positive[i] = egressStretch{hours: stretch.hours, value: count}
		none[i] = egressStretch{hours: stretch.hours, value: stretch.total - count}
		negative[i] = egressStretch{hours: stretch.hours, value: 0}
		qualityPositive[i] = egressStretch{hours: stretch.hours, value: 2400}
		if i == len(stretches)-1 {
			qualityPositive[i].value = 800
		}
	}
	for _, instance := range modernEvidenceInstances {
		labels := `env="main",job="taskworker",instance="` + instance + `"`
		series[`urnetwork_stats_provider_post_quantum{`+labels+`,bucket="online",signal="positive"}`] = egressGauge(positive...)
		series[`urnetwork_stats_provider_post_quantum{`+labels+`,bucket="online",signal="none"}`] = egressGauge(none...)
		series[`urnetwork_stats_provider_post_quantum{`+labels+`,bucket="online",signal="negative"}`] = egressGauge(negative...)
		series[`urnetwork_stats_provider_post_quantum{`+labels+`,bucket="quality",signal="positive"}`] = egressGauge(qualityPositive...)
		series[`urnetwork_stats_provider_post_quantum{`+labels+`,bucket="quality",signal="none"}`] = egressGauge(egressStretch{hours: 32, value: 1600})
	}
	return series
}

// 30 hours of 40,000 online providers at a share of 0.97, then the case's
// last 2 hours.
func modernEvidenceShareHistory(tail ...modernEvidenceShare) map[string]string {
	return modernEvidenceShareSeries(append([]modernEvidenceShare{{hours: 30, total: 40000, share: 0.97}}, tail...)...)
}

// The drop rule warns once the online share's 30-minute mean has stood under
// 0.7 of the day's median for half an hour: the 12-02 break (0.97 to 0.2).
// 11-24's dip (0.75 for an hour), an online pool that halves at the same
// share, and the quality bucket's share falling do not; after a day at 0.3
// the median follows the share and the rule is quiet, ModernShareCollapsed's.
func TestModernShareDroppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "modern-share-dropped")
	broken := modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 40000, share: 0.2})
	cases := []promtoolAlertCase{
		{name: "0.97", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 40000, share: 0.97}), evalTime: "32h"},
		{name: "11-24's dip: 0.75 for an hour", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 1, total: 40000, share: 0.97}, modernEvidenceShare{hours: 1, total: 40000, share: 0.75}), evalTime: "32h"},
		{name: "the online pool halves at the same share", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 20000, share: 0.97}), evalTime: "32h"},
		{name: "12-02's break, 20 minutes in", series: broken, evalTime: "30h20m"},
		{name: "12-02's break, an hour in", series: broken, evalTime: "31h", fires: true},
		{name: "a day at 0.3", series: modernEvidenceShareSeries(modernEvidenceShare{hours: 6, total: 40000, share: 0.97}, modernEvidenceShare{hours: 26, total: 83000, share: 0.3}), evalTime: "32h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The collapse rule pages once under half the online providers are modern
// for half an hour, and holds it after a day at 0.3, which the drop rule no
// longer sees. 0.68 (11-29's lowest) and 20 minutes at 0.2 do not.
func TestModernShareCollapsedEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "modern-share-collapsed")
	cases := []promtoolAlertCase{
		{name: "0.97", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 40000, share: 0.97}), evalTime: "32h"},
		{name: "11-29's lowest, 0.68", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 40000, share: 0.68}), evalTime: "32h"},
		{name: "0.2 for 20 minutes", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 40000, share: 0.2}), evalTime: "30h20m"},
		{name: "0.2 for an hour", series: modernEvidenceShareHistory(modernEvidenceShare{hours: 2, total: 40000, share: 0.2}), evalTime: "31h", fires: true},
		{name: "a day at 0.3", series: modernEvidenceShareSeries(modernEvidenceShare{hours: 6, total: 40000, share: 0.97}, modernEvidenceShare{hours: 26, total: 83000, share: 0.3}), evalTime: "32h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}

// The fresh-evidence rule warns once the share of the providers with fresh
// evidence has stood under 0.6 of the day's median for half an hour: the
// evidence going stale, and a change after which none counts as fresh. The
// fleet halving at the same share, and 12-04's hour with about 25k more
// providers without evidence (0.74 of the median), do not.
func TestFreshEvidenceDroppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := modernEvidenceRule(t, "fresh-evidence-dropped")
	// a fresh share of 0.9
	steady := modernEvidenceCensus{day: 60000, three: 2000, seven: 2000, stale: 1000, none: 6000}
	history := func(tail ...modernEvidenceCensus) map[string]string {
		return modernEvidenceCensusSeries(append([]modernEvidenceCensus{modernEvidenceCensusFor(30, steady)}, tail...)...)
	}
	stale := history(modernEvidenceCensus{hours: 2, day: 10000, three: 1000, seven: 1000, stale: 53000, none: 6000})
	cases := []promtoolAlertCase{
		{name: "0.9", series: history(modernEvidenceCensusFor(2, steady)), evalTime: "32h"},
		{name: "the fleet halves", series: history(modernEvidenceCensus{hours: 2, day: 30000, three: 1000, seven: 1000, stale: 500, none: 3000}), evalTime: "32h"},
		{name: "12-04's influx without evidence", series: history(modernEvidenceCensusFor(1, steady), modernEvidenceCensus{hours: 1, day: 60000, three: 2000, seven: 2000, stale: 1000, none: 31000}), evalTime: "32h"},
		{name: "evidence going stale, 20 minutes in", series: stale, evalTime: "30h20m"},
		{name: "evidence going stale, an hour in", series: stale, evalTime: "31h", fires: true},
		{name: "none counts as fresh", series: history(modernEvidenceCensus{hours: 2, stale: 65000, none: 6000}), evalTime: "32h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, egressProbeAlertInterval, map[string]string{"env": "main"}, cases)
}
