package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

func TestContractFailureAlertsUseLosslessBoundedCounter(t *testing.T) {
	data, err := os.ReadFile("alerting/contract-failures.yml")
	if err != nil {
		t.Fatal(err)
	}

	config := string(data)
	for _, want := range []string{
		`urnetwork_connect_contract_failures_total{cause="insufficient_balance"}`,
		`urnetwork_connect_contract_failures_total{cause="missing_companion_origin",companion="false"}`,
		`urnetwork_connect_contract_failures_total{cause="missing_companion_origin",companion="true"}`,
		`urnetwork_connect_control_frames_total{message="create_contract"}`,
		"uid: contract-insufficient-balance-spike",
		"uid: contract-missing-companion-origin-spike",
		"uid: contract-missing-origin-requested-spike",
	} {
		if !strings.Contains(config, want) {
			t.Errorf("contract alert configuration is missing %q", want)
		}
	}
}

// The two partitions of missing companion-origin failures have their own
// baselines, so each has its rule, and each summary names what its rule
// compares. companion=false (2026-11-05..11-19, the rule's 5-minute rate)
// levels off at 12,000-25,400/min since 11-16 and keeps its fixed 40000/min.
// companion=true moves with the platform's contracts: its rule compares each
// job's share of its own create_contract frames with 10%, and fires only
// above 6000/min as well (2026-09-27..12-10: at most 6.44% and 5,635/min held
// for 5 minutes).
func TestContractMissingCompanionOriginRulesShape(t *testing.T) {
	group, ok := loadProvisionedAlertGroups(t, "alerting/contract-failures.yml")["contract-failures"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Fatalf("contract-failures group = %+v", group)
	}
	requestedFailures := `sum by (env, job) (rate(urnetwork_connect_contract_failures_total{cause="missing_companion_origin",companion="true"}[5m]))`
	for uid, want := range map[string]struct {
		title     string
		expr      string
		threshold float64
		summary   []string
	}{
		"contract-missing-companion-origin-spike": {
			title:     "ContractMissingCompanionOriginSpike",
			expr:      `sum by (env, companion) (rate(urnetwork_connect_contract_failures_total{cause="missing_companion_origin",companion="false"}[5m])) * 60`,
			threshold: 40000,
			summary:   []string{"exceed 40000/min"},
		},
		"contract-missing-origin-requested-spike": {
			title: "ContractMissingCompanionOriginRequestedSpike",
			expr: `100 * ` + requestedFailures +
				` / sum by (env, job) (rate(urnetwork_connect_control_frames_total{message="create_contract"}[5m]))` +
				` and on (env, job) (` + requestedFailures + ` * 60 > 6000)`,
			threshold: 10,
			summary: []string{
				"{{ $labels.job }} companion=true",
				"{{ $values.A }}% of its create_contract frames",
				"over 10% and 6000/min",
			},
		},
	} {
		rule := provisionedAlertRuleByUID(t, group, uid)
		if rule.Title != want.title || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "5m" {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a warp-mimir query and one threshold", uid)
		}
		if rule.Data[0].Model.Expr != want.expr {
			t.Errorf("%s expr = %s, want %s", uid, rule.Data[0].Model.Expr, want.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", uid, evaluator.Type, evaluator.Params, want.threshold)
		}
		for _, says := range want.summary {
			if !strings.Contains(rule.Annotations["summary"], says) {
				t.Errorf("%s summary does not say %q: %s", uid, says, rule.Annotations["summary"])
			}
		}
	}
}

// One api process's missing companion-origin counter for a request partition.
func missingOriginCounter(companion string, instance string) string {
	return `urnetwork_connect_contract_failures_total{env="main",service="api",block="g1",host="h1",instance="` + instance +
		`",job="api",cause="missing_companion_origin",companion="` + companion + `"}`
}

// One process's create_contract frame counter in a job.
func createContractFrameCounter(job string, instance string) string {
	return `urnetwork_connect_control_frames_total{env="main",service="` + job + `",block="g1",host="h1",instance="` + instance +
		`",job="` + job + `",ingress="http",message="create_contract",outcome="handler_ok"}`
}

// A counter's growth for some minutes.
type counterSegment struct {
	perMinute float64
	minutes   int
}

// A counter's 1-minute samples from 0 that grow by each segment's rate a
// minute for its minutes, in order.
func counterSamples(segments ...counterSegment) string {
	format := func(value float64) string { return strconv.FormatFloat(value, 'f', -1, 64) }
	value := 0.0
	parts := []string{"0"}
	for _, segment := range segments {
		parts = append(parts, fmt.Sprintf("%s+%sx%d", format(value+segment.perMinute), format(segment.perMinute), segment.minutes-1))
		value += segment.perMinute * float64(segment.minutes)
	}
	return strings.Join(parts, " ")
}

// The rules on synthetic histories at 1-minute samples, each counter's rate
// split over two processes, read at 60 minutes.
//
// companion=false: the measured levels of 2026-11-05..11-19 stay quiet, its
// 25,400/min peak since 11-16 and the regrowth after the 11-19 connect roll
// (2,000 to 5,200/min). Growth like its climb before 11-16, and a sustained
// spike over 40000/min, fire; a spike shorter than the 5 minutes the rule
// holds, or the other partition's rate, does not.
//
// companion=true, against the api's create_contract frames: the highest
// 5-minute holds since 12-09 (5,635/min at 84,130 frames/min, 6.7%) stay
// quiet; the fixed 4000/min fired on them. So does a rate that grows with the
// frames past 6000/min, and a share past 10% of fewer frames that stays under
// 6000/min. 15% of 90,000 frames/min for 10 minutes fires, beside a busier
// job's frames too, since each job's share is of its own frames; for 4
// minutes, through an api process restart, or in the other partition, it
// does not.
func TestContractMissingCompanionOriginAlertsEvaluate(t *testing.T) {
	group := loadProvisionedAlertGroups(t, "alerting/contract-failures.yml")["contract-failures"]
	split := func(counter func(instance string) string, segments ...counterSegment) map[string]string {
		halves := make([]counterSegment, len(segments))
		for i, segment := range segments {
			halves[i] = counterSegment{segment.perMinute / 2, segment.minutes}
		}
		return map[string]string{
			counter("a1"): counterSamples(halves...),
			counter("a2"): counterSamples(halves...),
		}
	}
	missing := func(companion string, segments ...counterSegment) map[string]string {
		return split(func(instance string) string { return missingOriginCounter(companion, instance) }, segments...)
	}
	frames := func(job string, segments ...counterSegment) map[string]string {
		return split(func(instance string) string { return createContractFrameCounter(job, instance) }, segments...)
	}
	merge := func(seriesMaps ...map[string]string) map[string]string {
		series := map[string]string{}
		for _, seriesMap := range seriesMaps {
			for name, values := range seriesMap {
				series[name] = values
			}
		}
		return series
	}
	fallbackPlateau := missing("false", counterSegment{25400, 60})
	requestedLevel := missing("true", counterSegment{3600, 60})
	apiFrames := frames("api", counterSegment{90000, 60})

	cases := map[string][]promtoolAlertCase{
		"contract-missing-companion-origin-spike": {
			{name: "the plateau's peak since 11-16", series: merge(fallbackPlateau, requestedLevel, apiFrames), evalTime: "60m"},
			{name: "the regrowth after the 11-19 connect roll", series: missing("false",
				counterSegment{2000, 20}, counterSegment{3200, 20}, counterSegment{5200, 20}), evalTime: "60m"},
			{name: "a climb like the one before 11-16", series: missing("false",
				counterSegment{30000, 20}, counterSegment{45000, 20}, counterSegment{60000, 20}), evalTime: "60m", fires: true},
			{name: "50,000 a minute for 10 minutes", series: missing("false",
				counterSegment{25400, 50}, counterSegment{50000, 10}), evalTime: "60m", fires: true},
			{name: "50,000 a minute for 4 minutes", series: missing("false",
				counterSegment{25400, 50}, counterSegment{50000, 4}, counterSegment{25400, 6}), evalTime: "60m"},
			{name: "an api process restarts", series: map[string]string{
				missingOriginCounter("false", "a1"): counterSamples(counterSegment{12700, 30}) + " " + counterSamples(counterSegment{12700, 29}),
				missingOriginCounter("false", "a2"): counterSamples(counterSegment{12700, 60}),
			}, evalTime: "60m"},
			{name: "requested companions at 50,000 a minute", series: merge(fallbackPlateau, missing("true", counterSegment{50000, 60}), apiFrames), evalTime: "60m"},
		},
		"contract-missing-origin-requested-spike": {
			{name: "the highest holds since 12-09", series: merge(fallbackPlateau,
				missing("true", counterSegment{5635, 60}), frames("api", counterSegment{84130, 60})), evalTime: "60m"},
			{name: "a rate that grows with the frames", series: merge(
				missing("true", counterSegment{9000, 60}), frames("api", counterSegment{200000, 60})), evalTime: "60m"},
			{name: "a share raised by fewer frames", series: merge(
				missing("true", counterSegment{4500, 60}), frames("api", counterSegment{30000, 60})), evalTime: "60m"},
			{name: "15% for 10 minutes", series: merge(
				missing("true", counterSegment{3600, 50}, counterSegment{13500, 10}), apiFrames), evalTime: "60m", fires: true},
			{name: "15% for 10 minutes beside a busier job's frames", series: merge(
				missing("true", counterSegment{3600, 50}, counterSegment{13500, 10}), apiFrames,
				frames("proxy", counterSegment{400000, 60})), evalTime: "60m", fires: true},
			{name: "15% for 4 minutes", series: merge(
				missing("true", counterSegment{3600, 50}, counterSegment{13500, 4}, counterSegment{3600, 6}), apiFrames), evalTime: "60m"},
			{name: "an api process restarts", series: map[string]string{
				missingOriginCounter("true", "a1"):      counterSamples(counterSegment{1800, 30}) + " " + counterSamples(counterSegment{1800, 29}),
				missingOriginCounter("true", "a2"):      counterSamples(counterSegment{1800, 60}),
				createContractFrameCounter("api", "a1"): counterSamples(counterSegment{45000, 30}) + " " + counterSamples(counterSegment{45000, 29}),
				createContractFrameCounter("api", "a2"): counterSamples(counterSegment{45000, 60}),
			}, evalTime: "60m"},
			{name: "the fallback partition at 50,000 a minute", series: merge(
				missing("false", counterSegment{50000, 60}), requestedLevel, apiFrames), evalTime: "60m"},
		},
	}
	labels := map[string]map[string]string{
		"contract-missing-companion-origin-spike": {"env": "main", "companion": "false"},
		"contract-missing-origin-requested-spike": {"env": "main", "job": "api"},
	}
	for uid, ruleCases := range cases {
		t.Run(uid, func(t *testing.T) {
			evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, uid), "1m", labels[uid], ruleCases)
		})
	}
}

// One api process's insufficient-balance failure counter.
func insufficientBalanceCounter(instance string) string {
	return `urnetwork_connect_contract_failures_total{env="main",service="api",block="g1",host="h1",instance="` + instance +
		`",job="api",cause="insufficient_balance",companion="false"}`
}

// One api process's exhaustion refusal counter for a payer bucket.
func exhaustedPayerBucketCounter(bucket string, instance string) string {
	return `urnetwork_contract_exhausted_payer_refusals_total{env="main",service="api",block="g1",host="h1",instance="` + instance +
		`",job="api",payer_bucket="` + bucket + `"}`
}

// The insufficient-balance rule discounts the largest payer bucket's share of
// the exhaustion refusals, and reads the failures as they are without the
// bucket counter.
func TestContractInsufficientBalanceRuleShape(t *testing.T) {
	group := loadProvisionedAlertGroups(t, "alerting/contract-failures.yml")["contract-failures"]
	rule := provisionedAlertRuleByUID(t, group, "contract-insufficient-balance-spike")
	failures := `sum by (env) (rate(urnetwork_connect_contract_failures_total{cause="insufficient_balance"}[5m])) * 60`
	buckets := `urnetwork_contract_exhausted_payer_refusals_total[5m]`
	want := failures + ` * on (env) (1 - max by (env) (sum by (env, payer_bucket) (rate(` + buckets + `))) / (sum by (env) (rate(` + buckets + `)) > 0)) or ` + failures
	if rule.Title != "ContractInsufficientBalanceSpike" || rule.Labels["severity"] != "warn" || rule.For != "5m" || rule.NoDataState != "OK" {
		t.Errorf("rule = %s %v for=%s noData=%s", rule.Title, rule.Labels, rule.For, rule.NoDataState)
	}
	if len(rule.Data) != 2 || rule.Data[0].Model.Expr != want {
		t.Fatalf("expr = %s, want %s", rule.Data[0].Model.Expr, want)
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 4000 {
		t.Errorf("threshold = %s %v, want gt 4000", evaluator.Type, evaluator.Params)
	}
	if !strings.Contains(rule.Annotations["summary"], "beyond the largest payer bucket's share exceed 4000/min") {
		t.Errorf("summary does not say what it compares: %s", rule.Annotations["summary"])
	}
}

// The rule on synthetic histories at 1-minute samples, each counter split over
// two api processes, read at 60 minutes.
//
// One payer out of balance beside out-of-data users, as from 2026-12-13: a
// free provider network's 9,000 refusals a minute fill one bucket and 1,000 a
// minute spread over ten others, and at the 12-14 peak 10,000 and 1,000. The
// rule stays quiet; before, it fired at 4,000 a minute. A fleet out of balance
// spread over the 32 buckets fires, and so does a fleet beside that payer. The
// background of out-of-data users stays quiet, and a release without the
// bucket counter fires on the failures alone.
func TestContractInsufficientBalanceAlertEvaluates(t *testing.T) {
	group := loadProvisionedAlertGroups(t, "alerting/contract-failures.yml")["contract-failures"]
	split := func(counter func(instance string) string, segments ...counterSegment) map[string]string {
		halves := make([]counterSegment, len(segments))
		for i, segment := range segments {
			halves[i] = counterSegment{segment.perMinute / 2, segment.minutes}
		}
		return map[string]string{
			counter("a1"): counterSamples(halves...),
			counter("a2"): counterSamples(halves...),
		}
	}
	// the failures at perMinute, and the refusals of one payer at payerPerMinute
	// in bucket 07 beside the rest spread evenly over otherBuckets others
	history := func(perMinute float64, payerPerMinute float64, otherBuckets int) map[string]string {
		series := split(insufficientBalanceCounter, counterSegment{perMinute, 60})
		add := func(bucket string, rate float64) {
			for name, values := range split(func(instance string) string { return exhaustedPayerBucketCounter(bucket, instance) }, counterSegment{rate, 60}) {
				series[name] = values
			}
		}
		if 0 < payerPerMinute {
			add("07", payerPerMinute)
		}
		for index := range otherBuckets {
			add(fmt.Sprintf("%02d", 8+index), (perMinute-payerPerMinute)/float64(otherBuckets))
		}
		return series
	}
	cases := []promtoolAlertCase{
		{name: "one payer out of balance beside out-of-data users", series: history(10000, 9000, 10), evalTime: "60m"},
		{name: "that payer at its 12-14 peak", series: history(11000, 10000, 10), evalTime: "60m"},
		{name: "out-of-data users alone", series: history(1000, 0, 24), evalTime: "60m"},
		{name: "a fleet out of balance", series: history(8000, 0, 24), evalTime: "60m", fires: true},
		{name: "a fleet beside one payer", series: history(15000, 9000, 24), evalTime: "60m", fires: true},
		{name: "a release without the bucket counter", series: split(insufficientBalanceCounter, counterSegment{5000, 60}), evalTime: "60m", fires: true},
		{name: "a fleet for 4 minutes", series: split(insufficientBalanceCounter, counterSegment{1000, 56}, counterSegment{8000, 4}), evalTime: "60m"},
	}
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "contract-insufficient-balance-spike"), "1m", map[string]string{"env": "main"}, cases)
}

// One process's create-contract rejection counter for a cause, as the api
// and connect publish it: materialized at zero for every cause.
func contractRejectionCounter(job string, instance string, cause string) string {
	return `urnetwork_connect_contract_rejections_total{env="main",service="` + job + `",block="g1",host="h1",instance="` + instance +
		`",job="` + job + `",ingress="internal",cause="` + cause + `",companion="false"}`
}

// A request for a contract to the requesting client is refused as Invalid
// and counted under cause self_pair (server, 2026-12-16). Before that, two
// such contracts from test harnesses could not settle (2026-12-15). Apps
// never make one, so the rule warns at the first refusal in an hour, for
// each env and job, at once.
func TestContractSelfPairRuleShape(t *testing.T) {
	group := loadProvisionedAlertGroups(t, "alerting/contract-failures.yml")["contract-failures"]
	rule := provisionedAlertRuleByUID(t, group, "contract-self-pair-requests")
	want := `sum by (env, job) (increase(urnetwork_connect_contract_rejections_total{cause="self_pair"}[1h]))`
	if rule.Title != "ContractSelfPairRequests" || rule.Labels["severity"] != "warn" || rule.For != "0s" ||
		rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("rule = %s %v for=%s noData=%s execErr=%s", rule.Title, rule.Labels, rule.For, rule.NoDataState, rule.ExecErrState)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[0].Model.Expr != want ||
		rule.Data[0].RelativeTimeRange.From != 3600 || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatalf("data = %+v, want the expr %s over an hour and one threshold", rule.Data, want)
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0 {
		t.Errorf("threshold = %s %v, want gt 0", evaluator.Type, evaluator.Params)
	}
	for _, says := range []string{"{{ $labels.job }}", "{{ $labels.env }}", "{{ $values.A }}", "cause self_pair", "test harness"} {
		if !strings.Contains(rule.Annotations["summary"], says) {
			t.Errorf("summary does not say %q: %s", says, rule.Annotations["summary"])
		}
	}
}

// The rule on synthetic histories at 1-minute samples, read at 90 minutes:
// the materialized zero stays quiet, and so do other causes and a refusal
// more than an hour old; one refusal within the hour fires for its job, and
// refusals in two jobs fire one alert each.
func TestContractSelfPairAlertEvaluates(t *testing.T) {
	group := loadProvisionedAlertGroups(t, "alerting/contract-failures.yml")["contract-failures"]
	zero := "0x90"
	cases := []promtoolAlertCase{
		{name: "the materialized zero", series: map[string]string{
			contractRejectionCounter("connect", "c1", "self_pair"): zero,
			contractRejectionCounter("api", "a1", "self_pair"):     zero,
		}, evalTime: "90m"},
		{name: "other causes rising", series: map[string]string{
			contractRejectionCounter("connect", "c1", "self_pair"):            zero,
			contractRejectionCounter("connect", "c1", "insufficient_balance"): "0+50x90",
		}, evalTime: "90m"},
		{name: "one refusal 70 minutes ago", series: map[string]string{
			contractRejectionCounter("connect", "c1", "self_pair"): "0x19 1x70",
		}, evalTime: "90m"},
		{name: "one refusal 30 minutes ago", series: map[string]string{
			contractRejectionCounter("connect", "c1", "self_pair"): "0x59 1x30",
			contractRejectionCounter("connect", "c2", "self_pair"): zero,
		}, evalTime: "90m", fires: true},
		{name: "refusals in two jobs", series: map[string]string{
			contractRejectionCounter("connect", "c1", "self_pair"): "0x59 1x30",
			contractRejectionCounter("api", "a1", "self_pair"):     "0x79 3x10",
		}, evalTime: "90m", alerts: []map[string]string{
			{"env": "main", "job": "api"},
			{"env": "main", "job": "connect"},
		}},
	}
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, "contract-self-pair-requests"), "1m", map[string]string{"env": "main", "job": "connect"}, cases)
}
