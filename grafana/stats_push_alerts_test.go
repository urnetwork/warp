package main

import (
	"fmt"
	"strings"
	"testing"
)

// The stats push rules (2026-12-03): nine of ten taskworkers had no metrics
// for hours, over a push limit and behind mimir's ingestion rate, and no rule
// fired. Three rules read the front's own metrics of the pushes it refuses,
// and one compares the hosts that report a service block with those that
// reported it within the day.

func TestStatsPushRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/stats-push.yml")
	group, ok := groups["stats-push"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 4 {
		t.Fatalf("stats-push group = %+v", group)
	}
	cases := []struct {
		uid       string
		title     string
		severity  string
		service   string
		expr      string
		threshold float64
		forValue  string
		// what the annotations must name
		names []string
	}{
		{
			uid: "stats-push-rejected", title: "StatsPushRejected", severity: "warn", service: "stats-push",
			expr:     `sum by (env, job_class, reason) (increase(urnetwork_stats_push_rejected_total{reason=~"body-too-large|busy|rate-limit|series-limit"}[2m]))`,
			forValue: "5m",
			names:    []string{"{{ $labels.job_class }}", "{{ $labels.env }}", "{{ $labels.reason }}", "MaxBodyBytes", "mimir.ingestion_rate"},
		},
		{
			uid: "stats-push-refused-sources", title: "StatsPushRefusedSources", severity: "page", service: "stats-push",
			expr:     "sum by (env, job_class, source_block) (urnetwork_stats_push_refused_sources)",
			forValue: "5m",
			names:    []string{"{{ $labels.job_class }}", "{{ $labels.source_block }}", "{{ $labels.env }}", "[stats]push error", "urnetwork_stats_push_rejected_total"},
		},
		{
			uid: "stats-push-near-limit", title: "StatsPushNearLimit", severity: "warn", service: "stats-push",
			expr: "max by (env, job_class) (urnetwork_stats_push_body_bytes)" +
				" / on (env) group_left () min by (env) (urnetwork_stats_push_body_limit_bytes)",
			threshold: 0.5,
			forValue:  "15m",
			names:     []string{"{{ $labels.job_class }}", "{{ $labels.env }}", "{{ $values.A }}", "urnetwork_metrics_registry_series"},
		},
		{
			// no service label: the rule's would replace the query's
			uid: "service-metrics-missing", title: "ServiceMetricsMissing", severity: "warn",
			expr: "count by (env, service, block) (" +
				` group by (env, service, block, host) (last_over_time(urnetwork_build_info{instance!=""}[1d]))` +
				" unless on (env, service, block, host)" +
				` group by (env, service, block, host) (urnetwork_build_info{instance!=""}))`,
			forValue: "5m",
			names:    []string{"{{ $labels.service }}", "{{ $labels.block }}", "{{ $labels.env }}", "{{ $values.A }}", "[stats]push error"},
		},
	}
	for _, c := range cases {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["severity"] != c.severity || rule.Labels["service"] != c.service {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		// a missing series is not these rules' to report: the last one reads
		// an absence as a difference of two presences
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		if rule.Data[0].Model.Expr != c.expr {
			t.Errorf("%s reads\n%s\nwant\n%s", c.uid, rule.Data[0].Model.Expr, c.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", c.uid, evaluator.Type, evaluator.Params, c.threshold)
		}
		annotations := rule.Annotations["summary"] + "\n" + rule.Annotations["description"]
		for _, name := range c.names {
			if !strings.Contains(annotations, name) {
				t.Errorf("%s annotations do not name %s: %q", c.uid, name, annotations)
			}
		}
	}
}

// Every metric the rules read of the front is one it writes, with the labels
// the rules group by.
func TestStatsPushRulesReadWhatTheFrontWrites(t *testing.T) {
	group := loadProvisionedAlertGroups(t, "alerting/stats-push.yml")["stats-push"]
	written := testFrontMetricNames()
	for _, rule := range group.Rules {
		for _, field := range strings.FieldsFunc(rule.Data[0].Model.Expr, func(r rune) bool {
			return !(r == '_' || 'a' <= r && r <= 'z' || '0' <= r && r <= '9')
		}) {
			if strings.HasPrefix(field, "urnetwork_stats_push_") && !written[field] {
				t.Errorf("%s reads %s, which the front does not write", rule.UID, field)
			}
		}
	}
	// the reasons a rule selects are reasons the front counts
	reasons := map[string]bool{}
	for _, reason := range statsPushReasons {
		reasons[reason] = true
	}
	for _, reason := range []string{"body-too-large", "busy", "rate-limit", "series-limit"} {
		if !reasons[reason] {
			t.Errorf("the rules select reason %q, which no push is refused for", reason)
		}
	}
}

// A push rejection counter of one front.
func statsPushRejectedSeries(host string, jobClass string, reason string) string {
	return fmt.Sprintf(
		`urnetwork_stats_push_rejected_total{env="main",service="grafana",block="g1",host=%q,instance="f-1",job="grafana",job_class=%q,reason=%q}`,
		host, jobClass, reason,
	)
}

// Rejections on synthetic counters at 15 s samples, as the front writes them:
// quiet for none, for one, and for a burst of 4 minutes; quiet for refusals of
// what a push says; firing once refusals for size or rate have kept coming for
// 5 minutes.
func TestStatsPushRejectedEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/stats-push.yml")["stats-push"], "stats-push-rejected")
	for _, reason := range []string{"body-too-large", "rate-limit"} {
		series := statsPushRejectedSeries("h1", "taskworker", reason)
		cases := []promtoolAlertCase{
			{name: reason + ": none", series: map[string]string{series: "0x120"}, evalTime: "30m"},
			{name: reason + ": one", series: map[string]string{series: "0x80 1x40"}, evalTime: "25m"},
			// 4 minutes of one refusal a push
			{name: reason + ": a short burst", series: map[string]string{series: "0x80 1+1x15 16x40"}, evalTime: "24m30s"},
			{name: reason + ": every push", series: map[string]string{series: "0x80 1+1x40"}, evalTime: "26m", fires: true},
			// one refusal every 90 seconds, as the ingestion rate limit refuses
			{name: reason + ": now and then", series: map[string]string{series: "0x80 " + strings.TrimSpace(strings.Repeat("1x5 2x5 3x5 4x5 5x5 6x5 7x5 8x5 ", 1))}, evalTime: "29m", fires: true},
		}
		evaluateAlertRuleWithPromtool(t, rule, "15s", map[string]string{"env": "main", "job_class": "taskworker", "reason": reason}, cases)
	}
	unread := statsPushRejectedSeries("h1", "taskworker", "parse")
	evaluateAlertRuleWithPromtool(t, rule, "15s", nil, []promtoolAlertCase{
		{name: "a push that does not parse", series: map[string]string{unread: "0x40 1+1x80"}, evalTime: "30m"},
	})
}

// The refused processes of a block, over two fronts: quiet while there are
// none and for a spell under 5 minutes, firing when one process of ten is
// refused, the state of 2026-12-02 22:01Z.
func TestStatsPushRefusedSourcesEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/stats-push.yml")["stats-push"], "stats-push-refused-sources")
	refusedSources := func(host string) string {
		return fmt.Sprintf(
			`urnetwork_stats_push_refused_sources{env="main",service="grafana",block="g1",host=%q,instance="f-1",job="grafana",job_class="taskworker",source_block="g1"}`,
			host,
		)
	}
	cases := []promtoolAlertCase{
		{name: "none refused", series: map[string]string{refusedSources("h1"): "0x60", refusedSources("h2"): "0x60"}, evalTime: "30m"},
		{name: "a spell of 4 minutes", series: map[string]string{refusedSources("h1"): "0x20 1x3 0x30", refusedSources("h2"): "0x60"}, evalTime: "25m"},
		{name: "one process of one host", series: map[string]string{refusedSources("h1"): "0x20 1x40", refusedSources("h2"): "0x60"}, evalTime: "26m", fires: true},
		{name: "a front that stopped", series: map[string]string{refusedSources("h1"): "0x10 1x3 _x40"}, evalTime: "30m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "job_class": "taskworker", "source_block": "g1"}, cases)
}

// The largest push of a job class against the limit: quiet at today's sizes,
// firing over half of it, against the smaller limit while two fronts of a
// deploy have different ones.
func TestStatsPushNearLimitEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/stats-push.yml")["stats-push"], "stats-push-near-limit")
	bodyBytes := `urnetwork_stats_push_body_bytes{env="main",service="grafana",block="g1",host="h1",instance="f-1",job="grafana",job_class="taskworker"}`
	limitBytes := func(instance string) string {
		return fmt.Sprintf(`urnetwork_stats_push_body_limit_bytes{env="main",service="grafana",block="g1",host="h1",instance=%q,job="grafana"}`, instance)
	}
	const mib = 1024 * 1024
	cases := []promtoolAlertCase{
		{name: "a push of 4 MiB", series: map[string]string{bodyBytes: fmt.Sprintf("%dx60", 4*mib), limitBytes("f-1"): fmt.Sprintf("%dx60", 16*mib)}, evalTime: "40m"},
		{name: "a push of 9 MiB", series: map[string]string{bodyBytes: fmt.Sprintf("%dx60", 9*mib), limitBytes("f-1"): fmt.Sprintf("%dx60", 16*mib)}, evalTime: "40m", fires: true},
		{name: "a spell of 10 minutes", series: map[string]string{bodyBytes: fmt.Sprintf("%dx20 %dx10 %dx30", 4*mib, 9*mib, 4*mib), limitBytes("f-1"): fmt.Sprintf("%dx60", 16*mib)}, evalTime: "36m"},
		{name: "the smaller of two limits", series: map[string]string{bodyBytes: fmt.Sprintf("%dx60", 3*mib), limitBytes("f-1"): fmt.Sprintf("%dx60", 16*mib), limitBytes("f-2"): fmt.Sprintf("%dx60", 4*mib)}, evalTime: "40m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "job_class": "taskworker"}, cases)
}

// One process's build_info.
func buildInfoSeries(service string, block string, host string, instance string) string {
	return fmt.Sprintf(
		`urnetwork_build_info{env="main",service=%q,block=%q,host=%q,instance=%q,job=%q,version="1"}`,
		service, block, host, instance, service,
	)
}

// A service block's hosts over a day, at 1-minute samples: quiet while each
// reports, through a restart, 9 minutes into a silence and once a removed host
// is a day old; firing 10 minutes into a silence of one host, and of all while
// the other services report, the state of the taskworkers on 2026-12-03. A
// series of no process is not read, nor is another service's host.
func TestServiceMetricsMissingEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/stats-push.yml")["stats-push"], "service-metrics-missing")
	api := buildInfoSeries("api", "g1", "h1", "a-1")
	taskworker1 := buildInfoSeries("taskworker", "g1", "h1", "t-1")
	taskworker2 := buildInfoSeries("taskworker", "g1", "h2", "t-2")
	cases := []promtoolAlertCase{
		{name: "every host reports", series: map[string]string{api: "1x180", taskworker1: "1x180", taskworker2: "1x180"}, evalTime: "3h"},
		{name: "one host silent for 9 minutes", series: map[string]string{api: "1x180", taskworker1: "1x180", taskworker2: "1x120 _x60"}, evalTime: "2h9m"},
		{name: "one host silent for 11 minutes", series: map[string]string{api: "1x180", taskworker1: "1x180", taskworker2: "1x120 _x60"}, evalTime: "2h11m", fires: true},
		{name: "all hosts silent, the other services report", series: map[string]string{api: "1x300", taskworker1: "1x120 _x180", taskworker2: "1x110 _x190"}, evalTime: "5h", fires: true},
		{name: "a restart", series: map[string]string{
			api: "1x180", taskworker1: "1x180", taskworker2: "1x120 _x60",
			buildInfoSeries("taskworker", "g1", "h2", "t-3"): "_x123 1x57",
		}, evalTime: "3h"},
		{name: "the host reports again", series: map[string]string{api: "1x180", taskworker1: "1x180", taskworker2: "1x100 _x30 1x50"}, evalTime: "3h"},
		{name: "a host removed more than a day ago", series: map[string]string{api: "1x1600", taskworker1: "1x1600", taskworker2: "1x60 _x1540"}, evalTime: "26h"},
		{name: "a series of no process", series: map[string]string{
			api: "1x180", taskworker1: "1x180",
			`urnetwork_build_info{env="main",service="taskworker",block="g1",host="h3",version="1"}`: "1x60 _x120",
		}, evalTime: "3h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "service": "taskworker", "block": "g1"}, cases)
}
