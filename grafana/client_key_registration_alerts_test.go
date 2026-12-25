package main

import (
	"fmt"
	"strings"
	"testing"
)

// The client-key registration rules (alerting/client-key-registration.yml) answer
// the 2026-12-02 outage, in which no registration succeeded for eight hours and
// no rule covered it. The histories below are synthetic, shaped like the Mimir
// readings the rule comments name, one sample every 30 seconds.
const clientKeyRegistrationAlertsFile = "alerting/client-key-registration.yml"

func clientKeyRegistrationRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, clientKeyRegistrationAlertsFile)["client-key-registration"]
	if !ok {
		t.Fatalf("%s has no client-key-registration group", clientKeyRegistrationAlertsFile)
	}
	return provisionedAlertRuleByUID(t, group, uid)
}

// Each rule's query, threshold, pending period and severity, so a change to any
// of them is a change to this test as well as to the yaml.
func TestClientKeyRegistrationRulesShape(t *testing.T) {
	group, ok := loadProvisionedAlertGroups(t, clientKeyRegistrationAlertsFile)["client-key-registration"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "30s" || len(group.Rules) != 3 {
		t.Fatalf("client-key-registration group = %+v", group)
	}
	for _, want := range []struct {
		uid, title, severity, holdFor, operator string
		threshold                               float64
		reads                                   []string
	}{
		{"client-key-registrations-zero", "ClientKeyRegistrationsZero", "page", "3m", "lt", 0.05, []string{
			`sum by (env, job) (rate(urnetwork_connect_control_frames_total{message="client_key",outcome="handler_ok"}[1m]))`,
			`/ (sum by (env, job) (rate(urnetwork_connect_control_frames_total{message="client_key"}[1m])) > 0.5)`,
		}},
		{"client-key-chain-endpoint-down", "ClientKeyChainEndpointDown", "warn", "10m", "lt", 0.05, []string{
			`rate(urnetwork_client_key_chain_reads_total{result="ok"}[5m])`,
			`sum by (env, endpoint) (rate(urnetwork_client_key_chain_reads_total[5m])) > 0`,
		}},
		{"client-key-chain-contested", "ClientKeyChainContested", "page", "0s", "gt", 0, []string{
			`sum by (env) (increase(urnetwork_client_key_chain_reads_total{result="contested"}[10m]))`,
		}},
	} {
		rule := clientKeyRegistrationRule(t, want.uid)
		if rule.Title != want.title || rule.Labels["severity"] != want.severity || rule.Labels["service"] != "client-key" || rule.For != want.holdFor {
			t.Errorf("%s title, severity, service and for = %s %s %s %s", want.uid, rule.Title, rule.Labels["severity"], rule.Labels["service"], rule.For)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s", want.uid, rule.NoDataState, rule.ExecErrState)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", want.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != want.operator || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", want.uid, evaluator.Type, evaluator.Params, want.operator, want.threshold)
		}
		for _, read := range want.reads {
			if !strings.Contains(rule.Data[0].Model.Expr, read) {
				t.Errorf("%s does not read %s: %s", want.uid, read, rule.Data[0].Model.Expr)
			}
		}
		if rule.Annotations["summary"] == "" || rule.Annotations["description"] == "" {
			t.Errorf("%s has no summary or no description", want.uid)
		}
	}
}

// The frames of one job's process, by outcome, in frames a second over runs of
// 30-second steps.
func clientKeyFrameSeries(job string, instance string, outcome string, runs ...[2]float64) (string, string) {
	increments := []float64{}
	for _, run := range runs {
		for range int(run[1]) {
			increments = append(increments, run[0]*30)
		}
	}
	name := fmt.Sprintf(`urnetwork_connect_control_frames_total{env="main",job="%s",block="g1",host="h1",instance="%s",message="client_key",outcome="%s"}`, job, instance, outcome)
	return name, impactCounter(increments)
}

// The outage on each job, and the histories it must be told apart from: connect's
// usual failures, a roll's restart, a job that registers nothing, a short dip.
func TestClientKeyRegistrationsZeroEvaluates(t *testing.T) {
	t.Parallel()
	rule := clientKeyRegistrationRule(t, "client-key-registrations-zero")
	history := func(job string, series ...[]any) map[string]string {
		result := map[string]string{}
		for _, one := range series {
			runs := [][2]float64{}
			for _, run := range one[1:] {
				runs = append(runs, run.([2]float64))
			}
			name, values := clientKeyFrameSeries(job, "i1", one[0].(string), runs...)
			result[name] = values
		}
		return result
	}
	ok := func(runs ...[2]float64) []any {
		row := []any{"handler_ok"}
		for _, run := range runs {
			row = append(row, run)
		}
		return row
	}
	errored := func(runs ...[2]float64) []any {
		row := []any{"error"}
		for _, run := range runs {
			row = append(row, run)
		}
		return row
	}
	// usual rates, then the outage from minute 10: api's handler_ok stops and its
	// failures rise; connect's failures were a quarter of its frames before it
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "job": "api"}, []promtoolAlertCase{
		{name: "api: usual", series: history("api", ok([2]float64{36, 60}), errored([2]float64{0.05, 60})), evalTime: "20m"},
		{name: "api: the outage, five minutes in", series: history("api", ok([2]float64{36, 20}, [2]float64{0, 40}), errored([2]float64{0.05, 20}, [2]float64{20, 40})), evalTime: "15m", fires: true},
		{name: "api: two minutes into the outage", series: history("api", ok([2]float64{36, 20}, [2]float64{0, 40}), errored([2]float64{0.05, 20}, [2]float64{20, 40})), evalTime: "12m"},
		{name: "api: the 15:03:15-15:08:45 failure, four and a half minutes in", series: history("api", ok([2]float64{36, 20}, [2]float64{0, 11}, [2]float64{36, 29}), errored([2]float64{0.05, 20}, [2]float64{20, 11}, [2]float64{0.05, 29})), evalTime: "15m", fires: true},
		{name: "api: recovered", series: history("api", ok([2]float64{36, 20}, [2]float64{0, 11}, [2]float64{36, 29}), errored([2]float64{0.05, 20}, [2]float64{20, 11}, [2]float64{0.05, 29})), evalTime: "18m"},
		{name: "api: a dip of 90 seconds", series: history("api", ok([2]float64{36, 20}, [2]float64{0, 3}, [2]float64{36, 37}), errored([2]float64{0.05, 20}, [2]float64{20, 3}, [2]float64{0.05, 37})), evalTime: "13m"},
		{name: "api: one in forty still registers", series: history("api", ok([2]float64{36, 20}, [2]float64{0.5, 40}), errored([2]float64{0.05, 20}, [2]float64{20, 40})), evalTime: "16m", fires: true},
	})
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "job": "connect"}, []promtoolAlertCase{
		{name: "connect: its lowest usual share", series: history("connect", ok([2]float64{38, 60}), errored([2]float64{30, 60})), evalTime: "20m"},
		{name: "connect: the outage", series: history("connect", ok([2]float64{38, 20}, [2]float64{0, 40}), errored([2]float64{12, 20}, [2]float64{60, 40})), evalTime: "15m", fires: true},
	})
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "job": "taskworker"}, []promtoolAlertCase{
		{name: "taskworker: the outage, with no other job failing", series: history("taskworker", ok([2]float64{11, 20}, [2]float64{0, 40}), errored([2]float64{0, 20}, [2]float64{15, 40})), evalTime: "15m", fires: true},
	})
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "job": "mcp"}, []promtoolAlertCase{
		{name: "mcp: no frames", series: history("mcp", ok([2]float64{0, 60}), errored([2]float64{0, 60})), evalTime: "20m"},
		{name: "mcp: a frame a minute that fails", series: history("mcp", ok([2]float64{0, 60}), errored([2]float64{0.02, 60})), evalTime: "20m"},
		{name: "no series at all", series: map[string]string{}, evalTime: "20m"},
	})
	// a roll: the old process's counters stop, the new one's start from zero
	rolled := map[string]string{}
	for _, one := range []struct {
		instance string
		runs     [][2]float64
	}{{"i1", [][2]float64{{36, 24}}}, {"i2", [][2]float64{{0, 24}, {36, 36}}}} {
		name, values := clientKeyFrameSeries("api", one.instance, "handler_ok", one.runs...)
		rolled[name] = values
	}
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "job": "api"}, []promtoolAlertCase{
		{name: "api: a roll", series: rolled, evalTime: "16m"},
	})
}

// One endpoint's reads by result, in reads a second over runs of 30-second steps.
func clientKeyChainSeries(endpoint string, result string, runs ...[2]float64) (string, string) {
	increments := []float64{}
	for _, run := range runs {
		for range int(run[1]) {
			increments = append(increments, run[0]*30)
		}
	}
	return fmt.Sprintf(`urnetwork_client_key_chain_reads_total{env="main",job="api",host="h1",instance="i1",endpoint="%s",result="%s"}`, endpoint, result), impactCounter(increments)
}

// A dead first endpoint is asked about once a minute while a second serves; it is
// down, and the one that serves is not. An endpoint nobody asks is not down.
func TestClientKeyChainEndpointDownEvaluates(t *testing.T) {
	t.Parallel()
	rule := clientKeyRegistrationRule(t, "client-key-chain-endpoint-down")
	series := func(rows ...[]any) map[string]string {
		result := map[string]string{}
		for _, row := range rows {
			runs := [][2]float64{}
			for _, run := range row[2:] {
				runs = append(runs, run.([2]float64))
			}
			name, values := clientKeyChainSeries(row[0].(string), row[1].(string), runs...)
			result[name] = values
		}
		return result
	}
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "endpoint": "0"}, []promtoolAlertCase{
		{name: "the first endpoint serves", series: series([]any{"0", "ok", [2]float64{0.6, 80}}, []any{"0", "unreachable", [2]float64{0, 80}}), evalTime: "30m"},
		{name: "the first endpoint is down for half an hour", series: series(
			[]any{"0", "ok", [2]float64{0.6, 20}, [2]float64{0, 60}},
			[]any{"0", "unreachable", [2]float64{0, 20}, [2]float64{0.02, 60}},
			[]any{"1", "ok", [2]float64{0, 20}, [2]float64{0.6, 60}}), evalTime: "30m", fires: true},
		{name: "the first endpoint is down for five minutes", series: series(
			[]any{"0", "ok", [2]float64{0.6, 20}, [2]float64{0, 10}, [2]float64{0.6, 50}},
			[]any{"0", "unreachable", [2]float64{0, 20}, [2]float64{0.02, 10}, [2]float64{0, 50}},
			[]any{"1", "ok", [2]float64{0, 20}, [2]float64{0.6, 10}, [2]float64{0, 50}}), evalTime: "20m"},
		{name: "a first endpoint that trails is down too", series: series(
			[]any{"0", "ok", [2]float64{0.6, 20}, [2]float64{0, 60}},
			[]any{"0", "stale", [2]float64{0, 20}, [2]float64{0.02, 60}},
			[]any{"1", "ok", [2]float64{0, 20}, [2]float64{0.6, 60}}), evalTime: "30m", fires: true},
	})
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main", "endpoint": "1"}, []promtoolAlertCase{
		{name: "a backup nobody asks", series: series([]any{"0", "ok", [2]float64{0.6, 80}}, []any{"1", "ok", [2]float64{0, 80}}), evalTime: "30m"},
		{name: "a backup that never served", series: series(
			[]any{"0", "ok", [2]float64{0.6, 80}},
			[]any{"1", "unreachable", [2]float64{0.02, 80}}), evalTime: "30m", fires: true},
	})
}

// One contested answer is an incident: the rule fires at once, and clears ten
// minutes after the last.
func TestClientKeyChainContestedEvaluates(t *testing.T) {
	t.Parallel()
	rule := clientKeyRegistrationRule(t, "client-key-chain-contested")
	contested := func(runs ...[2]float64) map[string]string {
		name, values := clientKeyChainSeries("1", "contested", runs...)
		return map[string]string{name: values}
	}
	evaluateAlertRuleWithPromtool(t, rule, "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "never", series: contested([2]float64{0, 80}), evalTime: "30m"},
		{name: "once, at minute 20", series: contested([2]float64{0, 39}, [2]float64{0.05, 1}, [2]float64{0, 40}), evalTime: "22m", fires: true},
		{name: "half an hour later", series: contested([2]float64{0, 39}, [2]float64{0.05, 1}, [2]float64{0, 80}), evalTime: "50m"},
	})
}
