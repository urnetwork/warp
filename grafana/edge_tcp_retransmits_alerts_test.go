package main

import (
	"fmt"
	"math"
	"strings"
	"testing"
)

// The service edges' tcp retransmit rule (alerting/edge-tcp-retransmits.yml)
// answers the carrier loss of 2026-12-22 22:45Z: the edges resent three times
// their usual segments and nothing alerted. The histories below are
// synthetic, shaped like the levels the rule's comment names.
const edgeTcpRetransmitsAlertsFile = "alerting/edge-tcp-retransmits.yml"

// The group's evaluation interval.
const edgeTcpRetransmitsAlertInterval = "1m"

// The rule's service edges.
var edgeTcpRetransmitsHosts = []string{
	"by-us-fmt-5-edge-0", "by-us-fmt-5-edge-1", "by-us-fmt-5-edge-3",
	"by-us-fmt-5-edge-4", "by-us-fmt-5-edge-7", "by-us-fmt-5-edge-8",
}

func edgeTcpRetransmitsRule(t *testing.T) provisionedAlertRule {
	t.Helper()
	groups := loadProvisionedAlertGroups(t, edgeTcpRetransmitsAlertsFile)
	group, ok := groups["edge-tcp-retransmits"]
	if !ok || len(groups) != 1 || len(group.Rules) != 1 {
		t.Fatalf("%s wants one group edge-tcp-retransmits with one rule", edgeTcpRetransmitsAlertsFile)
	}
	if group.Folder != "urnetwork alerts" || group.Interval != edgeTcpRetransmitsAlertInterval {
		t.Errorf("folder/interval = %q/%q, want urnetwork alerts/%s", group.Folder, group.Interval, edgeTcpRetransmitsAlertInterval)
	}
	return provisionedAlertRuleByUID(t, group, "edge-tcp-retransmits-high")
}

// The query, threshold and pending period, and what the alert tells its
// reader to do: check the carrier path first, and leave the services alone.
// Runs without promtool.
func TestEdgeTcpRetransmitsHighShape(t *testing.T) {
	rule := edgeTcpRetransmitsRule(t)
	if rule.Title != "EdgeTcpRetransmitsHigh" {
		t.Errorf("title = %q", rule.Title)
	}
	if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatal("wants a query and one threshold condition")
	}
	if rule.Data[0].DatasourceUID != "warp-mimir" {
		t.Errorf("reads %q, want warp-mimir", rule.Data[0].DatasourceUID)
	}
	counter := `node_netstat_Tcp_RetransSegs{job="node",host=~"by-us-fmt-5-edge-[013478]"}`
	days := []string{}
	for day := 1; day <= 7; day++ {
		days = append(days, fmt.Sprintf(`label_replace(sum by (env) (rate(%s[1h] offset %dd)), "day", "%d", "", "")`, counter, day, day))
	}
	want := fmt.Sprintf(`sum by (env) (rate(%s[5m])) / quantile by (env) (0.5, %s)`, counter, strings.Join(days, " or "))
	if expr := rule.Data[0].Model.Expr; expr != want {
		t.Errorf("expr = %s\nwant %s", expr, want)
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 2 {
		t.Errorf("threshold = %s %v, want gt 2", evaluator.Type, evaluator.Params)
	}
	if rule.For != "10m" || rule.Labels["service"] != "edge-tcp-retransmits" || rule.Labels["severity"] != "page" {
		t.Errorf("for/labels = %s/%v, want 10m, service edge-tcp-retransmits and severity page", rule.For, rule.Labels)
	}
	// a host that ships no counters is the tcp-listen telemetry rule's
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("noDataState/execErrState = %s/%s, want OK/Error", rule.NoDataState, rule.ExecErrState)
	}
	description := rule.Annotations["description"]
	if !strings.HasPrefix(description, "Check the carrier path first") {
		t.Errorf("the description must begin with the carrier path: %q", description)
	}
	for _, part := range []string{"from an edge outward", "sized pings", "mtr", "Do not roll back services"} {
		if !strings.Contains(description, part) {
			t.Errorf("the description does not say %q: %q", part, description)
		}
	}
}

// Seconds between two samples of the synthetic counters.
const edgeTcpRetransmitsSampleSeconds = 60

// Each edge's counter over days of history, one sample a minute.
// perSecond gives the service edges' retransmits together at a minute since
// the start. extraHosts ship a counter of their own, a rate a second each.
func edgeTcpRetransmitsSeries(hours float64, perSecond func(minute int) float64, extraHosts map[string]float64) map[string]string {
	count := int(math.Round(hours*60)) + 1
	counter := func(rate func(minute int) float64) string {
		values := make([]float64, count)
		for k := 1; k < count; k++ {
			values[k] = values[k-1] + math.Round(rate(k)*edgeTcpRetransmitsSampleSeconds)
		}
		return egressSamples(values)
	}
	series := map[string]string{}
	add := func(host string, rate func(minute int) float64) {
		series[`node_netstat_Tcp_RetransSegs{env="main",job="node",host="`+host+`"}`] = counter(rate)
	}
	for _, host := range edgeTcpRetransmitsHosts {
		add(host, func(minute int) float64 { return perSecond(minute) / float64(len(edgeTcpRetransmitsHosts)) })
	}
	for host, rate := range extraHosts {
		add(host, func(int) float64 { return rate })
	}
	return series
}

// The rule on 8 days whose level follows the hour, 3,600 a second at night and
// 12,000 from 12:00 to 16:00, judged at 23:00 of the last day. 12-22's rise to
// 14,000 warns after 10 minutes, also when the three days before it were as
// bad and when only one earlier day is known. The usual day, its own fourfold
// rise at noon, twice the level for 8 minutes, 1.8 times it for hours, a rise
// on a database host alone, and a first day without a baseline are quiet.
func TestEdgeTcpRetransmitsHighEvaluate(t *testing.T) {
	rule := edgeTcpRetransmitsRule(t)
	usual := func(minute int) float64 {
		if hour := minute / 60 % 24; 12 <= hour && hour < 16 {
			return 12000
		}
		return 3600
	}
	// 191 hours are 7 days and 23 hours
	end := 191 * 60
	last := func(minutes int, level float64) func(minute int) float64 {
		return func(minute int) float64 {
			if end-minutes < minute {
				return level
			}
			return usual(minute)
		}
	}
	badNights := func(minute int) float64 {
		day, hour := minute/60/24, minute/60%24
		if 4 <= day && 20 <= hour {
			return 14000
		}
		return usual(minute)
	}
	cases := []promtoolAlertCase{
		{name: "the usual day, night and noon", series: edgeTcpRetransmitsSeries(191, usual, nil), evalTime: "191h", evalTimes: []string{"180h30m", "181h"}},
		{name: "14,000 for 8 minutes", series: edgeTcpRetransmitsSeries(191, last(8, 14000), nil), evalTime: "191h"},
		{name: "1.8 times for 3 hours", series: edgeTcpRetransmitsSeries(191, last(180, 6480), nil), evalTime: "191h"},
		{name: "a database host alone", series: edgeTcpRetransmitsSeries(191, usual, map[string]float64{"by-us-fmt-5-edge-2": 20000}), evalTime: "191h"},
		{name: "14,000 in the first day: no baseline", series: edgeTcpRetransmitsSeries(23, func(minute int) float64 {
			if 22*60 < minute {
				return 14000
			}
			return usual(minute)
		}, nil), evalTime: "23h"},
		{name: "12-22: 14,000 for 20 minutes", series: edgeTcpRetransmitsSeries(191, last(20, 14000), nil), evalTime: "191h", fires: true},
		{name: "the fourth bad night in a row", series: edgeTcpRetransmitsSeries(191, badNights, nil), evalTime: "191h", fires: true},
		{name: "14,000 on the second day", series: edgeTcpRetransmitsSeries(47, func(minute int) float64 {
			if 46*60 < minute {
				return 14000
			}
			return usual(minute)
		}, nil), evalTime: "47h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, edgeTcpRetransmitsAlertInterval, map[string]string{"env": "main"}, cases)
}
