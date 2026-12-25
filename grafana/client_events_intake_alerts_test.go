package main

import (
	"fmt"
	"strings"
	"testing"
)

// One api process's urnetwork_onboarding_client_events_total series for a
// platform, name, outcome and reason.
func clientEventsSeries(instance string, platform string, name string, outcome string, reason string) string {
	return fmt.Sprintf(
		`urnetwork_onboarding_client_events_total{env="main",service="api",block="g1",host="h1",instance=%q,job="api",platform=%q,name=%q,outcome=%q,reason=%q}`,
		instance, platform, name, outcome, reason,
	)
}

// The intake rules (owner, 2026-11-30): POST /client/events answers a refused
// event with 200 and lists it as rejected, so nothing outside the api saw the
// Windows app's every event refused for weeks. Three warnings over the api's
// per-process counter, never a page: a platform's rejected share, a platform
// whose accepted events stop, and one event name a platform sends that is
// nearly all rejected.
func TestClientEventsIntakeRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/client-events-intake.yml")
	group, ok := groups["client-events-intake"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 3 {
		t.Fatalf("client-events-intake group = %+v", group)
	}
	const counter = "urnetwork_onboarding_client_events_total"
	firstCount := func(selector string, window string) string {
		series := counter + selector
		return "(increase(" + series + "[" + window + "]) and " + series + " offset " + window + ") or " + series
	}
	all := `{instance!=""}`
	rejected := `{instance!="",outcome="rejected"}`
	accepted := `{instance!="",outcome=~"accepted|deduplicated"}`
	platformShare := "(sum by (env, platform) (" + firstCount(rejected, "6h") + ") / sum by (env, platform) (" + firstCount(all, "6h") + "))"
	cases := []struct {
		uid       string
		title     string
		expr      string
		threshold float64
		forValue  string
		// what the summary must name
		names []string
	}{
		{
			uid:   "client-events-refused-share",
			title: "ClientEventsRefusedShareHigh",
			expr: platformShare +
				" and on (env, platform) (sum by (env, platform) (" + firstCount(all, "6h") + ") >= 40)",
			threshold: 0.25,
			forValue:  "15m",
			names:     []string{"{{ $labels.platform }}", "{{ $labels.env }}", "{{ $values.A }}", "6 hours", "final"},
		},
		{
			uid:   "client-events-intake-stopped",
			title: "ClientEventsIntakeStopped",
			expr: "((sum by (env, platform) (increase(" + counter + accepted + "[1d] offset 6h)) >= 200)" +
				" unless on (env, platform) (sum by (env, platform) (" + firstCount(accepted, "6h") + ") > 0))" +
				" and on (env) (count by (env) (" + counter + all + ") > 0)",
			threshold: 0,
			forValue:  "0s",
			names:     []string{"{{ $labels.platform }}", "{{ $labels.env }}", "{{ $values.A }}", "6 hours"},
		},
		{
			uid:   "client-events-name-refused",
			title: "ClientEventsNameRefused",
			expr: "((sum by (env, platform, name) (" + firstCount(rejected, "1d") + ") / sum by (env, platform, name) (" + firstCount(all, "1d") + "))" +
				" and on (env, platform, name) (sum by (env, platform, name) (" + firstCount(all, "1d") + ") >= 20))" +
				" unless on (env, platform) (" + platformShare + " > 0.25)",
			threshold: 0.9,
			forValue:  "15m",
			names:     []string{"{{ $labels.name }}", "{{ $labels.platform }}", "{{ $labels.env }}", "{{ $values.A }}", "unknown"},
		},
	}
	for _, c := range cases {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["severity"] != "warn" || rule.Labels["service"] != "client-events" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		// no data is a counter with no series: the pipeline or the api is
		// down, which other rules own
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
		for _, name := range c.names {
			if !strings.Contains(rule.Annotations["summary"], name) {
				t.Errorf("%s summary does not name %s: %q", c.uid, name, rule.Annotations["summary"])
			}
		}
	}
}

// The rejected share on synthetic counters at 10-minute samples, read at 48
// hours: quiet for a healthy platform, under the 40-event floor, and under
// 25%; firing for a platform whose events are all rejected, and for one whose
// rejections are a new process's first counts, which a plain increase reads as
// none. A series without a per-process instance is not read.
func TestClientEventsRefusedShareEvaluates(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/client-events-intake.yml")
	rule := provisionedAlertRuleByUID(t, groups["client-events-intake"], "client-events-refused-share")
	acceptedWindows := clientEventsSeries("i-1", "windows", "connect.first", "accepted", "none")
	rejectedWindows := clientEventsSeries("i-1", "windows", "onboarding.step.shown", "rejected", "bad_locale")
	cases := []promtoolAlertCase{
		{name: "a healthy platform", series: map[string]string{acceptedWindows: "0+1x300"}, evalTime: "48h"},
		{name: "every event rejected", series: map[string]string{rejectedWindows: "0+2x300"}, evalTime: "48h", fires: true},
		{name: "rejections under the floor", series: map[string]string{rejectedWindows: "0+0.1x300"}, evalTime: "48h"},
		{name: "a fifth rejected", series: map[string]string{acceptedWindows: "0+4x300", rejectedWindows: "0+1x300"}, evalTime: "48h"},
		{name: "a third rejected", series: map[string]string{acceptedWindows: "0+2x300", rejectedWindows: "0+1x300"}, evalTime: "48h", fires: true},
		{name: "a new process's rejections, its series an hour old", series: map[string]string{
			acceptedWindows: "0+0x300",
			clientEventsSeries("i-2", "windows", "onboarding.step.shown", "rejected", "bad_locale"): "_x282 50x18",
		}, evalTime: "48h", fires: true},
		{name: "an old process's rejections, none in the window", series: map[string]string{
			acceptedWindows: "0+1x300",
			clientEventsSeries("i-3", "windows", "onboarding.step.shown", "rejected", "bad_locale"): "500x300",
		}, evalTime: "48h"},
		{name: "a series without an instance", series: map[string]string{
			`urnetwork_onboarding_client_events_total{env="main",service="api",platform="windows",name="connect.first",outcome="rejected",reason="bad_locale"}`: "0+2x300",
		}, evalTime: "48h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "10m", map[string]string{"env": "main", "platform": "windows"}, cases)
}

// A stop of accepted events on synthetic counters at 10-minute samples, read
// at 48 hours: quiet while events keep coming, when the last one is 4 hours
// old, for a platform under 200 a day, when the counter has no series at all,
// and when a restarted process's first counts are the window's only intake
// (a plain increase reads none); firing when a platform with 288 a day
// stopped 8 hours ago, and when its events are all rejected now.
func TestClientEventsIntakeStoppedEvaluates(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/client-events-intake.yml")
	rule := provisionedAlertRuleByUID(t, groups["client-events-intake"], "client-events-intake-stopped")
	accepted := clientEventsSeries("i-1", "android", "onboarding.step.shown", "accepted", "none")
	cases := []promtoolAlertCase{
		{name: "steady intake", series: map[string]string{accepted: "0+2x300"}, evalTime: "48h"},
		{name: "stopped 8 hours ago", series: map[string]string{accepted: "0+2x240 480x60"}, evalTime: "48h", fires: true},
		{name: "the last event 4 hours ago", series: map[string]string{accepted: "0+2x264 528x36"}, evalTime: "48h"},
		{name: "under the daily floor, stopped", series: map[string]string{accepted: "0+0.2x240 48x60"}, evalTime: "48h"},
		{name: "no series at all now", series: map[string]string{accepted: "0+2x240 _x60"}, evalTime: "48h"},
		{name: "a restart's first counts", series: map[string]string{
			accepted: "0+2x246 _x54",
			clientEventsSeries("i-2", "android", "onboarding.step.shown", "accepted", "none"): "_x282 3x18",
		}, evalTime: "48h"},
		{name: "every event rejected now", series: map[string]string{
			accepted: "0+2x240 480x60",
			clientEventsSeries("i-1", "android", "onboarding.step.shown", "rejected", "bad_prop"): "0x240 0+2x60",
		}, evalTime: "48h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "10m", map[string]string{"env": "main", "platform": "android"}, cases)
}

// One name nearly all rejected on synthetic counters at 10-minute samples,
// read at 48 hours: firing for a name the schema does not know, which the
// platform's other events hide from the share rule; quiet under 20 a day,
// for a name only half rejected, and when the whole platform is over the
// share rule's threshold, which already warns.
func TestClientEventsNameRefusedEvaluates(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/client-events-intake.yml")
	rule := provisionedAlertRuleByUID(t, groups["client-events-intake"], "client-events-name-refused")
	acceptedAndroid := clientEventsSeries("i-1", "android", "onboarding.step.shown", "accepted", "none")
	unknownRejected := clientEventsSeries("i-1", "android", "unknown", "rejected", "unknown_name")
	declinedAccepted := clientEventsSeries("i-1", "android", "offer.declined", "accepted", "none")
	declinedRejected := clientEventsSeries("i-1", "android", "offer.declined", "rejected", "bad_prop")
	cases := []promtoolAlertCase{
		{name: "a name the schema does not know", series: map[string]string{acceptedAndroid: "0+10x300", unknownRejected: "0+1x300"}, evalTime: "48h", fires: true},
		{name: "under the daily floor", series: map[string]string{acceptedAndroid: "0+10x300", unknownRejected: "0+0.1x300"}, evalTime: "48h"},
		{name: "a name half rejected", series: map[string]string{acceptedAndroid: "0+10x300", declinedAccepted: "0+1x300", declinedRejected: "0+1x300"}, evalTime: "48h"},
		{name: "the whole platform rejected", series: map[string]string{unknownRejected: "0+5x300", acceptedAndroid: "0+1x300"}, evalTime: "48h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "10m", map[string]string{"env": "main", "platform": "android", "name": "unknown"}, cases)
}
