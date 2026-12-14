package main

import (
	"encoding/json"
	"fmt"
	"math"
	"os"
	"strings"
	"testing"
	"time"
)

// Owner decision 2026-12-14, "Alert + sampled log": the share alerts watch for
// an unreachable Redis node, and missed the 2026-12-13 regression of the Redis
// pools, which accepted 1.04M credentials without their revocation check in
// 19.8 hours, 3.8 times the same hours a day before, at most 0.86% of
// connect's record checks. SessionChecksUncheckedRising warns on the absolute
// rise: a service's last hour against the same hour a week before.
func TestSessionChecksUncheckedRisingShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/session-auth.yml")
	group, ok := groups["session-auth"]
	if !ok {
		t.Fatal("no session-auth group")
	}
	rule := provisionedAlertRuleByUID(t, group, "session-checks-unchecked-rising")
	if rule.Title != "SessionChecksUncheckedRising" || rule.Labels["severity"] != "warn" || rule.For != "90m" {
		t.Errorf("title, severity and for = %s %s %s", rule.Title, rule.Labels["severity"], rule.For)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("noDataState/execErrState = %s/%s", rule.NoDataState, rule.ExecErrState)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatal("wants a mimir query and one threshold")
	}
	// the query reads a week and an hour back
	if from := rule.Data[0].RelativeTimeRange.From; from < 7*24*3600+3600 {
		t.Errorf("the rule reads %d s, less than a week and an hour", from)
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 3 {
		t.Errorf("threshold = %s %v, want gt 3", evaluator.Type, evaluator.Params)
	}
	expr := rule.Data[0].Model.Expr
	for _, read := range []string{
		"increase(urnetwork_session_check_unavailable_total[1h]))",
		"increase(urnetwork_session_check_unavailable_total[1h] offset 1w))",
		`increase(urnetwork_session_check_unavailable_total{service="connect"}[1h])) > 10000`,
		`increase(urnetwork_session_check_unavailable_total{service!="connect"}[1h])) > 2000`,
		"and on (env, service)",
		"clamp_min(",
	} {
		if !strings.Contains(expr, read) {
			t.Errorf("the rule does not read %s: %s", read, expr)
		}
	}
	// one alert per service
	if strings.Count(expr, "sum by (env, service)") != 5 {
		t.Errorf("the rule does not group every term by env and service: %s", expr)
	}
	summary := rule.Annotations["summary"]
	for _, word := range []string{"{{ $labels.service }}", "{{ $values.A }}", "a week before", "bringyourctl log unchecked-audit", "7 days"} {
		if !strings.Contains(summary, word) {
			t.Errorf("the summary does not say %q: %s", word, summary)
		}
	}
}

// Main's counter by service, from the fixture of 5-minute increments.
type sessionUncheckedFixture struct {
	StepSeconds int                     `json:"step_seconds"`
	Replay1213  sessionUncheckedHistory `json:"replay_1213"`
	NormalWeek  sessionUncheckedHistory `json:"normal_week"`
}

type sessionUncheckedHistory struct {
	Zero  time.Time `json:"zero"`
	Spans []struct {
		Start      time.Time            `json:"start"`
		Increments map[string][]float64 `json:"increments"`
	} `json:"spans"`
}

func loadSessionUncheckedFixture(t *testing.T) *sessionUncheckedFixture {
	t.Helper()
	data, err := os.ReadFile("testdata/session_unchecked_acceptances.json")
	if err != nil {
		t.Fatal(err)
	}
	var fixture sessionUncheckedFixture
	if err := json.Unmarshal(data, &fixture); err != nil {
		t.Fatal(err)
	}
	if fixture.StepSeconds != 300 {
		t.Fatalf("the fixture's step is %d s", fixture.StepSeconds)
	}
	return &fixture
}

// The series of each service in the history, one sample a step from its zero:
// a counter through each span, no samples between spans.
func (self *sessionUncheckedHistory) series(t *testing.T, stepSeconds int) map[string]string {
	t.Helper()
	step := time.Duration(stepSeconds) * time.Second
	serviceIncrements := map[string][]float64{}
	for _, span := range self.Spans {
		startIndex := int(span.Start.Sub(self.Zero) / step)
		for service, increments := range span.Increments {
			previous := serviceIncrements[service]
			if len(previous) == 0 && startIndex != 0 {
				t.Fatalf("the first span starts %d steps after the zero", startIndex)
			}
			if 0 < len(previous) {
				if startIndex < len(previous) {
					t.Fatalf("a span starts at step %d, before the last span's end at %d", startIndex, len(previous))
				}
				for len(previous) < startIndex-1 {
					previous = append(previous, math.NaN())
				}
				// the span's first sample, at its start
				previous = append(previous, 0)
			}
			serviceIncrements[service] = append(previous, increments...)
		}
	}
	series := map[string]string{}
	for service, increments := range serviceIncrements {
		name := fmt.Sprintf(`urnetwork_session_check_unavailable_total{env="main",service=%q,block="g1",host="h1",instance="i1",path="lease",credential="client"}`, service)
		series[name] = edgeLbCounter(increments, 0)
	}
	return series
}

// The promtool time of a clock time in the history.
func (self *sessionUncheckedHistory) at(t *testing.T, clock string) string {
	t.Helper()
	at, err := time.Parse(time.RFC3339, clock)
	if err != nil {
		t.Fatal(err)
	}
	since := at.Sub(self.Zero)
	if since < 0 || since%time.Minute != 0 {
		t.Fatalf("%s is not a whole minute after the history's zero", clock)
	}
	return fmt.Sprintf("%dm", int(since/time.Minute))
}

// The replay of 2026-12-13 07:52Z to 12-14 03:40Z, with the same hours of the
// week before, at Main's 5-minute increments and grafana's 1-minute
// evaluations. connect's hour is over 3 times the week before's and over
// 10,000 from about 12:10Z, and the alert fires 90 minutes later, by 13:45Z:
// about 6 hours after the roll at 07:51Z, and 4h45m before the health round
// that found the regression. It holds through the busy hours, up to 48 times
// the week before, until the rise falls under the floor at about 21:45Z, and
// fires again overnight from about 00:20Z. The api rises to 1,900 an hour, under
// its floor. Before the roll, in the roll's own reconnect wave and while
// pending, nothing fires.
func TestSessionChecksUncheckedRisingReplay1213(t *testing.T) {
	fixture := loadSessionUncheckedFixture(t)
	history := fixture.Replay1213
	series := history.series(t, fixture.StepSeconds)
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/session-auth.yml")["session-auth"], "session-checks-unchecked-rising")
	connect := map[string]string{"env": "main", "service": "connect"}
	at := func(clocks ...string) []string {
		times := []string{}
		for _, clock := range clocks {
			times = append(times, history.at(t, clock))
		}
		return times
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", connect, []promtoolAlertCase{
		{
			name:           "quiet before the roll, through its reconnect wave, and while pending",
			series:         series,
			seriesInterval: "5m",
			evalTimes:      at("2026-12-13T06:00:00Z", "2026-12-13T07:50:00Z", "2026-12-13T08:30:00Z", "2026-12-13T10:00:00Z", "2026-12-13T12:00:00Z", "2026-12-13T13:30:00Z"),
			alerts:         []map[string]string{},
		},
		{
			name:           "connect fires from 13:40Z through the busy hours",
			series:         series,
			seriesInterval: "5m",
			evalTimes:      at("2026-12-13T13:45:00Z", "2026-12-13T14:30:00Z", "2026-12-13T15:30:00Z", "2026-12-13T17:00:00Z", "2026-12-13T18:30:00Z", "2026-12-13T20:00:00Z", "2026-12-13T21:30:00Z"),
			fires:          true,
		},
		{
			name:           "connect alone at the api's busiest hour",
			series:         series,
			seriesInterval: "5m",
			evalTimes:      at("2026-12-13T16:02:00Z"),
			fires:          true,
		},
		{
			name:           "resolved under the floor, then again from 00:20Z",
			series:         series,
			seriesInterval: "5m",
			evalTimes:      at("2026-12-13T23:00:00Z"),
			alerts:         []map[string]string{},
		},
		{
			name:           "connect fires again overnight",
			series:         series,
			seriesInterval: "5m",
			evalTimes:      at("2026-12-14T00:30:00Z", "2026-12-14T01:30:00Z"),
			fires:          true,
		},
	})
}

// A normal week does not fire: Main from 2026-12-04 22:00Z to 12-11 22:00Z,
// the week before the 12-11 22:15Z pool timeout bursts the regression's fix
// was made for, evaluated every 15 minutes against its week before. The
// counter fell tenfold on 12-03, so until 12-10 the week before ran higher;
// from 12-10 the week before is at the same level. The week's bursts over 3
// times their week before and over the floor last at most about an hour
// (connect 12-06 00:05Z; the api's 105 minutes from 12-05 23:20Z stay under
// its floor of 2,000 but for minutes), under the 90-minute hold.
func TestSessionChecksUncheckedRisingQuietOnANormalWeek(t *testing.T) {
	fixture := loadSessionUncheckedFixture(t)
	history := fixture.NormalWeek
	series := history.series(t, fixture.StepSeconds)
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/session-auth.yml")["session-auth"], "session-checks-unchecked-rising")
	start, err := time.Parse(time.RFC3339, "2026-12-04T22:00:00Z")
	if err != nil {
		t.Fatal(err)
	}
	evalTimes := []string{}
	for at := start; !at.After(start.Add(7 * 24 * time.Hour)); at = at.Add(15 * time.Minute) {
		evalTimes = append(evalTimes, history.at(t, at.Format(time.RFC3339)))
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "a normal week", series: series, seriesInterval: "5m", evalTimes: evalTimes, alerts: []map[string]string{}},
	})
}

// The rule on synthetic hours: a service's counter at one rate for a week and
// two hours, another rate for some minutes after it, then the first again,
// read 1-minute samples at a time.
func TestSessionChecksUncheckedRisingEvaluate(t *testing.T) {
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/session-auth.yml")["session-auth"], "session-checks-unchecked-rising")
	const before = 7*24*60 + 120
	counter := func(perHour float64, thenPerHour float64, minutes int, afterMinutes int) string {
		perMinute := perHour / 60
		thenPerMinute := thenPerHour / 60
		values := []string{fmt.Sprintf("0+%gx%d", perMinute, before)}
		total := perMinute * before
		values = append(values, fmt.Sprintf("%g+%gx%d", total+thenPerMinute, thenPerMinute, minutes-1))
		total += thenPerMinute * float64(minutes)
		if 0 < afterMinutes {
			values = append(values, fmt.Sprintf("%g+%gx%d", total+perMinute, perMinute, afterMinutes-1))
		}
		return strings.Join(values, " ")
	}
	series := func(service string) string {
		return fmt.Sprintf(`urnetwork_session_check_unavailable_total{env="main",service=%q,block="g1",host="h1",instance="i1",path="lease",credential="client"}`, service)
	}
	after := func(minutes int) string {
		return fmt.Sprintf("%dm", before+minutes)
	}
	connect := map[string]string{"env": "main", "service": "connect"}
	evaluateAlertRuleWithPromtool(t, rule, "1m", connect, []promtoolAlertCase{
		// the last hour is over 3 times the week before's from minute 41, over
		// the floor from minute 21: firing from about minute 131
		{name: "connect at 4 times its week before, pending", series: map[string]string{series("connect"): counter(5000, 20000, 240, 0)}, evalTime: after(120)},
		{name: "connect at 4 times its week before", series: map[string]string{series("connect"): counter(5000, 20000, 240, 0)}, evalTime: after(140), evalTimes: []string{after(200), after(239)}, fires: true},
		{name: "connect at 4 times its week before, under its floor", series: map[string]string{series("connect"): counter(2000, 8000, 240, 0)}, evalTime: after(200)},
		{name: "connect at 2.5 times its week before", series: map[string]string{series("connect"): counter(5000, 12500, 240, 0)}, evalTime: after(200)},
		// over 3 times its week before from minute 7 to about minute 83
		{name: "a 30-minute burst of 20 times the week before", series: map[string]string{series("connect"): counter(5000, 100000, 30, 210)}, evalTime: after(40), evalTimes: []string{after(80), after(90), after(100), after(120), after(160), after(200)}},
		{name: "the api at 4 times its week before, over its floor", series: map[string]string{series("api"): counter(600, 2400, 240, 0)}, evalTime: after(200), alerts: []map[string]string{{"env": "main", "service": "api"}}},
		{name: "the api at 4 times its week before, under its floor", series: map[string]string{series("api"): counter(400, 1600, 240, 0)}, evalTime: after(200)},
	})
	// a service with no series a week before counts its week before as one
	fresh := fmt.Sprintf("_x%d 0+%gx%d", before, 3000.0/60, 240)
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "service": "proxy"}, []promtoolAlertCase{
		{name: "a service with no series a week before, pending", series: map[string]string{series("proxy"): fresh}, evalTime: after(60)},
		{name: "a service with no series a week before", series: map[string]string{series("proxy"): fresh}, evalTime: after(200), fires: true},
	})
}
