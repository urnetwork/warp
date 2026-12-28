package main

import (
	"fmt"
	"strings"
	"testing"
)

// Owner decision 3 of 2026-11-18 (server session/REVOKE-FINAL.md §15): a
// credential check that cannot reach Redis accepts the credential and counts
// it, and an alert fires on the rate; a mint that cannot reach Redis issues an
// untagged credential, counted and alerted the same way. The rules read the
// share of each service's checks (or mints), with a floor on the absolute
// rate, and stay quiet until the counters exist.
func TestSessionAuthRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/session-auth.yml")
	group, ok := groups["session-auth"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 5 {
		t.Fatalf("session-auth group = %+v", group)
	}
	for _, want := range []struct {
		uid, title, severity, holdFor string
		threshold                     float64
		reads                         []string
		floor                         string
	}{
		{"session-checks-unchecked", "SessionChecksUnchecked", "warn", "10m", 0.05,
			[]string{"urnetwork_session_check_unavailable_total[5m]", "urnetwork_jwt_state_record_checks_total[5m]"}, "> 1)"},
		{"session-checks-unchecked-severe", "SessionChecksUncheckedSevere", "page", "5m", 0.25,
			[]string{"urnetwork_session_check_unavailable_total[5m]", "urnetwork_jwt_state_record_checks_total[5m]"}, "> 10)"},
		{"session-mints-untagged", "SessionMintsUntagged", "warn", "10m", 0.01,
			[]string{"urnetwork_session_mint_untagged_total[5m]", `urnetwork_session_storage_seconds_count{operation="mint"}[5m]`}, "> 0.1)"},
	} {
		rule := provisionedAlertRuleByUID(t, group, want.uid)
		if rule.Title != want.title || rule.Labels["severity"] != want.severity || rule.For != want.holdFor {
			t.Errorf("%s title, severity and for = %s %s %s", want.uid, rule.Title, rule.Labels["severity"], rule.For)
		}
		// absent counters (before the emitting code runs) are not an outage
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s", want.uid, rule.NoDataState, rule.ExecErrState)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", want.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", want.uid, evaluator.Type, evaluator.Params, want.threshold)
		}
		expr := rule.Data[0].Model.Expr
		for _, read := range want.reads {
			if !strings.Contains(expr, read) {
				t.Errorf("%s does not read %s: %s", want.uid, read, expr)
			}
		}
		if !strings.Contains(expr, "and on (env, service)") || !strings.HasSuffix(strings.TrimSpace(expr), want.floor) {
			t.Errorf("%s does not floor the absolute rate with %s: %s", want.uid, want.floor, expr)
		}
		// grouping by env and service alone keeps one alert per service
		if strings.Count(expr, "sum by (env, service)") != 4 {
			t.Errorf("%s does not group every term by env and service: %s", want.uid, expr)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.service }}") {
			t.Errorf("%s summary does not name the service", want.uid)
		}
	}
}

// One service's checks at 1-minute samples, read at 30 minutes: the share of
// unchecked acceptances and its floor, held for the rule's for. Connect's
// standing 1.5-3.2% of record_unavailable (11-16..11-18) and a few seconds of
// dial-timeout burst stay quiet; a sustained partial outage fires.
func TestSessionChecksUncheckedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/session-auth.yml")
	const process = `env="main",service="connect",block="g1",host="h1",instance="i1"`
	// a counter at a constant rate per second, then another, switching at a
	// minute; 31 samples cover minutes 0 to 30
	counter := func(perSecond float64, fromMinute int, thenPerSecond float64) string {
		before := fmt.Sprintf("0+%gx%d", perSecond*60, fromMinute)
		after := fmt.Sprintf("%g+%gx%d", perSecond*60*float64(fromMinute)+thenPerSecond*60, thenPerSecond*60, 30-fromMinute-1)
		return before + " " + after
	}
	steady := func(perSecond float64) string { return counter(perSecond, 15, perSecond) }
	checks := `urnetwork_jwt_state_record_checks_total{` + process + `,caller="connect_h1",operation="validate",credential="client",outcome="record_valid"}`
	unchecked := `urnetwork_session_check_unavailable_total{` + process + `,path="lease",credential="client"}`
	// 30 seconds of every check unchecked at minute 20: 300,000 in one sample step
	burst := "0x19 300000x10"
	firing := map[string]string{"env": "main", "service": "connect"}

	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["session-auth"], "session-checks-unchecked"), "1m", firing, []promtoolAlertCase{
		{name: "connect's standing share of 2.6%", series: map[string]string{checks: steady(10000), unchecked: steady(260)}, evalTime: "30m"},
		{name: "a 30-second dial burst of every check", series: map[string]string{checks: steady(10000), unchecked: burst}, evalTime: "30m"},
		{name: "a partial outage at 10% since minute 5", series: map[string]string{checks: steady(10000), unchecked: counter(0, 5, 1000)}, evalTime: "30m", fires: true},
		{name: "the outage has held only 7 minutes", series: map[string]string{checks: steady(10000), unchecked: counter(0, 23, 1000)}, evalTime: "30m"},
		{name: "below the floor of 1 a second", series: map[string]string{checks: steady(5), unchecked: steady(0.5)}, evalTime: "30m"},
		{name: "unchecked acceptances with no record checks", series: map[string]string{unchecked: steady(5)}, evalTime: "30m", fires: true},
	})
	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["session-auth"], "session-checks-unchecked-severe"), "1m", firing, []promtoolAlertCase{
		{name: "a broad outage at 30% since minute 20", series: map[string]string{checks: steady(10000), unchecked: counter(0, 20, 3000)}, evalTime: "30m", fires: true},
		{name: "a partial outage at 10% pages no one", series: map[string]string{checks: steady(10000), unchecked: counter(0, 5, 1000)}, evalTime: "30m"},
		{name: "half of 10 checks a second is below the floor", series: map[string]string{checks: steady(10), unchecked: steady(5)}, evalTime: "30m"},
	})
}

// One service's mints at 1-minute samples, read at 30 minutes: more than 1%
// untagged for 10 minutes fires; a short fallback or one below the floor does
// not.
func TestSessionMintsUntaggedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/session-auth.yml")
	const process = `env="main",service="api",block="g1",host="h1",instance="i1"`
	counter := func(perSecond float64, fromMinute int, thenPerSecond float64) string {
		before := fmt.Sprintf("0+%gx%d", perSecond*60, fromMinute)
		after := fmt.Sprintf("%g+%gx%d", perSecond*60*float64(fromMinute)+thenPerSecond*60, thenPerSecond*60, 30-fromMinute-1)
		return before + " " + after
	}
	mints := `urnetwork_session_storage_seconds_count{` + process + `,operation="mint",outcome="success"}`
	// another operation is not a mint
	inventory := `urnetwork_session_storage_seconds_count{` + process + `,operation="inventory",outcome="success"}`
	untagged := `urnetwork_session_mint_untagged_total{` + process + `,kind="api_key_client"}`
	firing := map[string]string{"env": "main", "service": "api"}

	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["session-auth"], "session-mints-untagged"), "1m", firing, []promtoolAlertCase{
		{name: "2% of mints untagged since minute 5", series: map[string]string{mints: counter(380, 15, 380), untagged: counter(0, 5, 7.6)}, evalTime: "30m", fires: true},
		{name: "0.5% of mints untagged", series: map[string]string{mints: counter(380, 15, 380), untagged: counter(1.9, 15, 1.9)}, evalTime: "30m"},
		{name: "2% of mints, but measured against inventory reads too", series: map[string]string{mints: counter(380, 15, 380), inventory: counter(100000, 15, 100000), untagged: counter(0, 5, 7.6)}, evalTime: "30m", fires: true},
		{name: "every mint untagged below the floor of 0.1 a second", series: map[string]string{mints: counter(0.05, 15, 0.05), untagged: counter(0.05, 15, 0.05)}, evalTime: "30m"},
		{name: "a 3-minute fallback", series: map[string]string{mints: counter(380, 15, 380), untagged: "0x22 3420x7"}, evalTime: "30m"},
	})
}

// Owner 2026-12-15, "Merge B with 15 min" (server
// session/revocation_unchecked_cap.go): once a credential's revocation checks
// in a process have gone unanswered for fifteen minutes, each further
// unanswered check answers 503 and counts in
// urnetwork_session_check_unavailable_capped_total. SessionChecksCapped names
// the service and host: a Redis master down that long, or one host's Redis
// pool starved that long.
func TestSessionChecksCappedShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/session-auth.yml")
	rule := provisionedAlertRuleByUID(t, groups["session-auth"], "session-checks-capped")
	if rule.Title != "SessionChecksCapped" || rule.Labels["severity"] != "warn" || rule.For != "10m" {
		t.Errorf("title, severity and for = %s %s %s", rule.Title, rule.Labels["severity"], rule.For)
	}
	// absent counters (before the emitting code runs) are not an outage
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("noDataState/execErrState = %s/%s", rule.NoDataState, rule.ExecErrState)
	}
	if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatal("wants a mimir query and one threshold")
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0.05 {
		t.Errorf("threshold = %s %v, want gt 0.05", evaluator.Type, evaluator.Params)
	}
	expr := strings.TrimSpace(rule.Data[0].Model.Expr)
	if expr != "sum by (env, service, host) (rate(urnetwork_session_check_unavailable_capped_total[5m]))" {
		t.Errorf("expr = %s", expr)
	}
	summary := rule.Annotations["summary"]
	for _, word := range []string{"{{ $labels.service }}", "{{ $labels.host }}", "{{ $values.A }}", "15 minutes", "RedisNodeDown", "AppRedisPoolTimeouts"} {
		if !strings.Contains(summary, word) {
			t.Errorf("the summary does not say %q: %s", word, summary)
		}
	}
}

// One host's connect at 1-minute samples, read at 30 minutes: capped 503s held
// for 10 minutes over 0.05 a second fire for that host alone; a short burst, a
// trickle and another host's quiet process do not.
func TestSessionChecksCappedEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/session-auth.yml")
	counter := func(perSecond float64, fromMinute int, thenPerSecond float64) string {
		before := fmt.Sprintf("0+%gx%d", perSecond*60, fromMinute)
		after := fmt.Sprintf("%g+%gx%d", perSecond*60*float64(fromMinute)+thenPerSecond*60, thenPerSecond*60, 30-fromMinute-1)
		return before + " " + after
	}
	capped := func(host string, instance string) string {
		return `urnetwork_session_check_unavailable_capped_total{env="main",service="connect",block="g1",host="` + host + `",instance="` + instance + `",path="lease",credential="client"}`
	}
	starved := capped("h1", "i1")
	starvedToo := capped("h1", "i2")
	quiet := capped("h2", "i3")
	firing := map[string]string{"env": "main", "service": "connect", "host": "h1"}

	evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, groups["session-auth"], "session-checks-capped"), "1m", firing, []promtoolAlertCase{
		{name: "one host's pool starved past the cap since minute 5", series: map[string]string{starved: counter(0, 5, 2), quiet: counter(0, 15, 0)}, evalTime: "30m", fires: true},
		{name: "two processes of one host, each under the floor, together over it", series: map[string]string{starved: counter(0, 5, 0.03), starvedToo: counter(0, 5, 0.03)}, evalTime: "30m", fires: true},
		{name: "capped for 7 minutes only", series: map[string]string{starved: counter(0, 23, 2)}, evalTime: "30m"},
		{name: "a burst of 360 in one minute", series: map[string]string{starved: "0x22 360x7"}, evalTime: "30m"},
		{name: "a trickle of 0.02 a second", series: map[string]string{starved: counter(0.02, 15, 0.02)}, evalTime: "30m"},
		{name: "no capped checks", series: map[string]string{starved: counter(0, 15, 0), quiet: counter(0, 15, 0)}, evalTime: "30m"},
	})
}
