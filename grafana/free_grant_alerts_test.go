package main

import (
	"strconv"
	"strings"
	"testing"
)

// The late daily free grant pages from the newest complete day any taskworker
// exports, 15 minutes before the previous day's grant ends, and says what is at
// stake, where to look and what is safe to run.
func TestFreeGrantLateRuleShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/free-grant.yml")
	group, ok := groups["free-grant"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 1 {
		t.Fatalf("free-grant group = %+v", group)
	}
	rule := provisionedAlertRuleByUID(t, group, "free-grant-late")
	if rule.Title != "FreeGrantLate" || rule.Labels["service"] != "free-grant" || rule.Labels["severity"] != "page" {
		t.Errorf("title and labels = %s %v", rule.Title, rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != "1m" {
		t.Errorf("noDataState/execErrState/for = %s/%s/%s", rule.NoDataState, rule.ExecErrState, rule.For)
	}
	summary := rule.Annotations["summary"]
	for _, want := range []string{"01:00Z", "refresh_free_transfer_balances", "transfer_balance_grant_progress", "bringyourctl refresh-transfer-balances", "never grants a network twice"} {
		if !strings.Contains(summary, want) {
			t.Errorf("the summary does not say %s: %q", want, summary)
		}
	}
}

// The 1,560 one-minute samples of a process's complete day, from minute 0, the
// start of a day: the day before is complete, then this day from minute
// completeAt.
func freeGrantCompleteDays(completeAt int) string {
	values := []string{}
	for minute := range 1560 {
		// the first day starts at minute 0, the next at minute 1440
		if minute < completeAt {
			values = append(values, "0")
		} else {
			values = append(values, strconv.Itoa(1440*60))
		}
	}
	return strings.Join(values, " ")
}

// The rule on one-minute samples. The day that starts at minute 1440 is quiet
// while it is young, fires from 00:46Z until it is complete, and is quiet when it
// was complete in time, when any process knows it is complete, and with no
// series.
func TestFreeGrantLateEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/free-grant.yml")
	rule := provisionedAlertRuleByUID(t, groups["free-grant"], "free-grant-late")
	series := func(instance string) string {
		return `urnetwork_free_grant_complete_day_start_timestamp_seconds{` + paymentDeliveryProcess("taskworker", instance) + `}`
	}
	cases := []promtoolAlertCase{
		{name: "complete in time", series: map[string]string{series("i-1"): freeGrantCompleteDays(1470)}, evalTimes: []string{"1439m", "1469m", "1484m", "1500m", "1550m"}},
		{name: "late, before the bound", series: map[string]string{series("i-1"): freeGrantCompleteDays(1510)}, evalTimes: []string{"1440m", "1485m"}},
		{name: "late", series: map[string]string{series("i-1"): freeGrantCompleteDays(1510)}, evalTimes: []string{"1487m", "1500m", "1509m"}, fires: true},
		{name: "late, then complete", series: map[string]string{series("i-1"): freeGrantCompleteDays(1510)}, evalTimes: []string{"1510m", "1550m"}},
		{name: "another process knows it is complete", series: map[string]string{
			series("i-1"): freeGrantCompleteDays(1560),
			series("i-2"): freeGrantCompleteDays(1465),
		}, evalTime: "1500m"},
		{name: "no series yet", series: map[string]string{
			`urnetwork_subscription_snapshot_timestamp_seconds{` + paymentDeliveryProcess("taskworker", "i-1") + `}`: "0+60x1559",
		}, evalTime: "1500m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}
