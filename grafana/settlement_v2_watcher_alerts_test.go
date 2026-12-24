package main

import (
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

type settlementV2WatcherRule struct {
	snValidatorRule `yaml:",inline"`
	IsPaused        *bool `yaml:"isPaused"`
}

func settlementV2WatcherRules(t *testing.T) []settlementV2WatcherRule {
	t.Helper()
	// Read the actual embedded provisioning input, not a separate fixture:
	// before these rules existed, a stopped watcher could never raise an alert.
	data, err := alertingFs.ReadFile("alerting/settlement-v2-watcher.yml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		APIVersion int `yaml:"apiVersion"`
		Groups     []struct {
			OrgID    int                       `yaml:"orgId"`
			Name     string                    `yaml:"name"`
			Folder   string                    `yaml:"folder"`
			Interval string                    `yaml:"interval"`
			Rules    []settlementV2WatcherRule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	if document.APIVersion != 1 || len(document.Groups) != 1 {
		t.Fatalf("watcher provisioning version/groups = %d/%d, want 1/1", document.APIVersion, len(document.Groups))
	}
	group := document.Groups[0]
	if group.OrgID != 1 || group.Name != "sn-settlement-v2-watcher" || group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Fatalf("watcher alert group = %+v", group)
	}
	if len(group.Rules) != 3 {
		t.Fatalf("watcher alerts = %d, want separate no-run, no-success and timelock call rules", len(group.Rules))
	}
	return group.Rules
}

// The rule that pages on each call the governance timelock schedules.
const settlementV2TimelockCallScheduledUid = "sn-settlement-v2-timelock-call-scheduled"

// XOps SN-MAINNET-SETTLEMENT-V2-WATCHER.md specifies these two independent
// age limits after pool registration. The recorder emits Unix seconds;
// Planetoid's textfile collector adds env=main, host=planetoid, job=node.
func TestSettlementV2WatcherAlertsUsePublishedTimestampsAndLimits(t *testing.T) {
	required := map[string]struct {
		metric    string
		threshold float64
	}{
		"sn-settlement-v2-watcher-no-run":     {"last_run_timestamp_seconds", 7200},
		"sn-settlement-v2-watcher-no-success": {"last_success_timestamp_seconds", 10800},
	}
	for _, rule := range settlementV2WatcherRules(t) {
		if rule.UID == settlementV2TimelockCallScheduledUid {
			continue
		}
		want, ok := required[rule.UID]
		if !ok {
			t.Errorf("unexpected or duplicate watcher rule %q", rule.UID)
			continue
		}
		delete(required, rule.UID)
		if rule.Condition != "B" || len(rule.Data) != 2 || rule.Data[0].RefID != "A" || rule.Data[1].RefID != "B" {
			t.Errorf("%s must threshold query A in expression B", rule.UID)
			continue
		}
		query, condition := rule.Data[0], rule.Data[1]
		if query.DatasourceUID != "warp-mimir" || condition.DatasourceUID != "__expr__" {
			t.Errorf("%s must query the normal warp-mimir datasource", rule.UID)
		}
		// No > 0 filter: zero means the watcher has never succeeded, and must
		// stay an old timestamp rather than disappear from the age check.
		wantExpr := `time() - max(sn_settlement_v2_watcher_` + want.metric + `{env="main",host="planetoid",job="node"})`
		if query.Model.Expr != wantExpr {
			t.Errorf("%s query = %q, want %q", rule.UID, query.Model.Expr, wantExpr)
		}
		conditions := condition.Model.Conditions
		if len(conditions) != 1 || conditions[0].Evaluator.Type != "gt" || len(conditions[0].Evaluator.Params) != 1 || conditions[0].Evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %+v, want gt %v seconds", rule.UID, conditions, want.threshold)
		}
	}
	if len(required) != 0 {
		t.Errorf("missing watcher failure modes: %v", required)
	}
}

func TestSettlementV2WatcherAlertsPageOnMissingData(t *testing.T) {
	for _, rule := range settlementV2WatcherRules(t) {
		if rule.UID == settlementV2TimelockCallScheduledUid {
			// its missing data is the age rules' to report
			continue
		}
		if rule.NoDataState != "Alerting" || rule.ExecErrState != "Error" {
			t.Errorf("%s must alert on missing telemetry and preserve query errors", rule.UID)
		}
		if rule.Labels["service"] != "sn-settlement-v2-watcher" || rule.Labels["severity"] != "page" {
			t.Errorf("%s routing labels = %v", rule.UID, rule.Labels)
		}
		if rule.IsPaused == nil || *rule.IsPaused || rule.For != "0s" {
			t.Errorf("%s must evaluate without an extra hold after the specified age limit", rule.UID)
		}
		if rule.Title == "" || rule.Annotations["summary"] == "" {
			t.Errorf("%s is missing its title or operator summary", rule.UID)
		}
	}
}

// Incident 2026-11-05 stopgap, item 16 of the chain key hardening: a call the
// governance timelock schedules can run 72 h later, and those hours are the time
// to cancel it. Before this rule it paged only as a watcher run with no success for
// three hours. xops record-run.sh counts the pending chain alarm's scheduled calls.
func TestSettlementV2TimelockCallScheduledPagesByName(t *testing.T) {
	var found *settlementV2WatcherRule
	rules := settlementV2WatcherRules(t)
	for i := range rules {
		if rules[i].UID == settlementV2TimelockCallScheduledUid {
			found = &rules[i]
		}
	}
	if found == nil {
		t.Fatalf("no rule %s", settlementV2TimelockCallScheduledUid)
	}
	rule := *found
	if rule.Title != "SettlementV2TimelockCallScheduled" {
		t.Errorf("title %q", rule.Title)
	}
	if rule.Condition != "B" || len(rule.Data) != 2 || rule.Data[0].RefID != "A" || rule.Data[1].RefID != "B" {
		t.Fatalf("%s must threshold query A in expression B", rule.UID)
	}
	query, condition := rule.Data[0], rule.Data[1]
	if query.DatasourceUID != "warp-mimir" || condition.DatasourceUID != "__expr__" {
		t.Errorf("%s must query the normal warp-mimir datasource", rule.UID)
	}
	wantExpr := `max(sn_settlement_v2_chain_alarm_timelock_calls_scheduled{env="main",host="planetoid",job="node"})`
	if query.Model.Expr != wantExpr {
		t.Errorf("%s query = %q, want %q", rule.UID, query.Model.Expr, wantExpr)
	}
	conditions := condition.Model.Conditions
	if len(conditions) != 1 || conditions[0].Evaluator.Type != "gt" || len(conditions[0].Evaluator.Params) != 1 || conditions[0].Evaluator.Params[0] != 0 {
		t.Errorf("%s threshold = %+v, want gt 0 calls", rule.UID, conditions)
	}
	// Missing data is quiet: a recorder older than the gauge, or a stopped
	// watcher, is the age rules' to report. Query errors stay errors.
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("%s no data %q, errors %q", rule.UID, rule.NoDataState, rule.ExecErrState)
	}
	if rule.Labels["service"] != "sn-settlement-v2-watcher" || rule.Labels["severity"] != "page" {
		t.Errorf("%s routing labels = %v", rule.UID, rule.Labels)
	}
	if rule.IsPaused == nil || *rule.IsPaused || rule.For != "0s" {
		t.Errorf("%s must page at once and not be paused", rule.UID)
	}
	if summary := rule.Annotations["summary"]; !strings.Contains(summary, "cancel") || !strings.Contains(summary, "72") {
		t.Errorf("%s summary %q must say the call can be cancelled within its 72 h", rule.UID, summary)
	}
}

func TestSettlementV2TimelockCallScheduledEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/settlement-v2-watcher.yml")
	rule := provisionedAlertRuleByUID(t, groups["sn-settlement-v2-watcher"], settlementV2TimelockCallScheduledUid)
	series := func(values string) map[string]string {
		return map[string]string{`sn_settlement_v2_chain_alarm_timelock_calls_scheduled{env="main",host="planetoid",job="node"}`: values}
	}
	cases := []promtoolAlertCase{
		{name: "no pending alarm, or one with no scheduled call", series: series("0x40"), evalTime: "30m"},
		{name: "one scheduled call", series: series("0x9 1x30"), evalTime: "20m", fires: true},
		{name: "two scheduled calls in one alarm", series: series("2x40"), evalTime: "30m", fires: true},
		{name: "the operator reviewed and removed the alarm", series: series("1x9 0x30"), evalTime: "30m"},
		{name: "no series yet: a recorder older than the gauge", series: map[string]string{`sn_settlement_v2_watcher_last_run_success{env="main",host="planetoid",job="node"}`: "1x40"}, evalTime: "30m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}
