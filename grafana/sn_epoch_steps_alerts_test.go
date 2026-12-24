package main

import (
	"fmt"
	"strings"
	"testing"
	"time"
)

// The epoch step rules (2026-12-14, after epochs 7 to 10 failed with nothing
// said; server controller/st_publish_step_metrics.go) read only taskworker
// series on main, each through the newest report or a counter of every
// taskworker, page on what cannot wait and warn on what is late, and are quiet
// on missing data, except the stale rule, which counts a report never seen
// from 2026-12-17 00:00 UTC. Every rule names service sn-settlement, whose
// pages the server's settlement page route takes (grafana/alert_routing.go
// SettlementPageAlertServices).
func TestSnEpochStepRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/sn-epoch-steps.yml")
	group, ok := groups["sn-epoch-steps"]
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 11 {
		t.Fatalf("sn-epoch-steps group = %+v", group)
	}
	const newest = "and on (env, service, block, host, instance) topk(1, urnetwork_st_publish_step_sample_timestamp_seconds{"
	for _, c := range []struct {
		uid, title, severity, forDuration, operator string
		threshold                                   float64
		parts                                       []string
		summary                                     []string
	}{
		{"sn-epoch-step-report-stale", "SnEpochStepReportStale", "page", "15m", "gt", 900,
			[]string{"max(urnetwork_st_publish_step_sample_timestamp_seconds{", "or vector(1797465600)"},
			[]string{"{{ $values.A }}", "2026-12-17 00:00 UTC", "sync chain state failed"}},
		{"sn-epoch-nothing-recorded", "SnEpochNothingRecorded", "warn", "5m", "gt", 1800,
			[]string{"max by (epoch) (", "urnetwork_st_publish_epoch_unrecorded_since_timestamp_seconds{", newest},
			[]string{"{{ $labels.epoch }}", "no row"}},
		{"sn-epoch-step-late", "SnEpochStepLate", "warn", "5m", "gt", 0,
			[]string{`step="deposit"`, "> 7200", `step="v2close"`, "> 1800", `step="v2commit"`, "> 5400", `step!~"deposit|v2close|v2commit"`, "> 3600", newest},
			[]string{"{{ $labels.epoch }}", "{{ $labels.step }}", "{{ $values.A }}"}},
		{"sn-epoch-deposit-deadline-near", "SnEpochDepositDeadlineNear", "page", "5m", "lt", 172800,
			[]string{"urnetwork_st_publish_step_deadline_timestamp_seconds{", `step="deposit"`, newest, ") - time()"},
			[]string{"{{ $labels.epoch }}", "no weight", "bringyourctl st deposit"}},
		{"sn-epoch-commit-deadline-near", "SnEpochCommitDeadlineNear", "page", "0s", "lt", 3600,
			[]string{"urnetwork_st_publish_step_deadline_timestamp_seconds{", `step="v2commit"`, newest, ") - time()"},
			[]string{"{{ $labels.epoch }}", "commit window closes"}},
		{"sn-epoch-finalize-deadline-near", "SnEpochFinalizeDeadlineNear", "page", "5m", "lt", 86400,
			[]string{"urnetwork_st_publish_step_deadline_timestamp_seconds{", `step="v2finalize"`, newest, ") - time()"},
			[]string{"{{ $labels.epoch }}", "approvals"}},
		{"sn-epoch-step-failing", "SnEpochStepFailing", "page", "0s", "gt", 1200,
			[]string{"urnetwork_st_publish_step_outcome_timestamp_seconds{", `outcome="failed"`, newest},
			[]string{"{{ $labels.epoch }}", "{{ $labels.step }}", "failed"}},
		{"sn-epoch-step-missed", "SnEpochStepMissed", "page", "0s", "lt", 86400,
			[]string{"urnetwork_st_publish_step_outcome_timestamp_seconds{", `outcome="missed"`, newest},
			[]string{"{{ $labels.epoch }}", "MISSED", "recovery"}},
		{"sn-epoch-step-skipped", "SnEpochStepSkipped", "warn", "0s", "lt", 86400,
			[]string{"urnetwork_st_publish_step_outcome_timestamp_seconds{", `outcome="skipped"`, newest},
			[]string{"{{ $labels.epoch }}", "zero price"}},
		{"sn-epoch-deposit-blocked", "SnEpochDepositBlocked", "page", "10m", "gt", 0,
			[]string{"urnetwork_st_epoch_step_epoch{", "(urnetwork_st_epoch_step_blocked{", "> 0)", "topk(1, urnetwork_st_epoch_step_sample_timestamp_seconds{"},
			[]string{"{{ $values.A }}", "BLOCKED", "zero-price"}},
		{"sn-epoch-commit-attempts-failing", "SnEpochCommitAttemptsFailing", "page", "0s", "gt", 2.5,
			[]string{"sum(increase(urnetwork_st_ledger_v2_step_failures_total{", `kind="epoch"`, "[30m]))"},
			[]string{"{{ $values.A }}", "commit window"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "sn-settlement" || rule.Labels["severity"] != c.severity || len(rule.Labels) != 2 {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forDuration {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		// the folded scalars keep some line breaks; compare with single spaces
		expr := strings.Join(strings.Fields(rule.Data[0].Model.Expr), " ")
		for _, part := range c.parts {
			if !strings.Contains(expr, part) {
				t.Errorf("%s does not read %q: %s", c.uid, part, expr)
			}
		}
		if count := strings.Count(expr, "{"); count != strings.Count(expr, `{env="main",service="taskworker"`) {
			t.Errorf("a %s selector is not env=main and service=taskworker: %s", c.uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != c.operator || len(evaluator.Params) != 1 || evaluator.Params[0] != c.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", c.uid, evaluator.Type, evaluator.Params, c.operator, c.threshold)
		}
		for _, want := range c.summary {
			if !strings.Contains(rule.Annotations["summary"], want) {
				t.Errorf("%s summary does not name %s: %q", c.uid, want, rule.Annotations["summary"])
			}
		}
	}
	anchor, err := time.Parse(time.RFC3339, "2026-12-17T00:00:00Z")
	if err != nil || anchor.Unix() != 1797465600 {
		t.Fatalf("the stale rule's anchor is not 2026-12-17 00:00 UTC: %v %v", anchor, err)
	}
}

func snEpochStepAlertLabels(instance string, extra string) string {
	return fmt.Sprintf(`env="main",service="taskworker",block="g1",host="h1",instance="%s",job="taskworker"%s`, instance, extra)
}

// One taskworker's report as promtool input: its sample, then its series,
// each with values over the case.
type snEpochStepSeries map[string]string

func (self snEpochStepSeries) sample(instance string, values string) snEpochStepSeries {
	self[`urnetwork_st_publish_step_sample_timestamp_seconds{`+snEpochStepAlertLabels(instance, "")+`}`] = values
	return self
}

func (self snEpochStepSeries) gauge(name string, instance string, extra string, values string) snEpochStepSeries {
	self[name+`{`+snEpochStepAlertLabels(instance, extra)+`}`] = values
	return self
}

func snEpochStepRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-epoch-steps.yml")
	return provisionedAlertRuleByUID(t, groups["sn-epoch-steps"], uid)
}

// The stale rule on synthetic samples at 1-minute steps: quiet while a
// taskworker reports, and while the newest report is under 15 minutes old or
// has been over it for less than its 15 minutes held; paging once no report
// has been newer than 15 minutes for 15 minutes, whichever process reported
// last. A report never seen counts from 2026-12-17 00:00 UTC, so before then
// it is quiet (promtool's clock starts at 0).
func TestSnEpochStepReportStaleEvaluate(t *testing.T) {
	t.Parallel()
	rule := snEpochStepRule(t, "sn-epoch-step-report-stale")
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "a taskworker reports every minute", series: snEpochStepSeries{}.sample("t1", "0+60x100"), evalTime: "90m"},
		{name: "reports stopped at minute 31: 24 minutes stale, 9 of them past 15", series: snEpochStepSeries{}.sample("t1", "0+60x31 1860x69"), evalTime: "55m"},
		{name: "reports stopped at minute 31: 39 minutes stale, 24 of them past 15", series: snEpochStepSeries{}.sample("t1", "0+60x31 1860x69"), evalTime: "70m", fires: true},
		{name: "one process stopped, another reports", series: snEpochStepSeries{}.sample("t1", "0+60x31 1860x69").sample("t2", "0+60x100"), evalTime: "70m"},
		{name: "no report before 2026-12-17", series: map[string]string{`up{job="other"}`: "1x100"}, evalTime: "70m"},
	})
}

// The nothing-recorded rule warns 30 minutes into an epoch with no row, held
// 5 minutes, and only from the newest report.
func TestSnEpochNothingRecordedEvaluate(t *testing.T) {
	t.Parallel()
	rule := snEpochStepRule(t, "sn-epoch-nothing-recorded")
	unrecorded := "urnetwork_st_publish_epoch_unrecorded_since_timestamp_seconds"
	epoch10 := map[string]string{"epoch": "10"}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "25 minutes in", series: snEpochStepSeries{}.sample("t1", "0+60x60").gauge(unrecorded, "t1", `,epoch="10"`, "300x60"), evalTime: "30m"},
		{name: "45 minutes in", series: snEpochStepSeries{}.sample("t1", "0+60x60").gauge(unrecorded, "t1", `,epoch="10"`, "300x60"), evalTime: "50m", alerts: []map[string]string{epoch10}},
		{name: "the newest report has a row", series: snEpochStepSeries{}.sample("t1", "0+60x20 1200x40").gauge(unrecorded, "t1", `,epoch="10"`, "300x60").sample("t2", "0+60x60"), evalTime: "50m"},
	})
}

// The late rule at 200 minutes (12,000 s): each step against its own window,
// held 5 minutes, any step this file does not name against an hour.
func TestSnEpochStepLateEvaluate(t *testing.T) {
	t.Parallel()
	rule := snEpochStepRule(t, "sn-epoch-step-late")
	outstanding := "urnetwork_st_publish_step_outstanding_since_timestamp_seconds"
	due := func(epoch int, step string, since int) snEpochStepSeries {
		return snEpochStepSeries{}.sample("t1", "0+60x210").gauge(outstanding, "t1", fmt.Sprintf(`,epoch="%d",step="%s"`, epoch, step), fmt.Sprintf("%dx210", since))
	}
	late := func(epoch string, step string) []map[string]string {
		return []map[string]string{{"epoch": epoch, "step": step}}
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "a deposit due 100 minutes", series: due(10, "deposit", 6000), evalTime: "200m"},
		{name: "a deposit due 200 minutes", series: due(10, "deposit", 0), evalTime: "200m", alerts: late("10", "deposit")},
		{name: "a close due 25 minutes", series: due(9, "v2close", 10500), evalTime: "200m"},
		{name: "a close due 50 minutes", series: due(9, "v2close", 9000), evalTime: "200m", alerts: late("9", "v2close")},
		{name: "a commit due 50 minutes", series: due(9, "v2commit", 9000), evalTime: "200m"},
		{name: "a commit due 115 minutes", series: due(9, "v2commit", 5100), evalTime: "200m", alerts: late("9", "v2commit")},
		{name: "a finalize due 50 minutes", series: due(8, "v2finalize", 9000), evalTime: "200m"},
		{name: "a finalize due 70 minutes", series: due(8, "v2finalize", 7800), evalTime: "200m", alerts: late("8", "v2finalize")},
		{name: "another step due 70 minutes", series: due(8, "v2answer", 7800), evalTime: "200m", alerts: late("8", "v2answer")},
		{name: "an older report's deposit", series: due(10, "deposit", 0).sample("t2", "60+60x210"), evalTime: "200m"},
	})
}

// The three deadline rules: each pages inside its own lead, of its own step.
func TestSnEpochStepDeadlineNearEvaluate(t *testing.T) {
	t.Parallel()
	deadline := "urnetwork_st_publish_step_deadline_timestamp_seconds"
	at := func(epoch int, step string, value int) snEpochStepSeries {
		return snEpochStepSeries{}.sample("t1", "0+60x70").gauge(deadline, "t1", fmt.Sprintf(`,epoch="%d",step="%s"`, epoch, step), fmt.Sprintf("%dx70", value))
	}
	near := func(epoch string, step string) []map[string]string {
		return []map[string]string{{"epoch": epoch, "step": step}}
	}
	// evaluated at 60 minutes, 3,600 s
	evaluateAlertRuleWithPromtool(t, snEpochStepRule(t, "sn-epoch-deposit-deadline-near"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "50 hours left", series: at(10, "deposit", 3600+50*3600), evalTime: "60m"},
		{name: "40 hours left", series: at(10, "deposit", 3600+40*3600), evalTime: "60m", alerts: near("10", "deposit")},
		{name: "a commit's deadline", series: at(9, "v2commit", 3600+1800), evalTime: "60m"},
	})
	evaluateAlertRuleWithPromtool(t, snEpochStepRule(t, "sn-epoch-commit-deadline-near"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "2 hours left", series: at(9, "v2commit", 3600+7200), evalTime: "60m"},
		{name: "30 minutes left", series: at(9, "v2commit", 3600+1800), evalTime: "60m", alerts: near("9", "v2commit")},
		{name: "a deposit's deadline", series: at(10, "deposit", 3600+1800), evalTime: "60m"},
	})
	evaluateAlertRuleWithPromtool(t, snEpochStepRule(t, "sn-epoch-finalize-deadline-near"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "30 hours left", series: at(8, "v2finalize", 3600+30*3600), evalTime: "60m"},
		{name: "20 hours left", series: at(8, "v2finalize", 3600+20*3600), evalTime: "60m", alerts: near("8", "v2finalize")},
	})
}

// The outcome rules at 1,500 minutes (90,000 s): failing pages 20 minutes into
// a streak; missed pages and skipped warns for a day after; each only from the
// newest report.
func TestSnEpochStepOutcomesEvaluate(t *testing.T) {
	t.Parallel()
	outcome := "urnetwork_st_publish_step_outcome_timestamp_seconds"
	report := func(step string, kind string, value int) snEpochStepSeries {
		return snEpochStepSeries{}.sample("t1", "0+60x1510").gauge(outcome, "t1", fmt.Sprintf(`,epoch="9",step="%s",outcome="%s"`, step, kind), fmt.Sprintf("%dx1510", value))
	}
	of := func(step string) []map[string]string {
		return []map[string]string{{"epoch": "9", "step": step}}
	}
	evaluateAlertRuleWithPromtool(t, snEpochStepRule(t, "sn-epoch-step-failing"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "failing 10 minutes", series: report("deposit_push", "failed", 90000-600), evalTime: "1500m"},
		{name: "failing 30 minutes", series: report("deposit_push", "failed", 90000-1800), evalTime: "1500m", alerts: of("deposit_push")},
		{name: "missed, not failing", series: report("v2commit", "missed", 90000-1800), evalTime: "1500m"},
		{name: "only an older report fails", series: report("deposit_push", "failed", 1000).sample("t2", "60+60x1510"), evalTime: "1500m"},
	})
	evaluateAlertRuleWithPromtool(t, snEpochStepRule(t, "sn-epoch-step-missed"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "missed 2 hours ago", series: report("v2commit", "missed", 90000-7200), evalTime: "1500m", alerts: of("v2commit")},
		{name: "missed 25 hours ago", series: report("v2commit", "missed", 0), evalTime: "1500m"},
		{name: "skipped, not missed", series: report("v2commit", "skipped", 90000-7200), evalTime: "1500m"},
	})
	evaluateAlertRuleWithPromtool(t, snEpochStepRule(t, "sn-epoch-step-skipped"), "1m", map[string]string{}, []promtoolAlertCase{
		{name: "skipped 2 hours ago", series: report("deposit", "skipped", 90000-7200), evalTime: "1500m", alerts: of("deposit")},
		{name: "skipped 25 hours ago", series: report("deposit", "skipped", 0), evalTime: "1500m"},
	})
}

// The sync turn's deposit gauges (server fix/st-epoch-step-visibility-1214):
// a deposit blocked on the newest turn for 10 minutes pages with its epoch;
// one blocked only on an older turn, or for 5 minutes, does not.
func TestSnEpochDepositBlockedEvaluate(t *testing.T) {
	t.Parallel()
	rule := snEpochStepRule(t, "sn-epoch-deposit-blocked")
	turn := func(instance string, sample string, blocked string) map[string]string {
		return map[string]string{
			`urnetwork_st_epoch_step_sample_timestamp_seconds{` + snEpochStepAlertLabels(instance, "") + `}`:             sample,
			`urnetwork_st_epoch_step_epoch{` + snEpochStepAlertLabels(instance, `,step="deposit"`) + `}`:                 "10x40",
			`urnetwork_st_epoch_step_blocked{` + snEpochStepAlertLabels(instance, `,step="deposit"`) + `}`:               blocked,
			`urnetwork_st_epoch_step_due_timestamp_seconds{` + snEpochStepAlertLabels(instance, `,step="deposit"`) + `}`: "60x40",
		}
	}
	join := func(maps ...map[string]string) map[string]string {
		out := map[string]string{}
		for _, m := range maps {
			for k, v := range m {
				out[k] = v
			}
		}
		return out
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "not blocked", series: turn("t1", "0+60x40", "0x40"), evalTime: "30m"},
		{name: "blocked 5 minutes", series: turn("t1", "0+60x40", "0x25 1x15"), evalTime: "30m"},
		{name: "blocked 20 minutes", series: turn("t1", "0+60x40", "0x10 1x30"), evalTime: "30m", fires: true},
		{name: "blocked only on an older turn", series: join(turn("t1", "0+60x5 300x35", "1x40"), turn("t2", "0+60x40", "0x40")), evalTime: "30m"},
	})
}

// The v2 epoch step's failures: three in 30 minutes page, two do not, and
// another kind's do not.
func TestSnEpochCommitAttemptsFailingEvaluate(t *testing.T) {
	t.Parallel()
	rule := snEpochStepRule(t, "sn-epoch-commit-attempts-failing")
	failures := func(kind string, values string) map[string]string {
		return map[string]string{`urnetwork_st_ledger_v2_step_failures_total{` + snEpochStepAlertLabels("t1", `,kind="`+kind+`"`) + `}`: values}
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "no failures", series: failures("epoch", "0x60"), evalTime: "50m"},
		{name: "two failures", series: failures("epoch", "0x30 1x5 2x25"), evalTime: "50m"},
		{name: "three failures", series: failures("epoch", "0x30 1x5 2x5 3x20"), evalTime: "50m", fires: true},
		{name: "a finalize step's failures", series: failures("finalize", "0x30 1x5 2x5 3x20"), evalTime: "50m"},
	})
}

// A replay of what the report would have said from 2026-12-11 18:36:00Z,
// epoch 10's start (promtool's minute 0), when epoch 9's commit window opened:
// epoch 10 records nothing and its deposit is due; epoch 9's commit is due
// with its window's deadline at 22:36Z until its row says missed at 22:37:45Z
// (minute 241.75). The rules warn of the empty epoch at 19:12Z and of the late
// commit at 20:12Z and deposit at 20:42Z, page 21:36Z that the commit window
// closes within the hour and 22:38Z that it missed. On that day the only alert
// was StLedgerV2CommitWindowAtRisk from 19:21Z, in the default receiver,
// read at 22:22Z.
func TestSnEpochStepsReplayEpoch9MissedCommit(t *testing.T) {
	t.Parallel()
	series := snEpochStepSeries{}.
		sample("t1", "0+60x300").
		gauge("urnetwork_st_publish_epoch_unrecorded_since_timestamp_seconds", "t1", `,epoch="10"`, "0x300").
		gauge("urnetwork_st_publish_step_outstanding_since_timestamp_seconds", "t1", `,epoch="10",step="deposit"`, "0x300").
		gauge("urnetwork_st_publish_step_deadline_timestamp_seconds", "t1", `,epoch="10",step="deposit"`, "604800x300").
		gauge("urnetwork_st_publish_step_outstanding_since_timestamp_seconds", "t1", `,epoch="9",step="v2commit"`, "0x241 _x59").
		gauge("urnetwork_st_publish_step_deadline_timestamp_seconds", "t1", `,epoch="9",step="v2commit"`, "14400x241 _x59").
		gauge("urnetwork_st_publish_step_outcome_timestamp_seconds", "t1", `,epoch="9",step="v2commit",outcome="missed"`, "_x242 14505x58")
	for _, c := range []struct {
		uid    string
		quiet  []string
		firing []string
		labels map[string]string
	}{
		{"sn-epoch-nothing-recorded", []string{"30m", "35m"}, []string{"37m", "120m", "290m"}, map[string]string{"epoch": "10"}},
		{"sn-epoch-step-late", []string{"95m"}, []string{"97m", "121m"}, map[string]string{"epoch": "9", "step": "v2commit"}},
		// a series the report drops stays readable for Mimir's 5-minute lookback
		{"sn-epoch-commit-deadline-near", []string{"180m", "248m"}, []string{"182m", "240m"}, map[string]string{"epoch": "9", "step": "v2commit"}},
		{"sn-epoch-step-missed", []string{"241m"}, []string{"243m", "290m"}, map[string]string{"epoch": "9", "step": "v2commit"}},
		{"sn-epoch-deposit-deadline-near", nil, nil, nil},
	} {
		rule := snEpochStepRule(t, c.uid)
		cases := []promtoolAlertCase{}
		for _, at := range c.quiet {
			cases = append(cases, promtoolAlertCase{name: c.uid + " quiet at " + at, series: series, evalTime: at})
		}
		for _, at := range c.firing {
			cases = append(cases, promtoolAlertCase{name: c.uid + " firing at " + at, series: series, evalTime: at, alerts: []map[string]string{c.labels}})
		}
		if c.uid == "sn-epoch-deposit-deadline-near" {
			// the deposit's deadline is a week out, so it pages only from 12-16 18:36Z
			cases = append(cases, promtoolAlertCase{name: "deposit deadline a week out", series: series, evalTime: "290m"})
		}
		evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
	}
	// the late deposit: its own window, 2 hours, held 5 minutes
	late := snEpochStepRule(t, "sn-epoch-step-late")
	evaluateAlertRuleWithPromtool(t, late, "1m", map[string]string{}, []promtoolAlertCase{
		{name: "deposit and commit late at 20:42Z", series: series, evalTime: "127m", alerts: []map[string]string{
			{"epoch": "9", "step": "v2commit"},
			{"epoch": "10", "step": "deposit"},
		}},
	})
}
