package main

import (
	"regexp"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

func snClaimRelayRules(t *testing.T) []settlementV2WatcherRule {
	t.Helper()
	// the actual embedded provisioning input, not a separate fixture
	data, err := alertingFs.ReadFile("alerting/sn-claim-relay.yml")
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
		t.Fatalf("provisioning version/groups = %d/%d, want 1/1", document.APIVersion, len(document.Groups))
	}
	group := document.Groups[0]
	if group.OrgID != 1 || group.Name != "sn-claim-relay" || group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Fatalf("alert group = %+v", group)
	}
	return group.Rules
}

// Each thing the relay can go wrong with has its rule: griefing, overspending,
// passes stopping, a low balance, the cap, refused claims, stalling, gas. The
// overspend page compares TAO over the relay's own daily cap with 0, and the
// low balance warning days of that cap with 3.
func TestSnClaimRelayAlertsCoverEachStop(t *testing.T) {
	required := map[string]struct {
		metric    string
		kind      string
		threshold float64
		severity  string
	}{
		"sn-claim-relay-griefing-stop":  {`urnetwork_sn_claim_relay_state{env="main",service="taskworker",instance!="",state="griefing_stop"}`, "gt", 0, "page"},
		"sn-claim-relay-overspend":      {`urnetwork_sn_claim_relay_spent_today_tao{`, "gt", 0, "page"},
		"sn-claim-relay-no-pass":        {`time() - max(urnetwork_sn_claim_relay_last_pass_timestamp_seconds{`, "gt", 3600, "warn"},
		"sn-claim-relay-low-balance":    {`urnetwork_sn_claim_relay_relayer_balance_tao{`, "lt", 3, "warn"},
		"sn-claim-relay-cap-reached":    {`state="cap_reached"`, "gt", 0.5, "warn"},
		"sn-claim-relay-refused":        {`urnetwork_sn_claim_relay_claims_total{env="main",service="taskworker",instance!="",result="refused"}`, "gt", 5, "warn"},
		"sn-claim-relay-stalled":        {`in_flight|send_failed|chain_unavailable|ledger_unavailable|bad_key|low_balance`, "gt", 0, "warn"},
		"sn-claim-relay-gas-price-high": {`state="gas_price_high"`, "gt", 0, "warn"},
	}
	for _, rule := range snClaimRelayRules(t) {
		want, ok := required[rule.UID]
		if !ok {
			t.Errorf("unexpected or duplicate rule %q", rule.UID)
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
		if !strings.Contains(query.Model.Expr, want.metric) {
			t.Errorf("%s query = %q, want it to read %q", rule.UID, query.Model.Expr, want.metric)
		}
		conditions := condition.Model.Conditions
		if len(conditions) != 1 || conditions[0].Evaluator.Type != want.kind || len(conditions[0].Evaluator.Params) != 1 || conditions[0].Evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %+v, want %s %v", rule.UID, conditions, want.kind, want.threshold)
		}
		if rule.Labels["service"] != "sn-claim-relay" || rule.Labels["severity"] != want.severity {
			t.Errorf("%s routing labels = %v", rule.UID, rule.Labels)
		}
		if rule.Title == "" || rule.Annotations["summary"] == "" || rule.IsPaused == nil || *rule.IsPaused {
			t.Errorf("%s is missing its title or operator summary, or is paused", rule.UID)
		}
		// The rules ship with grafana, which can deploy before the taskworker
		// that exports these series.
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s must not fire on series that do not exist yet, and must keep query errors", rule.UID)
		}
	}
	if len(required) != 0 {
		t.Errorf("missing rules: %v", required)
	}
}

// The cap rules read the daily cap the relay runs with, which every taskworker
// exports (server controller/sn_claim_relay_metrics.go daily_cap_tao, from
// snClaimRelayDailyCapWei), and hold no copy of it. A copy here ships only with
// a grafana roll: when the owner raised the cap from 0.01 to 0.05 TAO
// (2026-12-07, a taskworker roll), the running rules kept paging on every day's
// spend past 0.01 TAO and warned of a low balance only under 0.03 TAO, under a
// day of the new cap, until grafana rolled.
func TestSnClaimRelayCapRulesReadTheRelaysCap(t *testing.T) {
	const capQuery = `max(urnetwork_sn_claim_relay_daily_cap_tao{env="main",service="taskworker",instance!=""})`
	taoAmount := regexp.MustCompile(`[0-9]+(\.[0-9]+)? TAO`)
	want := map[string]struct {
		kind      string
		threshold float64
	}{
		// TAO over the cap
		"sn-claim-relay-overspend": {"gt", 0},
		// days of the cap
		"sn-claim-relay-low-balance": {"lt", 3},
	}
	for _, rule := range snClaimRelayRules(t) {
		w, ok := want[rule.UID]
		if !ok {
			continue
		}
		delete(want, rule.UID)
		if expr := rule.Data[0].Model.Expr; !strings.Contains(expr, capQuery) {
			t.Errorf("%s does not read the relay's own cap %s: %q", rule.UID, capQuery, expr)
		}
		conditions := rule.Data[1].Model.Conditions
		if len(conditions) != 1 || conditions[0].Evaluator.Type != w.kind || len(conditions[0].Evaluator.Params) != 1 || conditions[0].Evaluator.Params[0] != w.threshold {
			t.Errorf("%s threshold = %+v, want %s %v of the relay's cap", rule.UID, conditions, w.kind, w.threshold)
		}
		if summary := rule.Annotations["summary"]; taoAmount.MatchString(summary) || !strings.Contains(summary, "{{ $values.A }}") {
			t.Errorf("%s summary names a TAO amount, which goes stale when the cap moves, or not its own value: %q", rule.UID, summary)
		}
	}
	if len(want) != 0 {
		t.Errorf("missing rules: %v", want)
	}
}

// One taskworker's relay series, as the server exports them: each state the
// cap rules read (the last pass's at 1, the rest at 0, as every state is
// registered at start), the last pass's time, the day's spend, the cap the
// worker runs with and the relayer's balance, in promtool's series notation.
func snClaimRelayWorkerSeries(host string, state string, lastPass string, spentTao string, capTao string, balanceTao string) map[string]string {
	name := func(metric string, extra string) string {
		return `urnetwork_sn_claim_relay_` + metric + `{env="main",service="taskworker",block="g1",host="` + host + `",instance="i-` + host + `",job="taskworker"` + extra + `}`
	}
	series := map[string]string{
		name("last_pass_timestamp_seconds", ""): lastPass,
		name("spent_today_tao", ""):             spentTao,
		name("daily_cap_tao", ""):               capTao,
		name("relayer_balance_tao", ""):         balanceTao,
	}
	for _, s := range []string{"running", "cap_reached", "no_key", "bad_key", "not_configured"} {
		value := "0x40"
		if s == state {
			value = "1x40"
		}
		series[name("state", `,state="`+s+`"`)] = value
	}
	return series
}

func snClaimRelaySeries(workers ...map[string]string) map[string]string {
	all := map[string]string{}
	for _, worker := range workers {
		for name, values := range worker {
			all[name] = values
		}
	}
	return all
}

// The overspend page on the relay's gauges at one-minute samples. Quiet on
// 2026-12-08's 0.011795625 TAO against the 0.05 TAO cap, which the rule then
// running paged on at its copied 0.01; quiet on a day that only reaches the
// cap, and under a cap raised past any copy. It pages once the newest pass's
// spend is above the cap, the old 0.01 included. A worker still on the old
// cap during a roll that raises it is not a page, and neither is another
// worker's older pass.
func TestSnClaimRelayOverspendEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-claim-relay.yml")
	rule := provisionedAlertRuleByUID(t, groups["sn-claim-relay"], "sn-claim-relay-overspend")
	worker := func(host string, lastPass string, spentTao string, capTao string) map[string]string {
		return snClaimRelayWorkerSeries(host, "running", lastPass+"x40", spentTao+"x40", capTao+"x40", "0.361636926x40")
	}
	cases := []promtoolAlertCase{
		{name: "2026-12-08: 0.011795625 TAO spent under the 0.05 TAO cap", series: worker("edge-3", "1796753730", "0.011795625", "0.05"), evalTime: "30m"},
		{name: "the day's spend reaches the cap", series: worker("edge-3", "1796753730", "0.05", "0.05"), evalTime: "30m"},
		{name: "the day's spend passes the cap", series: worker("edge-3", "1796753730", "0.051", "0.05"), evalTime: "30m", fires: true},
		{name: "a cap raised to 0.1 TAO: 0.06 TAO is under it", series: worker("edge-3", "1796753730", "0.06", "0.1"), evalTime: "30m"},
		{name: "the old 0.01 TAO cap: 0.011795625 TAO is over it", series: worker("edge-3", "1796753730", "0.011795625", "0.01"), evalTime: "30m", fires: true},
		{name: "spend passes the cap at minute 20", series: snClaimRelayWorkerSeries("edge-3", "running", "1796753730x40", "0.049x19 0.0501x20", "0.05x40", "0.361636926x40"), evalTime: "21m", fires: true},
		{name: "before the first pass every gauge is zero but the cap", series: snClaimRelayWorkerSeries("edge-3", "", "0x40", "0x40", "0.05x40", "0x40"), evalTime: "30m"},
		{name: "a roll that raises the cap: the newest pass is a worker still on 0.01", series: snClaimRelaySeries(
			worker("edge-0", "1796753730", "0.011795625", "0.01"),
			worker("edge-3", "1796753430", "0.011795625", "0.05")), evalTime: "30m"},
		{name: "a roll that raises the cap: the newest pass is over the new cap", series: snClaimRelaySeries(
			worker("edge-0", "1796753430", "0.009", "0.01"),
			worker("edge-3", "1796753730", "0.0501", "0.05")), evalTime: "30m", fires: true},
		{name: "yesterday's spend over the cap on an older pass is not read", series: snClaimRelaySeries(
			worker("edge-0", "1796700000", "0.06", "0.05"),
			worker("edge-3", "1796753730", "0.011795625", "0.05")), evalTime: "30m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}

// The low balance warning on the relay's gauges at one-minute samples: three
// days of the cap the relay runs with, held for 10 minutes. Quiet on
// 2026-12-08's 0.361636926 TAO (seven days of the 0.05 TAO cap), and on 0.14 TAO
// under the old 0.01 cap (fourteen days); warning on 0.14 TAO under 0.05 and on
// 0.25 TAO under a cap raised to 0.1, where a copied 0.15 would wait. A relay
// without a key holds no balance and does not warn.
func TestSnClaimRelayLowBalanceEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-claim-relay.yml")
	rule := provisionedAlertRuleByUID(t, groups["sn-claim-relay"], "sn-claim-relay-low-balance")
	worker := func(state string, balanceTao string, capTao string) map[string]string {
		return snClaimRelayWorkerSeries("edge-3", state, "1796753730x40", "0.011795625x40", capTao+"x40", balanceTao)
	}
	cases := []promtoolAlertCase{
		{name: "2026-12-08: 0.361636926 TAO is seven days of the 0.05 TAO cap", series: worker("running", "0.361636926x40", "0.05"), evalTime: "30m"},
		{name: "0.14 TAO for 20 minutes is under three days of the 0.05 TAO cap", series: worker("running", "0.361636926x9 0.14x30", "0.05"), evalTime: "30m", fires: true},
		{name: "0.14 TAO for 5 minutes is not yet a warning", series: worker("running", "0.361636926x24 0.14x15", "0.05"), evalTime: "30m"},
		{name: "0.14 TAO is fourteen days of the old 0.01 TAO cap", series: worker("running", "0.14x40", "0.01"), evalTime: "30m"},
		{name: "0.25 TAO is under three days of a cap raised to 0.1 TAO", series: worker("running", "0.25x40", "0.1"), evalTime: "30m", fires: true},
		{name: "without a relayer key the balance is zero and nothing warns", series: worker("no_key", "0x40", "0.05"), evalTime: "30m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}

// With no relayer key the balance reads zero, which is not an alert: a relay that
// has not been given a key yet stays quiet, and the dashboard says so.
func TestSnClaimRelayLowBalanceIsQuietWithoutAKey(t *testing.T) {
	for _, rule := range snClaimRelayRules(t) {
		if rule.UID != "sn-claim-relay-low-balance" {
			continue
		}
		if expr := rule.Data[0].Model.Expr; !strings.Contains(expr, `state=~"no_key|bad_key|not_configured"`) || !strings.Contains(expr, "== 0") {
			t.Errorf("the rule fires without a key: %q", expr)
		}
		return
	}
	t.Fatal("no low balance rule")
}

// A gauge reads the worker with the newest pass: every worker keeps the values of
// its own last one, so another reading would hold a stale stop for good.
func TestSnClaimRelayGaugeRulesReadTheNewestPass(t *testing.T) {
	for _, rule := range snClaimRelayRules(t) {
		expr := rule.Data[0].Model.Expr
		switch rule.UID {
		case "sn-claim-relay-no-pass", "sn-claim-relay-cap-reached", "sn-claim-relay-refused":
			continue
		}
		if !strings.Contains(expr, "scalar(max(urnetwork_sn_claim_relay_last_pass_timestamp_seconds{") {
			t.Errorf("%s reads every worker's gauge: %q", rule.UID, expr)
		}
	}
}
