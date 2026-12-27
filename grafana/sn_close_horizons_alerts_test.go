package main

import (
	"fmt"
	"strings"
	"testing"
)

// The close horizon rules (owner 2026-12-15: every epoch closes itself with no
// deploy, configuration or vault change; server
// controller/st_close_horizon_metrics.go) read only taskworker series on main,
// through the newest report, warn 60 days, a quarter of a cap or 8 epochs ahead
// and page 14 days, a twentieth or 2 epochs ahead, and are quiet on missing
// data. Both name service sn-settlement, whose pages the server's settlement
// page route takes.
func TestSnCloseHorizonRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/sn-close-horizons.yml")
	group, ok := groups["sn-close-horizons"]
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 5 {
		t.Fatalf("sn-close-horizons group = %+v", group)
	}
	const newest = "and on (env, service, block, host, instance) topk(1, urnetwork_st_close_horizon_sample_timestamp_seconds{"
	for _, c := range []struct {
		uid, title, severity, forDuration string
		parts                             []string
	}{
		{"sn-close-horizon-near", "SnCloseHorizonNear", "warn", "1h", []string{") - time() < 5184000", ") <= 0.25", ") <= 8", newest}},
		{"sn-close-horizon-critical", "SnCloseHorizonCritical", "page", "10m", []string{") - time() < 1209600", ") <= 0.05", ") <= 2", newest}},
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
		expr := strings.Join(strings.Fields(rule.Data[0].Model.Expr), " ")
		for _, part := range append(c.parts, "urnetwork_st_close_horizon_timestamp_seconds{", "urnetwork_st_close_horizon_remaining_ratio{", "urnetwork_st_close_horizon_remaining_epochs{") {
			if !strings.Contains(expr, part) {
				t.Errorf("%s does not read %q: %s", c.uid, part, expr)
			}
		}
		if count := strings.Count(expr, "{"); count != strings.Count(expr, `{env="main",service="taskworker"`) {
			t.Errorf("a %s selector is not env=main and service=taskworker: %s", c.uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0 {
			t.Errorf("%s threshold = %s %v", c.uid, evaluator.Type, evaluator.Params)
		}
		for _, want := range []string{"{{ $labels.authority }}", "operator_gas_", "campaign_deposit_cap", "schedulePolicy"} {
			if !strings.Contains(rule.Annotations["summary"], want) {
				t.Errorf("%s summary does not name %s: %q", c.uid, want, rule.Annotations["summary"])
			}
		}
	}
}

func snCloseHorizonAlertLabels(instance string, authority string) string {
	labels := fmt.Sprintf(`env="main",service="taskworker",block="g1",host="h1",instance="%s",job="taskworker"`, instance)
	if authority != "" {
		labels += fmt.Sprintf(`,authority="%s"`, authority)
	}
	return labels
}

// One taskworker's report as promtool input: its sample, then its series.
type snCloseHorizonSeries map[string]string

func (self snCloseHorizonSeries) sample(instance string, values string) snCloseHorizonSeries {
	self[`urnetwork_st_close_horizon_sample_timestamp_seconds{`+snCloseHorizonAlertLabels(instance, "")+`}`] = values
	return self
}

func (self snCloseHorizonSeries) gauge(name string, instance string, authority string, values string) snCloseHorizonSeries {
	self[name+`{`+snCloseHorizonAlertLabels(instance, authority)+`}`] = values
	return self
}

// Both rules evaluated at 120 minutes (7,200 s) on 5-minute samples: each
// authority against its own thresholds, only from the newest report, and held
// for the rule's duration.
func TestSnCloseHorizonEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-close-horizons.yml")
	near := provisionedAlertRuleByUID(t, groups["sn-close-horizons"], "sn-close-horizon-near")
	critical := provisionedAlertRuleByUID(t, groups["sn-close-horizons"], "sn-close-horizon-critical")
	const day = 86400
	until := func(seconds int) snCloseHorizonSeries {
		return snCloseHorizonSeries{}.sample("t1", "0+300x30").gauge("urnetwork_st_close_horizon_timestamp_seconds", "t1", "operator_gas_policy", fmt.Sprintf("%dx30", 7200+seconds))
	}
	ratio := func(value string) snCloseHorizonSeries {
		return snCloseHorizonSeries{}.sample("t1", "0+300x30").gauge("urnetwork_st_close_horizon_remaining_ratio", "t1", "operator_gas_lifetime_liability", value+"x30")
	}
	epochs := func(value string) snCloseHorizonSeries {
		return snCloseHorizonSeries{}.sample("t1", "0+300x30").gauge("urnetwork_st_close_horizon_remaining_epochs", "t1", "campaign_deposit_cap", value+"x30")
	}
	fires := func(authority string) []map[string]string {
		return []map[string]string{{"authority": authority}}
	}
	evaluateAlertRuleWithPromtool(t, near, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "the gas policy lapses in 300 days", series: until(300 * day), evalTime: "120m"},
		{name: "the gas policy lapses in 50 days", series: until(50 * day), evalTime: "120m", alerts: fires("operator_gas_policy")},
		{name: "80% of the lifetime liability left", series: ratio("0.8"), evalTime: "120m"},
		{name: "20% of the lifetime liability left", series: ratio("0.2"), evalTime: "120m", alerts: fires("operator_gas_lifetime_liability")},
		{name: "51 campaign epochs left", series: epochs("51"), evalTime: "120m"},
		{name: "6 campaign epochs left", series: epochs("6"), evalTime: "120m", alerts: fires("campaign_deposit_cap")},
		{name: "an older report said 6, the newest says 51", series: epochs("51").sample("t2", "0+60x20 1200x10").gauge("urnetwork_st_close_horizon_remaining_epochs", "t2", "campaign_deposit_cap", "6x30"), evalTime: "120m"},
	})
	evaluateAlertRuleWithPromtool(t, critical, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "the gas policy lapses in 50 days", series: until(50 * day), evalTime: "120m"},
		{name: "the gas policy lapses in 10 days", series: until(10 * day), evalTime: "120m", alerts: fires("operator_gas_policy")},
		{name: "the gas policy has lapsed", series: until(-day), evalTime: "120m", alerts: fires("operator_gas_policy")},
		{name: "20% of the lifetime liability left", series: ratio("0.2"), evalTime: "120m"},
		{name: "none of the lifetime liability left", series: ratio("0"), evalTime: "120m", alerts: fires("operator_gas_lifetime_liability")},
		{name: "6 campaign epochs left", series: epochs("6"), evalTime: "120m"},
		{name: "2 campaign epochs left", series: epochs("2"), evalTime: "120m", alerts: fires("campaign_deposit_cap")},
	})
}

// The runway rules (server controller/st_close_runway.go; owner decision D7,
// coordinator 2026-12-15: runway warns below 3 epochs and pages below 1.5, so a
// full four-epoch prefund is green; both also fire below one epoch at the
// highest fees a signer's transactions could charge) read only taskworker series
// on main through the newest report, are quiet on missing data, and name service
// sn-settlement.
// SnCloseRunwayUnread warns when a wallet read in the last 3 days is missing
// from the newest report for 6 hours.
func TestSnCloseRunwayRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/sn-close-horizons.yml")
	group := groups["sn-close-horizons"]
	const newest = "and on (env, service, block, host, instance) topk(1, urnetwork_st_close_horizon_sample_timestamp_seconds{"
	for _, c := range []struct {
		uid, title, severity, forDuration string
		parts                             []string
	}{
		{"sn-close-runway-low", "SnCloseRunwayLow", "warn", "1h", []string{") < 3 or max by (wallet) ( urnetwork_st_close_runway_highest_fee_epochs{", ") < 1 ) * 0 + 1", newest}},
		{"sn-close-runway-critical", "SnCloseRunwayCritical", "page", "10m", []string{") < 1.5 or max by (wallet) ( urnetwork_st_close_runway_highest_fee_epochs{", ") < 1 ) * 0 + 1", newest}},
		{"sn-close-runway-unread", "SnCloseRunwayUnread", "warn", "6h", []string{"max_over_time(urnetwork_st_close_runway_epochs{env=\"main\",service=\"taskworker\"}[3d])", "unless", newest}},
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
		expr := strings.Join(strings.Fields(rule.Data[0].Model.Expr), " ")
		for _, part := range append(c.parts, "urnetwork_st_close_runway_epochs{") {
			if !strings.Contains(expr, part) {
				t.Errorf("%s does not read %q: %s", c.uid, part, expr)
			}
		}
		if count := strings.Count(expr, "{"); count != strings.Count(expr, `{env="main",service="taskworker"`) {
			t.Errorf("a %s selector is not env=main and service=taskworker: %s", c.uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0 {
			t.Errorf("%s threshold = %s %v", c.uid, evaluator.Type, evaluator.Params)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.wallet }}") {
			t.Errorf("%s summary does not name the wallet: %q", c.uid, rule.Annotations["summary"])
		}
	}
	for _, uid := range []string{"sn-close-runway-low", "sn-close-runway-critical"} {
		summary := provisionedAlertRuleByUID(t, group, uid).Annotations["summary"]
		for _, want := range []string{"funder_usdc", "funder_sol", "root_signer_tao", "deposit_signer_tao", "D7", "highest fees", "price of TAO in the last swap"} {
			if !strings.Contains(summary, want) {
				t.Errorf("%s summary does not name %s: %q", uid, want, summary)
			}
		}
	}
}

func snCloseRunwayAlertLabels(instance string, wallet string) string {
	return fmt.Sprintf(`env="main",service="taskworker",block="g1",host="h1",instance="%s",job="taskworker",wallet="%s"`, instance, wallet)
}

func (self snCloseHorizonSeries) runway(instance string, wallet string, values string) snCloseHorizonSeries {
	self[`urnetwork_st_close_runway_epochs{`+snCloseRunwayAlertLabels(instance, wallet)+`}`] = values
	return self
}

func (self snCloseHorizonSeries) highestFeeRunway(instance string, wallet string, values string) snCloseHorizonSeries {
	self[`urnetwork_st_close_runway_highest_fee_epochs{`+snCloseRunwayAlertLabels(instance, wallet)+`}`] = values
	return self
}

// The runway rules evaluated at 120 minutes on 5-minute samples: each wallet on
// its own, only from the newest report, and held for the rule's duration. A
// full four-epoch prefund reads green on both; a wallet that charged no gas
// (+Inf) is green.
func TestSnCloseRunwayEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-close-horizons.yml")
	low := provisionedAlertRuleByUID(t, groups["sn-close-horizons"], "sn-close-runway-low")
	critical := provisionedAlertRuleByUID(t, groups["sn-close-horizons"], "sn-close-runway-critical")
	runway := func(wallet string, value string) snCloseHorizonSeries {
		return snCloseHorizonSeries{}.sample("t1", "0+300x30").runway("t1", wallet, value+"x30")
	}
	// the reading after a full four-epoch prefund (owner decision D7) on every wallet
	prefund := snCloseHorizonSeries{}.sample("t1", "0+300x30").
		runway("t1", "funder_usdc", "4.0014x30").runway("t1", "funder_sol", "5x30").
		runway("t1", "root_signer_tao", "4x30").runway("t1", "deposit_signer_tao", "4x30")
	fires := func(wallet string) []map[string]string {
		return []map[string]string{{"wallet": wallet}}
	}
	// a signer that pays for many epochs, and what it covers at the highest fees
	signer := func(highestFeeEpochs string) snCloseHorizonSeries {
		return runway("deposit_signer_tao", "60").highestFeeRunway("t1", "deposit_signer_tao", highestFeeEpochs+"x30")
	}
	for _, rule := range []provisionedAlertRule{low, critical} {
		evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, []promtoolAlertCase{
			{name: "the signer covers two epochs at the highest fees", series: signer("2"), evalTime: "120m"},
			{name: "the signer covers one epoch at the highest fees", series: signer("1"), evalTime: "120m"},
			{name: "the signer covers less than one epoch at the highest fees", series: signer("0.9"), evalTime: "120m", alerts: fires("deposit_signer_tao")},
			{name: "the signer is short on both", series: signer("0.1").runway("t1", "deposit_signer_tao", "1x30"), evalTime: "120m", alerts: fires("deposit_signer_tao")},
			{name: "an older report said 0.9, the newest says 2", series: signer("2").sample("t2", "0+60x20 1200x10").highestFeeRunway("t2", "deposit_signer_tao", "0.9x30"), evalTime: "120m"},
		})
	}
	evaluateAlertRuleWithPromtool(t, low, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "a full four-epoch prefund", series: prefund, evalTime: "120m"},
		{name: "the funder pays 3 more epochs", series: runway("funder_usdc", "3"), evalTime: "120m"},
		{name: "the funder pays 2.9 more epochs", series: runway("funder_usdc", "2.9"), evalTime: "120m", alerts: fires("funder_usdc")},
		{name: "the root signer charged no gas", series: snCloseHorizonSeries{}.sample("t1", "0+300x30").runway("t1", "root_signer_tao", strings.TrimSpace(strings.Repeat("+Inf ", 31))), evalTime: "120m"},
		{name: "the root signer pays 2 more epochs", series: runway("root_signer_tao", "2"), evalTime: "120m", alerts: fires("root_signer_tao")},
		{name: "SOL dropped below 3 epochs 30 minutes ago", series: snCloseHorizonSeries{}.sample("t1", "0+300x30").runway("t1", "funder_sol", "5x24 2x6"), evalTime: "150m"},
		{name: "an older report said 2, the newest says 4", series: runway("funder_usdc", "4").sample("t2", "0+60x20 1200x10").runway("t2", "funder_usdc", "2x30"), evalTime: "120m"},
	})
	evaluateAlertRuleWithPromtool(t, critical, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "a full four-epoch prefund", series: prefund, evalTime: "120m"},
		{name: "the funder pays 2 more epochs", series: runway("funder_usdc", "2"), evalTime: "120m"},
		{name: "the funder pays 1.4 more epochs", series: runway("funder_usdc", "1.4"), evalTime: "120m", alerts: fires("funder_usdc")},
		{name: "the deposit signer is dry", series: runway("deposit_signer_tao", "0"), evalTime: "120m", alerts: fires("deposit_signer_tao")},
	})
}

// A wallet missing from the newest report for 6 hours, though read in the last
// 3 days, warns; one the report still reads, or never read, does not.
func TestSnCloseRunwayUnreadEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-close-horizons.yml")
	unread := provisionedAlertRuleByUID(t, groups["sn-close-horizons"], "sn-close-runway-unread")
	read := snCloseHorizonSeries{}.sample("t1", "0+300x100").runway("t1", "funder_usdc", "4x100").runway("t1", "funder_sol", "5x100")
	// funder_sol leaves the reports after 25 minutes
	solUnread := snCloseHorizonSeries{}.sample("t1", "0+300x100").runway("t1", "funder_usdc", "4x100").runway("t1", "funder_sol", "5x5 _x95")
	evaluateAlertRuleWithPromtool(t, unread, "5m", map[string]string{}, []promtoolAlertCase{
		{name: "every wallet read", series: read, evalTime: "480m"},
		{name: "funder_sol unread for under 6 hours", series: solUnread, evalTime: "300m"},
		{name: "funder_sol unread for over 6 hours", series: solUnread, evalTime: "480m", alerts: []map[string]string{{"wallet": "funder_sol"}}},
	})
}

// Before the server serves any horizon or runway series no rule fires: every
// one is quiet on no data, and none reads another service's series.
func TestSnCloseHorizonRulesQuietBeforeTheServerShips(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/sn-close-horizons.yml")
	other := map[string]string{`urnetwork_st_publish_step_sample_timestamp_seconds{env="main",service="taskworker",block="g1",host="h1",instance="t1",job="taskworker"}`: "0+300x100"}
	for _, rule := range groups["sn-close-horizons"].Rules {
		if rule.NoDataState != "OK" {
			t.Errorf("%s alerts on no data", rule.UID)
			continue
		}
		evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, []promtoolAlertCase{
			{name: "no horizon or runway series", series: other, evalTime: "480m", evalTimes: []string{"10m", "120m"}},
		})
	}
}
