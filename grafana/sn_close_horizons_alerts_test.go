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
	if !ok || len(groups) != 1 || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 2 {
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
