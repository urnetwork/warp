package main

import (
	"fmt"
	"strings"
	"testing"
)

const snFleetAutoAlertsPath = "alerting/sn-fleet-auto.yml"

// The one-tap Top 200 claim's rules, each with what it reads and when it fires. A page is
// for what someone has to do now: a key with no money while people wait, and a transaction
// that would have moved more than its key may.
func TestSnFleetAutoAlertsCoverEachStop(t *testing.T) {
	required := map[string]struct {
		metric    string
		kind      string
		threshold float64
		severity  string
	}{
		"sn-fleet-auto-low-balance":    {`relay_payment_tao{env="main",service="taskworker"`, "lt", 25, "warn"},
		"sn-fleet-auto-key-empty":      {`relay_waiting{env="main",service="taskworker"`, "gt", 0, "page"},
		"sn-fleet-auto-relay-stuck":    {`relay_oldest_waiting_seconds{env="main",service="taskworker"`, "gt", 3600, "warn"},
		"sn-fleet-auto-relay-failing":  {`relay_settled_total{env="main",service="taskworker",instance!="",status="failed"}`, "gt", 3, "warn"},
		"sn-fleet-auto-relay-no-pass":  {`time() - max(urnetwork_sn_fleet_auto_relay_last_pass_timestamp_seconds{`, "gt", 3600, "warn"},
		"sn-fleet-auto-claims-no-pass": {`time() - max(urnetwork_sn_fleet_auto_step_last_pass_timestamp_seconds{`, "gt", 3600, "warn"},
		"sn-fleet-auto-claims-failing": {`step_errors_total{env="main",service="taskworker"`, "gt", 5, "warn"},
		"sn-fleet-auto-top-up-refused": {`top_up_requests_total{env="main",service="api",instance!="",result=~"unavailable|chain|burn_high"}`, "gt", 5, "warn"},
		"sn-fleet-auto-over-limit":     {`relay_over_limit_total{env="main",service="taskworker"`, "gt", 0, "page"},
		"sn-fleet-auto-spot-empty":     {`networks_without_device{env="main",service="taskworker",instance!="",registered="yes"}`, "gt", 0, "warn"},
		"sn-fleet-auto-not-registered": {`networks_without_device{env="main",service="taskworker",instance!="",registered="no"}`, "gt", 0.5, "warn"},
		"sn-fleet-auto-hotkeys-unread": {`hotkey_read_errors_total{env="main",service="taskworker"`, "gt", 2, "warn"},
	}
	for _, rule := range loadProvisionedAlertGroups(t, snFleetAutoAlertsPath)["sn-fleet-auto"].Rules {
		want, ok := required[rule.UID]
		if !ok {
			t.Errorf("unexpected or duplicate rule %q", rule.UID)
			continue
		}
		delete(required, rule.UID)
		if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 || len(rule.Data[1].Model.Conditions[0].Evaluator.Params) != 1 {
			t.Errorf("%s must threshold one query", rule.UID)
			continue
		}
		if expr := rule.Data[0].Model.Expr; !strings.Contains(expr, want.metric) {
			t.Errorf("%s query = %q, want it to read %q", rule.UID, expr, want.metric)
		}
		if evaluator := rule.Data[1].Model.Conditions[0].Evaluator; evaluator.Type != want.kind || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %+v, want %s %v", rule.UID, evaluator, want.kind, want.threshold)
		}
		if rule.Labels["service"] != "sn-fleet-auto" || rule.Labels["severity"] != want.severity {
			t.Errorf("%s routing labels = %v", rule.UID, rule.Labels)
		}
		// The rules ship with grafana, which can deploy before the taskworker
		// that exports these series.
		if rule.NoDataState != "OK" {
			t.Errorf("%s fires on series that do not exist yet", rule.UID)
		}
	}
	if len(required) != 0 {
		t.Errorf("missing rules: %v", required)
	}
}

// One taskworker's series, as the server exports them. overrides replace the values of a
// healthy open claim: a funded key each, nothing waiting, one network with a device.
func snFleetAutoWorkerSeries(host string, overrides map[string]string) map[string]string {
	values := map[string]string{
		`open`:                                            "1",
		`relay_last_pass_timestamp_seconds`:               "0+60",
		`step_last_pass_timestamp_seconds`:                "0+60",
		`relay_min_balance_tao`:                           "0.016",
		`relay_balance_tao,key="binding"`:                 "0.5",
		`relay_balance_tao,key="top_up"`:                  "0.5",
		`relay_payment_tao,key="binding"`:                 "0.0013",
		`relay_payment_tao,key="top_up"`:                  "0.0016",
		`relay_waiting,key="binding"`:                     "0",
		`relay_waiting,key="top_up"`:                      "0",
		`relay_oldest_waiting_seconds,key="binding"`:      "0",
		`relay_oldest_waiting_seconds,key="top_up"`:       "0",
		`authorized_networks`:                             "20",
		`networks_without_device,registered="yes"`:        "0",
		`networks_without_device,registered="no"`:         "2",
		`relay_settled_total,kind="bind",status="failed"`: "0",
		`relay_over_limit_total`:                          "0",
		`step_errors_total`:                               "0",
		`hotkey_read_errors_total,reason="rpc"`:           "0",
	}
	for name, value := range overrides {
		values[name] = value
	}
	series := map[string]string{}
	for name, value := range values {
		metric, labels, _ := strings.Cut(name, ",")
		if labels != "" {
			labels = "," + labels
		}
		if !strings.Contains(value, "x") {
			value += "x600"
		}
		series[fmt.Sprintf(`urnetwork_sn_fleet_auto_%s{env="main",service="taskworker",block="g1",host=%q,instance="i-%s",job="taskworker"%s}`, metric, host, host, labels)] = value
	}
	return series
}

func snFleetAutoSeries(workers ...map[string]string) map[string]string {
	all := map[string]string{}
	for _, worker := range workers {
		for name, values := range worker {
			all[name] = values
		}
	}
	return all
}

func evaluateSnFleetAutoRule(t *testing.T, uid string, firingLabels map[string]string, cases []promtoolAlertCase) {
	t.Helper()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, snFleetAutoAlertsPath)["sn-fleet-auto"], uid)
	evaluateAlertRuleWithPromtool(t, rule, "1m", firingLabels, cases)
}

// A healthy claim is quiet on every rule, and so is a closed one, whose passes never run,
// and a taskworker that hasn't run its first pass yet.
func TestSnFleetAutoAlertsAreQuietWhenHealthy(t *testing.T) {
	t.Parallel()
	never := map[string]string{`relay_last_pass_timestamp_seconds`: "0", `step_last_pass_timestamp_seconds`: "0"}
	closed := map[string]string{`open`: "0"}
	for name, value := range never {
		closed[name] = value
	}
	cases := []promtoolAlertCase{
		{name: "healthy", series: snFleetAutoWorkerSeries("edge-3", nil), evalTime: "9h"},
		{name: "closed", series: snFleetAutoWorkerSeries("edge-3", closed), evalTime: "9h"},
		{name: "a new worker beside the one that passes", series: snFleetAutoSeries(snFleetAutoWorkerSeries("edge-0", never), snFleetAutoWorkerSeries("edge-3", nil)), evalTime: "9h"},
		{name: "not deployed yet", series: map[string]string{`up{job="other"}`: "1x600"}, evalTime: "9h"},
	}
	for _, rule := range loadProvisionedAlertGroups(t, snFleetAutoAlertsPath)["sn-fleet-auto"].Rules {
		evaluateSnFleetAutoRule(t, rule.UID, map[string]string{}, cases)
	}
}

// The balance rules on the newest pass's gauges. An older worker's balance, from before
// the key ran dry, doesn't hide it. The page is only for a key someone is waiting for.
func TestSnFleetAutoBalanceEvaluate(t *testing.T) {
	t.Parallel()
	binding := map[string]string{"key": "binding"}
	old := map[string]string{`relay_last_pass_timestamp_seconds`: "1"}
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-low-balance", binding, []promtoolAlertCase{
		{name: "30 bindings left", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.055"}), evalTime: "2h"},
		{name: "24 bindings left", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.0472"}), evalTime: "2h", fires: true},
		{name: "24 bindings left for 10 minutes", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.5x109 0.0472x30"}), evalTime: "2h"},
		{name: "gas four times as high", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.1", `relay_payment_tao,key="binding"`: "0.0052"}), evalTime: "2h", fires: true},
		{name: "under the minimum is none left", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.01"}), evalTime: "2h", fires: true},
		{name: "an older pass saw it funded", series: snFleetAutoSeries(
			snFleetAutoWorkerSeries("edge-0", old),
			snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.02"})), evalTime: "2h", fires: true},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-key-empty", binding, []promtoolAlertCase{
		{name: "empty with nobody waiting", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.01"}), evalTime: "2h"},
		{name: "empty with three waiting", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.01", `relay_waiting,key="binding"`: "3"}), evalTime: "2h", fires: true},
		{name: "three waiting on a funded key", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_waiting,key="binding"`: "3"}), evalTime: "2h"},
		{name: "three wait on the other key", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_balance_tao,key="binding"`: "0.01", `relay_waiting,key="top_up"`: "3"}), evalTime: "2h"},
	})
}

// What stops or fails: a transaction that waits, transactions that fail, passes that
// don't run while the claim is open, and a transaction over the limit.
func TestSnFleetAutoRelayEvaluate(t *testing.T) {
	t.Parallel()
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-relay-stuck", map[string]string{"key": "binding"}, []promtoolAlertCase{
		{name: "half an hour", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_oldest_waiting_seconds,key="binding"`: "1800"}), evalTime: "2h"},
		{name: "over an hour", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_oldest_waiting_seconds,key="binding"`: "3700"}), evalTime: "2h", fires: true},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-relay-failing", map[string]string{"kind": "bind"}, []promtoolAlertCase{
		{name: "two in an hour", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_settled_total,kind="bind",status="failed"`: "0x90 2x100"}), evalTime: "2h"},
		{name: "eight in an hour", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_settled_total,kind="bind",status="failed"`: "0x90 8x100"}), evalTime: "2h", fires: true},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-over-limit", map[string]string{}, []promtoolAlertCase{
		{name: "one", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`relay_over_limit_total`: "0x90 1x100"}), evalTime: "2h", fires: true},
	})
	for uid, lastPass := range map[string]string{
		"sn-fleet-auto-relay-no-pass":  `relay_last_pass_timestamp_seconds`,
		"sn-fleet-auto-claims-no-pass": `step_last_pass_timestamp_seconds`,
	} {
		evaluateSnFleetAutoRule(t, uid, map[string]string{}, []promtoolAlertCase{
			{name: "the passes stop at minute 60", series: snFleetAutoWorkerSeries("edge-3", map[string]string{lastPass: "0+60x60 3600x500"}), evalTime: "4h", fires: true},
			{name: "every worker is new and none has passed for two hours", series: snFleetAutoWorkerSeries("edge-3", map[string]string{lastPass: "0"}), evalTime: "2h", fires: true},
			{name: "the first pass is 5 minutes after a roll", series: snFleetAutoSeries(
				snFleetAutoWorkerSeries("edge-0", map[string]string{lastPass: "0+60x120 stale"}),
				snFleetAutoWorkerSeries("edge-3", map[string]string{lastPass: "_x121 0x5 7620+60x400"})), evalTime: "2h5m", evalTimes: []string{"2h10m", "3h"}},
		})
	}
}

// What reaches people: top-ups refused for our own reasons, spots nobody fills, claims
// that never register, and hotkeys the census can't read.
func TestSnFleetAutoClaimsEvaluate(t *testing.T) {
	t.Parallel()
	topUps := func(result string, values string) map[string]string {
		return map[string]string{fmt.Sprintf(`urnetwork_sn_fleet_auto_top_up_requests_total{env="main",service="api",block="g1",host="edge-1",instance="i-1",result=%q}`, result): values}
	}
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-top-up-refused", map[string]string{"result": "unavailable"}, []promtoolAlertCase{
		{name: "ten with no funded key", series: topUps("unavailable", "0x90 10x100"), evalTime: "2h", fires: true},
		{name: "ten with no device", series: topUps("no_device", "0x90 10x100"), evalTime: "2h"},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-spot-empty", map[string]string{}, []promtoolAlertCase{
		{name: "one for two hours", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`networks_without_device,registered="yes"`: "1"}), evalTime: "2h", fires: true},
		{name: "one for half an hour", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`networks_without_device,registered="yes"`: "0x89 1x100"}), evalTime: "2h"},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-not-registered", map[string]string{}, []promtoolAlertCase{
		{name: "15 of 20", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`networks_without_device,registered="no"`: "15"}), evalTime: "8h", fires: true},
		{name: "4 of 5 are too few to say", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`authorized_networks`: "5", `networks_without_device,registered="no"`: "4"}), evalTime: "8h"},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-hotkeys-unread", map[string]string{}, []promtoolAlertCase{
		{name: "one failed read", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`hotkey_read_errors_total,reason="rpc"`: "0x90 1x500"}), evalTime: "8h"},
		{name: "every read fails", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`hotkey_read_errors_total,reason="rpc"`: "0x71 1x71 2x71 3x71 4x71 5x71 6x100"}), evalTime: "8h", fires: true},
	})
	evaluateSnFleetAutoRule(t, "sn-fleet-auto-claims-failing", map[string]string{}, []promtoolAlertCase{
		{name: "one network, every pass", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`step_errors_total`: "0+0.2"}), evalTime: "2h", fires: true},
		{name: "one network, twice", series: snFleetAutoWorkerSeries("edge-3", map[string]string{`step_errors_total`: "0x90 2x100"}), evalTime: "2h"},
	})
}
