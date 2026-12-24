package main

import (
	"fmt"
	"regexp"
	"strings"
	"testing"
)

// The routers that push their counters (xops inventory.yml, routers; xops
// tests/test_router_metrics.py reads this list against it).
var routerMetricsRouters = []string{
	"by-us-fmt-5-1",
	"by-us-fmt-5-2",
	"by-us-fmt-5-3",
	"by-us-fmt-5-4",
	"by-us-fmt-5-5",
	"by-us-fmt-5-6",
	"by-us-fmt-5-7",
	"by-us-fmt-5-8",
	"by-us-fmt-5-9",
	"by-us-fmt-5-a",
}

// A router series as it arrives in Mimir: the push path's job, env and
// router, then the family's own labels.
func routerSeries(metric string, router string, labels string) string {
	if labels != "" {
		labels = "," + labels
	}
	return fmt.Sprintf(`%s{env="main",job="router",router="%s"%s}`, metric, router, labels)
}

// The owner's router alerts (2026-12-17): a hot core, sustained receive drops
// above a port's own level, conntrack over 80%, carrier flaps, and a router
// whose metrics stopped.
func TestRouterMetricsAlertsShape(t *testing.T) {
	want := map[string]struct {
		title     string
		evaluator string
		threshold float64
		severity  string
		forValue  string
		names     []string
	}{
		"router-core-hot":        {"RouterCoreHot", "gt", 0.85, "warn", "10m", []string{"router", "cpu"}},
		"router-rx-drops":        {"RouterReceiveDrops", "gt", 0.0005, "warn", "15m", []string{"router", "iface"}},
		"router-conntrack-high":  {"RouterConntrackHigh", "gt", 0.8, "page", "5m", []string{"router"}},
		"router-carrier-flaps":   {"RouterCarrierFlaps", "gt", 4.5, "warn", "1m", []string{"router", "iface"}},
		"router-metrics-missing": {"RouterMetricsMissing", "gt", 0, "warn", "10m", []string{"router"}},
	}
	groups := loadProvisionedAlertGroups(t, "alerting/router-metrics.yml")
	group, ok := groups["router-metrics"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Fatalf("router-metrics group = %+v", group)
	}
	if len(group.Rules) != len(want) {
		t.Errorf("router-metrics rule count = %d, want %d", len(group.Rules), len(want))
	}
	address := regexp.MustCompile(`[0-9]+\.[0-9]+\.[0-9]+\.[0-9]+`)
	for uid, expected := range want {
		rule := provisionedAlertRuleByUID(t, group, uid)
		if rule.Title != expected.title {
			t.Errorf("%s title = %s, want %s", uid, rule.Title, expected.title)
		}
		if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
			t.Errorf("%s wants a query and one threshold condition", uid)
			continue
		}
		if rule.Data[0].DatasourceUID != "warp-mimir" {
			t.Errorf("%s reads %s, want warp-mimir", uid, rule.Data[0].DatasourceUID)
		}
		expr := rule.Data[0].Model.Expr
		// every selector is the pushed routers' own
		selectors := regexp.MustCompile(`urnetwork_router_[a-z_]+\{([^}]*)\}`).FindAllStringSubmatch(expr, -1)
		if len(selectors) == 0 {
			t.Errorf("%s reads no router series", uid)
		}
		for _, selector := range selectors {
			if !strings.HasPrefix(selector[1], `env="main",job="router"`) {
				t.Errorf("%s selector {%s} is not env main, job router", uid, selector[1])
			}
		}
		if address.MatchString(expr) {
			t.Errorf("%s names an address: %s", uid, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != expected.evaluator || len(evaluator.Params) != 1 || evaluator.Params[0] != expected.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", uid, evaluator.Type, evaluator.Params, expected.evaluator, expected.threshold)
		}
		if rule.Labels["service"] != "router" || rule.Labels["severity"] != expected.severity {
			t.Errorf("%s labels = %v, want service router, severity %s", uid, rule.Labels, expected.severity)
		}
		// a router whose series drop out is the missing rule's
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != expected.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s, want OK/Error/%s", uid, rule.NoDataState, rule.ExecErrState, rule.For, expected.forValue)
		}
		for _, name := range expected.names {
			if !strings.Contains(rule.Annotations["summary"], "{{ $labels."+name+" }}") {
				t.Errorf("%s summary does not name the %s: %q", uid, name, rule.Annotations["summary"])
			}
		}
	}

	// busy is the share of a core's time not idle, so a window the push covers
	// in part reads the same as a full one
	hot := provisionedAlertRuleByUID(t, group, "router-core-hot").Data[0].Model.Expr
	if !strings.Contains(hot, `sum by (router, cpu) (rate(urnetwork_router_cpu_seconds_total{env="main",job="router",mode="idle"}[3m])) / sum by (router, cpu) (rate(urnetwork_router_cpu_seconds_total{env="main",job="router"}[3m]))`) {
		t.Errorf("router-core-hot is not 1 - the idle share of every mode's time: %s", hot)
	}

	// the missing rule expects every router, and only those
	missing := provisionedAlertRuleByUID(t, group, "router-metrics-missing").Data[0].Model.Expr
	listed := regexp.MustCompile(`router="([^"]+)"`).FindAllStringSubmatch(missing, -1)
	got := []string{}
	for _, match := range listed {
		got = append(got, match[1])
	}
	if strings.Join(got, " ") != strings.Join(routerMetricsRouters, " ") {
		t.Errorf("the missing rule lists %v, want %v", got, routerMetricsRouters)
	}
}

// The rules on synthetic histories at 1-minute samples, the push's cadence,
// shaped after the routers' readings of 2026-12-17.
func TestRouterMetricsAlertsEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/router-metrics.yml")
	group := groups["router-metrics"]
	busy, other := "by-us-fmt-5-8", "by-us-fmt-5-2"

	// one core's idle and softirq seconds, a minute at a time
	idle := func(router string, cpu string) string {
		return routerSeries("urnetwork_router_cpu_seconds_total", router, fmt.Sprintf(`cpu="%s",mode="idle"`, cpu))
	}
	softirq := func(router string, cpu string) string {
		return routerSeries("urnetwork_router_cpu_seconds_total", router, fmt.Sprintf(`cpu="%s",mode="softirq"`, cpu))
	}
	packets := func(router string, iface string) string {
		return routerSeries("urnetwork_router_network_receive_packets_total", router, fmt.Sprintf(`iface="%s"`, iface))
	}
	drops := func(router string, iface string) string {
		return routerSeries("urnetwork_router_network_receive_drop_total", router, fmt.Sprintf(`iface="%s"`, iface))
	}
	carrier := func(router string, iface string) string {
		return routerSeries("urnetwork_router_network_carrier_changes_total", router, fmt.Sprintf(`iface="%s"`, iface))
	}
	conntrack := func(router string) string {
		return routerSeries("urnetwork_router_nf_conntrack_entries", router, "")
	}
	conntrackLimit := func(router string) string {
		return routerSeries("urnetwork_router_nf_conntrack_entries_limit", router, "")
	}
	heartbeat := func(router string) string {
		return routerSeries("urnetwork_router_metrics_heartbeat_timestamp_seconds", router, "")
	}
	// 300k packets a second, a minute at a time, for a day and an hour
	const day = 1500
	ethPackets := fmt.Sprintf("0+18000000x%d", day)
	// a share of those packets dropped: per minute, from minute from on
	dropping := func(base int, from int, step int) string {
		if from >= day {
			return fmt.Sprintf("0+%dx%d", base, day)
		}
		return fmt.Sprintf("0+%dx%d %d+%dx%d", base, from, base*from+step, step, day-from-1)
	}
	everyRouter := func(series map[string]string, values string, except string, exceptValues string) map[string]string {
		for _, router := range routerMetricsRouters {
			if router == except {
				series[heartbeat(router)] = exceptValues
			} else {
				series[heartbeat(router)] = values
			}
		}
		return series
	}

	cases := map[string]struct {
		labels map[string]string
		cases  []promtoolAlertCase
	}{
		"router-core-hot": {
			labels: map[string]string{"router": busy, "cpu": "15"},
			cases: []promtoolAlertCase{
				// cpu15 at 58%, cpu13 at 25% (5-8 after the 12-16 fix)
				{name: "busy but under", series: map[string]string{
					idle(busy, "15"): "0+25.2x40", softirq(busy, "15"): "0+34.8x40",
					idle(busy, "13"): "0+45x40", softirq(busy, "13"): "0+15x40",
				}, evalTime: "40m"},
				{name: "90% for 15 minutes", series: map[string]string{
					idle(busy, "15"): "0+60x25 1506+6x14", softirq(busy, "15"): "0x25 54+54x14",
					idle(busy, "13"): "0+45x40", softirq(busy, "13"): "0+15x40",
				}, evalTime: "40m", fires: true},
				{name: "90% for 8 minutes", series: map[string]string{idle(busy, "15"): "0+60x32 1926+6x7", softirq(busy, "15"): "0x32 54+54x7"}, evalTime: "40m"},
				{name: "84% for 40 minutes", series: map[string]string{idle(busy, "15"): "0+9.6x40", softirq(busy, "15"): "0+50.4x40"}, evalTime: "40m"},
				// a reboot resets the counters: no 10 minutes of it
				{name: "a reboot", series: map[string]string{idle(busy, "15"): "0+51x20 0+51x19", softirq(busy, "15"): "0+9x20 0+9x19"}, evalTime: "40m"},
				// a 15% core whose series starts at 20m, then loses every other
				// push: the windows its pushes cover in part read 0.15 busy as
				// a share of every mode's time
				{name: "a new series, then every other push lost", series: map[string]string{
					idle(busy, "15"):    "_x20 0+51x2 _ 204 _ 306 _ 408 _ 510 _ 612 _ 714 _ 816 _ 918 _ 1020",
					softirq(busy, "15"): "_x20 0+9x2 _ 36 _ 54 _ 72 _ 90 _ 108 _ 126 _ 144 _ 162 _ 180",
				}, evalTime: "40m"},
			},
		},
		"router-rx-drops": {
			labels: map[string]string{"router": busy, "iface": "eth1"},
			cases: []promtoolAlertCase{
				// 0.01% all day
				{name: "a clean port", series: map[string]string{packets(busy, "eth1"): ethPackets, drops(busy, "eth1"): dropping(1800, day, 0)}, evalTime: "1500m"},
				// 0.01% to 0.1% for the last 40 minutes
				{name: "a step on a clean port", series: map[string]string{packets(busy, "eth1"): ethPackets, drops(busy, "eth1"): dropping(1800, day-40, 18000)}, evalTime: "1500m", fires: true},
				{name: "a step of 10 minutes", series: map[string]string{packets(busy, "eth1"): ethPackets, drops(busy, "eth1"): dropping(1800, day-10, 18000)}, evalTime: "1500m"},
				// 5-9's crisp and fireside ports: 0.16% all day is their level
				{name: "a port at its own level", series: map[string]string{packets(busy, "eth1"): ethPackets, drops(busy, "eth1"): dropping(28800, day, 0)}, evalTime: "1500m"},
				// and five times that for the last 40 minutes
				{name: "a port worse than its level", series: map[string]string{packets(busy, "eth1"): ethPackets, drops(busy, "eth1"): dropping(28800, day-40, 144000)}, evalTime: "1500m", fires: true},
				// 2% all day: its level, but past 1%
				{name: "a port that always drops 2%", series: map[string]string{packets(busy, "eth1"): ethPackets, drops(busy, "eth1"): dropping(360000, day, 0)}, evalTime: "1500m", fires: true},
				// 100 packets a second, 1% dropped: one a second
				{name: "a quiet port", series: map[string]string{packets(busy, "eth1"): fmt.Sprintf("0+6000x%d", day), drops(busy, "eth1"): dropping(0, day-40, 60)}, evalTime: "1500m"},
			},
		},
		"router-conntrack-high": {
			labels: map[string]string{"router": busy},
			cases: []promtoolAlertCase{
				{name: "19%", series: map[string]string{conntrack(busy): "200842x20", conntrackLimit(busy): "1048576x20"}, evalTime: "20m"},
				{name: "85% for 10 minutes", series: map[string]string{conntrack(busy): "200842x10 891290x10", conntrackLimit(busy): "1048576x20"}, evalTime: "20m", fires: true},
				{name: "85% for 3 minutes", series: map[string]string{conntrack(busy): "200842x17 891290x3", conntrackLimit(busy): "1048576x20"}, evalTime: "20m"},
				{name: "79% for 20 minutes", series: map[string]string{conntrack(busy): "828375x20", conntrackLimit(busy): "1048576x20"}, evalTime: "20m"},
			},
		},
		"router-carrier-flaps": {
			labels: map[string]string{"router": "by-us-fmt-5-a", "iface": "eth2"},
			cases: []promtoolAlertCase{
				{name: "steady", series: map[string]string{carrier("by-us-fmt-5-a", "eth2"): "3x40"}, evalTime: "40m"},
				// the host on the other end reboots: down, up, down, up
				{name: "a reboot", series: map[string]string{carrier("by-us-fmt-5-a", "eth2"): "3x30 4 5 6 7x7"}, evalTime: "40m"},
				{name: "flapping", series: map[string]string{carrier("by-us-fmt-5-a", "eth2"): "3x30 4 5 6 7 8 9x5"}, evalTime: "40m", fires: true},
				{name: "flapping more than 30 minutes ago", series: map[string]string{carrier("by-us-fmt-5-a", "eth2"): "3x2 4 5 6 7 8 9x60"}, evalTime: "65m"},
			},
		},
		"router-metrics-missing": {
			labels: map[string]string{"router": other},
			cases: []promtoolAlertCase{
				{name: "every router pushes", series: everyRouter(map[string]string{}, "0+60x40", "", ""), evalTime: "40m"},
				{name: "one stopped 20 minutes ago", series: everyRouter(map[string]string{}, "0+60x40", other, "0+60x20 _x20"), evalTime: "40m", fires: true},
				{name: "one stopped 12 minutes ago", series: everyRouter(map[string]string{}, "0+60x40", other, "0+60x28 _x12"), evalTime: "40m"},
				{name: "one that never pushed", series: everyRouter(map[string]string{}, "0+60x40", other, "_x40"), evalTime: "40m", fires: true},
			},
		},
	}
	for uid, ruleCases := range cases {
		t.Run(uid, func(t *testing.T) {
			evaluateAlertRuleWithPromtool(t, provisionedAlertRuleByUID(t, group, uid), "1m", ruleCases.labels, ruleCases.cases)
		})
	}
}
