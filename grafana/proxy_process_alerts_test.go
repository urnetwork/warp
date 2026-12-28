package main

import (
	"fmt"
	"strings"
	"testing"
)

// The rules for the proxy's processes and its hosts' memory
// (alerting/proxy-process.yml), on synthetic histories with small round numbers.
const proxyProcessAlertsFile = "alerting/proxy-process.yml"

func proxyProcessGroup(t *testing.T) provisionedAlertGroup {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, proxyProcessAlertsFile)["proxy-process"]
	if !ok {
		t.Fatalf("%s has no proxy-process group", proxyProcessAlertsFile)
	}
	return group
}

// Each rule's query, threshold and pending period, so a change to any of them is
// a change to this test as well as to the yaml. It also runs without promtool.
func TestProxyProcessRulesShape(t *testing.T) {
	group := proxyProcessGroup(t)
	if group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Errorf("group folder/interval = %q/%q, want urnetwork alerts/1m", group.Folder, group.Interval)
	}
	wantRules := []struct {
		uid       string
		title     string
		forPeriod string
		evaluator string
		threshold float64
		expr      string
	}{
		{
			uid: "proxy-process-memory-high", title: "ProxyProcessMemoryHigh", forPeriod: "10m", evaluator: "gt", threshold: 1.05,
			expr: `max by (env, host, block) (last_over_time(process_resident_memory_bytes{job="proxy"}[45s]) / last_over_time(go_gc_gomemlimit_bytes{job="proxy"}[45s]))`,
		},
		{
			uid: "proxy-process-restarting", title: "ProxyProcessRestarting", forPeriod: "5m", evaluator: "gt", threshold: 2,
			expr: `count by (env, host, block, version) (count by (env, host, block, version, instance) (count_over_time(urnetwork_build_info{job="proxy"}[15m])) unless on (env, host, block, version, instance) last_over_time(urnetwork_build_info{job="proxy"}[45m] offset 15m))`,
		},
		{
			uid: "proxy-host-memory-low", title: "ProxyHostMemoryLow", forPeriod: "10m", evaluator: "lt", threshold: 12,
			expr: `min by (env, host) (last_over_time(node_memory_MemAvailable_bytes{job="node",host=~"crisp|fireside"}[2m])) / 2^30`,
		},
	}
	if len(group.Rules) != len(wantRules) {
		t.Errorf("group has %d rules, want %d", len(group.Rules), len(wantRules))
	}
	for _, want := range wantRules {
		rule := provisionedAlertRuleByUID(t, group, want.uid)
		if rule.Title != want.title {
			t.Errorf("%s title = %q, want %q", want.uid, rule.Title, want.title)
		}
		if rule.Labels["service"] != "proxy" || rule.Labels["severity"] != "page" {
			t.Errorf("%s labels = %v, want service proxy and severity page", want.uid, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != want.forPeriod {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s, want OK/Error/%s", want.uid, rule.NoDataState, rule.ExecErrState, rule.For, want.forPeriod)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a warp-mimir query and one threshold", want.uid)
		}
		if expr := strings.TrimSpace(rule.Data[0].Model.Expr); expr != want.expr {
			t.Errorf("%s expr = %s, want %s", want.uid, expr, want.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != want.evaluator || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", want.uid, evaluator.Type, evaluator.Params, want.evaluator, want.threshold)
		}
		if rule.Annotations["summary"] == "" || !strings.HasPrefix(rule.Annotations["description"], "Look first") {
			t.Errorf("%s annotations = %v, want a summary and a description that says where to look first", want.uid, rule.Annotations)
		}
	}
}

const proxyProcessGib = float64(1 << 30)

// A gauge's samples; a negative value is a missing one: before a process starts
// and after it exits.
func proxyProcessGauge(values []float64) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = impactValue(value)
		if value < 0 {
			parts[i] = "_"
		}
	}
	return promtoolValues(parts)
}

// The memory of one process of block g1 on a host, in GiB, a sample every 30
// seconds, against its limit.
func proxyProcessMemory(series map[string]string, host string, instance string, limit float64, gibs []float64) {
	labels := fmt.Sprintf(`{env="main",service="proxy",block="g1",host=%q,instance=%q,job="proxy"}`, host, instance)
	resident, limits := make([]float64, len(gibs)), make([]float64, len(gibs))
	for i, gib := range gibs {
		resident[i], limits[i] = -1, -1
		if 0 <= gib {
			resident[i], limits[i] = gib*proxyProcessGib, limit*proxyProcessGib
		}
	}
	series["process_resident_memory_bytes"+labels] = proxyProcessGauge(resident)
	series["go_gc_gomemlimit_bytes"+labels] = proxyProcessGauge(limits)
}

// Each process is judged against its own limit, never two of them together, and
// after ten minutes.
func TestProxyProcessMemoryHighAlertEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, proxyProcessGroup(t), "proxy-process-memory-high")
	processes := func(small []float64, large []float64) map[string]string {
		series := map[string]string{}
		proxyProcessMemory(series, "host-a", "a1", 10, small)
		proxyProcessMemory(series, "host-b", "b1", 40, large)
		return series
	}
	roll := map[string]string{}
	proxyProcessMemory(roll, "host-a", "a1", 10, impactJoin(impactHold(9, 60), impactHold(-1, 60)))
	proxyProcessMemory(roll, "host-a", "a2", 10, impactJoin(impactHold(-1, 30), impactHold(8, 90)))
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "host": "host-a", "block": "g1"}, []promtoolAlertCase{
		{name: "at the limit", series: processes(impactHold(10, 120), impactHold(39, 120)), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 59)},
		{name: "nine minutes above it", series: processes(impactJoin(impactHold(9, 40), impactHold(12, 18), impactHold(9, 62)), impactHold(12, 120)), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 59)},
		{name: "before ten minutes", series: processes(impactJoin(impactHold(9, 40), impactHold(12, 80)), impactHold(12, 120)), seriesInterval: "30s", evalTime: "29m"},
		{name: "ten minutes above it", series: processes(impactJoin(impactHold(9, 40), impactHold(12, 80)), impactHold(12, 120)), seriesInterval: "30s", evalTimes: []string{"30m", "45m", "59m"}, fires: true},
		{name: "a roll, both processes side by side", series: roll, seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 59)},
	})
}

// The processes of block g1 on a host, one after another: each runs for its
// samples, one every 30 seconds, and the next one starts one sample after it.
// The last one runs on to the end.
type proxyProcessRun struct {
	version string
	samples int
}

func proxyProcessRuns(host string, total int, runs ...proxyProcessRun) map[string]string {
	series := map[string]string{}
	before := 0
	for i, run := range runs {
		after := total - before - run.samples
		if i == len(runs)-1 {
			run.samples, after = total-before, 0
		}
		labels := fmt.Sprintf(`{env="main",service="proxy",block="g1",host=%q,instance="i%d",version=%q,job="proxy"}`, host, i, run.version)
		series["urnetwork_build_info"+labels] = proxyProcessGauge(impactJoin(impactHold(-1, before), impactHold(1, run.samples), impactHold(-1, after)))
		before += run.samples + 1
	}
	return series
}

// The processes of block g1 on a host, all of one version: each starts at its
// sample, and none has exited yet by the end.
func proxyProcessDrains(host string, total int, starts ...int) map[string]string {
	series := map[string]string{}
	for i, start := range starts {
		labels := fmt.Sprintf(`{env="main",service="proxy",block="g1",host=%q,instance="i%d",version="v1",job="proxy"}`, host, i)
		series["urnetwork_build_info"+labels] = proxyProcessGauge(impactJoin(impactHold(-1, start), impactHold(1, total-start)))
	}
	return series
}

// A process that keeps restarting pages. A roll, a roll and its way back, one or
// two restarts, and the old processes that drain beside a new one stay quiet.
func TestProxyProcessRestartingAlertEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, proxyProcessGroup(t), "proxy-process-restarting")
	loop := []proxyProcessRun{{"v1", 60}}
	for range 12 {
		loop = append(loop, proxyProcessRun{"v1", 5})
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "host": "host-a", "block": "g1", "version": "v1"}, []promtoolAlertCase{
		{name: "a roll", series: proxyProcessRuns("host-a", 180, proxyProcessRun{"v1", 60}, proxyProcessRun{"v2", 0}), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 89)},
		{name: "a roll and its way back", series: proxyProcessRuns("host-a", 180, proxyProcessRun{"v1", 60}, proxyProcessRun{"v2", 6}, proxyProcessRun{"v1", 0}), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 89)},
		{name: "one restart", series: proxyProcessRuns("host-a", 180, proxyProcessRun{"v1", 60}, proxyProcessRun{"v1", 0}), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 89)},
		{name: "two restarts 12 minutes apart", series: proxyProcessRuns("host-a", 180, proxyProcessRun{"v1", 60}, proxyProcessRun{"v1", 24}, proxyProcessRun{"v1", 0}), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 89)},
		{name: "two new configurations 20 minutes apart, both old processes drain", series: proxyProcessDrains("host-a", 180, 0, 60, 100), seriesInterval: "30s", evalTimes: proxyLoadMinutes(21, 89)},
		{name: "two new configurations 10 minutes apart, both old processes drain", series: proxyProcessDrains("host-a", 180, 0, 60, 80), seriesInterval: "30s", evalTimes: proxyLoadMinutes(21, 89)},
		// the loop's starts are 30.5, 33.5 and 36.5 minutes in, and every three
		// minutes after that
		{name: "a loop, before five minutes", series: proxyProcessRuns("host-a", 180, loop...), seriesInterval: "30s", evalTime: "41m"},
		{name: "a loop", series: proxyProcessRuns("host-a", 180, loop...), seriesInterval: "30s", evalTimes: []string{"42m", "50m", "70m"}, fires: true},
		{name: "long after the loop", series: proxyProcessRuns("host-a", 240, loop...), seriesInterval: "30s", evalTime: "119m"},
	})
}

// A host's memory, in GiB, a sample every 30 seconds.
func proxyHostMemory(host string, gibs []float64) map[string]string {
	values := make([]float64, len(gibs))
	for i, gib := range gibs {
		values[i] = gib * proxyProcessGib
	}
	return map[string]string{fmt.Sprintf(`node_memory_MemAvailable_bytes{env="main",host=%q,job="node"}`, host): proxyProcessGauge(values)}
}

// Ten minutes below the limit page, on the hosts of the rule alone.
func TestProxyHostMemoryLowAlertEvaluates(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, proxyProcessGroup(t), "proxy-host-memory-low")
	low := impactJoin(impactHold(20, 40), impactHold(11, 80))
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "host": "crisp"}, []promtoolAlertCase{
		{name: "enough", series: proxyHostMemory("crisp", impactHold(13, 120)), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 59)},
		{name: "nine minutes of little", series: proxyHostMemory("crisp", impactJoin(impactHold(20, 40), impactHold(8, 18), impactHold(20, 62))), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 59)},
		{name: "before ten minutes", series: proxyHostMemory("crisp", low), seriesInterval: "30s", evalTime: "29m"},
		{name: "ten minutes of little", series: proxyHostMemory("crisp", low), seriesInterval: "30s", evalTimes: []string{"30m", "45m", "59m"}, fires: true},
		{name: "another host", series: proxyHostMemory("host-a", impactHold(8, 120)), seriesInterval: "30s", evalTimes: proxyLoadMinutes(1, 59)},
	})
}
