package main

import (
	"fmt"
	"maps"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The user impact rules (alerting/api-user-impact.yml) answer the 2026-11-30
// reconnect waves and LAN router change, which slowed the api, left requests
// unanswered and dropped connected clients with no alert. The histories below
// are synthetic, shaped like the Mimir readings the rule comments name: one
// sample every 30 seconds, the rules' own evaluation interval.
const apiUserImpactAlertsFile = "alerting/api-user-impact.yml"

// One rule of the file's api-user-impact group.
func apiUserImpactRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, apiUserImpactAlertsFile)["api-user-impact"]
	if !ok {
		t.Fatalf("%s has no api-user-impact group", apiUserImpactAlertsFile)
	}
	return provisionedAlertRuleByUID(t, group, uid)
}

// A sample's value as promtool reads it.
func impactValue(value float64) string {
	return strconv.FormatFloat(value, 'f', -1, 64)
}

// count samples of value, as a run of a synthetic history.
func impactHold(value float64, count int) []float64 {
	values := make([]float64, count)
	for i := range values {
		values[i] = value
	}
	return values
}

// count samples stepping evenly from first to last, both included.
func impactRamp(first float64, last float64, count int) []float64 {
	if count == 1 {
		return []float64{first}
	}
	values := make([]float64, count)
	for i := range values {
		values[i] = first + (last-first)*float64(i)/float64(count-1)
	}
	return values
}

// Runs joined into one history.
func impactJoin(runs ...[]float64) []float64 {
	values := []float64{}
	for _, run := range runs {
		values = append(values, run...)
	}
	return values
}

// A gauge's samples in promtool notation.
func impactGauge(values []float64) string {
	parts := make([]string, len(values))
	for i, value := range values {
		parts[i] = impactValue(value)
	}
	return promtoolValues(parts)
}

// A counter from 0 that grows by each increment, one sample per increment
// after the first sample.
func impactCounter(increments []float64) string {
	total := 0.0
	parts := []string{impactValue(total)}
	for _, increment := range increments {
		total += increment
		parts = append(parts, impactValue(total))
	}
	return promtoolValues(parts)
}

// Each rule's group, query, threshold and pending period, so a change to any
// of them is a change to this test as well as to the yaml. The promtool tests
// below check what each expression does; this one also runs without
// promtool.
func TestApiUserImpactRulesShape(t *testing.T) {
	group, ok := loadProvisionedAlertGroups(t, apiUserImpactAlertsFile)["api-user-impact"]
	if !ok {
		t.Fatalf("%s has no api-user-impact group", apiUserImpactAlertsFile)
	}
	if group.Folder != "urnetwork alerts" || group.Interval != "30s" {
		t.Errorf("group folder/interval = %q/%q, want urnetwork alerts/30s", group.Folder, group.Interval)
	}
	type wantRule struct {
		uid       string
		title     string
		service   string
		severity  string
		forPeriod string
		threshold float64
		exprParts []string
	}
	wantRules := []wantRule{
		{
			uid:       "api-slow-requests",
			title:     "ApiSlowRequests",
			service:   "api",
			severity:  "page",
			forPeriod: "1m",
			threshold: 0.2,
			exprParts: []string{
				`sum by (env) (rate(urnetwork_http_request_duration_seconds_sum{job="api"}[1m]))`,
				`/ sum by (env) (rate(urnetwork_http_request_duration_seconds_count{job="api"}[1m]))`,
			},
		},
		{
			uid:       "api-unanswered-requests",
			title:     "ApiUnansweredRequests",
			service:   "api",
			severity:  "page",
			forPeriod: "30s",
			threshold: 0.02,
			exprParts: []string{
				`rate(urnetwork_http_requests_total{job="api",outcome="canceled"}[1m])`,
				`(sum by (env) (rate(urnetwork_http_requests_total{job="api"}[1m])) > 10)`,
			},
		},
		{
			uid:       "connect-clients-dropped",
			title:     "ConnectClientsDropped",
			service:   "connect",
			severity:  "page",
			forPeriod: "90s",
			threshold: 0.1,
			exprParts: []string{
				`sum by (env) (last_over_time(urnetwork_connect_connected_clients{job="connect"}[45s]))`,
				`or sum by (env) (max by (env, host, block) (urnetwork_connect_connected_clients{job="connect"})))`,
				`- sum by (env) (last_over_time(urnetwork_proxy_window_clients{job="proxy"}[30s])))`,
				`- sum by (env) (last_over_time(urnetwork_proxy_window_clients{job="proxy"}[2m])))[90s:30s])[8m:30s])`,
			},
		},
		{
			uid:       "connect-host-clients-dropped",
			title:     "ConnectHostClientsDropped",
			service:   "connect",
			severity:  "page",
			forPeriod: "1m",
			threshold: 0.1,
			exprParts: []string{
				`sum by (env, host) (max by (env, host, block) (urnetwork_connect_connected_clients{job="connect"}))`,
				`/ on (env) group_left ()`,
				`[5m:30s]`,
			},
		},
		{
			uid:       "cache-host-tcp-timeouts",
			title:     "CacheHostTcpTimeouts",
			service:   "tcp-timeouts",
			severity:  "warn",
			forPeriod: "1m",
			threshold: 500,
			exprParts: []string{
				`sum by (env, host) (rate(node_netstat_TcpExt_TCPTimeouts[2m]))`,
				`and on (env, host) count by (env, host) (redis_up)`,
			},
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
		if rule.Labels["service"] != want.service || rule.Labels["severity"] != want.severity {
			t.Errorf("%s labels = %v, want service %s and severity %s", want.uid, rule.Labels, want.service, want.severity)
		}
		// a missing series is not user impact, and a grafana roll leaves
		// recent data unreadable for minutes
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != want.forPeriod {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s, want OK/Error/%s", want.uid, rule.NoDataState, rule.ExecErrState, rule.For, want.forPeriod)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a warp-mimir query and one threshold", want.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != want.threshold {
			t.Errorf("%s threshold = %s %v, want gt %v", want.uid, evaluator.Type, evaluator.Params, want.threshold)
		}
		for _, part := range want.exprParts {
			if !strings.Contains(rule.Data[0].Model.Expr, part) {
				t.Errorf("%s expr does not contain %s: %s", want.uid, part, rule.Data[0].Model.Expr)
			}
		}
		// every summary says what fell and every description where to look
		if rule.Annotations["summary"] == "" || !strings.HasPrefix(rule.Annotations["description"], "Look first") {
			t.Errorf("%s annotations = %v, want a summary and a description that says where to look first", want.uid, rule.Annotations)
		}
	}
}

// Two api processes splitting 6,000 requests a second, with each sample's
// requests taking means[i] seconds on average, and connect's own http
// requests, which the rule leaves out, taking connectMean.
func apiLatencySeries(means []float64, connectMean float64) map[string]string {
	series := map[string]string{}
	for _, instance := range []string{"a1", "a2"} {
		labels := `{env="main",service="api",block="g1",host="host-a",instance="` + instance + `",job="api",route="r1"}`
		counts := []float64{}
		sums := []float64{}
		for _, mean := range means {
			counts = append(counts, 90000)
			sums = append(sums, 90000*mean)
		}
		series["urnetwork_http_request_duration_seconds_sum"+labels] = impactCounter(sums)
		series["urnetwork_http_request_duration_seconds_count"+labels] = impactCounter(counts)
	}
	connectLabels := `{env="main",service="connect",block="g1",host="host-a",instance="c1",job="connect",route="r2"}`
	series["urnetwork_http_request_duration_seconds_sum"+connectLabels] = impactCounter(impactHold(30000*connectMean, len(means)))
	series["urnetwork_http_request_duration_seconds_count"+connectLabels] = impactCounter(impactHold(30000, len(means)))
	return series
}

// The api's mean on synthetic histories, 20 minutes at the usual 40 ms and
// then a shape from 2026-11-30. Each sample's mean is what the rule reads at
// that sample: the 1-minute rate holds two 30-second samples, so it reads
// the increment between them. A mean above 200 ms on three evaluations
// in a row, a minute, pages; wave 1's climb pages at its third sample above
// 200 ms, not its second. The one-minute bump of 18:56-18:57, a mean of
// exactly 200 ms, a slow process that serves few requests, and slow requests
// of another service stay quiet.
func TestApiSlowRequestsAlertEvaluates(t *testing.T) {
	t.Parallel()
	usual := impactHold(0.04, 40)
	waveOne := impactJoin(usual, []float64{0.118, 0.359, 0.550, 0.633, 0.804, 0.899})
	// one process serves 600 of every 180,000 requests at 1 s, the other the
	// rest at 40 ms: a mean of 43 ms
	fewSlow := map[string]string{}
	for instance, perSample := range map[string][2]float64{"a1": {600, 1}, "a2": {179400, 0.04}} {
		labels := `{env="main",service="api",block="g1",host="host-a",instance="` + instance + `",job="api",route="r1"}`
		fewSlow["urnetwork_http_request_duration_seconds_sum"+labels] = impactCounter(impactHold(perSample[0]*perSample[1], 50))
		fewSlow["urnetwork_http_request_duration_seconds_count"+labels] = impactCounter(impactHold(perSample[0], 50))
	}
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "api-slow-requests"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "the usual 40 ms", series: apiLatencySeries(impactHold(0.04, 50), 0.04), evalTime: "25m"},
		{name: "wave 1 at its second sample above 200 ms", series: apiLatencySeries(waveOne, 0.04), evalTime: "21m30s"},
		{name: "wave 1 at its third sample above 200 ms", series: apiLatencySeries(waveOne, 0.04), evalTime: "22m", fires: true},
		{name: "the router change at 2.2 s", series: apiLatencySeries(impactJoin(usual, impactHold(2.2, 10)), 0.04), evalTime: "25m", fires: true},
		{name: "the one-minute bump of 18:56-18:57", series: apiLatencySeries(impactJoin(usual, []float64{0.141, 0.341, 0.418, 0.193, 0.051}, impactHold(0.04, 5)), 0.04), evalTime: "24m"},
		{name: "exactly 200 ms", series: apiLatencySeries(impactJoin(usual, impactHold(0.2, 10)), 0.04), evalTime: "25m"},
		{name: "a slow process serving few requests", series: fewSlow, evalTime: "25m"},
		{name: "connect's requests at 2 s", series: apiLatencySeries(impactHold(0.04, 50), 2), evalTime: "25m"},
	})
}

// Two api processes splitting perSecond requests, with shares[i] of each
// sample's requests canceled, and connect's own requests canceled at
// connectShare, which the rule leaves out.
func apiOutcomeSeries(perSecond float64, shares []float64, connectShare float64) map[string]string {
	series := map[string]string{}
	perSample := perSecond * 30 / 2
	for _, instance := range []string{"a1", "a2"} {
		labels := `env="main",service="api",block="g1",host="host-a",instance="` + instance + `",job="api",route="r1"`
		completed := []float64{}
		canceled := []float64{}
		for _, share := range shares {
			completed = append(completed, perSample*(1-share))
			canceled = append(canceled, perSample*share)
		}
		series[`urnetwork_http_requests_total{`+labels+`,status="200",outcome="completed"}`] = impactCounter(completed)
		series[`urnetwork_http_requests_total{`+labels+`,status="none",outcome="canceled"}`] = impactCounter(canceled)
	}
	connectLabels := `env="main",service="connect",block="g1",host="host-a",instance="c1",job="connect",route="r2"`
	series[`urnetwork_http_requests_total{`+connectLabels+`,status="200",outcome="completed"}`] = impactCounter(impactHold(3000*(1-connectShare), len(shares)))
	series[`urnetwork_http_requests_total{`+connectLabels+`,status="none",outcome="canceled"}`] = impactCounter(impactHold(3000*connectShare, len(shares)))
	return series
}

// The unanswered share on synthetic histories, 20 minutes at the usual 0.4%
// and then a shape from 2026-11-30, at 6,000 requests a second. Wave 3 was
// above 2% on two evaluations in a row, and pages at the second. One
// evaluation above it, exactly 2%, a nearly idle env with a fifth of its few
// requests unanswered, and another service's unanswered requests stay quiet.
// The 2026-11-29 network stall, 40% of 268 requests a second, pages.
func TestApiUnansweredRequestsAlertEvaluates(t *testing.T) {
	t.Parallel()
	usual := impactHold(0.004, 40)
	waveThree := impactJoin(usual, []float64{0.0057, 0.0108, 0.0185, 0.0419, 0.0451, 0.0187, 0.0106})
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "api-unanswered-requests"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "the usual 0.4%", series: apiOutcomeSeries(6000, impactHold(0.004, 50), 0.004), evalTime: "25m"},
		{name: "wave 3 at its first evaluation above 2%", series: apiOutcomeSeries(6000, waveThree, 0.004), evalTime: "22m"},
		{name: "wave 3 at its second evaluation above 2%", series: apiOutcomeSeries(6000, waveThree, 0.004), evalTime: "22m30s", fires: true},
		{name: "one evaluation at 4.5%", series: apiOutcomeSeries(6000, impactJoin(usual, []float64{0.045}, impactHold(0.004, 9)), 0.004), evalTime: "21m"},
		{name: "exactly 2%", series: apiOutcomeSeries(6000, impactJoin(usual, impactHold(0.02, 10)), 0.004), evalTime: "25m"},
		{name: "a fifth of 5 requests a second", series: apiOutcomeSeries(5, impactHold(0.2, 50), 0.004), evalTime: "25m"},
		{name: "the network stall, 40% of 268 a second", series: apiOutcomeSeries(268, impactJoin(impactHold(0.004, 40), impactHold(0.4, 10)), 0.004), evalTime: "25m", fires: true},
		{name: "connect's requests 10% unanswered", series: apiOutcomeSeries(6000, impactHold(0.004, 50), 0.1), evalTime: "25m"},
	})
}

// One connect process's connected clients, a sample every 30 seconds from
// the start, then missing samples, as after the process exits.
type connectProcess struct {
	host     string
	block    string
	instance string
	clients  []float64
	missing  int
}

// Every process's series. Hosts host-a to host-d each run blocks g1 to g3,
// 20,000 clients a block and 240,000 in all, unless a process of the same
// host and block replaces that block's steady history.
func connectFleetSeries(count int, processes ...connectProcess) map[string]string {
	return connectFleetSeriesCarrying(count, nil, processes...)
}

// connectFleetSeries with every process carrying extra[i] more clients at
// sample i than its history says, while extra has samples.
func connectFleetSeriesCarrying(count int, extra []float64, processes ...connectProcess) map[string]string {
	carried := func(i int, value float64) float64 {
		if i < len(extra) {
			return value + extra[i]
		}
		return value
	}
	series := map[string]string{}
	replaced := map[string]bool{}
	for _, process := range processes {
		replaced[process.host+"/"+process.block] = true
		values := make([]string, 0, len(process.clients)+process.missing)
		for i, value := range process.clients {
			values = append(values, impactValue(carried(i, value)))
		}
		for range process.missing {
			values = append(values, "_")
		}
		labels := fmt.Sprintf(`{env="main",service="connect",block="%s",host="%s",instance="%s",job="connect"}`, process.block, process.host, process.instance)
		series["urnetwork_connect_connected_clients"+labels] = promtoolValues(values)
	}
	for _, host := range []string{"host-a", "host-b", "host-c", "host-d"} {
		for _, block := range []string{"g1", "g2", "g3"} {
			if replaced[host+"/"+block] {
				continue
			}
			values := impactHold(20000, count)
			for i := range values {
				values[i] = carried(i, values[i])
			}
			labels := fmt.Sprintf(`{env="main",service="connect",block="%s",host="%s",instance="%s-%s",job="connect"}`, block, host, host, block)
			series["urnetwork_connect_connected_clients"+labels] = impactGauge(values)
		}
	}
	return series
}

// One hosted proxy process's live window clients, a sample every 30
// seconds, split evenly over its quality and speed windows, then missing
// samples, as after the process exits.
type proxyProcess struct {
	host     string
	block    string
	instance string
	clients  []float64
	missing  int
}

// Every proxy process's window client series.
func proxyWindowClientSeries(processes ...proxyProcess) map[string]string {
	series := map[string]string{}
	for _, process := range processes {
		for _, window := range []string{"quality", "speed"} {
			values := make([]string, 0, len(process.clients)+process.missing)
			for _, value := range process.clients {
				values = append(values, impactValue(value/2))
			}
			for range process.missing {
				values = append(values, "_")
			}
			labels := fmt.Sprintf(`{env="main",service="proxy",block="%s",host="%s",instance="%s",job="proxy",window="%s",ip="ipv4",protocol="dualproto"}`, process.block, process.host, process.instance, window)
			series["urnetwork_proxy_window_clients"+labels] = promtoolValues(values)
		}
	}
	return series
}

// The proxy's blocks g1 and g2 on hosts proxy-a and proxy-b, sharing
// windowClients[i] window clients evenly at sample i.
func proxyBlocks(windowClients []float64) []proxyProcess {
	share := make([]float64, len(windowClients))
	for i, clients := range windowClients {
		share[i] = clients / 4
	}
	processes := []proxyProcess{}
	for _, host := range []string{"proxy-a", "proxy-b"} {
		for _, block := range []string{"g1", "g2"} {
			processes = append(processes, proxyProcess{host: host, block: block, instance: host + "-" + block, clients: share})
		}
	}
	return processes
}

// Each of the 12 blocks of connectFleetSeries' fleet carries a twelfth of
// the hosted proxy's windowClients[i] window clients at sample i: every window
// client is one session into connect.
func connectProxyShare(windowClients []float64) []float64 {
	share := make([]float64, len(windowClients))
	for i, clients := range windowClients {
		share[i] = clients / 12
	}
	return share
}

// connectFleetSeries, whose processes are the users' sessions, with the
// hosted proxy's windowClients[i] window clients at sample i besides: on the
// proxy's blocks (proxyBlocks), and as sessions in connect's blocks
// (connectProxyShare).
func connectFleetWithProxySeries(count int, windowClients []float64, processes ...connectProcess) map[string]string {
	series := connectFleetSeriesCarrying(count, connectProxyShare(windowClients), processes...)
	maps.Copy(series, proxyWindowClientSeries(proxyBlocks(windowClients)...))
	return series
}

// Every block of hosts, each following clients.
func connectBlocks(hosts []string, clients []float64) []connectProcess {
	processes := []connectProcess{}
	for _, host := range hosts {
		for _, block := range []string{"g1", "g2", "g3"} {
			processes = append(processes, connectProcess{host: host, block: block, instance: host + "-" + block, clients: clients})
		}
	}
	return processes
}

// The shapes of 2026-11-30 on a synthetic fleet: after 20 minutes level,
// wave 2 cuts host-a from 60,000 clients to 12,000 at once and they return
// over 4 minutes, and wave 3 cuts it the same way while host-b to host-d take
// its clients back within 30 seconds.
func connectWaveTwo() []connectProcess {
	return connectBlocks([]string{"host-a"}, impactJoin(impactHold(20000, 40), impactRamp(4000, 20000, 9), impactHold(20000, 11)))
}

// host-a cut as in wave 2, with its clients back through the other hosts
// 30 seconds later and host-a still down.
func connectWaveThree() []connectProcess {
	cut := connectBlocks([]string{"host-a"}, impactJoin(impactHold(20000, 40), impactHold(4000, 20)))
	others := connectBlocks([]string{"host-b", "host-c", "host-d"}, impactJoin(impactHold(20000, 40), []float64{22000}, impactHold(25333, 19)))
	return append(cut, others...)
}

// User sessions across connect on synthetic histories, beside the hosted
// proxy's 150,000 window clients, level. A fall of more than a tenth of the
// users' sessions from their 8-minute high, held for 90 seconds, pages: wave
// 1's slow fall of 13% and wave 2's cut. Wave 3, with the total back within
// a minute, and the router change's 9% over 8 minutes stay quiet, as do the
// fleet's own movements: a block rolled with its old and new containers both
// reporting, a block's process that exits on every host while its clients
// move to the replacement and its last value stays in queries for 5 minutes
// (a plain sum read that as +80,000 clients and then a 25% fall), and every
// series going missing.
func TestConnectClientsDroppedAlertEvaluates(t *testing.T) {
	t.Parallel()
	everyHost := []string{"host-a", "host-b", "host-c", "host-d"}
	proxy := func(count int) []float64 {
		return impactHold(150000, count)
	}
	// every block falls 13% within 4.5 minutes and holds there
	waveOne := connectBlocks(everyHost, impactJoin(impactHold(20000, 40), impactRamp(20000, 17400, 10), impactHold(17400, 10)))
	// every block falls 9% over 8 minutes
	routerChange := connectBlocks(everyHost, impactJoin(impactHold(20000, 40), impactRamp(20000, 18200, 17), impactHold(18200, 3)))
	// host-a's g1 drains from its old container to its new one over 10
	// minutes: the block reads as the larger of the two
	roll := []connectProcess{
		{host: "host-a", block: "g1", instance: "old", clients: impactJoin(impactHold(20000, 40), impactRamp(20000, 0, 21))},
		{host: "host-a", block: "g1", instance: "new", clients: impactJoin(impactHold(0, 40), impactRamp(0, 20000, 21))},
	}
	// g2's process exits on every host at 20 minutes, and its replacement
	// has the clients 30 seconds later
	exits := []connectProcess{}
	for _, host := range everyHost {
		exits = append(exits,
			connectProcess{host: host, block: "g2", instance: host + "-old", clients: impactHold(20000, 41), missing: 19},
			connectProcess{host: host, block: "g2", instance: host + "-new", clients: impactJoin(impactHold(0, 41), impactHold(20000, 19))},
		)
	}
	// where a block has two processes, the proxy's sessions are on a process
	// of their own: spread over the blocks (connectFleetWithProxySeries) they
	// would be on the old and the new process of a block both, sessions connect
	// never held
	beside := func(count int, processes ...connectProcess) map[string]string {
		series := connectFleetSeries(count, processes...)
		series[`urnetwork_connect_connected_clients{env="main",service="connect",block="g1",host="host-e",instance="proxy-sessions",job="connect"}`] = impactGauge(proxy(count))
		maps.Copy(series, proxyWindowClientSeries(proxyBlocks(proxy(count))...))
		return series
	}
	// every process stops reporting at 20 minutes, as in a grafana roll
	silent := connectBlocks(everyHost, impactHold(20000, 40))
	for i := range silent {
		silent[i].missing = 20
	}
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "connect-clients-dropped"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "level", series: connectFleetWithProxySeries(60, proxy(60)), evalTime: "29m"},
		{name: "wave 1", series: connectFleetWithProxySeries(60, proxy(60), waveOne...), evalTime: "25m", fires: true},
		{name: "wave 2", series: connectFleetWithProxySeries(60, proxy(60), connectWaveTwo()...), evalTime: "21m30s", fires: true},
		{name: "wave 3 at its 30-second dip", series: connectFleetWithProxySeries(60, proxy(60), connectWaveThree()...), evalTime: "20m"},
		{name: "the router change", series: connectFleetWithProxySeries(60, proxy(60), routerChange...), evalTime: "28m30s"},
		{name: "a block rolled", series: beside(61, roll...), evalTimes: impactEvalTimes(61)},
		{name: "a process exiting on every host", series: beside(60, exits...), evalTimes: impactEvalTimes(60)},
		{name: "every series missing", series: connectFleetWithProxySeries(40, proxy(40), silent...), evalTime: "29m"},
	})
}

// Every 30 seconds from the start of a history of count samples to its
// end, as promtool eval times.
func impactEvalTimes(count int) []string {
	times := []string{}
	for i := range count {
		times = append(times, (time.Duration(i) * 30 * time.Second).String())
	}
	return times
}

// Thousands, as counts.
func impactThousands(values ...float64) []float64 {
	counts := make([]float64, len(values))
	for i, value := range values {
		counts[i] = value * 1000
	}
	return counts
}

// A replay of Main's fleet, a sample every 30 seconds: the users' sessions
// in thousands (connect's connected clients less the proxy's window
// clients), spread over connect's 12 blocks, and the hosted proxy's window
// clients in thousands, each one more session in connect.
func connectProxyReplay(users []float64, windowClients []float64) map[string]string {
	everyHost := []string{"host-a", "host-b", "host-c", "host-d"}
	perBlock := impactThousands(users...)
	for i := range perBlock {
		perBlock[i] /= 12
	}
	return connectFleetWithProxySeries(len(users), impactThousands(windowClients...), connectBlocks(everyHost, perBlock)...)
}

// The hosted proxy's demand waves leave the rule quiet, and the users' own
// falls page under them (owner 2026-12-16: leave the proxy's sessions out).
// The replays are Main's fleet at 30-second samples, read from Mimir: the
// users' sessions and the proxy's window clients, in thousands. On
// 2026-12-15 20:46-21:06Z the proxy's window clients fell from 199,000 to
// 139,000, and connect's total stayed more than 10% below its 5-minute high
// (at most 11.5%) for three and a half minutes; on 2026-12-16 07:58-08:22Z
// they fell from 212,500 to 130,000, with the total the same way (at most
// 11.7%). The rule paged for the total both times, and pages on both
// replays without the proxy left out. On 2026-12-16 21:26-21:52Z they rose
// by 53,000 and then fell by 43,000 from 21:36Z, and the total fell 10.2%
// below its high at the worst, for one sample here (the rule paged live at
// 21:42Z, at the edge). The users' sessions stayed within 2.5% of their high
// in all three. Every proxy process replaced at once, its last value in
// queries for 5 minutes while its replacement holds its window clients,
// stays quiet too: the proxy's blocks count by the larger of their
// processes. Users falling 15% at once under the proxy's level 150,000, 9%
// of connect's total, page, and so do users falling 15% while the proxy
// grows by 43,000 over the same 4 minutes, while connect's total rises.
func TestConnectClientsDroppedLeavesOutHostedProxy(t *testing.T) {
	t.Parallel()
	everyHost := []string{"host-a", "host-b", "host-c", "host-d"}
	evening := connectProxyReplay(
		[]float64{117.1, 116.9, 116.9, 117.4, 116.5, 117, 116.6, 116.4, 116.6, 116.6, 116.4, 115.8, 116.2, 116.3, 116.6, 116.7, 116.8, 117, 116.7, 116.4, 116.5, 117.3, 117.4, 117.6, 117.6, 117.3, 117.4, 116.8, 116.9, 116.7, 116.7, 116.8, 117.1, 117, 117.4, 116.4, 116.7, 116.7, 116.4, 116.3, 116.3},
		[]float64{183.1, 186.9, 189.8, 192.3, 195.2, 197.8, 198.7, 199, 198.8, 198.5, 198.2, 195.5, 192.7, 190, 186.4, 182.7, 178.5, 173.9, 168.9, 164.1, 160.4, 156.4, 153.8, 151.3, 148.7, 145.6, 143, 140.5, 139.3, 139.5, 140, 139.8, 139.9, 140.1, 141.9, 143.7, 143.8, 143.7, 144.1, 143.9, 143.8},
	)
	morning := connectProxyReplay(
		[]float64{119.8, 118.9, 119.1, 120.5, 119.7, 117.6, 118.7, 118.7, 119.1, 118.8, 118.7, 119.2, 118.8, 118.7, 118.6, 118.8, 118.7, 119.2, 119, 119.5, 119.4, 118.9, 119, 119, 118.9, 118.7, 118.7, 119.2, 119.3, 119.7, 119.9, 120.2, 120.1, 119.5, 118.8, 118.7, 118.7, 118.6, 118.3, 118.4, 118.1, 118.1, 117.8, 118, 118.5, 118.2, 118.3, 119.3, 118.6},
		[]float64{201.6, 205.5, 208.8, 211, 212.3, 212.5, 211.1, 209.7, 208.2, 205.9, 202.8, 199.5, 196.1, 193, 190.3, 187.2, 183.1, 178.8, 175, 170, 164.8, 161.1, 157.8, 154.5, 151.2, 148, 145.9, 143.4, 141.7, 139.7, 137.2, 135.5, 135.9, 136, 134.9, 134.2, 133.8, 133.7, 133.7, 134.1, 133.8, 133.6, 133.6, 133.1, 132.5, 131.7, 130.8, 129.9, 135.9},
	)
	tonight := connectProxyReplay(
		[]float64{121.3, 121.7, 121.9, 121.7, 121.4, 121.4, 122.3, 122.2, 122.1, 122.4, 122.3, 122.2, 122.6, 122.6, 122.3, 121.7, 122.1, 121.2, 122.8, 121.5, 122, 122.2, 120.9, 121.9, 122, 121.9, 121.1, 121.3, 121.6, 120.8, 120.5, 121, 121.3, 121.4, 121.9, 121.4, 121.4, 121.3, 121, 121.2, 120.9, 121.2, 121.1, 121, 121.1, 120.9, 120.7, 121.3, 121.1, 121.8, 121.3, 121, 121.2},
		[]float64{126.4, 127.2, 129, 131, 133.2, 135.8, 140.4, 145.2, 150.7, 156.8, 161.7, 166.2, 168.1, 169.6, 170.9, 172.4, 173.8, 174.8, 176.4, 178, 179.4, 179.3, 177.8, 176.2, 174.7, 172.8, 170.2, 166.8, 162, 156.9, 153.2, 149.4, 147.1, 145.1, 144.8, 142.9, 142.5, 141.7, 141, 140.3, 139, 137.8, 136.9, 136.1, 135.7, 135.6, 135.5, 135.8, 136, 136.2, 136.4, 136.5, 136.3},
	)
	// every proxy process exits at 20 minutes, its window clients held by its
	// replacement 30 seconds later; connect's sessions move with them
	replaced := connectFleetSeriesCarrying(60, connectProxyShare(impactHold(150000, 60)))
	for _, process := range proxyBlocks(impactHold(150000, 60)) {
		old := process
		old.instance, old.clients, old.missing = process.instance+"-old", impactHold(37500, 41), 19
		replacement := process
		replacement.instance, replacement.clients = process.instance+"-new", impactJoin(impactHold(0, 41), impactHold(37500, 19))
		maps.Copy(replaced, proxyWindowClientSeries(old, replacement))
	}
	// every block's users fall 15% at once at 20 minutes
	usersFall := connectBlocks(everyHost, impactJoin(impactHold(20000, 40), impactHold(17000, 20)))
	// the proxy grows by 43,000 over 4 minutes from 20 minutes
	proxyGrows := impactJoin(impactHold(150000, 40), impactRamp(150000, 193000, 9), impactHold(193000, 11))
	usersFallSlowly := connectBlocks(everyHost, impactJoin(impactHold(20000, 40), impactRamp(20000, 17000, 9), impactHold(17000, 11)))
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "connect-clients-dropped"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "the proxy wave of 2026-12-15 20:46-21:06Z", series: evening, evalTimes: impactEvalTimes(41)},
		{name: "the proxy wave of 2026-12-16 07:58-08:22Z", series: morning, evalTimes: impactEvalTimes(49)},
		{name: "the proxy wave of 2026-12-16 21:26-21:52Z", series: tonight, evalTimes: impactEvalTimes(53)},
		{name: "every proxy process replaced at once", series: replaced, evalTimes: impactEvalTimes(60)},
		{name: "users fall 15% under the proxy's level", series: connectFleetWithProxySeries(60, impactHold(150000, 60), usersFall...), evalTime: "21m30s", fires: true},
		{name: "users fall 15% while the proxy grows", series: connectFleetWithProxySeries(60, proxyGrows, usersFallSlowly...), evalTime: "25m", fires: true},
	})
}

// One block of the hosted proxy through a roll, a sample every 15 seconds in
// percent of the users' sessions: the old process's window clients until its last sample, and its
// replacement's.
type proxyRollBlock struct {
	old []float64
	new []float64
}

// A fleet at 15-second samples, as the processes report: connect's connected
// clients, shared by 12 blocks, the window clients of the proxy processes
// that stay, and the proxy blocks that roll, all in percent of the users'
// sessions, here a thousand of them each.
func proxyRollSeries(connected []float64, kept []float64, blocks []proxyRollBlock) map[string]string {
	perBlock := impactThousands(connected...)
	for i := range perBlock {
		perBlock[i] /= 12
	}
	series := connectFleetSeries(len(connected), connectBlocks([]string{"host-a", "host-b", "host-c", "host-d"}, perBlock)...)
	processes := []proxyProcess{{host: "proxy-a", block: "kept", instance: "kept", clients: impactThousands(kept...)}}
	for i, block := range blocks {
		name := fmt.Sprintf("g%d", i+1)
		processes = append(processes,
			proxyProcess{host: "proxy-a", block: name, instance: name + "-old", clients: impactThousands(block.old...), missing: len(connected) - len(block.old)},
			proxyProcess{host: "proxy-a", block: name, instance: name + "-new", clients: impactThousands(block.new...)},
		)
	}
	maps.Copy(series, proxyWindowClientSeries(processes...))
	return series
}

// The first proxy wave of 2026-12-23, 09:14-09:27Z, read from Mimir at
// 15-second samples and scaled to users' sessions of 100: a third of the
// proxy's processes roll, here in four blocks by when the old ones stop, from
// 09:20:02 to 09:21:09. The users' sessions stay level. The rule paged from
// 09:22Z: until the old processes stop, connect counts the sessions of both
// and a block counted by its larger process loses the smaller one's, so the
// users read up to 115; then connect loses the old sessions at once, while the
// old processes' last values stay in queries.
//
// Users falling 15% for good as the old processes stop, and a minute after
// they have, still page, at the fourth evaluation after the fall, and so do
// those falling in the third minute after.
func TestConnectClientsDroppedLeavesOutProxyRoll(t *testing.T) {
	t.Parallel()
	connected := []float64{286.2, 286.8, 286.6, 286.6, 286.7, 286.9, 286.8, 286.7, 286.9, 288.1, 288.5, 287.5, 287.3, 286.9, 286.2, 285.8, 285.8, 262.9, 287.8, 290.9, 294.5, 296.4, 297.6, 299, 299.8, 293.7, 281.4, 275.2, 268.1, 262.1, 260.8, 264.3, 266.6, 267.8, 270.5, 270.9, 271.8, 272.2, 271.8, 270.9, 269.7, 268.5, 268.1, 267.2, 268.3, 269.1, 268.8, 269.7, 270.1, 270.5, 271.5, 271.2, 271.2}
	kept := []float64{129.9, 130.3, 130.5, 130.4, 130.3, 130.3, 130.3, 130.8, 131.3, 131.4, 131.3, 131.5, 130.9, 130.6, 130.1, 129.8, 129.7, 120.3, 129.9, 130.7, 131.7, 132.2, 132.7, 132.7, 132.7, 132.3, 131.9, 131.7, 131.5, 131.4, 131.1, 130.6, 130, 129.6, 129.5, 129.5, 129.8, 130.3, 130.7, 130.8, 130.3, 130, 129.6, 129.4, 129.3, 129.4, 129.1, 129, 128.7, 128.2, 127.8, 127.1, 126.8}
	blocks := []proxyRollBlock{
		{
			old: []float64{15.8, 15.8, 15.8, 15.8, 15.8, 15.8, 15.8, 15.9, 15.8, 15.8, 15.9, 15.9, 15.8, 15.8, 15.8, 15.7, 15.7, 15.7, 15.6, 15.4, 15.2, 15, 14.8, 14.5, 14.3, 7.3, 5.7},
			new: []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.2, 1.3, 2.1, 2.8, 3.6, 4, 4.3, 4.8, 5.2, 5.8, 6.7, 7.3, 8.2, 9.2, 10.1, 10.6, 11.4, 12.1, 12.3, 12.1, 11.9, 11.8, 11.5, 11.3, 11.2, 10.9, 10.8, 11.1, 11.2, 11.4, 11.7, 12, 12.2, 12.5, 12.7, 12.8, 13.1},
		},
		{
			old: []float64{14.5, 14.5, 14.5, 14.5, 14.5, 14.6, 14.6, 14.6, 14.7, 14.7, 14.8, 14.8, 14.7, 14.8, 14.8, 14.8, 14.8, 14.8, 14.8, 14.6, 14.4, 14.3, 14, 13.8, 13.6, 11.3, 11.1, 2.8},
			new: []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.6, 1.7, 2.6, 3.1, 3.5, 3.8, 4.2, 4.6, 4.8, 5.7, 6.7, 7.5, 8.4, 9.2, 9.8, 10.4, 11.2, 11.3, 11.2, 11, 10.8, 10.6, 10.4, 10.2, 9.9, 9.8, 9.9, 10.2, 10.3, 10.5, 10.8, 11, 11.2, 11.4, 11.7},
		},
		{
			old: []float64{16.6, 16.7, 16.7, 16.7, 16.7, 16.8, 16.8, 16.8, 16.8, 16.8, 16.8, 16.8, 16.7, 16.6, 16.5, 16.3, 16.3, 16.2, 16.4, 16.4, 16.3, 16.1, 15.9, 15.7, 15.4, 15.1, 14.8, 13.3, 8.3, 3.4},
			new: []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.1, 0.8, 1.6, 2.2, 2.9, 3.5, 3.9, 4.3, 4.8, 5.1, 6, 7, 8.1, 9, 10, 10.8, 11.6, 12.2, 12.5, 12.6, 12.5, 12.2, 11.9, 11.8, 11.5, 11.3, 11.3, 11.5, 11.8, 11.9, 12.2, 12.4, 12.7, 12.9, 13.1},
		},
		{
			old: []float64{9, 9.1, 9.1, 9.1, 9.1, 9, 9.1, 9, 9, 9, 9, 9, 9, 8.9, 8.8, 8.8, 8.8, 5.8, 8.8, 8.8, 8.9, 8.8, 8.8, 8.6, 8.5, 8.3, 8.2, 8.1, 7.9, 6.8},
			new: []float64{0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0.1, 0.7, 1.1, 1.4, 1.7, 1.9, 2.1, 2.3, 2.6, 2.8, 3.5, 4, 4.6, 5.1, 5.5, 5.9, 6.3, 6.6, 6.5, 6.4, 6.3, 6.2, 6.1, 6.1, 6.1, 6.1, 6.2, 6.2, 6.4, 6.5, 6.6, 6.7, 6.8},
		},
	}
	// 15% of the users gone from sample i on
	usersFall := func(from int) []float64 {
		fallen := slices.Clone(connected)
		for i := from; i < len(fallen); i++ {
			fallen[i] -= 15
		}
		return fallen
	}
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "connect-clients-dropped"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "the proxy wave of 2026-12-23 09:14-09:27Z", series: proxyRollSeries(connected, kept, blocks), evalTimes: impactEvalTimes(27), seriesInterval: "15s"},
		{name: "users fall 15% as the old processes stop", series: proxyRollSeries(usersFall(26), kept, blocks), evalTime: "8m", fires: true, seriesInterval: "15s"},
		{name: "users fall 15% a minute after", series: proxyRollSeries(usersFall(33), kept, blocks), evalTime: "10m", fires: true, seriesInterval: "15s"},
		{name: "users fall 15% in the third minute after", series: proxyRollSeries(usersFall(40), kept, blocks), evalTime: "12m", fires: true, seriesInterval: "15s"},
	})
}

// Connect's own roll at 15-second samples, beside the proxy's level 150,000
// window clients. Every block's old process drains for 10 minutes while its
// new one fills: together they hold the block's clients, and the larger of
// them alone reads half of them at the middle (from 2026-12-21 03:10Z the
// rule paged for eight such waves). The old processes then exit with 3,000
// clients each, which the new ones have 15 seconds later while the old
// values still count: 15% of the users twice for 45 seconds, a high no user
// ever made (2026-11-29 21:06Z and 21:44Z). And a proxy process that holds
// half of the window clients reports nothing for 3 minutes, which reads as
// that many more users until it reports again; a connect host that reports
// nothing for as long, or for 5 minutes, reads as fewer.
// All stay quiet.
func TestConnectClientsDroppedLeavesOutConnectRoll(t *testing.T) {
	t.Parallel()
	roll := []connectProcess{}
	for _, host := range []string{"host-a", "host-b", "host-c", "host-d"} {
		for _, block := range []string{"g1", "g2", "g3"} {
			roll = append(roll,
				connectProcess{host: host, block: block, instance: host + "-" + block + "-old", clients: impactJoin(impactHold(20000, 40), impactRamp(20000, 3000, 41)), missing: 39},
				connectProcess{host: host, block: block, instance: host + "-" + block + "-new", clients: impactJoin(impactHold(0, 40), impactRamp(0, 17000, 41), impactHold(20000, 39))},
			)
		}
	}
	// the proxy's sessions are spread over the 12 blocks' steady processes
	pause := connectFleetSeriesCarrying(120, connectProxyShare(impactHold(150000, 120)))
	maps.Copy(pause, proxyWindowClientSeries(proxyProcess{host: "proxy-a", block: "g1", instance: "a", clients: impactHold(75000, 120)}))
	silent := make([]string, 120)
	for i := range silent {
		silent[i] = "75000"
		if 60 <= i && i < 72 {
			silent[i] = "_"
		}
	}
	pause[`urnetwork_proxy_window_clients{env="main",service="proxy",block="g1",host="proxy-b",instance="b",job="proxy",window="quality",ip="ipv4",protocol="dualproto"}`] = promtoolValues(silent)
	// host-a's three blocks, a quarter of connect's sessions, miss samples
	hostSilent := func(samples int) map[string]string {
		series := connectFleetWithProxySeries(120, impactHold(150000, 120))
		for name := range series {
			if strings.Contains(name, "connected_clients") && strings.Contains(name, `host="host-a"`) {
				values := strings.Fields(strings.Repeat("32500 ", 120))
				for i := 60; i < 60+samples; i++ {
					values[i] = "_"
				}
				series[name] = promtoolValues(values)
			}
		}
		return series
	}
	level := connectFleetSeries(120, roll...)
	level[`urnetwork_connect_connected_clients{env="main",service="connect",block="g1",host="host-e",instance="proxy-sessions",job="connect"}`] = impactGauge(impactHold(150000, 120))
	maps.Copy(level, proxyWindowClientSeries(proxyBlocks(impactHold(150000, 120))...))
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "connect-clients-dropped"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "every connect block rolls", series: level, evalTimes: impactEvalTimes(60), seriesInterval: "15s"},
		{name: "a connect host reports nothing for 3 minutes", series: hostSilent(12), evalTimes: impactEvalTimes(60), seriesInterval: "15s"},
		{name: "a connect host reports nothing for 5 minutes", series: hostSilent(19), evalTimes: impactEvalTimes(60), seriesInterval: "15s"},
		{name: "half of the proxy's processes report nothing for 3 minutes", series: pause, evalTimes: impactEvalTimes(60), seriesInterval: "15s"},
	})
}

// Users lost together with their processes, at 15-second samples: a stopped
// process's last value stays in queries for 5 minutes, so the fall shows only
// after them, and the high must still know the level from before. One of
// connect's four hosts stops with a quarter of the users, who stay away; and
// every block of connect is replaced at once, by processes that three quarters
// of the users come back to. The proxy's sessions are on a host of their own
// and stay level. Both page within 7 minutes of the loss, whether the last
// report fell on an evaluation or between two.
func TestConnectClientsDroppedPagesForUsersLostWithTheirProcesses(t *testing.T) {
	t.Parallel()
	fleet := func(processes ...connectProcess) map[string]string {
		series := connectFleetSeries(120, processes...)
		series[`urnetwork_connect_connected_clients{env="main",service="connect",block="g1",host="host-e",instance="proxy-sessions",job="connect"}`] = impactGauge(impactHold(100000, 120))
		maps.Copy(series, proxyWindowClientSeries(proxyBlocks(impactHold(100000, 120))...))
		return series
	}
	hosts := []string{"host-a", "host-b", "host-c", "host-d"}
	// the last reports are samples 0 to last-1
	hostStops := func(last int) map[string]string {
		processes := []connectProcess{}
		for _, process := range connectBlocks(hosts, impactHold(10000, 120)) {
			if process.host == "host-a" {
				process.clients, process.missing = impactHold(10000, last), 120-last
			}
			processes = append(processes, process)
		}
		return fleet(processes...)
	}
	allReplaced := func(last int) map[string]string {
		processes := []connectProcess{}
		for _, process := range connectBlocks(hosts, impactHold(10000, last)) {
			before := process
			before.instance, before.missing = process.instance+"-old", 120-last
			after := process
			after.instance, after.clients = process.instance+"-new", impactJoin(impactHold(0, last), impactRamp(2500, 7500, 3), impactHold(7500, 117-last))
			processes = append(processes, before, after)
		}
		return fleet(processes...)
	}
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "connect-clients-dropped"), "30s", map[string]string{"env": "main"}, []promtoolAlertCase{
		{name: "a host stops for good, last report on an evaluation", series: hostStops(61), evalTime: "22m", fires: true, seriesInterval: "15s"},
		{name: "a host stops for good, last report between evaluations", series: hostStops(62), evalTime: "22m", fires: true, seriesInterval: "15s"},
		{name: "all processes replaced, a quarter of the users gone, last report on an evaluation", series: allReplaced(61), evalTime: "22m", fires: true, seriesInterval: "15s"},
		{name: "all processes replaced, a quarter of the users gone, last report between evaluations", series: allReplaced(62), evalTime: "22m", fires: true, seriesInterval: "15s"},
	})
}

// One host's loss of clients against all of them on synthetic histories.
// Waves 2 and 3 cut host-a's 60,000 clients to 12,000, a fifth of all
// clients, and page with the host's label, wave 3 although the total came
// back within a minute. A small host losing all of its 10,000 clients, 4% of
// all, a block rolled within a host, and a cut that lasts 30 seconds stay
// quiet.
func TestConnectHostClientsDroppedAlertEvaluates(t *testing.T) {
	t.Parallel()
	small := connectProcess{host: "host-e", block: "g1", instance: "host-e-g1", clients: impactJoin(impactHold(10000, 40), impactHold(0, 20))}
	roll := []connectProcess{
		{host: "host-b", block: "g2", instance: "old", clients: impactJoin(impactHold(20000, 40), impactRamp(20000, 0, 20))},
		{host: "host-b", block: "g2", instance: "new", clients: impactJoin(impactHold(0, 40), impactRamp(0, 20000, 20))},
	}
	brief := connectBlocks([]string{"host-a"}, impactJoin(impactHold(20000, 40), []float64{4000}, impactHold(20000, 19)))
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "connect-host-clients-dropped"), "30s", map[string]string{"env": "main", "host": "host-a"}, []promtoolAlertCase{
		{name: "level", series: connectFleetSeries(60), evalTime: "29m"},
		{name: "wave 2", series: connectFleetSeries(60, connectWaveTwo()...), evalTime: "21m", fires: true},
		{name: "wave 3", series: connectFleetSeries(60, connectWaveThree()...), evalTime: "21m", fires: true},
		{name: "a small host losing everything", series: connectFleetSeries(60, small), evalTime: "21m"},
		{name: "a block rolled within a host", series: connectFleetSeries(60, roll...), evalTime: "25m"},
		{name: "a 30-second cut, as it happens", series: connectFleetSeries(60, brief...), evalTime: "20m"},
	})
}

// A host's retransmission timeouts at perSecond[i] in each 30-second sample,
// with a Redis node on the host when redis is set.
func tcpTimeoutSeries(host string, perSecond []float64, redis bool) map[string]string {
	increments := make([]float64, len(perSecond))
	for i, rate := range perSecond {
		increments[i] = rate * 30
	}
	series := map[string]string{
		`node_netstat_TcpExt_TCPTimeouts{env="main",host="` + host + `",job="node"}`: impactCounter(increments),
	}
	if redis {
		series[`redis_up{env="main",host="`+host+`",job="redis",node="6379"}`] = impactGauge(impactHold(1, len(perSecond)+1))
	}
	return series
}

// Retransmission timeouts on synthetic histories: the Redis host cache-a at
// its usual 35 a second, and the service host service-a, without Redis, at
// the 700 a second edge-0 runs at. Wave 1's 2,000 a second on the Redis host
// warns with its label once the 2-minute rate has been above 500 for a
// minute; wave 2's single loud sample and the service host's level stay
// quiet.
func TestCacheHostTcpTimeoutsAlertEvaluates(t *testing.T) {
	t.Parallel()
	usual := impactHold(35, 40)
	service := tcpTimeoutSeries("service-a", impactHold(700, 50), false)
	with := func(cache []float64) map[string]string {
		series := tcpTimeoutSeries("cache-a", cache, true)
		for name, values := range service {
			series[name] = values
		}
		return series
	}
	waveOne := impactJoin(usual, impactHold(2000, 10))
	evaluateAlertRuleWithPromtool(t, apiUserImpactRule(t, "cache-host-tcp-timeouts"), "30s", map[string]string{"env": "main", "host": "cache-a"}, []promtoolAlertCase{
		{name: "the usual level", series: with(impactHold(35, 50)), evalTime: "25m"},
		{name: "wave 1 before a minute above 500", series: with(waveOne), evalTime: "21m"},
		{name: "wave 1", series: with(waveOne), evalTime: "21m30s", fires: true},
		{name: "wave 2's single sample", series: with(impactJoin(usual, []float64{1000}, impactHold(200, 9))), evalTime: "22m"},
	})
}
