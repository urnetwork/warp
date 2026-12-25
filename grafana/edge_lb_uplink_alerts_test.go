package main

import (
	"fmt"
	"math"
	"strconv"
	"strings"
	"testing"
	"time"
)

// The edge lb uplink rules (alerting/edge-lb-uplink.yml; owner, 2026-12-14:
// "Add the page"). From 05:38:52 to 05:46:34Z that day the HE uplink in front
// of edge-7 delivered nothing: both its lb interfaces fell from about 55k
// received packets a second to about 2, and nothing paged. The histories
// below replay that outage from the 15-second samples Mimir holds, and the
// lowest levels each lb interface reached from 12-07 06:00Z to 12-14 06:40Z.
const edgeLbUplinkAlertsFile = "alerting/edge-lb-uplink.yml"

// Fluent Bit's scrape interval, the samples' spacing.
const edgeLbSampleSeconds = 15

// Each edge's public lb interfaces as the hosts name them: services.yml's, for
// which the hosts' warp-runner lb blocks are named (2026-12-14).
var edgeLbInterfaces = []struct {
	host    string
	devices []string
}{
	{"by-us-fmt-5-edge-0", []string{"eno2np1", "eno3np2", "eno4np3"}},
	{"by-us-fmt-5-edge-1", []string{"eno2np1", "eno3", "eno4"}},
	{"by-us-fmt-5-edge-3", []string{"eno1np0", "eno2np1"}},
	{"by-us-fmt-5-edge-4", []string{"eno3np2", "eno4np3"}},
	{"by-us-fmt-5-edge-7", []string{"eno2np1", "eno3np2"}},
	// on by-us-fmt-5-a eth7 and eth8, names pinned by MAC (2026-12-16)
	{"by-us-fmt-5-edge-8", []string{"eno2", "eno3"}},
}

// One interface's receive counter as Fluent Bit ships it.
func edgeLbSeries(host string, device string) string {
	return fmt.Sprintf(`node_network_receive_packets_total{device=%q,env="main",host=%q,job="node"}`, device, host)
}

// The labels of an alert about one interface: the counter's, without its name.
func edgeLbLabels(host string, device string) map[string]string {
	return map[string]string{"device": device, "env": "main", "host": host, "job": "node"}
}

// One rule of the file, by uid.
func edgeLbRule(t *testing.T, uid string) provisionedAlertRule {
	t.Helper()
	group, ok := loadProvisionedAlertGroups(t, edgeLbUplinkAlertsFile)["edge-lb-uplink"]
	if !ok {
		t.Fatalf("%s has no edge-lb-uplink group", edgeLbUplinkAlertsFile)
	}
	return provisionedAlertRuleByUID(t, group, uid)
}

// Each rule's query, threshold, pending period and labels, so a change to any
// of them is a change to this test as well as to the yaml. Both rules list
// exactly the lb interfaces above, and no lan nic. This test runs without
// promtool.
func TestEdgeLbUplinkAlertsWatchEveryLbInterface(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, edgeLbUplinkAlertsFile)
	group, ok := groups["edge-lb-uplink"]
	if !ok || len(groups) != 1 {
		t.Fatalf("edge lb uplink alerts want one group edge-lb-uplink, got %d", len(groups))
	}
	if group.Interval != "1m" || group.Folder != "urnetwork alerts" || len(group.Rules) != 2 {
		t.Fatalf("group interval %s, folder %s, %d rules", group.Interval, group.Folder, len(group.Rules))
	}
	collapseTerms := []string{}
	absentTerms := []string{}
	for _, lb := range edgeLbInterfaces {
		selector := fmt.Sprintf(`node_network_receive_packets_total{env="main",job="node",host=%q,device=~%q}`, lb.host, strings.Join(lb.devices, "|"))
		// the 1-minute rate over the median of the last hour's minutes above
		// 1,000 a second, or once there are none, the 6-hour mean above it
		collapseTerms = append(collapseTerms, fmt.Sprintf(
			"(rate(%s[1m]) / (quantile_over_time(0.5, (rate(%s[1m]) > 1000)[1h:1m]) or rate(%s[6h]) > 1000))",
			selector, selector, selector,
		))
		for _, device := range lb.devices {
			absentTerms = append(absentTerms, fmt.Sprintf(`absent(node_network_receive_packets_total{env="main",job="node",host=%q,device=%q})`, lb.host, device))
		}
	}
	want := map[string]struct {
		title     string
		expr      string
		evaluator string
		threshold float64
		severity  string
		forValue  string
	}{
		"edge-lb-rx-collapse":          {"EdgeLbReceiveCollapsed", strings.Join(collapseTerms, " or "), "lt", 0.05, "page", "1m"},
		"edge-lb-rx-telemetry-missing": {"EdgeLbReceiveTelemetryMissing", strings.Join(absentTerms, " or "), "gt", 0, "warn", "10m"},
	}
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
		if got := rule.Data[0].Model.Expr; got != expected.expr {
			t.Errorf("%s expr = %s\nwant %s", uid, got, expected.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != expected.evaluator || len(evaluator.Params) != 1 || evaluator.Params[0] != expected.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", uid, evaluator.Type, evaluator.Params, expected.evaluator, expected.threshold)
		}
		if rule.Labels["service"] != "edge-uplink" || rule.Labels["severity"] != expected.severity || len(rule.Labels) != 2 {
			t.Errorf("%s labels = %v, want service edge-uplink, severity %s", uid, rule.Labels, expected.severity)
		}
		// an interface without a counter is the telemetry rule's, which
		// reports it as a series of its own
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != expected.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s, want OK/Error/%s", uid, rule.NoDataState, rule.ExecErrState, rule.For, expected.forValue)
		}
		for _, words := range []string{"{{ $labels.host }}", "{{ $labels.device }}"} {
			if !strings.Contains(rule.Annotations["summary"], words) {
				t.Errorf("%s summary does not say %q", uid, words)
			}
		}
	}
	// the page says what to check, in order, and that a planned move is
	// silenced
	collapse := provisionedAlertRuleByUID(t, group, "edge-lb-rx-collapse")
	if !strings.Contains(collapse.Annotations["summary"], "silence with an end and a reason") {
		t.Errorf("the collapse summary does not say how a planned move is held")
	}
	for _, words := range []string{"HE uplink", "management VPN log", "firewall drop log", "opens a ticket with HE", "port and VLAN logs", "Redis pool timeouts"} {
		if !strings.Contains(collapse.Annotations["description"], words) {
			t.Errorf("the collapse runbook does not say %q", words)
		}
	}
}

// One stretch of an interface's history: seconds of samples at a rate a
// second.
type edgeLbStretch struct {
	seconds int
	rate    float64
}

// The increments between samples of a counter that grows at each stretch's
// rate, whole packets per sample.
func edgeLbIncrements(stretches ...edgeLbStretch) []float64 {
	increments := []float64{}
	for _, stretch := range stretches {
		for range stretch.seconds / edgeLbSampleSeconds {
			increments = append(increments, math.Round(stretch.rate*edgeLbSampleSeconds))
		}
	}
	return increments
}

// A counter's samples in promtool's expanding notation, from its increments
// between samples, without its first skip samples (to move the evaluations
// between the samples). A NaN increment is a missed scrape, whose packets the
// next sample counts. Each run of one step is written once, as start+step x
// count, and a run of missed scrapes as _ x count.
func edgeLbCounter(increments []float64, skip int) string {
	total := 1e9
	values := []float64{total}
	for _, increment := range increments {
		if math.IsNaN(increment) {
			values = append(values, math.NaN())
			continue
		}
		total += increment
		values = append(values, total)
	}
	values = values[skip:]
	format := func(value float64) string {
		return strconv.FormatFloat(value, 'f', -1, 64)
	}
	parts := []string{}
	for i := 0; i < len(values); {
		j := i
		switch {
		case math.IsNaN(values[i]):
			for j+1 < len(values) && math.IsNaN(values[j+1]) {
				j++
			}
			parts = append(parts, fmt.Sprintf("_x%d", j-i+1))
		case i+1 < len(values) && !math.IsNaN(values[i+1]):
			step := values[i+1] - values[i]
			j = i + 1
			for j+1 < len(values) && !math.IsNaN(values[j+1]) && values[j+1]-values[j] == step {
				j++
			}
			parts = append(parts, fmt.Sprintf("%s+%sx%d", format(values[i]), format(step), j-i))
		default:
			parts = append(parts, format(values[i]))
		}
		i = j + 1
	}
	return strings.Join(parts, " ")
}

// Every lb interface's counter over seconds of history, without the first
// skip samples: those in seriesIncrements as given, the rest at 50k packets a
// second. Edge-7's lan nic, eno1np0, also reports, as every host's lan does.
func edgeLbHistory(seconds int, skip int, seriesIncrements map[string][]float64) map[string]string {
	steady := edgeLbCounter(edgeLbIncrements(edgeLbStretch{seconds, 50000}), skip)
	series := map[string]string{
		edgeLbSeries("by-us-fmt-5-edge-7", "eno1np0"): steady,
	}
	for _, lb := range edgeLbInterfaces {
		for _, device := range lb.devices {
			series[edgeLbSeries(lb.host, device)] = steady
		}
	}
	for name, increments := range seriesIncrements {
		series[name] = edgeLbCounter(increments, skip)
	}
	return series
}

// Both of edge-7's lb interfaces on 2026-12-14 from 04:28:06Z, 70 minutes
// before the outage, to 06:00:06Z: their 1-hour medians at 05:39Z (63,679
// and 61,370 packets a second) to 05:38:51, the samples Mimir holds from
// 05:39:06 to 05:47:51 (the first holds a second of traffic, the last six the
// recovery from 05:46:34), then the medians again.
func edgeLb1214(device string) []float64 {
	deviceMedians := map[string]float64{"eno2np1": 63679, "eno3np2": 61370}
	deviceOutageIncrements := map[string][]float64{
		"eno2np1": {
			41340, 25, 45, 43, 34, 23, 22, 21, 18, 20, 19, 18, 22, 19, 18, 19, 13, 18,
			16, 17, 22, 18, 18, 12, 16, 16, 15, 8, 14, 14, 13629, 159737, 219207, 218699, 287651, 298222,
		},
		"eno3np2": {
			40127, 22, 45, 36, 28, 14, 6, 10, 0, 1, 2, 1, 0, 2, 0, 0, 0, 0,
			0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 15939, 183018, 230761, 223431, 273294, 333559,
		},
	}
	increments := edgeLbIncrements(edgeLbStretch{70*60 + 45, deviceMedians[device]})
	increments = append(increments, deviceOutageIncrements[device]...)
	return append(increments, edgeLbIncrements(edgeLbStretch{12*60 + 15, deviceMedians[device]})...)
}

// The promtool time of a clock time on 2026-12-14 in the replay, whose zero
// is 04:28:06Z, without its first skip samples.
func edgeLb1214At(t *testing.T, clock string, skip int) string {
	t.Helper()
	at, err := time.Parse("15:04:05", clock)
	if err != nil {
		t.Fatal(err)
	}
	zero := 4*time.Hour + 28*time.Minute + 6*time.Second + time.Duration(skip*edgeLbSampleSeconds)*time.Second
	since := time.Duration(at.Hour())*time.Hour + time.Duration(at.Minute())*time.Minute + time.Duration(at.Second())*time.Second - zero
	if since < 0 {
		t.Fatalf("%s is before the replay's zero", clock)
	}
	return since.String()
}

// The page on the replay of 2026-12-14, for each of edge-7's lb interfaces
// with the other lb interfaces steady. Its 1-minute rate first holds only
// dark samples at 05:39:36, so evaluated every 15 seconds the rule is
// pending from then and fires at 05:40:36, and holds through 05:46:36, the
// last window without the recovery. At grafana's 1-minute evaluations it
// fires a minute after its first evaluation with a dark window: at 05:40:36,
// 05:40:51, 05:41:06 or 05:41:21, for evaluations on the :36, :51, :06 or :21
// samples (the scrapes land at those seconds), so by 05:41:36 at the latest.
func TestEdgeLbReceiveCollapsedReplay1214(t *testing.T) {
	t.Parallel()
	rule := edgeLbRule(t, "edge-lb-rx-collapse")
	const edge7 = "by-us-fmt-5-edge-7"
	for _, device := range []string{"eno2np1", "eno3np2"} {
		t.Run(device, func(t *testing.T) {
			history := func(skip int) map[string]string {
				return edgeLbHistory(92*60, skip, map[string][]float64{edgeLbSeries(edge7, device): edgeLb1214(device)})
			}
			at := func(clock string, skip int) string { return edgeLb1214At(t, clock, skip) }
			replay := history(0)
			fifteenSecondCases := []promtoolAlertCase{
				{name: "05:39:21, traffic in the window", series: replay, evalTime: at("05:39:21", 0)},
				{name: "05:40:21, pending since 05:39:36", series: replay, evalTime: at("05:40:21", 0)},
				{name: "05:40:36, a minute dark", series: replay, evalTime: at("05:40:36", 0), fires: true},
				{name: "05:43:06", series: replay, evalTime: at("05:43:06", 0), fires: true},
				{name: "05:46:36, the last dark window", series: replay, evalTime: at("05:46:36", 0), fires: true},
				{name: "05:46:51, the recovery's first samples", series: replay, evalTime: at("05:46:51", 0)},
				{name: "05:55:06", series: replay, evalTime: at("05:55:06", 0)},
			}
			for i := range fifteenSecondCases {
				fifteenSecondCases[i].seriesInterval = "15s"
			}
			evaluateAlertRuleWithPromtool(t, rule, "15s", edgeLbLabels(edge7, device), fifteenSecondCases)

			minuteCases := []promtoolAlertCase{}
			for _, phase := range []struct {
				skip    int
				pending string
				fires   string
				clears  string
			}{
				{0, "05:40:06", "05:41:06", "05:47:06"},
				{1, "05:40:21", "05:41:21", "05:47:21"},
				{2, "05:39:36", "05:40:36", "05:47:36"},
				{3, "05:39:51", "05:40:51", "05:46:51"},
			} {
				shifted := history(phase.skip)
				minuteCases = append(minuteCases,
					promtoolAlertCase{name: "pending at " + phase.pending, series: shifted, evalTime: at(phase.pending, phase.skip)},
					promtoolAlertCase{name: "fires at " + phase.fires, series: shifted, evalTime: at(phase.fires, phase.skip), fires: true},
					promtoolAlertCase{name: "resolved at " + phase.clears, series: shifted, evalTime: at(phase.clears, phase.skip)},
				)
			}
			for i := range minuteCases {
				minuteCases[i].seriesInterval = "15s"
			}
			evaluateAlertRuleWithPromtool(t, rule, "1m", edgeLbLabels(edge7, device), minuteCases)
		})
	}
}

// Each lb interface's lowest 1-minute receive rate against the median of its
// last hour, from 12-07 06:00Z to 12-14 06:40Z outside edge-7's outage
// (Mimir, 1-minute steps), and that median. Quiet hours do not reach these:
// the median follows the day, and outside edge-0's dip below each
// interface's lowest rate of the week was 0.44-0.76 of its median then. The
// lowest three were edge-0's at 2026-12-13 05:39Z, when every nic of edge-0,
// its lan included, dipped and skipped samples for 75 seconds at the end of
// a router trial.
var edgeLbLowestOfTheWeek = []struct {
	host   string
	device string
	median float64
	ratio  float64
}{
	{"by-us-fmt-5-edge-0", "eno2np1", 5742, 0.458},
	{"by-us-fmt-5-edge-0", "eno3np2", 7559, 0.101},
	{"by-us-fmt-5-edge-0", "eno4np3", 108391, 0.184},
	{"by-us-fmt-5-edge-1", "eno2np1", 100519, 0.442},
	{"by-us-fmt-5-edge-1", "eno3", 6998, 0.386},
	{"by-us-fmt-5-edge-1", "eno4", 9080, 0.439},
	{"by-us-fmt-5-edge-3", "eno1np0", 95210, 0.652},
	{"by-us-fmt-5-edge-3", "eno2np1", 80275, 0.585},
	{"by-us-fmt-5-edge-4", "eno3np2", 149031, 0.524},
	{"by-us-fmt-5-edge-4", "eno4np3", 106988, 0.526},
	{"by-us-fmt-5-edge-7", "eno2np1", 75241, 0.491},
	{"by-us-fmt-5-edge-7", "eno3np2", 59104, 0.515},
}

// The week before the outage does not page: every lb interface at its median
// for 70 minutes, then all at once at their lowest of the week for 3
// minutes, three times as long as any of those minutes lasted; and the
// replay of edge-0's dip of 2026-12-13, from its 15-second samples in Mimir,
// with the 75 seconds of missed scrapes: 0.10 of its median on eno3np2 for a
// minute. Evaluated every 15 seconds and at each of grafana's 1-minute
// phases.
func TestEdgeLbReceiveCollapsedQuietOnTheWeek(t *testing.T) {
	t.Parallel()
	rule := edgeLbRule(t, "edge-lb-rx-collapse")
	const before = 70 * 60
	week := func(skip int) map[string]string {
		seriesIncrements := map[string][]float64{}
		for _, lowest := range edgeLbLowestOfTheWeek {
			seriesIncrements[edgeLbSeries(lowest.host, lowest.device)] = edgeLbIncrements(
				edgeLbStretch{before, lowest.median},
				edgeLbStretch{3 * 60, lowest.ratio * lowest.median},
				edgeLbStretch{10 * 60, lowest.median},
			)
		}
		return edgeLbHistory(before+13*60, skip, seriesIncrements)
	}
	// edge-0 on 2026-12-13 from 04:24:51Z: its 1-hour medians at 05:39Z to
	// 05:34:51, the samples from 05:35:06 to 05:41:51, then the medians
	edge0 := func(skip int) map[string]string {
		deviceDipIncrements := map[string][]float64{
			"eno2np1": {
				85494, 80161, 78921, 93064, 83968, 90429, 80840, math.NaN(), math.NaN(), math.NaN(), math.NaN(), 222982, 37029, 21403,
				25612, 71379, 85306, 85707, 130739, 128814, 100087, 97249, 97878, 108188, 98816, 93528, 91179, 95612,
			},
			"eno3np2": {
				113680, 105682, 99190, 111207, 117438, 121078, 102311, math.NaN(), math.NaN(), math.NaN(), math.NaN(), 284512, 27939, 10435,
				8453, 15338, 34431, 31532, 104643, 120680, 87016, 93779, 96034, 92857, 94510, 104117, 96650, 104820,
			},
			"eno4np3": {
				1526206, 1502870, 1464279, 1567361, 1561590, 1595160, 1411774, math.NaN(), math.NaN(), math.NaN(), math.NaN(), 3208016, 204524, 194180,
				197509, 507143, 611328, 522602, 688748, 1006212, 1128033, 1294816, 1277389, 1351635, 1314722, 1369719, 1353360, 1408955,
			},
		}
		deviceMedians := map[string]float64{"eno2np1": 5742, "eno3np2": 7559, "eno4np3": 108391}
		seriesIncrements := map[string][]float64{}
		for device, samples := range deviceDipIncrements {
			increments := edgeLbIncrements(edgeLbStretch{before, deviceMedians[device]})
			increments = append(increments, samples...)
			seriesIncrements[edgeLbSeries("by-us-fmt-5-edge-0", device)] = append(increments, edgeLbIncrements(edgeLbStretch{10 * 60, deviceMedians[device]})...)
		}
		return edgeLbHistory(before+7*60+10*60, skip, seriesIncrements)
	}
	// seconds since 04:24:51Z on 2026-12-13
	edge0At := func(clock string) int {
		at, err := time.Parse("15:04:05", clock)
		if err != nil {
			t.Fatal(err)
		}
		return int(at.Sub(time.Date(0, 1, 1, 4, 24, 51, 0, time.UTC)).Seconds())
	}

	// the dip's darkest windows end 05:38:21 to 05:39:21, so a page would
	// show by 05:40:21
	fifteenSecondCases := []promtoolAlertCase{}
	for seconds := before + 60; seconds <= before+4*60; seconds += 60 {
		fifteenSecondCases = append(fifteenSecondCases, promtoolAlertCase{
			name:     fmt.Sprintf("every lb interface at its lowest, %ds in", seconds-before),
			series:   week(0),
			evalTime: fmt.Sprintf("%ds", seconds),
		})
	}
	for seconds := edge0At("05:38:51"); seconds <= edge0At("05:40:51"); seconds += 15 {
		fifteenSecondCases = append(fifteenSecondCases, promtoolAlertCase{
			name:     fmt.Sprintf("edge-0's dip of 2026-12-13, %ds after 04:24:51", seconds),
			series:   edge0(0),
			evalTime: fmt.Sprintf("%ds", seconds),
		})
	}
	for i := range fifteenSecondCases {
		fifteenSecondCases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, rule, "15s", map[string]string{}, fifteenSecondCases)

	minuteCases := []promtoolAlertCase{}
	for skip := range 4 {
		for minutes := 72; minutes <= 74; minutes++ {
			minuteCases = append(minuteCases, promtoolAlertCase{
				name:     fmt.Sprintf("every lb interface at its lowest, minute %d, %d samples skipped", minutes, skip),
				series:   week(skip),
				evalTime: fmt.Sprintf("%dm", minutes),
			})
		}
		// 05:38:51 to 05:41:51, less the skipped samples
		for minutes := 74; minutes <= 77; minutes++ {
			minuteCases = append(minuteCases, promtoolAlertCase{
				name:     fmt.Sprintf("edge-0's dip of 2026-12-13, minute %d, %d samples skipped", minutes, skip),
				series:   edge0(skip),
				evalTime: fmt.Sprintf("%dm", minutes),
			})
		}
	}
	for i := range minuteCases {
		minuteCases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, minuteCases)
}

// Blips that are not an outage: a link reset dark for 90 seconds cannot hold
// a dark 1-minute window for a minute (that takes about 105 seconds dark); a
// block restart that loses two thirds of the interface's packets for 5
// minutes, and the reconnect wave after it at three times the median, stay
// far above 5%; a lan nic going dark is not an lb interface's. A full
// blackout of 2.5 minutes pages, as any dark spell past about 105 seconds
// does.
func TestEdgeLbReceiveCollapsedIgnoresBlips(t *testing.T) {
	t.Parallel()
	rule := edgeLbRule(t, "edge-lb-rx-collapse")
	const (
		edge7  = "by-us-fmt-5-edge-7"
		median = 63679
		before = 70 * 60
	)
	eno2np1 := edgeLbSeries(edge7, "eno2np1")
	history := func(stretches ...edgeLbStretch) map[string]string {
		increments := edgeLbIncrements(append([]edgeLbStretch{{before, median}}, stretches...)...)
		return edgeLbHistory(len(increments)*edgeLbSampleSeconds, 0, map[string][]float64{eno2np1: increments})
	}
	reset := history(edgeLbStretch{90, 0}, edgeLbStretch{20 * 60, median})
	blackout := history(edgeLbStretch{150, 0}, edgeLbStretch{20 * 60, median})
	restart := history(edgeLbStretch{5 * 60, median / 3}, edgeLbStretch{10 * 60, 3 * median}, edgeLbStretch{10 * 60, median})
	lan := edgeLbHistory(before+20*60, 0, map[string][]float64{
		edgeLbSeries(edge7, "eno1np0"): edgeLbIncrements(edgeLbStretch{before, 350000}, edgeLbStretch{20 * 60, 0}),
	})
	// the reset's windows are dark from 45 to 90 seconds in, so a page would
	// show by 150
	cases := []promtoolAlertCase{}
	for seconds := before + 60; seconds <= before+150; seconds += 15 {
		cases = append(cases, promtoolAlertCase{name: fmt.Sprintf("a link reset, %ds in", seconds-before), series: reset, evalTime: fmt.Sprintf("%ds", seconds)})
	}
	for seconds := before + 60; seconds <= before+5*60; seconds += 60 {
		cases = append(cases, promtoolAlertCase{name: fmt.Sprintf("a block restart, %ds in", seconds-before), series: restart, evalTime: fmt.Sprintf("%ds", seconds)})
	}
	cases = append(cases,
		promtoolAlertCase{name: "the reconnect wave", series: restart, evalTime: fmt.Sprintf("%ds", before+8*60)},
		promtoolAlertCase{name: "after the reconnect wave", series: restart, evalTime: fmt.Sprintf("%ds", before+16*60)},
		promtoolAlertCase{name: "edge-7's lan dark for 10 minutes", series: lan, evalTime: fmt.Sprintf("%ds", before+10*60)},
		promtoolAlertCase{name: "a blackout, pending", series: blackout, evalTime: fmt.Sprintf("%ds", before+90)},
		promtoolAlertCase{name: "a blackout, a minute of dark windows", series: blackout, evalTime: fmt.Sprintf("%ds", before+105), fires: true},
		promtoolAlertCase{name: "a blackout, over", series: blackout, evalTime: fmt.Sprintf("%ds", before+165)},
	)
	for i := range cases {
		cases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, rule, "15s", edgeLbLabels(edge7, "eno2np1"), cases)
}

// An interface whose median is not above 1,000 packets a second has no
// baseline: one carrying scan noise is not judged when the noise stops,
// while one carrying 1,500 a second pages when it falls to 20. An outage
// pages through its first hour on the median of the minutes before it, and
// on the 6-hour mean after that, until about 5 hours 54 minutes dark, when
// the mean of a 63,679 a second interface falls to 1,000; the telemetry rule
// does not cover that, as the counter still reports.
func TestEdgeLbReceiveCollapsedBaselines(t *testing.T) {
	t.Parallel()
	rule := edgeLbRule(t, "edge-lb-rx-collapse")
	eno2np1Edge0 := edgeLbSeries("by-us-fmt-5-edge-0", "eno2np1")
	const before = 70 * 60
	noise := edgeLbHistory(before+10*60, 0, map[string][]float64{
		eno2np1Edge0: edgeLbIncrements(edgeLbStretch{before, 50}, edgeLbStretch{10 * 60, 1}),
	})
	light := edgeLbHistory(before+10*60, 0, map[string][]float64{
		eno2np1Edge0: edgeLbIncrements(edgeLbStretch{before, 1500}, edgeLbStretch{10 * 60, 20}),
	})
	cases := []promtoolAlertCase{
		{name: "scan noise, 50 a second, falls to 1", series: noise, evalTime: fmt.Sprintf("%ds", before+5*60)},
		{name: "1,500 a second falls to 20", series: light, evalTime: fmt.Sprintf("%ds", before+5*60), fires: true},
	}
	for i := range cases {
		cases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, rule, "15s", edgeLbLabels("by-us-fmt-5-edge-0", "eno2np1"), cases)

	eno2np1 := edgeLbSeries("by-us-fmt-5-edge-7", "eno2np1")
	dark := edgeLbHistory(before+7*3600, 0, map[string][]float64{
		eno2np1: edgeLbIncrements(edgeLbStretch{before, 63679}, edgeLbStretch{7 * 3600, 2}),
	})
	cases = []promtoolAlertCase{
		{name: "dark for 30 minutes", series: dark, evalTime: fmt.Sprintf("%ds", before+30*60), fires: true},
		{name: "dark for 59 minutes", series: dark, evalTime: fmt.Sprintf("%ds", before+59*60), fires: true},
		{name: "dark for 61 minutes", series: dark, evalTime: fmt.Sprintf("%ds", before+61*60), fires: true},
		{name: "dark for 5 hours 50 minutes", series: dark, evalTime: fmt.Sprintf("%ds", before+350*60), fires: true},
		{name: "dark for 6 hours", series: dark, evalTime: fmt.Sprintf("%ds", before+360*60)},
	}
	for i := range cases {
		cases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", edgeLbLabels("by-us-fmt-5-edge-7", "eno2np1"), cases)
}

// The telemetry rule warns 15 minutes after an lb interface's counter stops:
// absent() holds 5 minutes after the last sample, and the rule's 10 minutes
// follow. A host whose Fluent Bit stops warns for each of its lb interfaces,
// and so does a nic renamed under its rules (eno3 became eno3np2 when a host
// moved to ubuntu 24.04).
func TestEdgeLbReceiveTelemetryMissingEvaluate(t *testing.T) {
	t.Parallel()
	rule := edgeLbRule(t, "edge-lb-rx-telemetry-missing")
	const before = 30 * 60
	stops := func(host string, device string, after int) map[string]string {
		return edgeLbHistory(before+30*60, 0, map[string][]float64{
			edgeLbSeries(host, device): edgeLbIncrements(edgeLbStretch{after, 50000}),
		})
	}
	// every lb interface of edge-3 stops at once
	edge3Stopped := edgeLbHistory(before+30*60, 0, map[string][]float64{
		edgeLbSeries("by-us-fmt-5-edge-3", "eno1np0"): edgeLbIncrements(edgeLbStretch{before, 50000}),
		edgeLbSeries("by-us-fmt-5-edge-3", "eno2np1"): edgeLbIncrements(edgeLbStretch{before, 50000}),
	})
	everyLb := edgeLbHistory(before+30*60, 0, nil)
	renamed := stops("by-us-fmt-5-edge-1", "eno3", before)
	renamed[edgeLbSeries("by-us-fmt-5-edge-1", "eno3np2")] = "_x" + strconv.Itoa(before/edgeLbSampleSeconds) + " " +
		edgeLbCounter(edgeLbIncrements(edgeLbStretch{30 * 60, 50000}), 0)
	for name, expected := range map[string]struct {
		host    string
		devices []string
		history map[string]string
	}{
		"eno3np2 stopped":             {"by-us-fmt-5-edge-7", []string{"eno3np2"}, stops("by-us-fmt-5-edge-7", "eno3np2", before)},
		"edge-3's Fluent Bit stopped": {"by-us-fmt-5-edge-3", []string{"eno1np0", "eno2np1"}, edge3Stopped},
		"eno3 renamed eno3np2":        {"by-us-fmt-5-edge-1", []string{"eno3"}, renamed},
	} {
		t.Run(name, func(t *testing.T) {
			alerts := []map[string]string{}
			for _, device := range expected.devices {
				alerts = append(alerts, edgeLbLabels(expected.host, device))
			}
			cases := []promtoolAlertCase{
				{name: "every lb interface reports", series: everyLb, evalTime: fmt.Sprintf("%ds", before+20*60)},
				{name: "stopped 12 minutes ago", series: expected.history, evalTime: fmt.Sprintf("%ds", before+12*60)},
				{name: "stopped 16 minutes ago", series: expected.history, evalTime: fmt.Sprintf("%ds", before+16*60), alerts: alerts},
				{name: "stopped 30 minutes ago", series: expected.history, evalTime: fmt.Sprintf("%ds", before+30*60), alerts: alerts},
			}
			for i := range cases {
				cases[i].seriesInterval = "15s"
			}
			evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
		})
	}
}

// crisp and fireside are retiring as proxy hosts (2026-12-15): their names move
// to edge-3 and edge-7 by weighted dns, and their proxy blocks stop once their
// clients are gone. Their eno1np0 then falls from about 75k received packets a
// second to scan noise by design, which must not page, and neither rule
// watches them: an lb interface of a host that serves no client is no uplink
// of the data path. A host that served about 75k a second, drained over 10
// minutes to 2,000 and then stopped (0), pages on no evaluation, and its
// counter stopping altogether (the host powered off) does not warn.
func TestEdgeLbUplinkAlertsSkipTheRetiredProxyHosts(t *testing.T) {
	t.Parallel()
	retired := []string{"crisp", "fireside"}
	group, ok := loadProvisionedAlertGroups(t, edgeLbUplinkAlertsFile)["edge-lb-uplink"]
	if !ok {
		t.Fatalf("%s has no edge-lb-uplink group", edgeLbUplinkAlertsFile)
	}
	for _, uid := range []string{"edge-lb-rx-collapse", "edge-lb-rx-telemetry-missing"} {
		expr := provisionedAlertRuleByUID(t, group, uid).Data[0].Model.Expr
		for _, host := range retired {
			if strings.Contains(expr, fmt.Sprintf("host=%q", host)) {
				t.Errorf("%s still watches %s, a retired proxy host", uid, host)
			}
		}
	}
	for _, lb := range edgeLbInterfaces {
		for _, host := range retired {
			if lb.host == host {
				t.Errorf("edgeLbInterfaces lists %s, a retired proxy host", host)
			}
		}
	}

	const before = 70 * 60
	drained := map[string][]float64{}
	stopped := map[string][]float64{}
	for _, host := range retired {
		drained[edgeLbSeries(host, "eno1np0")] = edgeLbIncrements(
			edgeLbStretch{before, 75000},
			edgeLbStretch{5 * 60, 20000},
			edgeLbStretch{5 * 60, 2000},
			edgeLbStretch{20 * 60, 0},
		)
		stopped[edgeLbSeries(host, "eno1np0")] = edgeLbIncrements(edgeLbStretch{before, 75000})
	}
	drain := edgeLbHistory(before+30*60, 0, drained)
	off := edgeLbHistory(before+30*60, 0, stopped)

	collapse := edgeLbRule(t, "edge-lb-rx-collapse")
	cases := []promtoolAlertCase{}
	for seconds := before + 60; seconds <= before+30*60; seconds += 60 {
		cases = append(cases, promtoolAlertCase{name: fmt.Sprintf("drained, then stopped, %ds in", seconds-before), series: drain, evalTime: fmt.Sprintf("%ds", seconds)})
	}
	for i := range cases {
		cases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, collapse, "1m", map[string]string{}, cases)

	telemetry := edgeLbRule(t, "edge-lb-rx-telemetry-missing")
	cases = []promtoolAlertCase{
		{name: "counter stopped 16 minutes ago", series: off, evalTime: fmt.Sprintf("%ds", before+16*60)},
		{name: "counter stopped 30 minutes ago", series: off, evalTime: fmt.Sprintf("%ds", before+30*60)},
	}
	for i := range cases {
		cases[i].seriesInterval = "15s"
	}
	evaluateAlertRuleWithPromtool(t, telemetry, "1m", map[string]string{}, cases)
}
