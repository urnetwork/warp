package main

import (
	"fmt"
	"strings"
	"testing"
)

// The warning on a sudden loss of connected providers
// (alerting/provider-connections.yml). Every history below is made up: 12
// connect processes, hosts host-a to host-d with blocks g1 to g3 each, carry
// 1,000 providers apiece.
const providerConnectionsAlertsFile = "alerting/provider-connections.yml"

// The group's evaluation interval.
const providerConnectionsAlertInterval = "30s"

// A connect process reports every 15 seconds.
const providerConnectionsSampleInterval = "15s"

// Samples in a minute of history.
const providerConnectionsSamplesPerMinute = 4

// The minute of the synthetic histories at which something happens: the
// rule's hour of level is known by then.
const providerConnectionsEventMinute = 70

// The minutes each synthetic history lasts.
const providerConnectionsHistoryMinutes = 110

func providerConnectionsRule(t *testing.T) provisionedAlertRule {
	t.Helper()
	groups := loadProvisionedAlertGroups(t, providerConnectionsAlertsFile)
	group, ok := groups["provider-connections"]
	if !ok || len(groups) != 1 || len(group.Rules) != 1 {
		t.Fatalf("%s wants one group provider-connections with one rule", providerConnectionsAlertsFile)
	}
	if group.Folder != "urnetwork alerts" || group.Interval != providerConnectionsAlertInterval {
		t.Errorf("folder/interval = %q/%q, want urnetwork alerts/%s", group.Folder, group.Interval, providerConnectionsAlertInterval)
	}
	return provisionedAlertRuleByUID(t, group, "provider-connections-dropped")
}

// The query, threshold and pending period, and what the alert tells its
// reader. Runs without promtool.
func TestProviderConnectionsDroppedShape(t *testing.T) {
	rule := providerConnectionsRule(t)
	if rule.Title != "ProviderConnectionsDropped" {
		t.Errorf("title = %q", rule.Title)
	}
	if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
		t.Fatal("wants a query and one threshold condition")
	}
	if rule.Data[0].DatasourceUID != "warp-mimir" {
		t.Errorf("reads %q, want warp-mimir", rule.Data[0].DatasourceUID)
	}
	// a process counts for the same 45 seconds now and in the level
	connected := `sum by (env) (last_over_time(urnetwork_connect_provider_connections{job="connect"}[45s]))`
	fall := func(offset string) string {
		return fmt.Sprintf(`1 - %s / (quantile_over_time(0.2, %s[55m:1m] offset %s) > 1000)`, connected, connected, offset)
	}
	started := func(seconds int) string {
		return fmt.Sprintf(`count by (env) (last_over_time(process_start_time_seconds{job="connect"}[2m]) > time() - %d)`, seconds)
	}
	want := fmt.Sprintf(`((%s and on (env) %s unless on (env) %s) > 0.1) or (%s unless on (env) %s) or (%s > 0.4)`,
		fall("40m"), started(2400), started(1200), fall("5m"), started(1200), fall("5m"))
	if expr := rule.Data[0].Model.Expr; expr != want {
		t.Errorf("expr = %s\nwant %s", expr, want)
	}
	evaluator := rule.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != 0.1 {
		t.Errorf("threshold = %s %v, want gt 0.1", evaluator.Type, evaluator.Params)
	}
	if rule.For != "2m" || rule.Labels["service"] != "provider-connections" || rule.Labels["severity"] != "warn" {
		t.Errorf("for/labels = %s/%v, want 2m, service provider-connections and severity warn", rule.For, rule.Labels)
	}
	if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
		t.Errorf("noDataState/execErrState = %s/%s, want OK/Error", rule.NoDataState, rule.ExecErrState)
	}
	description := rule.Annotations["description"]
	for _, part := range []string{
		"by app_version, then by host and block",
		"urnetwork_stats_online_providers), which can lag by an hour or more",
		"ProviderPoolCollapsed pages when half of a pool has been gone for 30 minutes",
		"For 20 minutes after a connect process starts it warns only above 40%",
		"reported about 22 minutes after the last start",
		"a process that keeps restarting keeps the limit at 40%",
		"check the connections before you call it over",
	} {
		if !strings.Contains(description, part) {
			t.Errorf("the description does not say %q: %q", part, description)
		}
	}
}

// One connect process's connected providers by minute since the start of the
// history. startMinute 0 is a process older than the history; stopMinute 0
// never stops.
type providerConnectionsProcess struct {
	env         string
	host        string
	block       string
	instance    string
	startMinute float64
	stopMinute  float64
	connected   func(minute float64) float64
}

// The processes' connection counts and start times. A process has no samples
// before it starts and after it stops.
func providerConnectionsSeries(processes []providerConnectionsProcess) map[string]string {
	series := map[string]string{}
	for _, process := range processes {
		connected := []string{}
		started := []string{}
		for i := range providerConnectionsHistoryMinutes*providerConnectionsSamplesPerMinute + 1 {
			minute := float64(i) / providerConnectionsSamplesPerMinute
			if minute < process.startMinute || 0 < process.stopMinute && process.stopMinute <= minute {
				connected = append(connected, "_")
				started = append(started, "_")
				continue
			}
			connected = append(connected, impactValue(process.connected(minute)))
			started = append(started, impactValue(process.startMinute*60))
		}
		labels := fmt.Sprintf(`{env="%s",service="connect",job="connect",host="%s",block="%s",instance="%s"}`, process.env, process.host, process.block, process.instance)
		series["urnetwork_connect_provider_connections"+labels] = promtoolValues(connected)
		series["process_start_time_seconds"+labels] = promtoolValues(started)
	}
	return series
}

// The 12 processes of an env, older than the history, each with the
// providers connected gives by minute.
func providerConnectionsFleet(env string, connected func(minute float64) float64) []providerConnectionsProcess {
	processes := []providerConnectionsProcess{}
	for _, host := range []string{"host-a", "host-b", "host-c", "host-d"} {
		for _, block := range []string{"g1", "g2", "g3"} {
			processes = append(processes, providerConnectionsProcess{
				env: env, host: host, block: block, instance: env + "-" + host + "-" + block, connected: connected,
			})
		}
	}
	return processes
}

// Minutes after the event, as promtool times.
func providerConnectionsTimes(minutes ...float64) []string {
	times := make([]string, len(minutes))
	for i, minute := range minutes {
		times[i] = fmt.Sprintf("%ds", int((providerConnectionsEventMinute+minute)*60))
	}
	return times
}

// The rule on made-up histories: losses it warns on and when, and what it
// stays quiet on.
func TestProviderConnectionsDroppedEvaluates(t *testing.T) {
	t.Parallel()
	const event = float64(providerConnectionsEventMinute)
	steady := func(value float64) func(float64) float64 {
		return func(float64) float64 { return value }
	}
	// usual providers a process, and share of them missing in the minutes
	// after the event
	lose := func(usual float64, share float64, minutes float64, shareAfter float64) func(float64) float64 {
		return func(minute float64) float64 {
			switch {
			case minute < event:
				return usual
			case minute < event+minutes:
				return usual * (1 - share)
			default:
				return usual * (1 - shareAfter)
			}
		}
	}
	// the blocks' processes replaced at the event, from the second the new
	// ones start: those hold share fewer providers for 8 minutes and
	// shareAfter fewer from then on. The old ones keep nobody and stop two
	// minutes later.
	roll := func(blocks string, share float64, shareAfter float64) []providerConnectionsProcess {
		processes := []providerConnectionsProcess{}
		for _, process := range providerConnectionsFleet("main", steady(1000)) {
			if !strings.Contains(blocks, process.block) {
				processes = append(processes, process)
				continue
			}
			old := process
			old.stopMinute = event + 2
			old.connected = func(minute float64) float64 {
				if minute < event {
					return 1000
				}
				return 0
			}
			next := process
			next.instance += "-new"
			next.startMinute = event
			next.connected = lose(1000, share, 8, shareAfter)
			processes = append(processes, old, next)
		}
		return processes
	}
	// count of the 12 processes stop at the event, and the others hold their
	// providers takeoverMinutes later, or never when it is 0
	stopped := func(count int, takeoverMinutes float64) []providerConnectionsProcess {
		processes := providerConnectionsFleet("main", steady(1000))
		for i := range processes {
			if i < count {
				processes[i].stopMinute = event
				continue
			}
			processes[i].connected = func(minute float64) float64 {
				if takeoverMinutes == 0 || minute < event+takeoverMinutes {
					return 1000
				}
				return 12000 / float64(12-count)
			}
		}
		return processes
	}
	rise := func(minute float64) float64 {
		if event-35 <= minute && minute < event {
			return 1150
		}
		return 1000
	}
	withStart := func(processes []providerConnectionsProcess, startMinute float64) []providerConnectionsProcess {
		return append(processes, providerConnectionsProcess{
			env: "main", host: "host-a", block: "beta", instance: "main-host-a-beta", startMinute: startMinute, connected: steady(0),
		})
	}

	cases := []promtoolAlertCase{
		{
			name:      "a steady level is quiet",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", steady(1000))),
			evalTimes: providerConnectionsTimes(-60, -30, 0, 20, 39),
		},
		{
			name:      "15% gone warns after 2 minutes",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(1000, 0.15, 2.5, 0.05))),
			evalTimes: providerConnectionsTimes(2),
			fires:     true,
		},
		{
			name:      "15% gone is not yet a warning before 2 minutes, and none once most are back",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(1000, 0.15, 2.5, 0.05))),
			evalTimes: providerConnectionsTimes(0, 1, 1.5, 2.5, 5, 20),
		},
		{
			name:      "35% gone for a minute and a half is quiet",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(1000, 0.35, 1.5, 0))),
			evalTimes: providerConnectionsTimes(0.5, 1, 1.5, 2, 2.5, 4),
		},
		{
			name:      "8% gone for good is quiet",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(1000, 0.08, 1, 0.08))),
			evalTimes: providerConnectionsTimes(2, 5, 10, 20, 39),
		},
		{
			name:      "20% gone for good warns for a quarter of an hour",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(1000, 0.2, 1, 0.2))),
			evalTimes: providerConnectionsTimes(2, 5, 10, 15),
			fires:     true,
		},
		{
			name:      "20% gone for good is the new level afterwards",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(1000, 0.2, 1, 0.2))),
			evalTimes: providerConnectionsTimes(18, 25, 39),
		},
		{
			name:      "the end of a passing rise is quiet",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", rise)),
			evalTimes: providerConnectionsTimes(0, 2, 5, 10, 20, 39),
		},
		{
			name:      "a roll of every process with 35% missing for 8 minutes is quiet, also afterwards",
			series:    providerConnectionsSeries(roll("g1 g2 g3", 0.35, 0)),
			evalTimes: providerConnectionsTimes(1, 2, 4, 6, 8, 10, 19, 21, 30, 39),
		},
		{
			name:      "a wave of one block with half of its providers missing for 8 minutes is quiet",
			series:    providerConnectionsSeries(roll("g2", 0.5, 0)),
			evalTimes: providerConnectionsTimes(1, 2, 4, 6, 8, 10, 19, 21, 30, 39),
		},
		{
			name:      "half of all gone during a roll warns",
			series:    providerConnectionsSeries(roll("g1 g2 g3", 0.5, 0)),
			evalTimes: providerConnectionsTimes(3, 5, 7.5),
			fires:     true,
		},
		{
			name:      "20% gone since a roll warns 22 minutes after the last start",
			series:    providerConnectionsSeries(roll("g1 g2 g3", 0.35, 0.2)),
			evalTimes: providerConnectionsTimes(22.5, 25, 30, 38),
			fires:     true,
		},
		{
			name:      "20% gone since a roll is not a warning before that",
			series:    providerConnectionsSeries(roll("g1 g2 g3", 0.35, 0.2)),
			evalTimes: providerConnectionsTimes(3, 7, 10, 15, 20, 21.5),
		},
		{
			name:      "15% gone 25 minutes after a process start warns",
			series:    providerConnectionsSeries(withStart(providerConnectionsFleet("main", lose(1000, 0.15, 5, 0)), event-25)),
			evalTimes: providerConnectionsTimes(2, 4.5),
			fires:     true,
		},
		{
			name:      "15% gone 10 minutes after a process start is quiet",
			series:    providerConnectionsSeries(withStart(providerConnectionsFleet("main", lose(1000, 0.15, 5, 0)), event-10)),
			evalTimes: providerConnectionsTimes(2, 4.5, 6),
		},
		{
			name:      "a quarter lost with its processes warns within 3 minutes",
			series:    providerConnectionsSeries(stopped(3, 0)),
			evalTimes: providerConnectionsTimes(3, 5, 10),
			fires:     true,
		},
		{
			name:      "processes that stop while the others take their providers over are quiet",
			series:    providerConnectionsSeries(stopped(3, 1)),
			evalTimes: providerConnectionsTimes(1, 2, 3, 4, 5, 6, 10, 39),
		},
		{
			name:      "a small env that loses half is quiet",
			series:    providerConnectionsSeries(providerConnectionsFleet("main", lose(50, 0.5, 10, 0.5))),
			evalTimes: providerConnectionsTimes(2, 5, 10),
		},
		{
			name: "each env is judged by itself, and a start in one does not quiet the other",
			series: providerConnectionsSeries(append(
				providerConnectionsFleet("main", lose(1000, 0.15, 10, 0)),
				append(providerConnectionsFleet("other", steady(1000)), providerConnectionsProcess{
					env: "other", host: "host-a", block: "beta", instance: "other-host-a-beta", startMinute: event - 2, connected: steady(0),
				})...,
			)),
			evalTimes: providerConnectionsTimes(2, 5),
			fires:     true,
		},
		{
			name: "no reports at all is another rule's",
			series: func() map[string]string {
				processes := providerConnectionsFleet("main", steady(1000))
				for i := range processes {
					processes[i].stopMinute = event
				}
				return providerConnectionsSeries(processes)
			}(),
			evalTimes: providerConnectionsTimes(1, 2, 3, 5, 10),
		},
	}
	for i := range cases {
		cases[i].seriesInterval = providerConnectionsSampleInterval
	}
	evaluateAlertRuleWithPromtool(t, providerConnectionsRule(t), providerConnectionsAlertInterval, map[string]string{"env": "main"}, cases)
}
