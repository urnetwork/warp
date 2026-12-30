package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

type dbArchiveRule struct {
	UID  string `yaml:"uid"`
	Data []struct {
		Model struct {
			Expr       string `yaml:"expr"`
			Conditions []struct {
				Evaluator struct {
					Params []float64 `yaml:"params"`
					Type   string    `yaml:"type"`
				} `yaml:"evaluator"`
			} `yaml:"conditions"`
		} `yaml:"model"`
	} `yaml:"data"`
	NoDataState  string            `yaml:"noDataState"`
	ExecErrState string            `yaml:"execErrState"`
	For          string            `yaml:"for"`
	Labels       map[string]string `yaml:"labels"`
}

func readDbArchiveRules(t *testing.T) map[string]dbArchiveRule {
	t.Helper()
	data, err := os.ReadFile("alerting/db-archive.yml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Groups []struct {
			Name     string          `yaml:"name"`
			Interval string          `yaml:"interval"`
			Rules    []dbArchiveRule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse db archive alerts: %v", err)
	}
	if len(document.Groups) != 1 || document.Groups[0].Name != "edge6-db-archive" {
		t.Fatalf("db archive alerts want one group edge6-db-archive, got %d", len(document.Groups))
	}
	rules := map[string]dbArchiveRule{}
	for _, rule := range document.Groups[0].Rules {
		rules[rule.UID] = rule
	}
	return rules
}

// The edge-6 archive's rules (owner, 2026-11-03): page on a PostgreSQL dump
// more than 6 days old (4.5 until 2026-11-15) that no run in progress and
// moving explains, up to 10 days (owner, 2026-11-16), warn on a Redis copy more than
// 2 days old that no PostgreSQL run explains (owner, 2026-11-16), the
// /mnt/archive runway to its 3 TB floor while no PostgreSQL run is in progress
// and the room a run in progress has left (2026-12-23), a stale heartbeat, page
// on a run in progress more than 21 days (2026-12-23; 168 hours from
// 2026-11-16, 120 from 2026-11-15, when runs of 40 to 75 hours began, 30
// before), and page on a full copy refused for want of room beside the base
// (owner, 2026-11-16). The series are those Mimir holds from edge-6's textfiles
// and node_exporter.
func TestDbArchiveAlertsWatchTheEdge6Archive(t *testing.T) {
	const (
		selector     = `env="main",host="by-us-fmt-5-edge-6"`
		lastSuccess  = "urnetwork_backup_onsite_last_success_timestamp_seconds"
		lastRun      = "urnetwork_backup_onsite_last_run_timestamp_seconds"
		heartbeat    = "urnetwork_backup_onsite_heartbeat_timestamp_seconds"
		inProgress   = "urnetwork_backup_onsite_in_progress"
		roomShort    = "urnetwork_backup_onsite_full_copy_room_short_bytes"
		pool         = `node_filesystem_avail_bytes{` + selector + `,mountpoint="/mnt/archive"}`
		floorBytes   = 3e12
		runRoomBytes = 5.2e12
		hour         = 3600
		day          = 24 * hour
		firstDumpDue = "2026-11-04T06:00:00Z"
		firstCopyDue = "2026-11-03T22:00:00Z"
	)
	due := func(when string) int64 {
		parsed, err := time.Parse(time.RFC3339, when)
		if err != nil {
			t.Fatal(err)
		}
		return parsed.Unix()
	}
	want := map[string]struct {
		expr      string
		evaluator string
		threshold float64
		severity  string
		noData    string
	}{
		"db-archive-pg-stale": {
			expr: fmt.Sprintf(`(time() - (max(%[1]s{%[2]s,archive="pg"}) or vector(%[3]d)))`+
				` unless on() ((max(%[4]s{%[2]s,archive="pg"}) == 1)`+
				` and on() (max(max_over_time(%[5]s[3h]) - min_over_time(%[5]s[3h])) > 1000000000)`+
				` and on() ((time() - (max(%[1]s{%[2]s,archive="pg"}) or vector(%[3]d))) < 864000))`,
				lastSuccess, selector, due(firstDumpDue), inProgress, pool),
			evaluator: "gt", threshold: 6 * day, severity: "page", noData: "OK",
		},
		"db-archive-redis-copy-stale": {
			expr: fmt.Sprintf(`(time() - (max(%s{%s,archive="redis"}) or vector(%d)))`+
				` unless on() (max(%s{%s,archive="redis",result="skipped"})`+
				` and on() (max_over_time(max(%s{%s,archive="pg"})[30h:5m]) > 0))`,
				lastSuccess, selector, due(firstCopyDue), lastRun, selector, inProgress, selector),
			evaluator: "gt", threshold: 2 * day, severity: "warn", noData: "OK",
		},
		"db-archive-pg-heartbeat-stale": {
			expr:      fmt.Sprintf(`time() - max(%s{%s,archive="pg"})`, heartbeat, selector),
			evaluator: "gt", threshold: 3 * hour, severity: "warn", noData: "Alerting",
		},
		"db-archive-redis-heartbeat-stale": {
			expr:      fmt.Sprintf(`time() - (max(%s{%s,archive="redis"}) or vector(%d))`, heartbeat, selector, due(firstCopyDue)),
			evaluator: "gt", threshold: 30 * hour, severity: "warn", noData: "Alerting",
		},
		// the uid keeps its 30h so the provisioned rule updates in place
		"db-archive-run-over-30h": {
			expr: fmt.Sprintf(`min_over_time(max by (archive) (%[1]s{%[2]s})[504h:10m]) and count_over_time(max by (archive) (%[1]s{%[2]s})[504h:10m]) > 2592`,
				inProgress, selector),
			evaluator: "gt", threshold: 0, severity: "page", noData: "OK",
		},
		"db-archive-full-copy-room-short": {
			expr:      fmt.Sprintf(`max(%s{%s,archive="pg"})`, roomShort, selector),
			evaluator: "gt", threshold: 0, severity: "page", noData: "OK",
		},
		"db-archive-below-floor": {
			expr:      "max(" + pool + ")",
			evaluator: "lt", threshold: floorBytes, severity: "page", noData: "OK",
		},
		"db-archive-runway-short": {
			expr: fmt.Sprintf(`predict_linear(max_over_time(%s[1d])[7d:1h], 14 * 86400) unless on() (max(%s{%s,archive="pg"}) == 1)`,
				pool, inProgress, selector),
			evaluator: "lt", threshold: floorBytes, severity: "warn", noData: "OK",
		},
		"db-archive-run-room-short": {
			expr:      fmt.Sprintf(`max(%s) and on() (max(%s{%s,archive="pg"}) == 1)`, pool, inProgress, selector),
			evaluator: "lt", threshold: runRoomBytes, severity: "warn", noData: "OK",
		},
		"db-archive-telemetry-missing": {
			expr:      "absent(" + pool + ")",
			evaluator: "gt", threshold: 0, severity: "warn", noData: "OK",
		},
	}

	rules := readDbArchiveRules(t)
	if len(rules) != len(want) {
		t.Errorf("db archive alert count = %d, want %d", len(rules), len(want))
	}
	for uid, expected := range want {
		rule, ok := rules[uid]
		if !ok {
			t.Errorf("missing db archive alert %s", uid)
			continue
		}
		if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
			t.Errorf("%s wants a query and one threshold condition", uid)
			continue
		}
		if got := rule.Data[0].Model.Expr; got != expected.expr {
			t.Errorf("%s expr = %s, want %s", uid, got, expected.expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != expected.evaluator || len(evaluator.Params) != 1 || evaluator.Params[0] != expected.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", uid, evaluator.Type, evaluator.Params, expected.evaluator, expected.threshold)
		}
		if rule.Labels["severity"] != expected.severity || rule.Labels["service"] != "db-archive" {
			t.Errorf("%s labels = %v, want service db-archive, severity %s", uid, rule.Labels, expected.severity)
		}
		if rule.NoDataState != expected.noData || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s, want %s/Error", uid, rule.NoDataState, rule.ExecErrState, expected.noData)
		}
		if _, err := time.ParseDuration(rule.For); err != nil {
			t.Errorf("%s for = %q: %v", uid, rule.For, err)
		}
	}
}

// Before the first dump and the first copy their last-success series do not
// exist (the owner: no page on no data before the first dump). A rule that
// alerts on missing data reads either a series that already reports, or a
// fallback to the time its first sample was due, after which missing data
// counts as stale.
func TestDbArchiveAlertsDoNotPageOnNoDataBeforeTheFirstRun(t *testing.T) {
	reportingSince1103 := map[string]bool{"db-archive-pg-heartbeat-stale": true}
	for uid, rule := range readDbArchiveRules(t) {
		if rule.NoDataState != "Alerting" || reportingSince1103[uid] {
			continue
		}
		expr := rule.Data[0].Model.Expr
		if !strings.Contains(expr, ") or vector(") {
			t.Errorf("%s alerts on missing data with no first-due fallback: %s", uid, expr)
		}
	}
	if rule := readDbArchiveRules(t)["db-archive-pg-heartbeat-stale"]; rule.Labels["severity"] != "warn" {
		t.Errorf("the heartbeat rule that alerts on missing data must not page")
	}
}

// The archive's textfiles reached Mimir with job db-archive from a second Fluent
// Bit input, then with job node from the host's one node_exporter_metrics
// input. A rule that selected a job would go silent across that move, so none
// does.
func TestDbArchiveAlertsSelectNoJob(t *testing.T) {
	for uid, rule := range readDbArchiveRules(t) {
		if expr := rule.Data[0].Model.Expr; strings.Contains(expr, "job=") {
			t.Errorf("%s selects a job label: %s", uid, expr)
		}
	}
}

// The run rule on synthetic in-progress series at 5-minute samples. It pages
// a run in progress for more than 21 days, the bound systemd stops it at
// (TimeoutStartSec of xops bringyour-pg-backup.service), and none that may
// still be healthy: an incremental run of 75 hours, a full copy's of 200, which
// the 168-hour rule of 2026-11-16 paged, or one whose replay is slow and lasts
// to a day before that bound. A series that begins during a run with less than
// 18 of the 21 days is not judged. The title says 21d; the uid keeps the 30h it
// was provisioned with, so the rule updates in place.
func TestDbArchiveRunOver21dEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/db-archive.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-run-over-30h")
	if rule.Title != "DbArchiveRunOver21d" {
		t.Errorf("run rule title = %s, want DbArchiveRunOver21d", rule.Title)
	}
	const (
		pg    = `urnetwork_backup_onsite_in_progress{archive="pg",env="main",host="by-us-fmt-5-edge-6",job="node"}`
		redis = `urnetwork_backup_onsite_in_progress{archive="redis",env="main",host="by-us-fmt-5-edge-6",job="node"}`
	)
	// exactly hours of samples of value, 12 an hour
	samples := func(value int, hours float64) string {
		return fmt.Sprintf("%dx%d", value, int(hours*12)-1)
	}
	// 5 days idle, a run of hours from 120h, a day idle
	run := func(hours float64) string {
		return samples(0, 120) + " " + samples(1, hours) + " " + samples(0, 24)
	}
	idle := samples(0, 700)
	cases := []promtoolAlertCase{
		{name: "an incremental run of 75 hours, at its end", series: map[string]string{pg: run(75), redis: idle}, evalTime: "194h55m"},
		{name: "a full copy's run of 200 hours, in its 8th day", series: map[string]string{pg: run(200), redis: idle}, evalTime: "289h"},
		{name: "a full copy's run of 200 hours, at its end", series: map[string]string{pg: run(200), redis: idle}, evalTime: "319h55m"},
		{name: "a run with a slow replay, 20 days in progress", series: map[string]string{pg: run(530), redis: idle}, evalTime: "600h"},
		{name: "a run 503 hours in progress", series: map[string]string{pg: run(530), redis: idle}, evalTime: "623h"},
		{name: "a run 505 hours in progress", series: map[string]string{pg: run(530), redis: idle}, evalTime: "625h", fires: true},
		{name: "two runs of 300 hours, 20 minutes apart", series: map[string]string{pg: samples(1, 300) + " 0x3 " + samples(1, 300), redis: idle}, evalTime: "600h"},
		{name: "a series that begins during a run, 17 days of samples", series: map[string]string{pg: samples(1, 530), redis: idle}, evalTime: "408h"},
		{name: "a series that begins during a run, 19 days of samples", series: map[string]string{pg: samples(1, 530), redis: idle}, evalTime: "456h", fires: true},
		{name: "a Redis copy of 6 hours", series: map[string]string{pg: idle, redis: run(6)}, evalTime: "125h55m"},
	}
	// evaluated each hour: each evaluation reads 21 days of 5-minute samples
	for index := range cases {
		cases[index].seriesInterval = "5m"
	}
	evaluateAlertRuleWithPromtool(t, rule, "1h", map[string]string{"archive": "pg"}, cases)
}

// edge-6's archive textfiles at 5-minute samples, as Mimir holds them: the
// PostgreSQL archive's in-progress gauge, the Redis copy's last success, and
// its newest run's time under that run's result, the one series of the three
// results the textfile carries. The copy runs at 22:00 each day: it skips
// while a PostgreSQL run is in progress (it holds the archive lock), and
// otherwise succeeds or, on a failed day, fails. The history starts at a
// successful copy at time 0.
type redisCopyHistory struct {
	hours int
	// PostgreSQL runs in progress over [start, end) hours
	pgRuns [][2]int
	// no PostgreSQL in-progress series at all
	noPgSeries bool
	// days whose copy fails
	failed map[int]bool
	// days whose copy skips with no PostgreSQL run: the lock held by another
	locked map[int]bool
	// from this day on no copy runs: the timer stopped (0: never)
	stoppedFrom int
}

func (self redisCopyHistory) series() map[string]string {
	const (
		labels   = `env="main",host="by-us-fmt-5-edge-6",job="node"`
		step     = 300
		perHour  = 3600 / step
		copyHour = 22
	)
	steps := self.hours * perHour
	progress := make([]string, steps)
	success := make([]string, steps)
	runs := map[string][]string{"success": make([]string, steps), "failed": make([]string, steps), "skipped": make([]string, steps)}
	lastSuccess, lastRun, lastResult := 0, 0, "success"
	for k := 0; k < steps; k++ {
		now := k * step
		inProgress := false
		for _, run := range self.pgRuns {
			if run[0]*3600 <= now && now < run[1]*3600 {
				inProgress = true
			}
		}
		if now%86400 == copyHour*3600 {
			day := now / 86400
			if self.stoppedFrom == 0 || day < self.stoppedFrom {
				lastRun = now
				switch {
				case inProgress || self.locked[day]:
					lastResult = "skipped"
				case self.failed[day]:
					lastResult = "failed"
				default:
					lastResult = "success"
					lastSuccess = now
				}
			}
		}
		progress[k] = "0"
		if inProgress {
			progress[k] = "1"
		}
		success[k] = strconv.Itoa(lastSuccess)
		for result, values := range runs {
			values[k] = "_"
			if result == lastResult {
				values[k] = strconv.Itoa(lastRun)
			}
		}
	}
	series := map[string]string{
		`urnetwork_backup_onsite_last_success_timestamp_seconds{archive="redis",` + labels + `}`: promtoolValues(success),
	}
	if !self.noPgSeries {
		series[`urnetwork_backup_onsite_in_progress{archive="pg",`+labels+`}`] = promtoolValues(progress)
	}
	for result, values := range runs {
		series[`urnetwork_backup_onsite_last_run_timestamp_seconds{archive="redis",`+labels+`,result="`+result+`"}`] = promtoolValues(values)
	}
	return series
}

// One sample per value in promtool's expanding notation: "vxn" is v n+1
// times, "_xn" n missing samples.
func promtoolValues(values []string) string {
	parts := []string{}
	for i := 0; i < len(values); {
		j := i
		for j < len(values) && values[j] == values[i] {
			j += 1
		}
		switch {
		case values[i] == "_":
			parts = append(parts, fmt.Sprintf("_x%d", j-i))
		case j-i == 1:
			parts = append(parts, values[i])
		default:
			parts = append(parts, fmt.Sprintf("%sx%d", values[i], j-i-1))
		}
		i = j
	}
	return strings.Join(parts, " ")
}

// The Redis copy rule on synthetic histories (owner, 2026-11-16). A copy
// skips by design while a PostgreSQL run holds the archive lock, so the six
// copies a 6-day run skips do not warn, which the 2-day rule did through the
// runs of 11-05 to 11-07 and of 11-10 to 11-15; nor does the wait for the
// next 22:00 after a run. A copy that fails warns once the last success is 2
// days old, at once when the copies before it skipped, and so does a copy
// that skips with no PostgreSQL run, or a timer stopped after a skip once the
// run has been over for 30 hours.
func TestDbArchiveRedisCopyStaleEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/db-archive.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-redis-copy-stale")
	if rule.Title != "DbArchiveRedisCopyStale" {
		t.Errorf("redis copy rule title = %s, want DbArchiveRedisCopyStale", rule.Title)
	}
	// day 1 06:00 to day 7 06:00, as the 11-10 full copy's run plus a day
	sixDayRun := redisCopyHistory{hours: 200, pgRuns: [][2]int{{30, 174}}}
	// day 1 06:00 to day 4 09:00, 75 hours; the day 4 copy fails
	failsAfterRun := redisCopyHistory{hours: 130, pgRuns: [][2]int{{30, 105}}, failed: map[int]bool{4: true}}
	failsTwice := redisCopyHistory{hours: 80, failed: map[int]bool{1: true, 2: true}}
	lockedNoRun := redisCopyHistory{hours: 80, locked: map[int]bool{1: true, 2: true, 3: true}}
	lockedNoSeries := redisCopyHistory{hours: 80, locked: map[int]bool{1: true, 2: true, 3: true}, noPgSeries: true}
	// day 1 06:00 to day 2 09:00; the day 1 copy skips, and none runs after
	stoppedAfterSkip := redisCopyHistory{hours: 100, pgRuns: [][2]int{{30, 57}}, stoppedFrom: 2}
	cases := []promtoolAlertCase{
		{name: "a 6-day PostgreSQL run, mid-run", series: sixDayRun.series(), evalTime: "120h"},
		{name: "a 6-day PostgreSQL run, waiting for the next copy", series: sixDayRun.series(), evalTime: "189h"},
		{name: "a 6-day PostgreSQL run, the next copy succeeded", series: sixDayRun.series(), evalTime: "191h"},
		{name: "a 75-hour PostgreSQL run, before the next copy", series: failsAfterRun.series(), evalTime: "117h"},
		{name: "a 75-hour PostgreSQL run, the next copy failed", series: failsAfterRun.series(), evalTime: "118h30m", fires: true},
		{name: "two failed copies, the second 47 hours on", series: failsTwice.series(), evalTime: "69h"},
		{name: "two failed copies, the second 49 hours on", series: failsTwice.series(), evalTime: "71h", fires: true},
		{name: "copies skip with no PostgreSQL run", series: lockedNoRun.series(), evalTime: "71h", fires: true},
		{name: "copies skip with no PostgreSQL series", series: lockedNoSeries.series(), evalTime: "71h", fires: true},
		{name: "the timer stopped after a skip, 29 hours after the run", series: stoppedAfterSkip.series(), evalTime: "86h"},
		{name: "the timer stopped after a skip, 31 hours after the run", series: stoppedAfterSkip.series(), evalTime: "88h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The run rule's words (owner, 2026-11-16). A run that copies the primary in
// full may take 200 hours, and one whose replay is slow two weeks more, so
// healthy ones paged at the 120 hours of 2026-11-15 and the 168 of 2026-11-16.
// The words once said to stop a run past its bound, which would throw away a
// healthy run's replay and dump: they say to read the journal and let a moving
// run finish, and name the bound systemd stops it at.
func TestDbArchiveRunOver21dDoesNotSayToStopAHealthyRun(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/db-archive.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-run-over-30h")
	summary := rule.Annotations["summary"]
	for _, words := range []string{"in full", "every 28 days", "the first after a PostgreSQL minor release",
		"about 95 to 200", "over 21 days", "systemd stops any run at 21 days", "Read its journal first",
		"stopping it throws that work away"} {
		if !strings.Contains(summary, words) {
			t.Errorf("run rule summary lacks %q: %s", words, summary)
		}
	}
	lower := strings.ToLower(summary)
	for _, words := range []string{"stop it", "systemctl stop", "past the dump's", "168 hours", "7 days"} {
		if strings.Contains(lower, words) {
			t.Errorf("run rule summary says %q: %s", words, summary)
		}
	}
	data, err := os.ReadFile("alerting/db-archive.yml")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "systemctl stop bringyour-pg-backup.service") {
		t.Errorf("alerting/db-archive.yml still tells the reader to stop the pg run")
	}
}

// The room rule on synthetic series of the gauge, which edge-6's textfile
// carries from a run refused its full copy for want of room until the next run
// starts, and which is absent otherwise. It pages after 5 minutes of a refusal
// and stays quiet without one, for a refusal that lasted less than its for,
// and once the next run has started and cleared it.
func TestDbArchiveFullCopyRoomShortEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/db-archive.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-full-copy-room-short")
	if rule.Title != "DbArchiveFullCopyRoomShort" {
		t.Errorf("room rule title = %s, want DbArchiveFullCopyRoomShort", rule.Title)
	}
	if rule.Labels["archive"] != "pg" {
		t.Errorf("room rule labels = %v, want archive pg", rule.Labels)
	}
	const (
		short    = `urnetwork_backup_onsite_full_copy_room_short_bytes{archive="pg",env="main",host="by-us-fmt-5-edge-6",job="node"}`
		progress = `urnetwork_backup_onsite_in_progress{archive="pg",env="main",host="by-us-fmt-5-edge-6",job="node"}`
		// a run refused its full copy at minute 60, 1.5 TB short; the textfile
		// keeps the gauge from then on
		refused = "_x60 1500000000000x120"
		// and the next run started at minute 90, which cleared it
		cleared = "_x60 1500000000000x30"
	)
	cases := []promtoolAlertCase{
		{name: "no refusal: the gauge is absent", series: map[string]string{progress: "0x240"}, evalTime: "4h"},
		{name: "a refused full copy, 10 minutes on", series: map[string]string{short: refused, progress: "0x240"},
			evalTime: "70m", fires: true},
		{name: "a refused full copy, two hours on", series: map[string]string{short: refused, progress: "0x240"},
			evalTime: "3h", fires: true},
		{name: "a refused full copy, 3 minutes on", series: map[string]string{short: refused, progress: "0x240"},
			evalTime: "63m"},
		{name: "the next run started and cleared it", series: map[string]string{short: cleared, progress: "0x90 1x150"},
			evalTime: "3h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}

// edge-6's PostgreSQL archive at 5-minute samples, as Mimir holds it: the
// run's in-progress gauge, its last success, and the pool's free space, which
// falls 5 GB an hour while a run writes (the 11-10 run's slowest hours, its
// replay). Hours count from the test's zero.
type pgArchiveHistory struct {
	hours int
	// the last success before the history, which may be negative
	lastSuccessHour float64
	runs            []pgArchiveRun
	// spans [from, to) of hours in which a run in progress writes nothing
	stallHours [][2]float64
	// no pool series at all: the pool unmounted, or node_exporter down
	noPool bool
}

// One run in progress over [startHour, endHour); a successful one records its
// success at its end.
type pgArchiveRun struct {
	startHour float64
	endHour   float64
	success   bool
}

func (self pgArchiveHistory) series() map[string]string {
	const (
		labels  = `env="main",host="by-us-fmt-5-edge-6",job="node"`
		perHour = 12
		// 5 GB an hour
		writeBytesPerStep = 5 * 1000 * 1000 * 1000 / perHour
	)
	steps := self.hours*perHour + 1
	progress, successes, frees := make([]string, steps), make([]string, steps), make([]string, steps)
	free := int64(30 * 1000 * 1000 * 1000 * 1000)
	for k := 0; k < steps; k++ {
		hour := float64(k) / perHour
		lastSuccess, inProgress, stalled := self.lastSuccessHour, false, false
		for _, run := range self.runs {
			if run.startHour <= hour && hour < run.endHour {
				inProgress = true
			}
			if run.success && run.endHour <= hour {
				lastSuccess = max(lastSuccess, run.endHour)
			}
		}
		for _, stall := range self.stallHours {
			if stall[0] <= hour && hour < stall[1] {
				stalled = true
			}
		}
		progress[k] = "0"
		if inProgress {
			progress[k] = "1"
			if !stalled {
				free -= writeBytesPerStep
			}
		}
		successes[k] = strconv.FormatInt(int64(lastSuccess*3600), 10)
		frees[k] = strconv.FormatInt(free, 10)
	}
	series := map[string]string{
		`urnetwork_backup_onsite_in_progress{archive="pg",` + labels + `}`:                    promtoolValues(progress),
		`urnetwork_backup_onsite_last_success_timestamp_seconds{archive="pg",` + labels + `}`: promtoolValues(successes),
	}
	if !self.noPool {
		series[`node_filesystem_avail_bytes{`+labels+`,mountpoint="/mnt/archive"}`] = promtoolValues(frees)
	}
	return series
}

// The PostgreSQL stale rule on synthetic histories (owner, 2026-11-16). The
// last success is at hour 0, as on Sunday 11-15 at 05:45Z, and Thursday's
// full copy starts 4 days on and runs 128 hours, the longest expected: its
// age passes 6 days 48 hours in, which the 6-day rule paged until it
// succeeded. A run in progress and writing holds the page up to 10 days; a
// run that writes 1 GB or less in 3 hours, an in-progress state nothing
// writes under, no run, a pool that does not report, and an age past 10 days
// page.
func TestDbArchivePostgresStaleEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/db-archive.yml")
	rule := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-pg-stale")
	if rule.Title != "DbArchivePostgresStale" || rule.Labels["severity"] != "page" {
		t.Errorf("pg stale rule = %s with labels %v, want a DbArchivePostgresStale page", rule.Title, rule.Labels)
	}
	fullCopy := pgArchiveHistory{hours: 260, runs: []pgArchiveRun{{startHour: 96, endHour: 224, success: true}}}
	stalled := pgArchiveHistory{hours: 260, runs: []pgArchiveRun{{startHour: 96, endHour: 224, success: true}},
		stallHours: [][2]float64{{165, 200}}}
	// the run died and left its state: in progress, and nothing writes
	stuckState := pgArchiveHistory{hours: 260, runs: []pgArchiveRun{{startHour: 96, endHour: 260}},
		stallHours: [][2]float64{{100, 260}}}
	noRun := pgArchiveHistory{hours: 260}
	failed := pgArchiveHistory{hours: 260, runs: []pgArchiveRun{{startHour: 96, endHour: 150}}}
	longRun := pgArchiveHistory{hours: 260, runs: []pgArchiveRun{{startHour: 96, endHour: 260}}}
	noPool := pgArchiveHistory{hours: 260, runs: []pgArchiveRun{{startHour: 96, endHour: 224, success: true}}, noPool: true}
	cases := []promtoolAlertCase{
		{name: "Thursday's full copy writing, 6.5 days after the last success", series: fullCopy.series(), evalTime: "156h"},
		{name: "Thursday's full copy at its 128th hour, 9.3 days on", series: fullCopy.series(), evalTime: "223h55m"},
		{name: "Thursday's full copy succeeded", series: fullCopy.series(), evalTime: "230h"},
		// At 5 GB an hour, more than 1 GB takes 3 of the window's 5-minute steps.
		{name: "the run has written nothing for 2 hours 20 minutes", series: stalled.series(), evalTime: "167h20m"},
		{name: "the run has written nothing for 3 hours", series: stalled.series(), evalTime: "168h", fires: true},
		{name: "an in-progress state nothing writes under", series: stuckState.series(), evalTime: "150h", fires: true},
		{name: "no run, 5.9 days after the last success", series: noRun.series(), evalTime: "141h40m"},
		{name: "no run, 6 days and 10 minutes after the last success", series: noRun.series(), evalTime: "144h10m", fires: true},
		{name: "a run writing at 6 days that later fails", series: failed.series(), evalTime: "145h"},
		{name: "that run failed", series: failed.series(), evalTime: "150h10m", fires: true},
		{name: "a run writing at 9.9 days", series: longRun.series(), evalTime: "237h40m"},
		{name: "a run writing past the 10-day ceiling", series: longRun.series(), evalTime: "240h10m", fires: true},
		{name: "the pool does not report its free space", series: noPool.series(), evalTime: "156h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// edge-6's archive pool as Mimir holds it: its free space, in TB, at each hour,
// and the PostgreSQL archive's in-progress gauge.
type archivePoolHistory struct {
	hours  int
	freeTb func(hour int) float64
	// PostgreSQL runs in progress over [start, end) hours
	pgRuns [][2]int
	// no PostgreSQL in-progress series at all
	noPgSeries bool
}

func (self archivePoolHistory) series() map[string]string {
	const labels = `env="main",host="by-us-fmt-5-edge-6",job="node"`
	frees, progress := make([]string, self.hours+1), make([]string, self.hours+1)
	for hour := range frees {
		frees[hour] = strconv.FormatInt(int64(self.freeTb(hour)*1e12), 10)
		progress[hour] = "0"
		for _, run := range self.pgRuns {
			if run[0] <= hour && hour < run[1] {
				progress[hour] = "1"
			}
		}
	}
	series := map[string]string{
		`node_filesystem_avail_bytes{` + labels + `,mountpoint="/mnt/archive"}`: promtoolValues(frees),
	}
	if !self.noPgSeries {
		series[`urnetwork_backup_onsite_in_progress{archive="pg",`+labels+`}`] = promtoolValues(progress)
	}
	return series
}

// The runway rule and the run's room rule on synthetic pools (2026-12-23). A
// run's copy of the primary takes 12 of the pool's 20 TB over a day, once, and
// its replay a little an hour after: the week's line through that step reached
// the floor within 14 days, so the runway rule warned through every such run.
// While a run is in progress only its room is judged, against 5.2 TB, and
// without one only the runway is. A missing in-progress series leaves the
// runway judged.
func TestDbArchiveRunwayAndRunRoomEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/db-archive.yml")
	runway := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-runway-short")
	room := provisionedAlertRuleByUID(t, groups["edge6-db-archive"], "db-archive-run-room-short")
	if runway.Title != "DbArchiveRunwayShort" || room.Title != "DbArchiveRunRoomShort" {
		t.Errorf("runway and room rule titles = %s, %s, want DbArchiveRunwayShort, DbArchiveRunRoomShort", runway.Title, room.Title)
	}
	const copyStart = 192
	// 20 TB free until the run at 192h, 8 TB after its day of copying, then
	// perHour TB less each hour
	copied := func(perHour float64) func(hour int) float64 {
		return func(hour int) float64 {
			switch {
			case hour < copyStart:
				return 20
			case hour < copyStart+24:
				return 20 - 0.5*float64(hour-copyStart)
			}
			return 8 - perHour*float64(hour-copyStart-24)
		}
	}
	falling := func(from float64, perHour float64) func(hour int) float64 {
		return func(hour int) float64 { return from - perHour*float64(hour) }
	}
	run := [][2]int{{copyStart, 480}}
	healthyRun := archivePoolHistory{hours: 480, freeTb: copied(0.005), pgRuns: run}
	hungryRun := archivePoolHistory{hours: 480, freeTb: copied(0.02), pgRuns: run}
	noSeries := archivePoolHistory{hours: 480, freeTb: copied(0.005), noPgSeries: true}
	idleFalling := archivePoolHistory{hours: 480, freeTb: falling(15, 0.02)}
	idleSteady := archivePoolHistory{hours: 480, freeTb: falling(5, 0)}
	cases := []struct {
		name     string
		pool     archivePoolHistory
		evalTime string
		runway   bool
		room     bool
	}{
		{name: "a run two days on, its copy done", pool: healthyRun, evalTime: "240h"},
		{name: "a run five days on", pool: healthyRun, evalTime: "312h"},
		{name: "a run ten days on, 6.9 TB free", pool: healthyRun, evalTime: "432h"},
		{name: "a run whose writes leave 5.3 TB", pool: hungryRun, evalTime: "350h"},
		{name: "a run whose writes leave 5.1 TB", pool: hungryRun, evalTime: "360h", room: true},
		{name: "a run's step with no in-progress series", pool: noSeries, evalTime: "264h", runway: true},
		{name: "no run, the pool falling 0.5 TB a day to 9 TB", pool: idleFalling, evalTime: "300h", runway: true},
		{name: "no run, a steady 5 TB", pool: idleSteady, evalTime: "300h"},
	}
	runwayCases, roomCases := []promtoolAlertCase{}, []promtoolAlertCase{}
	for _, testCase := range cases {
		series := testCase.pool.series()
		runwayCases = append(runwayCases, promtoolAlertCase{name: testCase.name, series: series, evalTime: testCase.evalTime, fires: testCase.runway})
		roomCases = append(roomCases, promtoolAlertCase{name: testCase.name, series: series, evalTime: testCase.evalTime, fires: testCase.room})
	}
	// the runway's query keeps the pool series' labels
	pool := map[string]string{"env": "main", "host": "by-us-fmt-5-edge-6", "job": "node", "mountpoint": "/mnt/archive"}
	evaluateAlertRuleWithPromtool(t, runway, "1h", pool, runwayCases)
	evaluateAlertRuleWithPromtool(t, room, "1h", map[string]string{}, roomCases)
}
