package main

import (
	"fmt"
	"os"
	"strconv"
	"strings"
	"testing"
)

// Each archive pages, failing closed on missing data, once its newest copy
// on either archive host (planetoid, passenger; the jobs move one at a time
// from 2026-12-05) is older than its objective: 7 days for pg (owner, 2026-11-15,
// for edge-6's Sun/Thu runs of 40 to 75 hours and the day-long pull), 5 days
// for the others. pg's is not judged while edge-6 makes the next generation
// (owner, 2026-11-16; TestBackupArchivePostgresStaleEvaluate), and none is
// judged while an archive host reports its archive locked (owner,
// 2026-12-17: "Only 'locked' pages, escalate at 5 d";
// TestBackupArchiveLockedIsTheOneSignalEvaluate). So each query is empty
// only when held: it resolves on no data, and a missing series counts from
// 1970 instead.
func TestBackupArchiveAlertsFailClosedPastTheirObjective(t *testing.T) {
	data, err := os.ReadFile("alerting/backup-archives.yml")
	if err != nil {
		t.Fatal(err)
	}
	config := string(data)
	const day = 86400
	objectives := map[string]float64{
		"pg":                  7 * day,
		"redis":               5 * day,
		"github-urnetwork":    5 * day,
		"github-urfoundation": 5 * day,
		"router-config":       5 * day,
	}
	groups := loadProvisionedAlertGroups(t, "alerting/backup-archives.yml")
	group, ok := groups["planetoid-backup-archives"]
	if !ok {
		t.Fatal("planetoid-backup-archives group is missing")
	}
	// one freshness rule per archive, and the SN25 validator restore
	// exports' five (TestBackupArchiveSn25ExportEvaluate)
	if len(group.Rules) != len(objectives)+5 {
		t.Fatalf("backup archive alert count = %d, want %d", len(group.Rules), len(objectives)+5)
	}
	for archive, objective := range objectives {
		rule := provisionedAlertRuleByUID(t, group, "backup-archive-"+archive+"-stale")
		if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
			t.Errorf("%s wants a query and one threshold condition", rule.UID)
			continue
		}
		const locked = `(min(urnetwork_backup_archive_zfs_dataset_key_loaded{env="main",host=~"planetoid|passenger"}` +
			` * urnetwork_backup_archive_zfs_dataset_mounted{env="main",host=~"planetoid|passenger"}) < 1)`
		expr := fmt.Sprintf(`(time() - (max(urnetwork_backup_archive_latest_timestamp_seconds{env="main",host=~"planetoid|passenger",archive=%q}) or vector(0)))`, archive) +
			` unless on() ` + locked
		if archive == "pg" {
			const (
				latest      = `urnetwork_backup_archive_latest_timestamp_seconds{env="main",host=~"planetoid|passenger",archive="pg"}`
				inProgress  = `urnetwork_backup_onsite_in_progress{env="main",host="by-us-fmt-5-edge-6",archive="pg"}`
				pool        = `node_filesystem_avail_bytes{env="main",host="by-us-fmt-5-edge-6",mountpoint="/mnt/archive"}`
				lastSuccess = `urnetwork_backup_onsite_last_success_timestamp_seconds{env="main",host="by-us-fmt-5-edge-6",archive="pg"}`
			)
			expr = `(time() - (max(` + latest + `) or vector(0)))` +
				` unless on() ((((max(` + inProgress + `) == 1)` +
				` and on() (max(max_over_time(` + pool + `[3h]) - min_over_time(` + pool + `[3h])) > 1000000000))` +
				` or on() ((time() - max(` + lastSuccess + `)) < 187200))` +
				` and on() (max(` + latest + `) >= max(max_over_time(` + lastSuccess + `[1h] offset 52h)) - 43200)` +
				` and on() ((time() - max(` + latest + `)) < 1058400))` +
				` unless on() ` + locked
		}
		if got := rule.Data[0].Model.Expr; got != expr {
			t.Errorf("%s expr = %s, want %s", rule.UID, got, expr)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != objective {
			t.Errorf("%s threshold = %s %v, want gt %v", rule.UID, evaluator.Type, evaluator.Params, objective)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s, want OK/Error", rule.UID, rule.NoDataState, rule.ExecErrState)
		}
		if rule.Labels["service"] != "backup-archive" || rule.Labels["severity"] != "page" || rule.Labels["archive"] != archive {
			t.Errorf("%s labels = %v", rule.UID, rule.Labels)
		}
		days := map[float64]string{5 * day: "five days", 7 * day: "seven days"}[objective]
		if !strings.Contains(rule.Annotations["summary"], days) {
			t.Errorf("%s summary %q does not say %s", rule.UID, rule.Annotations["summary"], days)
		}
	}
	// the dashboard and the monitor keep the same boundaries
	for _, boundary := range []string{"604800 seconds for pg", "432000 for the others", "backup-archives.json", "§11.22"} {
		if !strings.Contains(config, boundary) {
			t.Errorf("backup archive alerts do not name %q", boundary)
		}
	}
}

// planetoid's newest pg generation's file time at 5-minute samples: each pull
// lands a generation at landedHour whose file time is fileHour.
type planetoidPgHistory struct {
	hours int
	// the generation planetoid holds at the test's zero
	fileHour float64
	pulls    []planetoidPgPull
	// no series at all: the textfile or its shipper is gone
	noSeries bool
	// the archive host; planetoid when empty
	host string
}

type planetoidPgPull struct {
	landedHour float64
	fileHour   float64
}

func (self planetoidPgHistory) series() map[string]string {
	const perHour = 12
	if self.noSeries {
		return map[string]string{}
	}
	steps := self.hours*perHour + 1
	values := make([]string, steps)
	for k := 0; k < steps; k++ {
		hour := float64(k) / perHour
		file := self.fileHour
		for _, pull := range self.pulls {
			if pull.landedHour <= hour {
				file = pull.fileHour
			}
		}
		values[k] = strconv.FormatInt(int64(file*3600), 10)
	}
	host := self.host
	if host == "" {
		host = "planetoid"
	}
	return map[string]string{
		`urnetwork_backup_archive_latest_timestamp_seconds{archive="pg",env="main",generation="main-pg-synthetic",host="` + host + `",job="node"}`: promtoolValues(values),
	}
}

// The planetoid pg rule on synthetic histories of planetoid's copy and
// edge-6's runs (owner, 2026-11-16). As on 11-15, edge-6 succeeds at hour 10
// with a generation packed at 8.7, which planetoid lands at hour 37 (27 hours
// after the next 12:00 pull starts). Thursday's full copy starts 96 hours
// after that success and runs 128, and its generation lands 40 hours after it
// succeeds: planetoid's age passes 7 days 71 hours into the run, and 11 days
// when the copy lands. That holds while edge-6 writes, and for 52 hours after
// its success. A generation planetoid did not land, one it missed before the
// run, a run that stalls or fails, and an age past 12.25 days page, as does a
// missing series.
func TestBackupArchivePostgresStaleEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/backup-archives.yml")
	rule := provisionedAlertRuleByUID(t, groups["planetoid-backup-archives"], "backup-archive-pg-stale")
	// planetoid's copy and edge-6's archive as one history
	merge := func(planetoid planetoidPgHistory, edge pgArchiveHistory, others ...planetoidPgHistory) map[string]string {
		series := edge.series()
		for _, history := range append([]planetoidPgHistory{planetoid}, others...) {
			for name, values := range history.series() {
				series[name] = values
			}
		}
		return series
	}
	thursday := pgArchiveHistory{hours: 320, lastSuccessHour: 10, runs: []pgArchiveRun{{startHour: 106, endHour: 234, success: true}}}
	landed := planetoidPgHistory{hours: 320, fileHour: 8.7, pulls: []planetoidPgPull{{landedHour: 274, fileHour: 232.7}}}
	notLanded := planetoidPgHistory{hours: 320, fileHour: 8.7}
	// planetoid never landed the hour-10 generation; it holds one from 3 days before
	missedBefore := planetoidPgHistory{hours: 320, fileHour: -63.3}
	stalled := pgArchiveHistory{hours: 320, lastSuccessHour: 10, runs: []pgArchiveRun{{startHour: 106, endHour: 234, success: true}},
		stallHours: [][2]float64{{180, 234}}}
	failed := pgArchiveHistory{hours: 320, lastSuccessHour: 10, runs: []pgArchiveRun{{startHour: 106, endHour: 180}}}
	longRun := pgArchiveHistory{hours: 320, lastSuccessHour: 10, runs: []pgArchiveRun{{startHour: 106, endHour: 320}}}
	passengerLanded := planetoidPgHistory{hours: 320, fileHour: 8.7, pulls: []planetoidPgPull{{landedHour: 274, fileHour: 232.7}}, host: "passenger"}
	passengerNotLanded := planetoidPgHistory{hours: 320, fileHour: 8.7, host: "passenger"}
	cases := []promtoolAlertCase{
		{name: "Thursday's full copy writing, planetoid at 7.5 days", series: merge(landed, thursday), evalTime: "190h"},
		{name: "edge-6 succeeded 30 hours ago, the pull not landed", series: merge(landed, thursday), evalTime: "264h"},
		{name: "the pull landed the new generation", series: merge(landed, thursday), evalTime: "280h"},
		{name: "the new generation not landed 51 hours after edge-6's success", series: merge(notLanded, thursday), evalTime: "285h"},
		{name: "the new generation not landed 53 hours after edge-6's success", series: merge(notLanded, thursday), evalTime: "287h", fires: true},
		{name: "planetoid missed the generation before the run", series: merge(missedBefore, thursday), evalTime: "120h", fires: true},
		{name: "edge-6's run has written nothing for 3 hours", series: merge(landed, stalled), evalTime: "183h", fires: true},
		{name: "edge-6's run failed", series: merge(landed, failed), evalTime: "180h10m", fires: true},
		{name: "a run writing at 12.2 days", series: merge(notLanded, longRun), evalTime: "301h40m"},
		{name: "a run writing past the 12.25-day ceiling", series: merge(notLanded, longRun), evalTime: "302h55m", fires: true},
		{name: "planetoid's series is missing", series: merge(planetoidPgHistory{noSeries: true}, thursday), evalTime: "190h", fires: true},
		// The jobs move to passenger (owner, 2026-12-05): planetoid's pull is
		// off and its copy only ages, while passenger lands the new generation.
		{name: "passenger landed the new generation, planetoid's pull is off", series: merge(notLanded, thursday, passengerLanded), evalTime: "287h"},
		{name: "passenger alone, the new generation landed", series: merge(planetoidPgHistory{noSeries: true}, thursday, passengerLanded), evalTime: "287h"},
		{name: "neither archive host landed the new generation", series: merge(notLanded, thursday, passengerNotLanded), evalTime: "287h", fires: true},
		{name: "neither archive host's series", series: merge(planetoidPgHistory{noSeries: true}, thursday, planetoidPgHistory{noSeries: true, host: "passenger"}), evalTime: "190h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The SN25 validator's restore exports (owner, 2026-12-05, Questions 58, 61,
// 62; sn validator/RESTORE.md). Exports come only from planned validator stops,
// so the rules follow the copies, not a clock: a set snow holds and no archive
// host copied for 6 hours pages, a day without a check pages and so does a
// missing heartbeat, a copy that does not verify pages, and 45 days without
// any export warns; no export at all yet is quiet. The job had not run when
// these rules landed (2026-12-07), and a job that never reported pages
// nothing: the check page needs a heartbeat from the last 30 days, and
// without one BackupArchiveSn25ExportNeverRan warns.
func TestBackupArchiveSn25ExportEvaluate(t *testing.T) {
	t.Parallel()
	groups := loadProvisionedAlertGroups(t, "alerting/backup-archives.yml")
	group := groups["planetoid-backup-archives"]
	behind := provisionedAlertRuleByUID(t, group, "backup-archive-sn25-export-behind")
	checkStale := provisionedAlertRuleByUID(t, group, "backup-archive-sn25-export-check-stale")
	invalid := provisionedAlertRuleByUID(t, group, "backup-archive-sn25-export-invalid")
	old := provisionedAlertRuleByUID(t, group, "backup-archive-sn25-export-old")
	neverRan := provisionedAlertRuleByUID(t, group, "backup-archive-sn25-export-never-ran")
	for _, rule := range []provisionedAlertRule{behind, checkStale, invalid} {
		if rule.Labels["severity"] != "page" || rule.Labels["archive"] != "sn25-validator-export" {
			t.Errorf("%s labels = %v", rule.UID, rule.Labels)
		}
	}
	for _, rule := range []provisionedAlertRule{old, neverRan} {
		if rule.Labels["severity"] != "warn" || rule.Labels["archive"] != "sn25-validator-export" {
			t.Errorf("%s labels = %v, want severity warn", rule.UID, rule.Labels)
		}
	}
	const steps = 60*24*12 + 1
	series := func(metric, extra string) string {
		return metric + `{archive="sn25-validator-export",env="main",host="passenger",job="node"` + extra + `}`
	}
	constant := func(value int64) string {
		values := make([]string, steps)
		for k := range values {
			values[k] = strconv.FormatInt(value, 10)
		}
		return promtoolValues(values)
	}
	// the clock: each sample is 5 minutes, and the heartbeat follows it
	heartbeat := func(stopHour int) string {
		values := make([]string, steps)
		for k := range values {
			now := int64(k) * 300
			if stopHour >= 0 && now > int64(stopHour)*3600 {
				now = int64(stopHour) * 3600
			}
			values[k] = strconv.FormatInt(now, 10)
		}
		return promtoolValues(values)
	}
	// the heartbeat until stopHour, then no series: the textfile or its
	// shipper is gone
	vanished := func(stopHour int) string {
		values := make([]string, steps)
		for k := range values {
			values[k] = "_"
			if now := int64(k) * 300; now <= int64(stopHour)*3600 {
				values[k] = strconv.FormatInt(now, 10)
			}
		}
		return promtoolValues(values)
	}
	latest := func(int64) string {
		return series("urnetwork_backup_archive_latest_timestamp_seconds", `,generation="g"`)
	}
	source := series("urnetwork_backup_archive_source_latest_timestamp_seconds", `,generation="s"`)
	beat := series("urnetwork_backup_archive_heartbeat_timestamp_seconds", "")
	behindCases := []promtoolAlertCase{
		{name: "no export taken yet", series: map[string]string{}, evalTime: "30h"},
		{name: "the newest set copied", series: map[string]string{latest(10): constant(10 * 3600), source: constant(10 * 3600)}, evalTime: "30h"},
		{name: "a set left uncopied for a day", series: map[string]string{latest(10): constant(10 * 3600), source: constant(20 * 3600)}, evalTime: "30h", fires: true},
		{name: "the first set never copied", series: map[string]string{source: constant(20 * 3600)}, evalTime: "30h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, behind, "5m", map[string]string{}, behindCases)
	checkCases := []promtoolAlertCase{
		{name: "checks every half hour", series: map[string]string{beat: heartbeat(-1)}, evalTime: "50h"},
		{name: "checks stopped at hour 20", series: map[string]string{beat: heartbeat(20)}, evalTime: "50h", fires: true},
		{name: "the heartbeat gone since hour 20", series: map[string]string{beat: vanished(20)}, evalTime: "50h", fires: true},
		{name: "the heartbeat gone for over 30 days", series: map[string]string{beat: vanished(20)}, evalTime: "780h"},
		{name: "no heartbeat ever", series: map[string]string{}, evalTime: "50h"},
	}
	evaluateAlertRuleWithPromtool(t, checkStale, "5m", map[string]string{}, checkCases)
	// absent_over_time keeps the selector's equality labels
	neverRanLabels := map[string]string{"archive": "sn25-validator-export", "env": "main"}
	neverRanCases := []promtoolAlertCase{
		{name: "no heartbeat ever", series: map[string]string{}, evalTime: "50h", fires: true},
		{name: "checks every half hour", series: map[string]string{beat: heartbeat(-1)}, evalTime: "50h"},
		{name: "the heartbeat gone since hour 20", series: map[string]string{beat: vanished(20)}, evalTime: "50h"},
		{name: "the heartbeat gone for over 30 days", series: map[string]string{beat: vanished(20)}, evalTime: "780h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, neverRan, "5m", neverRanLabels, neverRanCases)
	integrity := func(result string) string {
		return series("urnetwork_backup_archive_integrity_checked_timestamp_seconds", `,format="sn25-validator-restore-export",generation="g",result="`+result+`"`)
	}
	invalidCases := []promtoolAlertCase{
		{name: "the newest copy does not verify", series: map[string]string{integrity("invalid"): constant(3600)}, evalTime: "2h", fires: true},
		{name: "the newest copy verifies", series: map[string]string{integrity("verified"): constant(3600)}, evalTime: "2h"},
		{name: "nothing checked yet", series: map[string]string{}, evalTime: "2h"},
	}
	evaluateAlertRuleWithPromtool(t, invalid, "5m", map[string]string{}, invalidCases)
	oldCases := []promtoolAlertCase{
		{name: "an export 10 days old", series: map[string]string{latest(0): constant(0)}, evalTime: "240h"},
		{name: "no planned stop took an export for 50 days", series: map[string]string{latest(0): constant(0)}, evalTime: "1200h", fires: true},
		{name: "no export yet", series: map[string]string{}, evalTime: "1200h"},
	}
	evaluateAlertRuleWithPromtool(t, old, "5m", map[string]string{}, oldCases)

	// Every SN25 export rule on two histories. Never reported: nothing
	// pages, and only NeverRan warns. Reported, then stale (a set copied and
	// verified at hour 10, the checks stopped at hour 20): the check page
	// fires and the warning is quiet.
	reportedThenStale := map[string]string{
		beat:                  heartbeat(20),
		latest(10):            constant(10 * 3600),
		source:                constant(10 * 3600),
		integrity("verified"): constant(10 * 3600),
	}
	scenarios := []struct {
		name   string
		series map[string]string
		firing string
	}{
		{name: "never reported", series: map[string]string{}, firing: neverRan.UID},
		{name: "reported, then stale", series: reportedThenStale, firing: checkStale.UID},
	}
	for _, rule := range []provisionedAlertRule{behind, checkStale, invalid, old, neverRan} {
		firingLabels := map[string]string{}
		if rule.UID == neverRan.UID {
			firingLabels = neverRanLabels
		}
		cases := []promtoolAlertCase{}
		for _, scenario := range scenarios {
			cases = append(cases, promtoolAlertCase{name: scenario.name, series: scenario.series, evalTime: "50h", fires: rule.UID == scenario.firing})
		}
		evaluateAlertRuleWithPromtool(t, rule, "5m", firingLabels, cases)
	}
}
