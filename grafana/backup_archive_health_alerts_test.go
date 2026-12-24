package main

import (
	"math"
	"slices"
	"strconv"
	"strings"
	"testing"
)

const backupArchiveHealthAlertsFile = "alerting/backup-archive-health.yml"

// The archive host's push-only health (owner, 2026-12-17: backups are
// isolated, no other host logs in to the archive host, and it is monitored by
// what it pushes). Each rule's uid, severity and threshold, and that no rule
// names a host: the series carry generic labels only.
func TestBackupArchiveHealthRulesArePushOnlyAndGeneric(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)
	group, ok := groups["backup-archive-health"]
	if !ok {
		t.Fatal("backup-archive-health group is missing")
	}
	if group.Folder != "urnetwork alerts" || group.Interval != "5m" {
		t.Errorf("group folder/interval = %q/%q", group.Folder, group.Interval)
	}
	want := map[string]struct {
		title     string
		severity  string
		operator  string
		threshold float64
	}{
		"backup-archive-heartbeat-missing": {"BackupArchiveHostHeartbeatMissing", "page", "gt", 1800},
		"backup-archive-locked":            {"BackupArchiveLocked", "page", "lt", 1},
		"backup-archive-locked-5d":         {"BackupArchiveLockedFiveDays", "page", "gt", 5 * 86400},
		"backup-archive-pool-degraded":     {"BackupArchivePoolDegraded", "page", "lt", 1},
		"backup-archive-pool-errors":       {"BackupArchivePoolErrors", "page", "gt", 0},
		"backup-archive-scrub-errors":      {"BackupArchiveScrubErrors", "page", "gt", 0},
		"backup-archive-scrub-old":         {"BackupArchiveScrubOld", "warn", "gt", 40 * 86400},
		"backup-archive-free-space-low":    {"BackupArchiveFreeSpaceLow", "warn", "lt", 0.2},
		"backup-archive-job-failed":        {"BackupArchiveJobFailed", "warn", "gt", 0},
		"backup-archive-newest-unverified": {"BackupArchiveNewestUnverified", "page", "gt", 0},
		"backup-archive-verify-stale":      {"BackupArchiveVerifyStale", "warn", "gt", 194400},
		"backup-archive-stage-not-moved":   {"BackupArchiveStageNotMoved", "page", "gt", 0},
		"backup-archive-stage-low":         {"BackupArchiveStageLow", "warn", "lt", 0},
		"backup-archive-stage-unavailable": {"BackupArchiveStageUnavailable", "warn", "lt", 1},
		"backup-archive-vault-unavailable": {"BackupArchiveVaultUnavailable", "warn", "lt", 1},
	}
	if len(group.Rules) != len(want) {
		t.Fatalf("backup-archive-health has %d rules, want %d", len(group.Rules), len(want))
	}
	for uid, expected := range want {
		rule := provisionedAlertRuleByUID(t, group, uid)
		if rule.Title != expected.title {
			t.Errorf("%s title = %s, want %s", uid, rule.Title, expected.title)
		}
		if rule.Labels["service"] != "backup-archive" || rule.Labels["severity"] != expected.severity {
			t.Errorf("%s labels = %v, want service backup-archive, severity %s", uid, rule.Labels, expected.severity)
		}
		if len(rule.Data) != 2 || len(rule.Data[1].Model.Conditions) != 1 {
			t.Errorf("%s wants a query and one threshold condition", uid)
			continue
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != expected.operator || len(evaluator.Params) != 1 || evaluator.Params[0] != expected.threshold {
			t.Errorf("%s threshold = %s %v, want %s %v", uid, evaluator.Type, evaluator.Params, expected.operator, expected.threshold)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" {
			t.Errorf("%s noDataState/execErrState = %s/%s, want OK/Error", uid, rule.NoDataState, rule.ExecErrState)
		}
		expr := rule.Data[0].Model.Expr
		if strings.Contains(expr, "host=") {
			t.Errorf("%s names a host: %s", uid, expr)
		}
		if !strings.Contains(expr, `env="main"`) {
			t.Errorf("%s does not select env main: %s", uid, expr)
		}
	}
}

// A synthetic archive host's series, the labels its Fluent Bit adds included.
func archiveHealthSeries(metric string, labels string) string {
	extra := ""
	if labels != "" {
		extra = "," + labels
	}
	return metric + `{env="main",host="archive-a",job="node"` + extra + `}`
}

// constant samples, one per 5 minutes, for hours
func archiveHealthConstant(value float64, hours int) string {
	values := make([]string, hours*12+1)
	for k := range values {
		values[k] = strconv.FormatFloat(value, 'f', -1, 64)
	}
	return promtoolValues(values)
}

// A heartbeat that follows the clock until stopHour (never stops when
// negative); after it, frozen, or with gone, no series at all.
func archiveHealthHeartbeat(stopHour int, gone bool, hours int) string {
	values := make([]string, hours*12+1)
	for k := range values {
		now := int64(k) * 300
		switch {
		case stopHour < 0 || now <= int64(stopHour)*3600:
			values[k] = strconv.FormatInt(now, 10)
		case gone:
			values[k] = "_"
		default:
			values[k] = strconv.FormatInt(int64(stopHour)*3600, 10)
		}
	}
	return promtoolValues(values)
}

// The heartbeat pages 30 minutes past its 30-minute bound, and at once after
// that hold when the push itself is gone (a missing series counts from 1970).
func TestBackupArchiveHostHeartbeatMissingEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-heartbeat-missing")
	beat := archiveHealthSeries("urnetwork_backup_archive_host_heartbeat_timestamp_seconds", "")
	cases := []promtoolAlertCase{
		{name: "a heartbeat every 5 minutes", series: map[string]string{beat: archiveHealthHeartbeat(-1, false, 12)}, evalTime: "10h"},
		{name: "the collector stopped 50 minutes ago", series: map[string]string{beat: archiveHealthHeartbeat(5, false, 12)}, evalTime: "5h50m"},
		{name: "the collector stopped 70 minutes ago", series: map[string]string{beat: archiveHealthHeartbeat(5, false, 12)}, evalTime: "6h10m", fires: true},
		{name: "the push stopped 20 minutes ago", series: map[string]string{beat: archiveHealthHeartbeat(5, true, 12)}, evalTime: "5h20m"},
		{name: "the push stopped 45 minutes ago", series: map[string]string{beat: archiveHealthHeartbeat(5, true, 12)}, evalTime: "5h45m", fires: true},
		// promtool's clock starts at 0: the age passes 30 minutes at 35m and
		// holds 30 more
		{name: "no archive host has pushed for an hour", series: map[string]string{}, evalTime: "1h"},
		{name: "no archive host has pushed for 2 hours", series: map[string]string{}, evalTime: "2h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// A reboot leaves the archive locked until the owner loads its key: a page
// after 10 minutes, as does a dataset that is unlocked but not mounted.
func TestBackupArchiveLockedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-locked")
	key := archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_key_loaded", `dataset="tank/archive"`)
	mounted := archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_mounted", `dataset="tank/archive"`)
	firing := map[string]string{"dataset": "tank/archive"}
	cases := []promtoolAlertCase{
		{name: "unlocked and mounted", series: map[string]string{key: archiveHealthConstant(1, 2), mounted: archiveHealthConstant(1, 2)}, evalTime: "1h"},
		{name: "locked after a reboot", series: map[string]string{key: archiveHealthConstant(0, 2), mounted: archiveHealthConstant(0, 2)}, evalTime: "1h", fires: true},
		{name: "locked for 5 minutes", series: map[string]string{key: archiveHealthConstant(0, 2), mounted: archiveHealthConstant(0, 2)}, evalTime: "5m"},
		{name: "unlocked but not mounted", series: map[string]string{key: archiveHealthConstant(1, 2), mounted: archiveHealthConstant(0, 2)}, evalTime: "1h", fires: true},
		{name: "nothing pushed (the heartbeat pages)", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", firing, cases)
}

// The stronger page (owner, 2026-12-17: "Only 'locked' pages, escalate at
// 5 d"): the archive locked for 5 days, by the host's own record of when its
// jobs began waiting for the unlock, before edge-6's final/ rotates out the
// generations the archive host has not pulled (about 7 days). It counts only
// while the dataset is locked, and names it for the unlock.
func TestBackupArchiveLockedFiveDaysEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-locked-5d")
	for _, text := range []string{"5+ days", "off-site copies at risk", "zfs load-key {{ $labels.dataset }}", "zfs mount {{ $labels.dataset }}", "7 days"} {
		if !strings.Contains(rule.Annotations["summary"], text) {
			t.Errorf("%s summary %q does not say %q", rule.UID, rule.Annotations["summary"], text)
		}
	}
	const hours = 131
	key := archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_key_loaded", `dataset="tank/archive"`)
	mounted := archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_mounted", `dataset="tank/archive"`)
	waitingSince := func(job string) string {
		return archiveHealthSeries("urnetwork_backup_archive_job_waiting_since_timestamp_seconds", `backup_job="`+job+`"`)
	}
	// locked from promtool's zero; the SN25 check first skipped then, the
	// data pull 11 hours later
	locked := map[string]string{
		key:                                   archiveHealthConstant(0, hours),
		mounted:                               archiveHealthConstant(0, hours),
		waitingSince("sn25-validator-export"): archiveHealthConstant(0, hours),
		waitingSince("data"):                  archiveHealthConstant(11*3600, hours),
	}
	unlockedOwed := map[string]string{
		key:                  archiveHealthConstant(1, hours),
		mounted:              archiveHealthConstant(1, hours),
		waitingSince("data"): archiveHealthConstant(0, hours),
	}
	lockedNoSkip := map[string]string{
		key:     archiveHealthConstant(0, hours),
		mounted: archiveHealthConstant(0, hours),
	}
	firing := map[string]string{"dataset": "tank/archive"}
	cases := []promtoolAlertCase{
		{name: "locked for 4 days", series: locked, evalTime: "96h"},
		{name: "locked for 4 days 23 hours", series: locked, evalTime: "119h"},
		{name: "locked for 5 days and an hour", series: locked, evalTime: "121h", fires: true},
		{name: "unlocked, a job owed for 5 days not yet started", series: unlockedOwed, evalTime: "130h"},
		{name: "locked, no job has skipped a run", series: lockedNoSkip, evalTime: "130h"},
		{name: "nothing pushed (the heartbeat pages)", series: map[string]string{}, evalTime: "130h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", firing, cases)
}

func TestBackupArchivePoolDegradedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-pool-degraded")
	online := func(state string) string {
		return archiveHealthSeries("urnetwork_backup_archive_zfs_pool_online", `pool="tank",state="`+state+`"`)
	}
	firing := map[string]string{"pool": "tank"}
	cases := []promtoolAlertCase{
		{name: "online", series: map[string]string{online("ONLINE"): archiveHealthConstant(1, 2)}, evalTime: "1h"},
		{name: "degraded", series: map[string]string{online("DEGRADED"): archiveHealthConstant(0, 2)}, evalTime: "1h", fires: true},
		{name: "health unreadable", series: map[string]string{online("UNREADABLE"): archiveHealthConstant(0, 2)}, evalTime: "1h", fires: true},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", firing, cases)
}

func TestBackupArchivePoolErrorsEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-pool-errors")
	errorsOf := func(read, write, cksum, data float64) map[string]string {
		return map[string]string{
			archiveHealthSeries("urnetwork_backup_archive_zfs_pool_errors", `pool="tank",type="read"`):  archiveHealthConstant(read, 2),
			archiveHealthSeries("urnetwork_backup_archive_zfs_pool_errors", `pool="tank",type="write"`): archiveHealthConstant(write, 2),
			archiveHealthSeries("urnetwork_backup_archive_zfs_pool_errors", `pool="tank",type="cksum"`): archiveHealthConstant(cksum, 2),
			archiveHealthSeries("urnetwork_backup_archive_zfs_pool_data_errors", `pool="tank"`):         archiveHealthConstant(data, 2),
			archiveHealthSeries("urnetwork_backup_archive_zfs_pool_status_readable", `pool="tank"`):     archiveHealthConstant(1, 2),
		}
	}
	unreadable := map[string]string{
		archiveHealthSeries("urnetwork_backup_archive_zfs_pool_status_readable", `pool="tank"`): archiveHealthConstant(0, 2),
	}
	firing := map[string]string{"pool": "tank"}
	cases := []promtoolAlertCase{
		{name: "no errors", series: errorsOf(0, 0, 0, 0), evalTime: "1h"},
		{name: "checksum errors on a device", series: errorsOf(0, 0, 12, 0), evalTime: "1h", fires: true},
		{name: "a write error", series: errorsOf(0, 1, 0, 0), evalTime: "1h", fires: true},
		{name: "known data errors", series: errorsOf(0, 0, 0, 2), evalTime: "1h", fires: true},
		{name: "zpool status unreadable", series: unreadable, evalTime: "1h", fires: true},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", firing, cases)
}

func TestBackupArchiveScrubEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	scrubErrors := provisionedAlertRuleByUID(t, group, "backup-archive-scrub-errors")
	scrubOld := provisionedAlertRuleByUID(t, group, "backup-archive-scrub-old")
	firing := map[string]string{"pool": "tank"}
	lastErrors := archiveHealthSeries("urnetwork_backup_archive_zfs_scrub_last_errors", `pool="tank"`)
	evaluateAlertRuleWithPromtool(t, scrubErrors, "5m", firing, []promtoolAlertCase{
		{name: "the last scrub was clean", series: map[string]string{lastErrors: archiveHealthConstant(0, 2)}, evalTime: "1h"},
		{name: "the last scrub found errors", series: map[string]string{lastErrors: archiveHealthConstant(3, 2)}, evalTime: "1h", fires: true},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "1h"},
	})
	// at 1000 hours (41.7 days) on promtool's clock
	lastEnd := archiveHealthSeries("urnetwork_backup_archive_zfs_scrub_last_end_timestamp_seconds", `pool="tank"`)
	const hours = 1001
	evaluateAlertRuleWithPromtool(t, scrubOld, "5m", firing, []promtoolAlertCase{
		{name: "a scrub ended 10 days ago", series: map[string]string{lastEnd: archiveHealthConstant(760*3600, hours)}, evalTime: "1000h"},
		{name: "a scrub ended 39 days ago", series: map[string]string{lastEnd: archiveHealthConstant(64*3600, hours)}, evalTime: "1000h"},
		{name: "the last scrub ended 41 days ago", series: map[string]string{lastEnd: archiveHealthConstant(16*3600, hours)}, evalTime: "1000h", fires: true},
		{name: "never scrubbed", series: map[string]string{lastEnd: archiveHealthConstant(0, hours)}, evalTime: "1000h", fires: true},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "1000h"},
	})
}

// The archive keeps at least 20% free (owner, 2026-12-16).
func TestBackupArchiveFreeSpaceLowEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-free-space-low")
	space := func(available, used float64) map[string]string {
		return map[string]string{
			archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_available_bytes", `dataset="tank/archive"`): archiveHealthConstant(available, 2),
			archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_used_bytes", `dataset="tank/archive"`):      archiveHealthConstant(used, 2),
		}
	}
	firing := map[string]string{"dataset": "tank/archive"}
	cases := []promtoolAlertCase{
		{name: "70% free", series: space(70e12, 30e12), evalTime: "1h"},
		{name: "21% free", series: space(21e12, 79e12), evalTime: "1h"},
		{name: "15% free", series: space(15e12, 85e12), evalTime: "1h", fires: true},
		{name: "15% free for 20 minutes", series: space(15e12, 85e12), evalTime: "20m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", firing, cases)
}

func TestBackupArchiveJobFailedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-job-failed")
	failed := func(job string) string {
		return archiveHealthSeries("urnetwork_backup_archive_job_last_run_failed", `backup_job="`+job+`"`)
	}
	cases := []promtoolAlertCase{
		{name: "every last run succeeded", series: map[string]string{failed("data"): archiveHealthConstant(0, 2), failed("github"): archiveHealthConstant(0, 2)}, evalTime: "1h"},
		{
			name:     "the GitHub job's last run failed",
			series:   map[string]string{failed("data"): archiveHealthConstant(0, 2), failed("github"): archiveHealthConstant(1, 2)},
			evalTime: "1h",
			alerts:   []map[string]string{{"backup_job": "github"}},
		},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The daily self-verify's result for each archive's newest copy, and the
// jobs' own check when they published it; the SN25 exports have their own.
func TestBackupArchiveNewestUnverifiedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-newest-unverified")
	verifyOk := func(archive string) string {
		return archiveHealthSeries("urnetwork_backup_archive_verify_ok", `archive="`+archive+`"`)
	}
	integrity := func(archive, result string) string {
		return archiveHealthSeries("urnetwork_backup_archive_integrity_checked_timestamp_seconds",
			`archive="`+archive+`",format="synthetic",generation="g",result="`+result+`"`)
	}
	cases := []promtoolAlertCase{
		{
			name:     "every newest copy verifies",
			series:   map[string]string{verifyOk("pg"): archiveHealthConstant(1, 2), verifyOk("redis"): archiveHealthConstant(1, 2), integrity("redis", "verified"): archiveHealthConstant(600, 2)},
			evalTime: "1h",
		},
		{
			name:     "the newest pg copy does not verify",
			series:   map[string]string{verifyOk("pg"): archiveHealthConstant(0, 2), verifyOk("redis"): archiveHealthConstant(1, 2)},
			evalTime: "1h",
			alerts:   []map[string]string{{"archive": "pg"}},
		},
		{
			name:     "the Redis job found its newest copy invalid",
			series:   map[string]string{verifyOk("redis"): archiveHealthConstant(1, 2), integrity("redis", "invalid"): archiveHealthConstant(600, 2)},
			evalTime: "1h",
			alerts:   []map[string]string{{"archive": "redis"}},
		},
		{name: "an invalid SN25 export (its own rule)", series: map[string]string{integrity("sn25-validator-export", "invalid"): archiveHealthConstant(600, 2)}, evalTime: "1h"},
		{name: "nothing verified yet", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

func TestBackupArchiveVerifyStaleEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-verify-stale")
	run := archiveHealthSeries("urnetwork_backup_archive_verify_run_timestamp_seconds", "")
	const hours = 121
	cases := []promtoolAlertCase{
		{name: "a run finished a day ago", series: map[string]string{run: archiveHealthConstant(96*3600, hours)}, evalTime: "120h"},
		{name: "the last run finished 3 days ago", series: map[string]string{run: archiveHealthConstant(48*3600, hours)}, evalTime: "120h", fires: true},
		{name: "no run ever finished", series: map[string]string{}, evalTime: "120h", fires: true},
		// the self-verify waits while the archive is locked: BackupArchiveLocked
		// is the signal (owner, 2026-12-17)
		{
			name: "the last run finished 3 days ago, the archive locked",
			series: map[string]string{
				run: archiveHealthConstant(48*3600, hours),
				archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_key_loaded", `dataset="tank/archive"`): archiveHealthConstant(0, hours),
				archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_mounted", `dataset="tank/archive"`):    archiveHealthConstant(0, hours),
			},
			evalTime: "120h",
		},
		{
			name: "the last run finished 3 days ago, the archive unlocked",
			series: map[string]string{
				run: archiveHealthConstant(48*3600, hours),
				archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_key_loaded", `dataset="tank/archive"`): archiveHealthConstant(1, hours),
				archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_mounted", `dataset="tank/archive"`):    archiveHealthConstant(1, hours),
			},
			evalTime: "120h",
			fires:    true,
		},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// One archive host's whole push over 210 hours, every series both rule
// files read, at 5-minute samples. Healthy, its daily copies land at 12:00
// (hour 12, 36, ...), the self-verify finishes at 22:00 and the SN25 check
// runs every 30 minutes. Stopped at stopHour (83, a reboot; negative: never),
// every job stops there and the copies only age; with locked, the archive's
// dataset is locked from then on and the jobs record when they first waited
// (the SN25 check at 83.5, the self-verify at 94, the data pull at 108). The
// last SN25 check before the stop, at 82.5, found a set taken at 82 that was
// not yet copied. After silentHour (negative: never) the host pushes nothing.
func archiveLockHistory(stopHour float64, locked bool, silentHour float64) map[string]string {
	const hours = 210
	steps := hours*12 + 1
	series := map[string]string{}
	add := func(metric string, labels string, value func(hour float64) (float64, bool)) {
		values := make([]string, steps)
		for k := range values {
			hour := float64(k) / 12
			v, ok := value(hour)
			if !ok || (0 <= silentHour && silentHour < hour) {
				values[k] = "_"
				continue
			}
			values[k] = strconv.FormatFloat(v, 'f', -1, 64)
		}
		extra := ""
		if labels != "" {
			extra = "," + labels
		}
		series["urnetwork_backup_archive_"+metric+`{env="main",host="passenger",job="node"`+extra+`}`] = promtoolValues(values)
	}
	constant := func(value float64) func(float64) (float64, bool) {
		return func(float64) (float64, bool) { return value, true }
	}
	stopped := func(hour float64) bool {
		return 0 <= stopHour && stopHour < hour
	}
	// the hour a job's run last happened, runs every period hours from phase
	last := func(hour, phase, period float64) float64 {
		if stopped(hour) {
			hour = stopHour
		}
		if hour < phase {
			return 0
		}
		return phase + period*math.Floor((hour-phase)/period)
	}
	add("host_heartbeat_timestamp_seconds", "", func(hour float64) (float64, bool) { return hour * 3600, true })
	add("zfs_pool_online", `pool="tank",state="ONLINE"`, constant(1))
	add("zfs_pool_errors", `pool="tank",type="cksum"`, constant(0))
	add("zfs_pool_data_errors", `pool="tank"`, constant(0))
	add("zfs_pool_status_readable", `pool="tank"`, constant(1))
	add("zfs_scrub_last_errors", `pool="tank"`, constant(0))
	add("zfs_scrub_last_end_timestamp_seconds", `pool="tank"`, constant(3600))
	unlocked := func(hour float64) (float64, bool) {
		if locked && stopped(hour) {
			return 0, true
		}
		return 1, true
	}
	add("zfs_dataset_key_loaded", `dataset="tank/archive"`, unlocked)
	add("zfs_dataset_mounted", `dataset="tank/archive"`, unlocked)
	add("zfs_dataset_available_bytes", `dataset="tank/archive"`, constant(70e12))
	add("zfs_dataset_used_bytes", `dataset="tank/archive"`, constant(30e12))
	for _, job := range []string{"data", "github"} {
		add("job_last_run_failed", `backup_job="`+job+`"`, constant(0))
		add("job_active", `backup_job="`+job+`"`, constant(0))
	}
	// the SSD stage, mounted and empty: every pull moved its files
	add("stage_ready", "", constant(1))
	add("stage_size_bytes", "", constant(1e12))
	add("stage_free_bytes", "", constant(0.9e12))
	add("stage_floor_bytes", "", constant(0.15e12))
	for _, archive := range []string{"pg", "redis"} {
		add("stage_waiting_bytes", `archive="`+archive+`"`, constant(0))
		add("stage_waiting_files", `archive="`+archive+`"`, constant(0))
		add("stage_partial_bytes", `archive="`+archive+`"`, constant(0))
	}
	// the encrypted SSD vault the GitHub tarballs build on, unlocked
	add("vault_ready", "", constant(1))
	if locked {
		for job, firstSkip := range map[string]float64{"sn25-validator-export": 83.5, "verify": 94, "data": 108} {
			add("job_waiting_since_timestamp_seconds", `backup_job="`+job+`"`, func(hour float64) (float64, bool) {
				return firstSkip * 3600, firstSkip <= hour
			})
		}
	}
	for _, archive := range []string{"pg", "redis", "github-urnetwork", "github-urfoundation", "router-config"} {
		add("verify_ok", `archive="`+archive+`"`, constant(1))
	}
	add("verify_run_timestamp_seconds", "", func(hour float64) (float64, bool) { return last(hour, 22, 24) * 3600, true })
	// pg: a generation of hour 10, and one of 110 landed at 120
	add("latest_timestamp_seconds", `archive="pg",generation="g"`, func(hour float64) (float64, bool) {
		if !stopped(120) && 120 <= hour {
			return 110 * 3600, true
		}
		return 10 * 3600, true
	})
	for _, archive := range []string{"redis", "github-urnetwork", "github-urfoundation", "router-config"} {
		add("latest_timestamp_seconds", `archive="`+archive+`",generation="g"`, func(hour float64) (float64, bool) {
			return last(hour, 12, 24) * 3600, true
		})
	}
	add("latest_timestamp_seconds", `archive="sn25-validator-export",generation="g"`, constant(10*3600))
	add("source_latest_timestamp_seconds", `archive="sn25-validator-export",generation="s"`, func(hour float64) (float64, bool) {
		if 0 <= stopHour && 82.5 <= hour {
			return 82 * 3600, true
		}
		return 10 * 3600, true
	})
	add("heartbeat_timestamp_seconds", `archive="sn25-validator-export"`, func(hour float64) (float64, bool) {
		return last(hour, 0, 0.5) * 3600, true
	})
	return series
}

// While the archive is locked, its page is the one signal (owner,
// 2026-12-17: "Only 'locked' pages, escalate at 5 d"). Every rule of both
// archive files on one archive host's histories: locked 4 days after a
// reboot, only BackupArchiveLocked pages, where before every freshness page,
// the SN25 export pages and the missed self-verify fired with it; locked 5
// days, BackupArchiveLockedFiveDays joins it. The same stopped jobs on an
// unlocked archive page as before, and a host that stops pushing pages its
// missing heartbeat, with nothing held: the lock it last reported is gone.
func TestBackupArchiveLockedIsTheOneSignalEvaluate(t *testing.T) {
	t.Parallel()
	health := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	archives := loadProvisionedAlertGroups(t, "alerting/backup-archives.yml")["planetoid-backup-archives"]
	stale := []string{
		"backup-archive-pg-stale",
		"backup-archive-redis-stale",
		"backup-archive-github-urnetwork-stale",
		"backup-archive-github-urfoundation-stale",
		"backup-archive-router-config-stale",
		"backup-archive-sn25-export-check-stale",
		"backup-archive-verify-stale",
	}
	scenarios := []struct {
		name     string
		series   map[string]string
		evalTime string
		firing   []string
	}{
		{name: "healthy", series: archiveLockHistory(-1, false, -1), evalTime: "183h"},
		{name: "locked 4 days after a reboot", series: archiveLockHistory(83, true, -1), evalTime: "183h", firing: []string{"backup-archive-locked"}},
		{name: "locked 4 days 23 hours", series: archiveLockHistory(83, true, -1), evalTime: "203h", firing: []string{"backup-archive-locked"}},
		{name: "locked 5 days", series: archiveLockHistory(83, true, -1), evalTime: "208h", firing: []string{"backup-archive-locked", "backup-archive-locked-5d"}},
		{
			name:     "unlocked, the jobs stopped 4 days ago",
			series:   archiveLockHistory(83, false, -1),
			evalTime: "183h",
			firing:   append([]string{"backup-archive-sn25-export-behind"}, stale...),
		},
		{
			name:     "locked, then the host stopped pushing",
			series:   archiveLockHistory(83, true, 120),
			evalTime: "183h",
			firing:   append([]string{"backup-archive-heartbeat-missing"}, stale...),
		},
	}
	rules := append(append([]provisionedAlertRule{}, health.Rules...), archives.Rules...)
	if len(rules) != 25 {
		t.Fatalf("archive rules = %d, want 25", len(rules))
	}
	for _, rule := range rules {
		firingLabels := map[string]string{}
		if rule.UID == "backup-archive-locked" || rule.UID == "backup-archive-locked-5d" {
			firingLabels = map[string]string{"dataset": "tank/archive"}
		}
		cases := []promtoolAlertCase{}
		for _, scenario := range scenarios {
			cases = append(cases, promtoolAlertCase{
				name:     rule.UID + ": " + scenario.name,
				series:   scenario.series,
				evalTime: scenario.evalTime,
				fires:    slices.Contains(scenario.firing, rule.UID),
			})
		}
		evaluateAlertRuleWithPromtool(t, rule, "5m", firingLabels, cases)
	}
}

// The archive host stages its pg and Redis pulls on an SSD scratch pool and
// moves each complete file to the archive at the end of the run (owner,
// 2026-12-17: page when the stage stays non-empty while the archive is
// unlocked for over 2 h). Complete files on the stage for 2 hours page while
// the archive is unlocked and mounted and the data job is idle; a running
// data job holds it (a multi-generation pull keeps each finished generation
// on the stage until its end), and so does the lock (BackupArchiveLocked).
// A missing job_active series counts as idle; partial transfers do not count.
func TestBackupArchiveStageNotMovedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-stage-not-moved")
	const hours = 6
	key := archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_key_loaded", `dataset="tank/archive"`)
	mounted := archiveHealthSeries("urnetwork_backup_archive_zfs_dataset_mounted", `dataset="tank/archive"`)
	waiting := func(archive string) string {
		return archiveHealthSeries("urnetwork_backup_archive_stage_waiting_bytes", `archive="`+archive+`"`)
	}
	partial := func(archive string) string {
		return archiveHealthSeries("urnetwork_backup_archive_stage_partial_bytes", `archive="`+archive+`"`)
	}
	active := func(job string) string {
		return archiveHealthSeries("urnetwork_backup_archive_job_active", `backup_job="`+job+`"`)
	}
	// unlock: 1 for unlocked and mounted, 0 for locked; data: the data job's
	// job_active values, "" for no series
	stage := func(unlock float64, pgWaiting float64, data string) map[string]string {
		series := map[string]string{
			key:              archiveHealthConstant(unlock, hours),
			mounted:          archiveHealthConstant(unlock, hours),
			waiting("pg"):    archiveHealthConstant(pgWaiting, hours),
			waiting("redis"): archiveHealthConstant(0, hours),
			partial("pg"):    archiveHealthConstant(0, hours),
			partial("redis"): archiveHealthConstant(0, hours),
			active("github"): archiveHealthConstant(1, hours),
		}
		if data != "" {
			series[active("data")] = data
		}
		return series
	}
	onlyPartial := stage(1, 0, archiveHealthConstant(0, hours))
	onlyPartial[partial("redis")] = archiveHealthConstant(4e9, hours)
	cases := []promtoolAlertCase{
		{name: "complete files waiting, the archive unlocked, the data job idle", series: stage(1, 5e9, archiveHealthConstant(0, hours)), evalTime: "2h10m", fires: true},
		{name: "complete files waiting for 1h50m", series: stage(1, 5e9, archiveHealthConstant(0, hours)), evalTime: "1h50m"},
		{name: "complete files waiting, no job_active series", series: stage(1, 5e9, ""), evalTime: "2h10m", fires: true},
		{name: "complete files waiting while the data job runs", series: stage(1, 5e9, archiveHealthConstant(1, hours)), evalTime: "5h"},
		// the data job runs until 3h, then sits idle with files on the stage
		{name: "the data run ended 55 minutes ago", series: stage(1, 5e9, "1x36 0x36"), evalTime: "4h"},
		{name: "the data run ended 2h05m ago", series: stage(1, 5e9, "1x36 0x36"), evalTime: "5h10m", fires: true},
		{name: "complete files waiting, the archive locked", series: stage(0, 5e9, archiveHealthConstant(0, hours)), evalTime: "5h"},
		{name: "the stage is empty", series: stage(1, 0, archiveHealthConstant(0, hours)), evalTime: "5h"},
		{name: "only a partial transfer on the stage", series: onlyPartial, evalTime: "5h"},
		{name: "nothing pushed (the heartbeat pages)", series: map[string]string{}, evalTime: "5h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The pull stops and waits while the stage's free space is below its floor,
// 15% of the stage pool.
func TestBackupArchiveStageLowEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-stage-low")
	space := func(free float64) map[string]string {
		return map[string]string{
			archiveHealthSeries("urnetwork_backup_archive_stage_ready", ""):       archiveHealthConstant(1, 2),
			archiveHealthSeries("urnetwork_backup_archive_stage_size_bytes", ""):  archiveHealthConstant(1e12, 2),
			archiveHealthSeries("urnetwork_backup_archive_stage_free_bytes", ""):  archiveHealthConstant(free, 2),
			archiveHealthSeries("urnetwork_backup_archive_stage_floor_bytes", ""): archiveHealthConstant(0.15e12, 2),
		}
	}
	cases := []promtoolAlertCase{
		{name: "50% free", series: space(0.5e12), evalTime: "1h"},
		{name: "16% free", series: space(0.16e12), evalTime: "1h"},
		{name: "10% free", series: space(0.1e12), evalTime: "1h", fires: true},
		{name: "10% free for 20 minutes", series: space(0.1e12), evalTime: "20m"},
		{
			name:     "the stage not mounted (no size series)",
			series:   map[string]string{archiveHealthSeries("urnetwork_backup_archive_stage_ready", ""): archiveHealthConstant(0, 2)},
			evalTime: "1h",
		},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// Without the SSD stage the pulls write straight to the archive's HDDs.
func TestBackupArchiveStageUnavailableEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-stage-unavailable")
	ready := archiveHealthSeries("urnetwork_backup_archive_stage_ready", "")
	cases := []promtoolAlertCase{
		{name: "the stage is mounted", series: map[string]string{ready: archiveHealthConstant(1, 2)}, evalTime: "1h"},
		{name: "the stage pool is missing", series: map[string]string{ready: archiveHealthConstant(0, 2)}, evalTime: "1h", fires: true},
		{name: "the stage pool is missing for 20 minutes", series: map[string]string{ready: archiveHealthConstant(0, 2)}, evalTime: "20m"},
		{name: "nothing pushed (the heartbeat pages)", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The GitHub tarballs build on an encrypted SSD vault before one copy into
// the archive. While it is missing or locked (its key is a typed passphrase,
// so after every reboot until the owner loads it) they are written straight
// to the archive's HDDs; nothing is lost, so it only warns (owner,
// 2026-12-17: info only).
func TestBackupArchiveVaultUnavailableEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-vault-unavailable")
	ready := archiveHealthSeries("urnetwork_backup_archive_vault_ready", "")
	cases := []promtoolAlertCase{
		{name: "the vault is unlocked", series: map[string]string{ready: archiveHealthConstant(1, 2)}, evalTime: "1h"},
		{name: "the vault is missing or locked", series: map[string]string{ready: archiveHealthConstant(0, 2)}, evalTime: "1h", fires: true},
		{name: "the vault is locked for 20 minutes", series: map[string]string{ready: archiveHealthConstant(0, 2)}, evalTime: "20m"},
		// locked until 1h, then the owner loads its key
		{name: "the owner loaded its key", series: map[string]string{ready: "0x12 1x12"}, evalTime: "1h30m"},
		{name: "nothing pushed (the heartbeat pages)", series: map[string]string{}, evalTime: "1h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}
