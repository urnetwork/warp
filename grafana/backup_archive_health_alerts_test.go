package main

import (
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
		"backup-archive-pool-degraded":     {"BackupArchivePoolDegraded", "page", "lt", 1},
		"backup-archive-pool-errors":       {"BackupArchivePoolErrors", "page", "gt", 0},
		"backup-archive-scrub-errors":      {"BackupArchiveScrubErrors", "page", "gt", 0},
		"backup-archive-scrub-old":         {"BackupArchiveScrubOld", "warn", "gt", 40 * 86400},
		"backup-archive-free-space-low":    {"BackupArchiveFreeSpaceLow", "warn", "lt", 0.2},
		"backup-archive-job-failed":        {"BackupArchiveJobFailed", "warn", "gt", 0},
		"backup-archive-newest-unverified": {"BackupArchiveNewestUnverified", "page", "gt", 0},
		"backup-archive-verify-stale":      {"BackupArchiveVerifyStale", "warn", "gt", 194400},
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

func TestBackupArchivePoolDegradedEvaluate(t *testing.T) {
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
	group := loadProvisionedAlertGroups(t, backupArchiveHealthAlertsFile)["backup-archive-health"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-verify-stale")
	run := archiveHealthSeries("urnetwork_backup_archive_verify_run_timestamp_seconds", "")
	const hours = 121
	cases := []promtoolAlertCase{
		{name: "a run finished a day ago", series: map[string]string{run: archiveHealthConstant(96*3600, hours)}, evalTime: "120h"},
		{name: "the last run finished 3 days ago", series: map[string]string{run: archiveHealthConstant(48*3600, hours)}, evalTime: "120h", fires: true},
		{name: "no run ever finished", series: map[string]string{}, evalTime: "120h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}
