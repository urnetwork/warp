package main

import (
	"strconv"
	"strings"
	"testing"
)

const backupArchiveDiskAlertsFile = "alerting/backup-archive-disks.yml"

// The archive host's disks, pushed (owner, 2026-12-17: start the archive
// host's disk-health metrics, since its smartd email reaches no one). Each
// rule's uid, severity and threshold, and that no rule names a host: the
// series carry generic labels only.
func TestBackupArchiveDiskRulesArePushOnlyAndGeneric(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)
	group, ok := groups["backup-archive-disks"]
	if !ok {
		t.Fatal("backup-archive-disks group is missing")
	}
	if group.Folder != "urnetwork alerts" || group.Interval != "5m" {
		t.Errorf("group folder/interval = %q/%q", group.Folder, group.Interval)
	}
	want := map[string]struct {
		title     string
		severity  string
		operator  string
		threshold float64
		hold      string
	}{
		"backup-archive-disk-smart-failed":      {"BackupArchiveDiskSmartFailed", "page", "lt", 1, "40m"},
		"backup-archive-disk-sectors-grew":      {"BackupArchiveDiskSectorsGrew", "page", "gt", 0, "40m"},
		"backup-archive-boot-disk-sectors-grew": {"BackupArchiveBootDiskSectorsGrew", "warn", "gt", 0, "40m"},
		"backup-archive-disk-hot":               {"BackupArchiveDiskHot", "warn", "gt", 0, "40m"},
		"backup-archive-disk-self-test-failed":  {"BackupArchiveDiskSelfTestFailed", "warn", "gt", 0, "40m"},
		"backup-archive-disk-unreadable":        {"BackupArchiveDiskSmartUnreadable", "warn", "gt", 0, "40m"},
		"backup-archive-disk-smart-stale":       {"BackupArchiveDiskSmartStale", "warn", "gt", 3600, "10m"},
		"backup-archive-temp-ssd-worn-out":      {"BackupArchiveTempSsdWornOut", "page", "gt", 0, "40m"},
		"backup-archive-ssd-endurance-low":      {"BackupArchiveSsdEnduranceLow", "warn", "gt", 0, "40m"},
	}
	if len(group.Rules) != len(want) {
		t.Fatalf("backup-archive-disks has %d rules, want %d", len(group.Rules), len(want))
	}
	for uid, expected := range want {
		rule := provisionedAlertRuleByUID(t, group, uid)
		if rule.Title != expected.title {
			t.Errorf("%s title = %s, want %s", uid, rule.Title, expected.title)
		}
		if rule.Labels["service"] != "backup-archive" || rule.Labels["severity"] != expected.severity {
			t.Errorf("%s labels = %v, want service backup-archive, severity %s", uid, rule.Labels, expected.severity)
		}
		if rule.For != expected.hold {
			t.Errorf("%s for = %s, want %s", uid, rule.For, expected.hold)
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

// A synthetic disk's series on the archive host, the labels its Fluent Bit
// adds included.
func archiveDiskSeries(metric, serial, role, pool, kind string) string {
	return archiveHealthSeries("urnetwork_backup_archive_"+metric,
		`serial="`+serial+`",model="Example disk",role="`+role+`",pool="`+pool+`",kind="`+kind+`"`)
}

// An alert's labels for a disk; an empty pool is no label at all.
func archiveDiskLabels(serial, role, pool string) map[string]string {
	labels := map[string]string{"serial": serial, "model": "Example disk", "role": role}
	if pool != "" {
		labels["pool"] = pool
	}
	return labels
}

// A count of before until changeHour, after from then on, one sample per 5
// minutes for hours.
func archiveDiskStep(before, after, changeHour float64, hours int) string {
	values := make([]string, hours*12+1)
	for k := range values {
		value := before
		if changeHour*12 <= float64(k) {
			value = after
		}
		values[k] = strconv.FormatFloat(value, 'f', -1, 64)
	}
	return promtoolValues(values)
}

// Any disk whose SMART health fails pages, after two runs, whatever its role.
func TestBackupArchiveDiskSmartFailedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-disk-smart-failed")
	passed := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_smart_health_passed", serial, role, pool, "hdd")
	}
	cases := []promtoolAlertCase{
		{name: "every disk passes", series: map[string]string{passed("d-1", "archive", "tank"): archiveHealthConstant(1, 4), passed("d-2", "boot", ""): archiveHealthConstant(1, 4)}, evalTime: "3h"},
		{
			name:     "an archive disk fails",
			series:   map[string]string{passed("d-1", "archive", "tank"): archiveDiskStep(1, 0, 1, 4), passed("d-2", "boot", ""): archiveHealthConstant(1, 4)},
			evalTime: "2h",
			alerts:   []map[string]string{archiveDiskLabels("d-1", "archive", "tank")},
		},
		{
			name:     "a boot disk fails",
			series:   map[string]string{passed("d-2", "boot", ""): archiveDiskStep(1, 0, 1, 4)},
			evalTime: "2h",
			alerts:   []map[string]string{archiveDiskLabels("d-2", "boot", "")},
		},
		// one run's misread lasts 30 minutes: under the 40-minute hold
		{name: "one failed read", series: map[string]string{passed("d-1", "archive", "tank"): archiveDiskStep(1, 0, 1, 4)}, evalTime: "1h35m"},
		{name: "nothing pushed (the heartbeat pages)", series: map[string]string{}, evalTime: "3h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// An archive or scratch disk's pending, reallocated or offline-uncorrectable
// sectors grow: a page, by kind of sector, for 24 hours after the growth. A
// boot disk's growth is the warn rule's, and a count that stays where it is,
// however high, is quiet.
func TestBackupArchiveDiskSectorsGrewEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-disk-sectors-grew")
	const hours = 30
	pending := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_pending_sectors", serial, role, pool, "hdd")
	}
	reallocated := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_reallocated_sectors", serial, role, pool, "ssd")
	}
	offline := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_offline_uncorrectable_sectors", serial, role, pool, "hdd")
	}
	labels := func(serial, role, pool, sectors string) map[string]string {
		found := archiveDiskLabels(serial, role, pool)
		found["sectors"] = sectors
		return found
	}
	cases := []promtoolAlertCase{
		{
			name: "every count stays at zero",
			series: map[string]string{
				pending("d-1", "archive", "tank"):     archiveHealthConstant(0, hours),
				reallocated("d-1", "archive", "tank"): archiveHealthConstant(0, hours),
				offline("d-1", "archive", "tank"):     archiveHealthConstant(0, hours),
				reallocated("s-1", "temp", "scratch"): archiveHealthConstant(0, hours),
				pending("b-1", "boot", ""):            archiveHealthConstant(1, hours),
				reallocated("b-1", "boot", ""):        archiveHealthConstant(27, hours),
			},
			evalTime: "28h",
		},
		{
			name:     "an archive disk's pending sectors grew 2 hours ago",
			series:   map[string]string{pending("d-1", "archive", "tank"): archiveDiskStep(0, 2, 26, hours)},
			evalTime: "28h",
			alerts:   []map[string]string{labels("d-1", "archive", "tank", "pending")},
		},
		{
			name:     "a scratch disk reallocated a sector",
			series:   map[string]string{reallocated("s-1", "temp", "scratch"): archiveDiskStep(0, 1, 26, hours)},
			evalTime: "28h",
			alerts:   []map[string]string{labels("s-1", "temp", "scratch", "reallocated")},
		},
		{
			name:     "an archive disk's offline scan found an unreadable sector",
			series:   map[string]string{offline("d-1", "archive", "tank"): archiveDiskStep(0, 1, 26, hours)},
			evalTime: "28h",
			alerts:   []map[string]string{labels("d-1", "archive", "tank", "offline-uncorrectable")},
		},
		{
			// the disk reallocates its pending sector: pending falls, the
			// reallocation still pages
			name: "a pending sector reallocated",
			series: map[string]string{
				pending("d-1", "archive", "tank"):     archiveDiskStep(1, 0, 26, hours),
				reallocated("d-1", "archive", "tank"): archiveDiskStep(0, 1, 26, hours),
			},
			evalTime: "28h",
			alerts:   []map[string]string{labels("d-1", "archive", "tank", "reallocated")},
		},
		{
			name:     "the pools could not be read: an unknown disk's growth pages",
			series:   map[string]string{pending("d-1", "unknown", ""): archiveDiskStep(0, 1, 26, hours)},
			evalTime: "28h",
			alerts:   []map[string]string{labels("d-1", "unknown", "", "pending")},
		},
		{name: "the growth was 25 hours ago", series: map[string]string{pending("d-1", "archive", "tank"): archiveDiskStep(0, 2, 2, hours)}, evalTime: "27h"},
		{name: "the growth was 30 minutes ago (one run)", series: map[string]string{pending("d-1", "archive", "tank"): archiveDiskStep(0, 2, 26, hours)}, evalTime: "26h30m"},
		{name: "a boot disk's growth is the warn rule's", series: map[string]string{pending("b-1", "boot", ""): archiveDiskStep(1, 2, 26, hours)}, evalTime: "28h"},
		{
			// a replacement disk is a new serial with its own history
			name: "an archive disk replaced",
			series: map[string]string{
				pending("d-old", "archive", "tank"): archiveDiskStep(4, 4, 0, 20) + " _x120",
				pending("d-new", "archive", "tank"): "_x240 " + archiveDiskStep(0, 0, 0, 10),
			},
			evalTime: "28h",
		},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "28h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// A boot disk's sectors grow: a warn only. Its count staying where it is (the
// archive host's boot SSD has had one pending sector since 2026-12-03) is
// quiet.
func TestBackupArchiveBootDiskSectorsGrewEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-boot-disk-sectors-grew")
	const hours = 30
	pending := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_pending_sectors", serial, role, pool, "ssd")
	}
	reallocated := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_reallocated_sectors", serial, role, pool, "ssd")
	}
	cases := []promtoolAlertCase{
		{name: "one pending sector for days", series: map[string]string{pending("b-1", "boot", ""): archiveHealthConstant(1, hours), reallocated("b-1", "boot", ""): archiveHealthConstant(27, hours)}, evalTime: "28h"},
		{
			name:     "a boot disk's pending sectors grew",
			series:   map[string]string{pending("b-1", "boot", ""): archiveDiskStep(1, 2, 26, hours)},
			evalTime: "28h",
			alerts:   []map[string]string{{"serial": "b-1", "model": "Example disk", "role": "boot", "sectors": "pending"}},
		},
		{
			name:     "a boot disk reallocated more",
			series:   map[string]string{reallocated("b-1", "boot", ""): archiveDiskStep(27, 28, 26, hours)},
			evalTime: "28h",
			alerts:   []map[string]string{{"serial": "b-1", "model": "Example disk", "role": "boot", "sectors": "reallocated"}},
		},
		{name: "an archive disk's growth is the page's", series: map[string]string{pending("d-1", "archive", "tank"): archiveDiskStep(0, 2, 26, hours)}, evalTime: "28h"},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "28h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// An HDD over 55 C or any other disk over 65 C warns after two runs.
func TestBackupArchiveDiskHotEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-disk-hot")
	temperature := func(serial, role, pool, kind string) string {
		return archiveDiskSeries("disk_temperature_celsius", serial, role, pool, kind)
	}
	hot := func(serial, role, pool, kind string) map[string]string {
		found := archiveDiskLabels(serial, role, pool)
		found["kind"] = kind
		return found
	}
	cases := []promtoolAlertCase{
		{
			name: "every disk is cool",
			series: map[string]string{
				temperature("d-1", "archive", "tank", "hdd"): archiveHealthConstant(36, 3),
				temperature("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(58, 3),
			},
			evalTime: "2h",
		},
		{
			name:     "an archive HDD at 58 C",
			series:   map[string]string{temperature("d-1", "archive", "tank", "hdd"): archiveHealthConstant(58, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{hot("d-1", "archive", "tank", "hdd")},
		},
		{
			name:     "a scratch SSD at 68 C",
			series:   map[string]string{temperature("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(68, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{hot("s-1", "temp", "scratch", "ssd")},
		},
		{name: "an archive HDD at 58 C for 30 minutes", series: map[string]string{temperature("d-1", "archive", "tank", "hdd"): archiveDiskStep(40, 58, 1, 3)}, evalTime: "1h30m"},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "2h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

func TestBackupArchiveDiskSelfTestFailedEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-disk-self-test-failed")
	failed := func(serial, role, pool string) string {
		return archiveDiskSeries("disk_self_test_failed", serial, role, pool, "hdd")
	}
	cases := []promtoolAlertCase{
		{name: "the newest self-tests passed", series: map[string]string{failed("d-1", "archive", "tank"): archiveHealthConstant(0, 3)}, evalTime: "2h"},
		{
			name:     "an archive disk's newest self-test failed",
			series:   map[string]string{failed("d-1", "archive", "tank"): archiveDiskStep(0, 1, 1, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{archiveDiskLabels("d-1", "archive", "tank")},
		},
		{name: "no self-test has run (no series)", series: map[string]string{}, evalTime: "2h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

func TestBackupArchiveDiskSmartUnreadableEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-disk-unreadable")
	failures := archiveHealthSeries("urnetwork_backup_archive_disk_smart_read_failures", "")
	cases := []promtoolAlertCase{
		{name: "every disk read", series: map[string]string{failures: archiveHealthConstant(0, 3)}, evalTime: "2h"},
		{name: "a disk unreadable for two runs", series: map[string]string{failures: archiveDiskStep(0, 1, 1, 3)}, evalTime: "2h", fires: true},
		{name: "a disk unreadable for one run", series: map[string]string{failures: archiveDiskStep(0, 1, 1, 3)}, evalTime: "1h30m"},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "2h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The SMART push is over an hour old, or missing, while the host's health
// heartbeat is current; a host that stopped pushing altogether is the
// heartbeat page's.
func TestBackupArchiveDiskSmartStaleEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-disk-smart-stale")
	const hours = 8
	beat := archiveHealthSeries("urnetwork_backup_archive_host_heartbeat_timestamp_seconds", "")
	smart := archiveHealthSeries("urnetwork_backup_archive_disk_smart_timestamp_seconds", "")
	// a timestamp written every 30 minutes until stopHour (never when
	// negative), then frozen, or gone with gone
	every30 := func(stopHour float64, gone bool) string {
		values := make([]string, hours*12+1)
		for k := range values {
			hour := float64(k) / 12
			switch {
			case stopHour < 0 || hour <= stopHour:
				values[k] = strconv.Itoa((k / 6) * 1800)
			case gone:
				values[k] = "_"
			default:
				values[k] = strconv.Itoa(int(stopHour*2) * 1800)
			}
		}
		return promtoolValues(values)
	}
	cases := []promtoolAlertCase{
		{name: "both current", series: map[string]string{beat: archiveHealthHeartbeat(-1, false, hours), smart: every30(-1, false)}, evalTime: "7h"},
		{name: "the SMART timer stopped 50 minutes ago", series: map[string]string{beat: archiveHealthHeartbeat(-1, false, hours), smart: every30(5, false)}, evalTime: "5h50m"},
		{name: "the SMART timer stopped 90 minutes ago", series: map[string]string{beat: archiveHealthHeartbeat(-1, false, hours), smart: every30(5, false)}, evalTime: "6h30m", fires: true},
		{name: "the SMART file is gone", series: map[string]string{beat: archiveHealthHeartbeat(-1, false, hours), smart: every30(5, true)}, evalTime: "6h30m", fires: true},
		// promtool's clock starts at 0: the missing push counts from then
		{name: "never pushed while the heartbeat runs", series: map[string]string{beat: archiveHealthHeartbeat(-1, false, hours)}, evalTime: "2h", fires: true},
		{name: "the whole host stopped (the heartbeat pages)", series: map[string]string{beat: archiveHealthHeartbeat(5, true, hours), smart: every30(5, true)}, evalTime: "7h"},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "7h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// The temp pool is a stripe without redundancy that stages the pulls: a
// temp-pool SSD at 90% or more of its rated endurance pages, naming its serial
// and pool; an archive HDD or a boot SSD never pages on endurance.
func TestBackupArchiveTempSsdWornOutEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-temp-ssd-worn-out")
	for _, text := range []string{"{{ $labels.serial }}", "pool {{ $labels.pool }}", "{{ $values.A }}%"} {
		if !strings.Contains(rule.Annotations["summary"], text) {
			t.Errorf("%s summary %q does not say %q", rule.UID, rule.Annotations["summary"], text)
		}
	}
	used := func(serial, role, pool, kind string) string {
		return archiveDiskSeries("disk_percentage_used", serial, role, pool, kind)
	}
	worn := func(serial, role, pool, kind string) map[string]string {
		labels := archiveDiskLabels(serial, role, pool)
		labels["kind"] = kind
		return labels
	}
	cases := []promtoolAlertCase{
		{name: "a temp SSD at 73%", series: map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(73, 3)}, evalTime: "2h"},
		{name: "a temp SSD at 89%", series: map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(89, 3)}, evalTime: "2h"},
		{
			name:     "a temp SSD at 90%",
			series:   map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(90, 3), used("s-2", "temp", "scratch", "ssd"): archiveHealthConstant(40, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{worn("s-1", "temp", "scratch", "ssd")},
		},
		{
			name:     "a temp NVMe disk past 100%",
			series:   map[string]string{used("n-1", "temp", "scratch", "nvme"): archiveHealthConstant(104, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{worn("n-1", "temp", "scratch", "nvme")},
		},
		{name: "a temp SSD reached 90% 30 minutes ago (one run)", series: map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveDiskStep(89, 90, 1, 3)}, evalTime: "1h30m"},
		{name: "a boot SSD at 95% (the warn's)", series: map[string]string{used("b-1", "boot", "", "ssd"): archiveHealthConstant(95, 3)}, evalTime: "2h"},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "2h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}

// A temp-pool or boot SSD at 80% or more of its rated endurance warns, naming
// its serial and its pool (or the boot mirror); archive HDDs are not covered.
func TestBackupArchiveSsdEnduranceLowEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, backupArchiveDiskAlertsFile)["backup-archive-disks"]
	rule := provisionedAlertRuleByUID(t, group, "backup-archive-ssd-endurance-low")
	for _, text := range []string{"{{ $labels.serial }}", "pool {{ $labels.pool }}", "{{ $values.A }}%"} {
		if !strings.Contains(rule.Annotations["summary"], text) {
			t.Errorf("%s summary %q does not say %q", rule.UID, rule.Annotations["summary"], text)
		}
	}
	used := func(serial, role, pool, kind string) string {
		return archiveDiskSeries("disk_percentage_used", serial, role, pool, kind)
	}
	low := func(serial, role, pool, kind string) map[string]string {
		labels := archiveDiskLabels(serial, role, pool)
		labels["kind"] = kind
		return labels
	}
	cases := []promtoolAlertCase{
		{name: "a temp SSD at 73%", series: map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(73, 3)}, evalTime: "2h"},
		{name: "a temp SSD at 79%", series: map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(79, 3)}, evalTime: "2h"},
		{
			name:     "a temp SSD at 80%",
			series:   map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveHealthConstant(80, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{low("s-1", "temp", "scratch", "ssd")},
		},
		{
			name:     "a boot SSD at 85%",
			series:   map[string]string{used("b-1", "boot", "", "ssd"): archiveHealthConstant(85, 3)},
			evalTime: "2h",
			alerts:   []map[string]string{low("b-1", "boot", "", "ssd")},
		},
		{name: "an archive disk at 95%", series: map[string]string{used("d-1", "archive", "tank", "ssd"): archiveHealthConstant(95, 3)}, evalTime: "2h"},
		{name: "a temp SSD reached 80% 30 minutes ago (one run)", series: map[string]string{used("s-1", "temp", "scratch", "ssd"): archiveDiskStep(79, 80, 1, 3)}, evalTime: "1h30m"},
		{name: "nothing pushed", series: map[string]string{}, evalTime: "2h"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "5m", map[string]string{}, cases)
}
