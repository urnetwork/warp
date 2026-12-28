package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The gauges xops main/ansible/files/sn-validator-health/health.py publishes.
// A rule on any other urnetwork_sn_validator_ name would never have data.
var snValidatorGauges = map[string]bool{
	"sample_timestamp_seconds":                true,
	"progress_ok":                             true,
	"progress_heartbeat_timestamp_seconds":    true,
	"process_start_timestamp_seconds":         true,
	"unit_ok":                                 true,
	"unit_active":                             true,
	"unit_restarts":                           true,
	"unit_start_timestamp_seconds":            true,
	"native_current":                          true,
	"native_epoch":                            true,
	"native_block":                            true,
	"native_blocks_since_epoch":               true,
	"intent_current":                          true,
	"intent_present":                          true,
	"intent_native_epoch":                     true,
	"intent_status":                           true,
	"intent_finalized_block":                  true,
	"intent_epoch_lag":                        true,
	"intent_missing_blocks":                   true,
	"intent_finalized_age_blocks":             true,
	"steering_outcome":                        true,
	"steering_observed_timestamp_seconds":     true,
	"steering_last_success_timestamp_seconds": true,
	"steering_cycle_max_seconds":              true,
	"journal_ok":                              true,
	"journal_window_seconds":                  true,
	"steering_hard_errors_recent":             true,
	"steering_read_waits_recent":              true,
	"trails_completed_recent":                 true,
	"trails_failed_recent":                    true,
	"native_gap_edges_recorded_recent":        true,
	"weights_age_blocks":                      true,
	"weights_age_observed_timestamp_seconds":  true,
	"phase":                                   true,
	"startup_stage":                           true,
	"startup_stages":                          true,
	"own_weights_age_blocks":                  true,
	"own_weights_observed_timestamp_seconds":  true,
	"intents_file_bytes":                      true,
	"intents_file_limit_bytes":                true,
	"replay_dir_bytes":                        true,
	"state_filesystem_available_bytes":        true,
	"state_filesystem_size_bytes":             true,
}

type snValidatorRule struct {
	UID       string `yaml:"uid"`
	Title     string `yaml:"title"`
	Condition string `yaml:"condition"`
	Data      []struct {
		RefID         string `yaml:"refId"`
		DatasourceUID string `yaml:"datasourceUid"`
		Model         struct {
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
	Annotations  map[string]string `yaml:"annotations"`
}

func loadSnValidatorRules(t *testing.T) []snValidatorRule {
	t.Helper()
	data, err := os.ReadFile("alerting/sn-validator.yml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Groups []struct {
			Name     string            `yaml:"name"`
			Folder   string            `yaml:"folder"`
			Interval string            `yaml:"interval"`
			Rules    []snValidatorRule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse validator alerts: %v", err)
	}
	if len(document.Groups) != 1 {
		t.Fatalf("validator alert groups = %d, want 1", len(document.Groups))
	}
	group := document.Groups[0]
	if group.Name != "sn-validator" || group.Folder != "urnetwork alerts" || group.Interval != "1m" {
		t.Fatalf("validator alert group = %q in %q every %q", group.Name, group.Folder, group.Interval)
	}
	return group.Rules
}

func TestSnValidatorAlertsReadOnlySnowsPublishedGauges(t *testing.T) {
	metric := regexp.MustCompile(`urnetwork_sn_validator_([a-z_]+)(\{[^}]*\})?`)
	seen := map[string]bool{}
	for _, rule := range loadSnValidatorRules(t) {
		if !strings.HasPrefix(rule.UID, "sn-validator-") || seen[rule.UID] {
			t.Errorf("rule uid %q is not a unique sn-validator- uid", rule.UID)
		}
		seen[rule.UID] = true
		if rule.Condition != "B" || len(rule.Data) != 2 || rule.Data[0].RefID != "A" || rule.Data[1].RefID != "B" {
			t.Errorf("%s does not threshold query A in expression B", rule.UID)
			continue
		}
		if rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" {
			t.Errorf("%s does not query warp-mimir", rule.UID)
		}
		if rule.ExecErrState != "Error" || rule.Labels["service"] != "sn-validator" {
			t.Errorf("%s must keep execErrState Error and service sn-validator", rule.UID)
		}
		if severity := rule.Labels["severity"]; severity != "page" && severity != "warn" {
			t.Errorf("%s severity = %q", rule.UID, severity)
		}
		if rule.Annotations["summary"] == "" {
			t.Errorf("%s has no summary", rule.UID)
		}
		matches := metric.FindAllStringSubmatch(rule.Data[0].Model.Expr, -1)
		if len(matches) == 0 {
			t.Errorf("%s reads no validator gauge", rule.UID)
		}
		for _, match := range matches {
			if !snValidatorGauges[match[1]] {
				t.Errorf("%s reads urnetwork_sn_validator_%s, which the collector does not publish", rule.UID, match[1])
			}
			// Each selector names snow's series by env and host alone (see
			// TestSnAlertsSelectNoJob).
			if match[2] != `{env="main",host="snow"}` {
				t.Errorf("%s selects urnetwork_sn_validator_%s with %q", rule.UID, match[1], match[2])
			}
		}
	}
}

func TestSnValidatorAlertsCoverEachFailureMode(t *testing.T) {
	type want struct {
		gauge, evaluator string
		threshold        float64
		severity, noData string
	}
	required := map[string]want{
		"sn-validator-health-stale":           {"sample_timestamp_seconds", "gt", 180, "warn", "Alerting"},
		"sn-validator-progress-down":          {"progress_ok", "lt", 1, "page", "Alerting"},
		"sn-validator-unit-inactive":          {"unit_active", "lt", 1, "page", "Alerting"},
		"sn-validator-restarted":              {"unit_restarts", "gt", 0, "warn", "OK"},
		"sn-validator-intent-late":            {"intent_missing_blocks", "gt", 100, "warn", "OK"},
		"sn-validator-intent-missing":         {"intent_missing_blocks", "gt", 150, "page", "OK"},
		"sn-validator-epoch-missed":           {"intent_epoch_lag", "gt", 1, "page", "OK"},
		"sn-validator-steering-slow":          {"steering_cycle_max_seconds", "gt", 1500, "warn", "OK"},
		"sn-validator-steering-failing":       {"steering_hard_errors_recent", "gt", 3, "warn", "OK"},
		"sn-validator-steering-stuck":         {"steering_last_success_timestamp_seconds", "gt", 1800, "page", "OK"},
		"sn-validator-native-gap-edge":        {"native_gap_edges_recorded_recent", "gt", 0, "warn", "OK"},
		"sn-validator-weights-stale":          {"weights_age_blocks", "gt", 860, "page", "Alerting"},
		"sn-validator-starting-weights-aging": {"own_weights_age_blocks", "gt", 600, "warn", "OK"},
		"sn-validator-disk-low":               {"state_filesystem_available_bytes", "lt", 0.2, "warn", "OK"},
		"sn-validator-disk-critical":          {"state_filesystem_available_bytes", "lt", 0.1, "page", "OK"},
		"sn-validator-intents-file-large":     {"intents_file_bytes", "gt", 0.51, "warn", "OK"},
		"sn-validator-intents-file-critical":  {"intents_file_bytes", "gt", 0.8, "page", "OK"},
		"sn-validator-trails-not-completing":  {"trails_completed_recent", "lt", 1, "warn", "OK"},
	}
	rules := loadSnValidatorRules(t)
	if len(rules) != len(required) {
		t.Fatalf("validator alert count = %d, want %d", len(rules), len(required))
	}
	for _, rule := range rules {
		expected, ok := required[rule.UID]
		if !ok {
			t.Errorf("unexpected validator alert %s", rule.UID)
			continue
		}
		if !strings.Contains(rule.Data[0].Model.Expr, "urnetwork_sn_validator_"+expected.gauge+"{") {
			t.Errorf("%s does not read %s", rule.UID, expected.gauge)
		}
		conditions := rule.Data[1].Model.Conditions
		if len(conditions) != 1 || conditions[0].Evaluator.Type != expected.evaluator ||
			len(conditions[0].Evaluator.Params) != 1 || conditions[0].Evaluator.Params[0] != expected.threshold {
			t.Errorf("%s threshold = %+v, want %s %v", rule.UID, conditions, expected.evaluator, expected.threshold)
		}
		if rule.Labels["severity"] != expected.severity {
			t.Errorf("%s severity = %q, want %q", rule.UID, rule.Labels["severity"], expected.severity)
		}
		// Missing telemetry, progress, unit state or weight readings is itself
		// an outage; gauges that are absent by design resolve instead.
		if rule.NoDataState != expected.noData {
			t.Errorf("%s noDataState = %q, want %q", rule.UID, rule.NoDataState, expected.noData)
		}
	}
	// A missed epoch strands the validator, so its page holds for one minute at most.
	for _, uid := range []string{"sn-validator-epoch-missed", "sn-validator-intent-missing"} {
		for _, rule := range rules {
			if rule.UID == uid && rule.For != "1m" {
				t.Errorf("%s holds for %s, want 1m", uid, rule.For)
			}
		}
	}
	// The fallback's reading exists only while its timer runs, so the weights
	// rule also reads the validator's own commits (TestSnValidatorWeightsStaleEvaluate).
	for _, rule := range rules {
		if rule.UID == "sn-validator-weights-stale" &&
			!strings.Contains(rule.Data[0].Model.Expr, "urnetwork_sn_validator_intent_finalized_block{") {
			t.Errorf("%s reads only the fallback's reading: %s", rule.UID, rule.Data[0].Model.Expr)
		}
	}
}

// A healthy validator's finalized commit block as health.py publishes it, a
// sample a minute: each 72-minute native epoch opens with one pending minute
// (0), then holds that epoch's commit, 361 blocks after the one before.
func snValidatorCommits(epochs int) string {
	values := []string{}
	for epoch := 0; epoch < epochs; epoch++ {
		values = append(values, fmt.Sprintf("0 %dx70", 1000000+361*epoch))
	}
	return strings.Join(values, " ")
}

// The weight fallback's readings, a check every 10 minutes, each held until
// the next because health.py republishes the newest one every minute.
func snValidatorFallbackReadings(ages ...int) string {
	values := []string{}
	for _, age := range ages {
		values = append(values, fmt.Sprintf("%dx9", age))
	}
	return strings.Join(values, " ")
}

// The fallback's readings while the validator is down: each check reads the
// age 50 blocks older, and the one that reads 760 or more commits, so the
// next reads 49 again. That highest reading, 799, holds for the 10 minutes
// after its commit lands.
func snValidatorFallbackCycles(cycles int) []int {
	ages := []int{}
	for cycle := 0; cycle < cycles; cycle++ {
		for age := 49; age < 800; age += 50 {
			ages = append(ages, age)
		}
	}
	return ages
}

// What the weights rule does on synthetic series, through the official
// evaluator: it pages only when neither the validator nor the weight fallback
// has committed. It read the fallback's reading alone until 2026-11-14, and
// that reading exists only while the fallback's timer runs, so the stopped
// timer paged from 11-11 06:03Z for three days while the validator committed
// every epoch. The fallback's commit at 760 paged too, under the old 500.
// Run it with URNETWORK_PROMTOOL naming promtool 3.5.0 (server
// grafana/promtool.sh prints one); the structure tests run without it.
func TestSnValidatorWeightsStaleEvaluate(t *testing.T) {
	t.Parallel()
	promtool := os.Getenv("URNETWORK_PROMTOOL")
	if promtool == "" {
		var err error
		promtool, err = exec.LookPath("promtool")
		if err != nil {
			t.Skip("no promtool; set URNETWORK_PROMTOOL")
		}
	}
	var stale *snValidatorRule
	rules := loadSnValidatorRules(t)
	for index := range rules {
		if rules[index].UID == "sn-validator-weights-stale" {
			stale = &rules[index]
		}
	}
	if stale == nil {
		t.Fatal("sn-validator-weights-stale is missing")
	}
	evaluator := stale.Data[1].Model.Conditions[0].Evaluator
	if evaluator.Type != "gt" || len(evaluator.Params) != 1 || stale.NoDataState != "Alerting" {
		t.Fatalf("the weights rule compares %q %v with noDataState %q", evaluator.Type, evaluator.Params, stale.NoDataState)
	}
	query := stale.Data[0].Model.Expr
	// Grafana alerts on an empty query when noDataState is Alerting; a
	// Prometheus rule does not, so absent() stands in for that.
	rulesYaml, err := yaml.Marshal(map[string]any{"groups": []map[string]any{{
		"name": "sn-validator",
		"rules": []map[string]string{{
			"alert": stale.Title,
			"expr":  fmt.Sprintf("((%s) > %f) or absent(%s)", query, evaluator.Params[0], query),
			"for":   stale.For,
		}},
	}}})
	if err != nil {
		t.Fatal(err)
	}

	// The second epoch's commit, first published at minute 73, is the last.
	lastCommitHeld := snValidatorCommits(2) + " 1000361x240"
	cases := []struct {
		name     string
		series   map[string]string
		evalTime string
		fires    bool
	}{
		{
			// The timer stops after its sixth check, whose line stays in
			// health.py's 30-minute window, then the reading is gone.
			name: "the fallback timer stopped while the validator commits every epoch",
			series: map[string]string{
				"weights_age_blocks":     snValidatorFallbackReadings(49, 99, 149, 199, 249) + " 299x39",
				"intent_finalized_block": snValidatorCommits(5),
			},
			evalTime: "5h",
		},
		{
			// A new intent's commit is 0 until it finalizes; 91 minutes after the last commit is 455 blocks.
			name:     "a commit pending for 20 minutes while the fallback timer is stopped",
			series:   map[string]string{"intent_finalized_block": "0 1000000x70 0x20 1000361x60"},
			evalTime: "92m",
		},
		{
			// health.py publishes no intent while a restarted validator's
			// progress is not current; 47 minutes after the last commit is 235 blocks.
			name:     "a validator restart while the fallback timer is stopped",
			series:   map[string]string{"intent_finalized_block": "0 1000000x70 0 1000361x30 _x25 1000361x15 0 1000722x70"},
			evalTime: "120m",
		},
		{
			// 150 minutes is 750 blocks: one missed epoch, which the epoch rules page.
			name:     "the fallback timer stopped and the validator stopped committing, 150 minutes on",
			series:   map[string]string{"intent_finalized_block": lastCommitHeld},
			evalTime: "223m",
		},
		{
			// 187 minutes is 935 blocks, though the same commit is still published.
			name:     "the fallback timer stopped and the validator stopped committing, 187 minutes on",
			series:   map[string]string{"intent_finalized_block": lastCommitHeld},
			evalTime: "260m",
			fires:    true,
		},
		{
			name:     "the fallback timer stopped and the validator stopped publishing",
			series:   map[string]string{"intent_finalized_block": snValidatorCommits(2)},
			evalTime: "260m",
			fires:    true,
		},
		{
			// No commit in four hours and no fallback reading is no data.
			name:     "the fallback timer stopped and the validator stopped publishing, past the window",
			series:   map[string]string{"intent_finalized_block": snValidatorCommits(2)},
			evalTime: "10h",
			fires:    true,
		},
		{
			// The reading of 799 holds from minute 150, 10 minutes past the fallback's commit.
			name:     "the validator is down and the fallback commits",
			series:   map[string]string{"weights_age_blocks": snValidatorFallbackReadings(snValidatorFallbackCycles(2)...)},
			evalTime: "158m",
		},
		{
			name:     "the validator is down and the fallback's commit failed",
			series:   map[string]string{"weights_age_blocks": snValidatorFallbackReadings(append(snValidatorFallbackCycles(1), 849, 899, 949)...)},
			evalTime: "180m",
			fires:    true,
		},
		{
			// The validator comes back after hours down, while the fallback
			// committed for it, and its timer is stopped for the start: no
			// commit of the validator's own in four hours, and the fallback's
			// last reading, 49, gone 30 minutes on. Its own read from minute
			// 30 sees the fallback's commit age, 499 blocks at minute 90. Only
			// missing data paged here before the validator read it (12-12).
			name: "the validator starts after hours down with the fallback timer stopped",
			series: map[string]string{
				"weights_age_blocks":     "49x29",
				"own_weights_age_blocks": "_x29 199+5x60",
			},
			evalTime: "90m",
		},
		{
			// The same start runs long: 864 blocks at minute 163.
			name: "the validator starts after hours down with the fallback timer stopped, past 860",
			series: map[string]string{
				"weights_age_blocks":     "49x29",
				"own_weights_age_blocks": "_x29 199+5x150",
			},
			evalTime: "175m",
			fires:    true,
		},
		{
			// The validator's own read wins over the fallback's held reading,
			// 7 on 12-11, and over its own last commit's age.
			name: "the validator's own read past 860 while older readings say less",
			series: map[string]string{
				"weights_age_blocks":     "7x40",
				"intent_finalized_block": snValidatorCommits(1),
				"own_weights_age_blocks": "800+10x40",
			},
			evalTime: "20m",
			fires:    true,
		},
		{
			name:     "no reading at all",
			series:   map[string]string{},
			evalTime: "30m",
			fires:    true,
		},
		{
			name: "the fallback and the validator both healthy",
			series: map[string]string{
				"weights_age_blocks":     snValidatorFallbackReadings(49, 99, 149, 199, 249, 299, 349, 9, 59, 109, 159, 209, 259, 309, 359, 9, 59, 109),
				"intent_finalized_block": snValidatorCommits(3),
			},
			evalTime: "170m",
		},
	}

	tests := []map[string]any{}
	for _, testCase := range cases {
		inputSeries := []map[string]string{}
		for name, values := range testCase.series {
			inputSeries = append(inputSeries, map[string]string{
				"series": "urnetwork_sn_validator_" + name + `{env="main",host="snow",job="node"}`,
				"values": values,
			})
		}
		expected := []map[string]any{}
		if testCase.fires {
			expected = append(expected, map[string]any{"exp_labels": map[string]string{}})
		}
		tests = append(tests, map[string]any{
			"name":         testCase.name,
			"interval":     "1m",
			"input_series": inputSeries,
			"alert_rule_test": []map[string]any{{
				"eval_time":  testCase.evalTime,
				"alertname":  stale.Title,
				"exp_alerts": expected,
			}},
		})
	}
	encoded, err := yaml.Marshal(map[string]any{
		"rule_files":          []string{"rules.yml"},
		"evaluation_interval": "1m",
		"tests":               tests,
	})
	if err != nil {
		t.Fatal(err)
	}

	directory := t.TempDir()
	if err := os.WriteFile(filepath.Join(directory, "rules.yml"), rulesYaml, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "tests.yml"), encoded, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	command := promtoolCommand(ctx, promtool, directory, "test", "rules", "tests.yml")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("promtool: %v\n%s", err, output)
	}
}

// The warning while the validator is still starting, on its own weight read
// and its phase, through the official evaluator: from 600 blocks for five
// minutes, only while it starts. The 12-11 deploy's start reached 196 at
// 22:20Z, 30 minutes in, with the fallback's timer stopped.
func TestSnValidatorStartingWeightsAgingEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/sn-validator.yml")["sn-validator"], "sn-validator-starting-weights-aging")
	series := func(name string) string {
		return "urnetwork_sn_validator_" + name + `{env="main",host="snow",job="node"}`
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, []promtoolAlertCase{
		{
			name:     "still starting, its own read past 600 for five minutes",
			series:   map[string]string{series("phase"): "0x30", series("own_weights_age_blocks"): "580+5x30"},
			evalTime: "20m",
			fires:    true,
		},
		{
			name:     "still starting at the 12-11 deploy's age",
			series:   map[string]string{series("phase"): "0x30", series("own_weights_age_blocks"): "146+5x30"},
			evalTime: "20m",
		},
		{
			name:     "steering at the same age, which the epoch rules cover",
			series:   map[string]string{series("phase"): "1x30", series("own_weights_age_blocks"): "580+5x30"},
			evalTime: "20m",
		},
		{
			name:     "past 600 for four minutes, then steering",
			series:   map[string]string{series("phase"): "0x3 1x26", series("own_weights_age_blocks"): "601+1x30"},
			evalTime: "10m",
		},
		{
			name:     "still starting without its own read, a validator before 12-12",
			series:   map[string]string{series("phase"): "0x30"},
			evalTime: "20m",
		},
	})
}

// A stuck read logs one read wait every 5 minutes, under the failing rule's
// threshold of more than three in 15 minutes. The stuck rule measures time
// since the later of the last steering success and 15 minutes after the
// process started, but never from later than 15 minutes after that success, so
// the starts of a crash loop cannot keep moving it. An operation of the running
// process that has not returned for a while and began before steering was
// overdue counts from its start plus the threshold instead, so a pass pages
// only past its 60-minute budget. These are the cases it was written for, run
// on the rule's own constants.
func TestSnValidatorSteeringStuckSeparatesStuckFromSlow(t *testing.T) {
	var stuck *snValidatorRule
	rules := loadSnValidatorRules(t)
	for index := range rules {
		if rules[index].UID == "sn-validator-steering-stuck" {
			stuck = &rules[index]
		}
	}
	if stuck == nil {
		t.Fatal("sn-validator-steering-stuck is missing")
	}
	expr := stuck.Data[0].Model.Expr
	success := `urnetwork_sn_validator_steering_last_success_timestamp_seconds{env="main",host="snow"}`
	start := `urnetwork_sn_validator_process_start_timestamp_seconds{env="main",host="snow"}`
	observed := `urnetwork_sn_validator_steering_observed_timestamp_seconds{env="main",host="snow"}`
	allowance := regexp.MustCompile(regexp.QuoteMeta(start)+` \+ (\d+)\)`).FindAllStringSubmatch(expr, -1)
	if !strings.HasPrefix(expr, "time() - max(min(max((") || !strings.Contains(expr, success+" > ("+start+" + ") ||
		!strings.Contains(expr, ") or ("+start+" + ") || len(allowance) != 2 || allowance[0][1] != allowance[1][1] {
		t.Fatalf("the stuck rule does not count from the later of the last success and its start allowance: %s", expr)
	}
	// Without the cap, every start of a crash loop renews the allowance.
	allowanceCap := regexp.MustCompile(`\) or label_replace\(max\(`+regexp.QuoteMeta(success)+`\) \+ (\d+), "cap", "last_success", "", ""\)\) or `).FindAllStringSubmatch(expr, -1)
	if len(allowanceCap) != 1 || allowanceCap[0][1] != allowance[0][1] {
		t.Fatalf("the stuck rule's start allowance does not end the allowance after the last success: %s", expr)
	}
	// The running process's operation that has not returned for quiet seconds
	// and began within bound of the last success counts from its start plus
	// credit, when that is later.
	running := regexp.MustCompile(` or label_replace\(max\(\(\(`+regexp.QuoteMeta(observed)+` > `+regexp.QuoteMeta(start)+
		`\) <= \(`+regexp.QuoteMeta(success)+` \+ (\d+)\)\) < \(time\(\) - (\d+)\)\) \+ (\d+), "allowance", "running_operation", "", ""\)\)$`).FindAllStringSubmatch(expr, -1)
	if len(running) != 1 {
		t.Fatalf("the stuck rule does not allow a running operation its budget: %s", expr)
	}
	constants := []float64{}
	for _, text := range append([]string{allowance[0][1]}, running[0][1:]...) {
		value, err := strconv.ParseFloat(text, 64)
		if err != nil {
			t.Fatal(err)
		}
		constants = append(constants, value)
	}
	startup, bound, quiet, credit := constants[0], constants[1], constants[2], constants[3]
	threshold := stuck.Data[1].Model.Conditions[0].Evaluator.Params[0]
	if stuck.For != "2m" {
		t.Fatalf("the stuck rule holds for %s, want 2m", stuck.For)
	}
	// An operation's budget is the validator's --steering-operation-timeout,
	// 60m on snow (xops group_vars/validator.yml). An operation that began once
	// steering was already overdue gets none. Read waits, holds and hard errors
	// return within a read's 300 s timeout, so a quiet of twice that is a pass.
	if credit+threshold != 3600 || bound != threshold || quiet < 600 {
		t.Fatalf("the stuck rule allows a running operation %v s after %v s quiet when it began within %v s of a success; want a 3600 s budget within %v s", credit+threshold, quiet, bound, threshold)
	}
	// age mirrors the expression: a success before the start allowance ends,
	// or none at all, counts from the allowance's end, but never from later
	// than the allowance after the last success. The running process's
	// operation, quiet since its last return and begun before steering was
	// overdue, counts from that return plus the credit instead.
	age := func(now, lastSuccess, processStart, lastReturn float64) float64 {
		reference := min(max(lastSuccess, processStart+startup), lastSuccess+startup)
		if processStart < lastReturn && lastReturn <= lastSuccess+bound && lastReturn < now-quiet {
			reference = max(reference, lastReturn+credit)
		}
		return now - reference
	}
	const minute = 60.0
	for _, test := range []struct {
		name                                       string
		now, lastSuccess, processStart, lastReturn float64
		fires                                      bool
	}{
		{name: "a 25 minute operation after a success", now: 200 * minute, lastSuccess: 175 * minute, processStart: 0, lastReturn: 175 * minute},
		{name: "15 minute startup, then a 25 minute operation", now: 40 * minute, lastSuccess: 0, processStart: 0, lastReturn: 0},
		{name: "an intent waiting to apply, a success every 3 s", now: 300 * minute, lastSuccess: 300*minute - 3, processStart: 0, lastReturn: 300*minute - 3},
		{name: "a success carried over from the previous process", now: 140 * minute, lastSuccess: 100 * minute, processStart: 120 * minute, lastReturn: 100 * minute},
		{name: "a deploy just after a success, quiet for 34 minutes", now: 34 * minute, lastSuccess: 0, processStart: 9, lastReturn: 0},
		{name: "a 2,000 s boundary pass after a read wait, 34 minutes after the last success", now: 234 * minute, lastSuccess: 200 * minute, processStart: 0, lastReturn: 201 * minute},
		{name: "a pass within its 60-minute budget, 59 minutes in", now: 260 * minute, lastSuccess: 200 * minute, processStart: 0, lastReturn: 201 * minute},
		{name: "a pass after 20 minutes of cut waits, 11 minutes in", now: 231 * minute, lastSuccess: 200 * minute, processStart: 0, lastReturn: 220 * minute},
		{name: "a pass past its 60-minute budget that never returns", now: 263 * minute, lastSuccess: 200 * minute, processStart: 0, lastReturn: 201 * minute, fires: true},
		{name: "a pass that began 35 minutes after the last success", now: 250 * minute, lastSuccess: 200 * minute, processStart: 0, lastReturn: 235 * minute, fires: true},
		{name: "a crash loop's second start, 46 minutes after the last success", now: 46 * minute, lastSuccess: 0, processStart: 33*minute + 6, lastReturn: 0, fires: true},
		{name: "a startup that never ends after the previous process's quiet pass", now: 70 * minute, lastSuccess: 0, processStart: 20 * minute, lastReturn: 1 * minute, fires: true},
		{name: "a stuck read, a read wait every 5 minutes", now: 236 * minute, lastSuccess: 204 * minute, processStart: 0, lastReturn: 233 * minute, fires: true},
		{name: "a native gap hold looking once a minute", now: 400 * minute, lastSuccess: 365 * minute, processStart: 0, lastReturn: 399 * minute, fires: true},
		{name: "a new process that never succeeds", now: 46 * minute, lastSuccess: 0, processStart: 0, lastReturn: 0, fires: true},
	} {
		if fires := age(test.now, test.lastSuccess, test.processStart, test.lastReturn) > threshold; fires != test.fires {
			t.Errorf("%s: fires=%t, want %t", test.name, fires, test.fires)
		}
	}
}

// A validator's steering as health.py samples it once a minute, in seconds
// from the test's zero. Within each success span steering succeeds every 3
// seconds; within each wait span it returns without a success every span's
// period, as a read wait, a hold or a hard error does. Between returns an
// operation runs. The newest success and return are kept across restarts, as
// the validator's progress file keeps them.
type snValidatorSteering struct {
	// [from, to] in seconds, in order
	successSpans [][2]int
	// [from, to, period] in seconds
	waitSpans [][3]int
	// in seconds, in order
	processStarts []int
}

// The three series the stuck rule reads, a sample a minute from 0 through minutes.
func (self snValidatorSteering) series(minutes int) map[string]string {
	successes, returns, starts := []string{}, []string{}, []string{}
	for minute := 0; minute <= minutes; minute++ {
		at := 60 * minute
		success, start := "_", "_"
		lastReturn, returned := 0, false
		for _, span := range self.successSpans {
			if newest := min(at-3, span[1]); span[0] <= newest {
				success = strconv.Itoa(newest)
				lastReturn, returned = newest, true
			}
		}
		for _, span := range self.waitSpans {
			if span[0] <= at {
				newest := span[0] + (min(at, span[1])-span[0])/span[2]*span[2]
				if !returned || lastReturn < newest {
					lastReturn, returned = newest, true
				}
			}
		}
		for _, processStart := range self.processStarts {
			if processStart <= at {
				start = strconv.Itoa(processStart)
			}
		}
		successes = append(successes, success)
		if returned {
			returns = append(returns, strconv.Itoa(lastReturn))
		} else {
			returns = append(returns, "_")
		}
		starts = append(starts, start)
	}
	return map[string]string{
		`urnetwork_sn_validator_steering_last_success_timestamp_seconds{env="main",host="snow",job="node"}`: strings.Join(successes, " "),
		`urnetwork_sn_validator_steering_observed_timestamp_seconds{env="main",host="snow",job="node"}`:     strings.Join(returns, " "),
		`urnetwork_sn_validator_process_start_timestamp_seconds{env="main",host="snow",job="node"}`:         strings.Join(starts, " "),
	}
}

// What the stuck rule does through the official evaluator, on the shapes of
// 11-16. Runtime 491, which the validator had not reviewed, panicked it 31.5
// minutes after each start from 18:56Z, and every start moved the rule's count,
// so it never paged (nor through 11-10 20:26Z's 9.5-hour loop or 11-05
// 21:58Z's 4.7-hour one). A deploy's quiet startup ran 29.5 minutes on 11-16
// and 34 after 11-15's restart, the longest seen. Run it with
// URNETWORK_PROMTOOL naming promtool 3.5.0 (server grafana/promtool.sh prints
// one); TestSnValidatorSteeringStuckSeparatesStuckFromSlow runs without it.
func TestSnValidatorSteeringStuckEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, "alerting/sn-validator.yml")["sn-validator"]
	rule := provisionedAlertRuleByUID(t, group, "sn-validator-steering-stuck")

	// A process that started ten hours before the test's zero and succeeds
	// until 3597, as on 11-16 until 18:54:48Z.
	const lastSuccess = 3597
	healthy := [2]int{-36000, lastSuccess}
	// 18:56:24Z, then every 31.5 minutes.
	crashLoopStarts := []int{-36000, 3696, 5586, 7476, 9366, 11256, 13146}
	crashLoop := snValidatorSteering{successSpans: [][2]int{healthy}, processStarts: crashLoopStarts}
	// A deploy 9 seconds after the last success, as at 01:25:59Z.
	deployStarts := []int{-36000, 3606}
	// A stuck read: a read wait every 293 seconds from the last success on.
	stuckRead := snValidatorSteering{successSpans: [][2]int{healthy}, waitSpans: [][3]int{{lastSuccess + 293, 36000, 293}}, processStarts: []int{-36000}}
	// A native epoch's boundary: its first attempt returns a read wait a
	// minute after the last success, as at 12-18 14:31Z and 12-20 22:56Z, and
	// then the pass runs without a return until it ends. A pass re-seals and
	// reads back its settlement epoch's attempts, so it lengthens through each
	// 7-day settlement epoch (1,341 s on 12-18) and has a 60-minute budget.
	const passStart = lastSuccess + 63
	boundary := [3]int{passStart, passStart, 60}
	pass := func(seconds int) snValidatorSteering {
		return snValidatorSteering{
			successSpans:  [][2]int{healthy, {passStart + seconds, 36000}},
			waitSpans:     [][3]int{boundary},
			processStarts: []int{-36000},
		}
	}
	// A fix deployed into the loop at 200 minutes whose startup runs 30.
	fixed := snValidatorSteering{
		successSpans:  [][2]int{healthy, {13800, 36000}},
		processStarts: append(append([]int{}, crashLoopStarts[:6]...), 12000),
	}
	cases := []promtoolAlertCase{
		{
			name:     "the runtime 491 crash loop, 46 minutes after the last success",
			series:   crashLoop.series(300),
			evalTime: "106m",
		},
		{
			name:     "the runtime 491 crash loop, 47 minutes after the last success",
			series:   crashLoop.series(300),
			evalTime: "107m",
			fires:    true,
		},
		{
			name:     "the runtime 491 crash loop, four hours on",
			series:   crashLoop.series(300),
			evalTime: "240m",
			fires:    true,
		},
		{
			name:     "a fix deployed into the loop holds the page until steering succeeds",
			series:   fixed.series(300),
			evalTime: "215m",
			fires:    true,
		},
		{
			name:     "a fix deployed into the loop resolves at its first success",
			series:   fixed.series(300),
			evalTime: "231m",
		},
		{
			name:     "a deploy just after a success, quiet for 29.5 minutes",
			series:   snValidatorSteering{successSpans: [][2]int{healthy, {5370, 36000}}, processStarts: deployStarts}.series(300),
			evalTime: "89m",
		},
		{
			name:     "a deploy just after a success, quiet for 34 minutes",
			series:   snValidatorSteering{successSpans: [][2]int{healthy, {5646, 36000}}, processStarts: deployStarts}.series(300),
			evalTime: "94m",
		},
		{
			name:     "a deploy whose startup never ends",
			series:   snValidatorSteering{successSpans: [][2]int{healthy}, processStarts: deployStarts}.series(300),
			evalTime: "110m",
			fires:    true,
		},
		{
			name:     "a success carried over from the previous process",
			series:   snValidatorSteering{successSpans: [][2]int{{-36000, 6000}}, processStarts: []int{-36000, 7200}}.series(300),
			evalTime: "140m",
		},
		{
			name:     "a 25 minute operation after a success",
			series:   snValidatorSteering{successSpans: [][2]int{healthy, {lastSuccess + 1500, 36000}}, processStarts: []int{-36000}}.series(300),
			evalTime: "85m",
		},
		{
			name:     "a stuck read, 31 minutes after the last success",
			series:   stuckRead.series(300),
			evalTime: "91m",
		},
		{
			name:     "a stuck read, 32 minutes after the last success",
			series:   stuckRead.series(300),
			evalTime: "92m",
			fires:    true,
		},
		{
			// Counted from the last success alone, this paged from 32 minutes on.
			name:      "a 2,000 second boundary pass",
			series:    pass(2000).series(300),
			evalTime:  "92m",
			evalTimes: []string{"93m", "94m", "95m"},
		},
		{
			name:     "a pass within its 60-minute budget, 59 minutes in",
			series:   pass(3590).series(300),
			evalTime: "120m",
		},
		{
			name:     "a pass within its 60-minute budget, ended",
			series:   pass(3590).series(300),
			evalTime: "122m",
		},
		{
			name:     "a pass past its 60-minute budget that never returns, 61 minutes in",
			series:   pass(36000).series(300),
			evalTime: "122m",
		},
		{
			name:     "a pass past its 60-minute budget that never returns, 63 minutes in",
			series:   pass(36000).series(300),
			evalTime: "124m",
			fires:    true,
		},
		{
			// The budget's timeout returns the pass as a hard error, and the
			// errors repeat.
			name: "a pass that times out at its budget",
			series: snValidatorSteering{
				successSpans:  [][2]int{healthy},
				waitSpans:     [][3]int{boundary, {passStart + 3600, 36000, 72}},
				processStarts: []int{-36000},
			}.series(300),
			evalTime: "124m",
			fires:    true,
		},
		{
			// Steering was already overdue when this operation began.
			name: "a pass that began after 35 minutes of read waits",
			series: snValidatorSteering{
				successSpans:  [][2]int{healthy, {lastSuccess + 2100 + 2000, 36000}},
				waitSpans:     [][3]int{{lastSuccess + 300, lastSuccess + 2100, 300}},
				processStarts: []int{-36000},
			}.series(300),
			evalTime:  "110m",
			evalTimes: []string{"120m"},
			fires:     true,
		},
		{
			name:     "an intent waiting to apply, a success every 3 seconds",
			series:   snValidatorSteering{successSpans: [][2]int{{-36000, 36000}}, processStarts: []int{-36000}}.series(300),
			evalTime: "300m",
		},
		{
			name:     "a new process with no success on record",
			series:   snValidatorSteering{processStarts: []int{0}}.series(300),
			evalTime: "48m",
			fires:    true,
		},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}

// What the slow rule does through the official evaluator on the cycle gauge as
// xops health.py publishes it, a sample a minute. From each start until its
// first steering return the gauge is absent: the return the progress file
// keeps across a restart is the previous process's, and until 11-16 health.py
// counted the time since it as one pass, which warned 11 minutes into every
// start. Run it with URNETWORK_PROMTOOL naming promtool 3.5.0 (server
// grafana/promtool.sh prints one).
func TestSnValidatorSteeringSlowEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, "alerting/sn-validator.yml")["sn-validator"]
	rule := provisionedAlertRuleByUID(t, group, "sn-validator-steering-slow")
	cycle := func(values string) map[string]string {
		return map[string]string{`urnetwork_sn_validator_steering_cycle_max_seconds{env="main",host="snow",job="node"}`: values}
	}
	cases := []promtoolAlertCase{
		{
			// 11-16's deploy: passes of about 30 seconds, then 29.5 minutes of startup.
			name:     "a deploy's startup, 25 minutes in",
			series:   cycle("30x60 _x30 30x60"),
			evalTime: "85m",
		},
		{
			name:     "a crash loop whose starts never return",
			series:   cycle("30x60 _x120"),
			evalTime: "3h",
		},
		{
			// 11-16 from 07:05Z: read waits of 61 to 89 seconds. They are not a
			// slow pass; SnValidatorSteeringFailing counts them.
			name:      "read waits of 65 seconds, an hour on",
			series:    cycle("30x60 65x60"),
			evalTime:  "71m",
			evalTimes: []string{"120m"},
		},
		{
			// A pass still running counts for as long as it has run. A boundary
			// pass re-seals and reads back its settlement epoch's attempts, so it
			// lengthens through each 7-day settlement epoch: 12-18 14:30Z's ran
			// 1,341 seconds, the longest healthy pass through 12-20. Until 12-20
			// this warned over 45 seconds for 10 minutes, at every pass over
			// about 9.5 minutes.
			name:      "a 1,341 second boundary pass",
			series:    cycle("35x60 60+60x21 1341 35x60"),
			evalTime:  "72m",
			evalTimes: []string{"82m", "83m", "84m"},
		},
		{
			name:     "a 1,600 second pass, 26 minutes in",
			series:   cycle("35x60 60+60x25 1600 35x60"),
			evalTime: "86m",
		},
		{
			name:     "a 1,600 second pass, 27 minutes in",
			series:   cycle("35x60 60+60x25 1600 35x60"),
			evalTime: "87m",
			fires:    true,
		},
		{
			name:     "a 1,600 second pass, ended",
			series:   cycle("35x60 60+60x25 1600 35x60"),
			evalTime: "88m",
		},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{}, cases)
}

// Snow's live intent file, a sample a minute as health.py publishes it, as
// runs of "share of its 64 MiB bound x samples after the first".
func snValidatorIntentsFile(runs ...string) map[string]string {
	const bound = 64 * 1024 * 1024
	values := []string{}
	for _, run := range runs {
		share, count, _ := strings.Cut(run, "x")
		value, err := strconv.ParseFloat(share, 64)
		if err != nil {
			panic(err)
		}
		values = append(values, fmt.Sprintf("%dx%s", int64(value*bound), count))
	}
	return map[string]string{
		`urnetwork_sn_validator_intents_file_bytes{env="main",host="snow",job="node"}`:       strings.Join(values, " "),
		`urnetwork_sn_validator_intents_file_limit_bytes{env="main",host="snow",job="node"}`: fmt.Sprintf("%dx600", bound),
	}
}

// The validator seals its own intent history: as it begins an intent that
// would take the live file past half the bound, it moves all but the last
// eight history entries into a sealed segment (sn intent_history_v2.go). Only
// a begin seals, so between begins the current intent's growth, about one
// epoch's 80 KB (0.0012 of the bound), can carry the file just past half. The
// warn rule said a checkpoint was needed at half the bound, where a working
// validator seals by itself; it now fires only past 0.51, eight epochs beyond
// the seal point, where the seal did not happen, and the page at 0.8, near
// the cap. Snow's file reached 0.499 on 2026-11-20 and fell to 0.022 when it
// sealed.
func TestSnValidatorIntentsFileEvaluate(t *testing.T) {
	t.Parallel()
	group := loadProvisionedAlertGroups(t, "alerting/sn-validator.yml")["sn-validator"]
	large := provisionedAlertRuleByUID(t, group, "sn-validator-intents-file-large")
	evaluateAlertRuleWithPromtool(t, large, "1m", map[string]string{}, []promtoolAlertCase{
		{
			// the current intent's growth past half before the next begin seals
			name:     "one epoch past the seal point, before the seal",
			series:   snValidatorIntentsFile("0.499x60", "0.5012x72", "0.022x120"),
			evalTime: "130m",
		},
		{
			name:     "after the seal",
			series:   snValidatorIntentsFile("0.499x60", "0.5012x72", "0.022x120"),
			evalTime: "4h",
		},
		{
			name:     "just under 0.51",
			series:   snValidatorIntentsFile("0.499x60", "0.509x120"),
			evalTime: "170m",
		},
		{
			name:     "just past 0.51 for 15 minutes: the seal did not happen",
			series:   snValidatorIntentsFile("0.499x60", "0.511x120"),
			evalTime: "170m",
			fires:    true,
		},
	})
	critical := provisionedAlertRuleByUID(t, group, "sn-validator-intents-file-critical")
	evaluateAlertRuleWithPromtool(t, critical, "1m", map[string]string{}, []promtoolAlertCase{
		{
			name:     "past the seal point, just under 0.8",
			series:   snValidatorIntentsFile("0.6x60", "0.799x120"),
			evalTime: "170m",
		},
		{
			name:     "past 0.8 for 15 minutes, near the cap",
			series:   snValidatorIntentsFile("0.6x60", "0.801x120"),
			evalTime: "170m",
			fires:    true,
		},
	})
}

// Snow's validator health gauges reached Mimir with job sn-validator, and the
// commitment oracle's with job sn-commitment-oracle, each from a
// node_exporter_metrics input of its own in snow's Fluent Bit. A second
// instance of that plugin corrupts the first one's collectors, so snow's one
// input now reads both textfile directories and ships them with job node
// (xops files/fluent-bit/fluent-bit.conf). A rule that selected a job would go
// silent across that move, or stay silent if Grafana deployed after it, so
// none does: each selects snow's env and host alone.
func TestSnAlertsSelectNoJob(t *testing.T) {
	for _, rules := range [][]snValidatorRule{loadSnValidatorRules(t), loadSnCommitmentOracleRules(t), loadSnRuntimeUpgradeRules(t)} {
		if len(rules) == 0 {
			t.Fatal("no rules read")
		}
		for _, rule := range rules {
			for _, query := range rule.Data {
				if strings.Contains(query.Model.Expr, "job") {
					t.Errorf("%s selects a job label: %s", rule.UID, query.Model.Expr)
				}
			}
		}
	}
}
