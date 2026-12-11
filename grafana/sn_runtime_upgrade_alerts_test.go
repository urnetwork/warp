package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// The gauges sn runtimeupgrade (cli/runtime-upgrade-watch) publishes. A rule on
// any other urnetwork_sn_runtime_upgrade_ name would never have data.
var snRuntimeUpgradeGauges = map[string]bool{
	"sample_timestamp_seconds":        true,
	"process_start_timestamp_seconds": true,
	"last_pass_ok":                    true,
	"pass_failures":                   true,
	"last_success_timestamp_seconds":  true,
	"last_error_timestamp_seconds":    true,
	"pending":                         true,
	"opaque_ops":                      true,
	"pending_spec_version":            true,
	"spec_version":                    true,
	"finalized_block":                 true,
	"head_timestamp_seconds":          true,
	"watched_accounts":                true,
}

func loadSnRuntimeUpgradeRules(t *testing.T) []snValidatorRule {
	t.Helper()
	data, err := os.ReadFile("alerting/sn-runtime-upgrade.yml")
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		Groups []struct {
			Name     string            `yaml:"name"`
			Interval string            `yaml:"interval"`
			Rules    []snValidatorRule `yaml:"rules"`
		} `yaml:"groups"`
	}
	if err := yaml.Unmarshal(data, &document); err != nil {
		t.Fatalf("parse runtime upgrade alerts: %v", err)
	}
	if len(document.Groups) != 1 || document.Groups[0].Name != "sn-runtime-upgrade" || document.Groups[0].Interval != "1m" {
		t.Fatalf("runtime upgrade alerts need one sn-runtime-upgrade group evaluated every minute")
	}
	return document.Groups[0].Rules
}

// A page on any pending signal, with no hold-down, so it lands before an
// enactment that came 22 minutes after the first approval; a warning when the
// watch stops completing passes, which also covers missing data.
func TestSnRuntimeUpgradeAlertsPageOnPendingAndWarnWhenBlind(t *testing.T) {
	metric := regexp.MustCompile(`urnetwork_sn_runtime_upgrade_([a-z_]+)(\{[^}]*\})?`)
	want := map[string]struct {
		gauge, evaluator, severity, noData, hold string
		threshold                                float64
	}{
		"sn-runtime-upgrade-pending":     {"pending", "gt", "page", "OK", "0s", 0},
		"sn-runtime-upgrade-watch-stale": {"last_success_timestamp_seconds", "gt", "warn", "Alerting", "5m", 900},
	}
	rules := loadSnRuntimeUpgradeRules(t)
	if len(rules) != len(want) {
		t.Fatalf("rules = %d, want %d", len(rules), len(want))
	}
	for _, rule := range rules {
		expected, ok := want[rule.UID]
		if !ok {
			t.Errorf("unexpected rule %s", rule.UID)
			continue
		}
		if rule.Condition != "B" || len(rule.Data) != 2 || rule.Data[0].RefID != "A" || rule.Data[1].RefID != "B" ||
			rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" {
			t.Errorf("%s does not threshold a warp-mimir query A in expression B", rule.UID)
			continue
		}
		if rule.ExecErrState != "Error" || rule.Labels["service"] != "sn-validator" || rule.Labels["severity"] != expected.severity ||
			rule.NoDataState != expected.noData || rule.For != expected.hold || rule.Annotations["summary"] == "" {
			t.Errorf("%s: execErrState %q labels %v noDataState %q for %q", rule.UID, rule.ExecErrState, rule.Labels, rule.NoDataState, rule.For)
		}
		conditions := rule.Data[1].Model.Conditions
		if len(conditions) != 1 || conditions[0].Evaluator.Type != expected.evaluator || len(conditions[0].Evaluator.Params) != 1 ||
			conditions[0].Evaluator.Params[0] != expected.threshold {
			t.Errorf("%s compares %+v", rule.UID, conditions)
		}
		matches := metric.FindAllStringSubmatch(rule.Data[0].Model.Expr, -1)
		if len(matches) != 1 || matches[0][1] != expected.gauge {
			t.Errorf("%s reads %q, want urnetwork_sn_runtime_upgrade_%s", rule.UID, rule.Data[0].Model.Expr, expected.gauge)
		}
		for _, match := range matches {
			if !snRuntimeUpgradeGauges[match[1]] || match[2] != `{env="main",host="snow"}` {
				t.Errorf("%s selects urnetwork_sn_runtime_upgrade_%s%s", rule.UID, match[1], match[2])
			}
		}
	}
}

func TestSnRuntimeUpgradeAlertsEvaluate(t *testing.T) {
	promtool := os.Getenv("URNETWORK_PROMTOOL")
	if promtool == "" {
		var err error
		promtool, err = exec.LookPath("promtool")
		if err != nil {
			t.Skip("no promtool; set URNETWORK_PROMTOOL")
		}
	}
	rules := loadSnRuntimeUpgradeRules(t)
	prometheusRules := []map[string]string{}
	titles := map[string]string{}
	for _, rule := range rules {
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		query := rule.Data[0].Model.Expr
		expr := fmt.Sprintf("(%s) > %f", query, evaluator.Params[0])
		// Grafana alerts on an empty query when noDataState is Alerting; a
		// Prometheus rule does not, so absent() stands in for that.
		if rule.NoDataState == "Alerting" {
			expr = fmt.Sprintf("((%s) > %f) or absent(%s)", query, evaluator.Params[0], query)
		}
		prometheusRules = append(prometheusRules, map[string]string{"alert": rule.Title, "expr": expr, "for": rule.For})
		titles[rule.UID] = rule.Title
	}
	rulesYaml, err := yaml.Marshal(map[string]any{"groups": []map[string]any{{"name": "sn-runtime-upgrade", "rules": prometheusRules}}})
	if err != nil {
		t.Fatal(err)
	}
	series := func(name string, labels string, values string) map[string]string {
		return map[string]string{"series": "urnetwork_sn_runtime_upgrade_" + name + `{env="main",host="snow",job="node"` + labels + "}", "values": values}
	}
	// The watch writes every minute; last_success is the pass time in seconds.
	healthy := series("last_success_timestamp_seconds", "", "0+60x60")
	cases := []struct {
		name     string
		rule     string
		series   []map[string]string
		evalTime string
		fires    bool
	}{
		{"a multisig proposal appears at minute 12", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy, series("pending", `,signal="multisig"`, "0x11 1x20"), series("pending", `,signal="scheduler"`, "0x40")}, "12m", true},
		{"nothing pending", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy, series("pending", `,signal="multisig"`, "0x40"), series("pending", `,signal="authorized_upgrade"`, "0x40")}, "30m", false},
		{"the proposal was enacted or cancelled", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy, series("pending", `,signal="authorized_upgrade"`, "0x5 1x5 0x20")}, "20m", false},
		{"no pending gauge before the first pass pages nothing", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy}, "30m", false},
		{"passes complete every minute", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{healthy}, "50m", false},
		{"passes stopped at minute 10", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{series("last_success_timestamp_seconds", "", "0+60x10 600x50")}, "31m", true},
		{"passes stopped, not yet 15 minutes plus the hold", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{series("last_success_timestamp_seconds", "", "0+60x10 600x50")}, "29m", false},
		{"the watch never published", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{series("sample_timestamp_seconds", "", "0+60x30")}, "10m", true},
	}
	tests := []map[string]any{}
	for _, testCase := range cases {
		expected := []map[string]any{}
		if testCase.fires {
			// max() and absent() over an expression both drop every label.
			expected = append(expected, map[string]any{"exp_labels": map[string]string{}})
		}
		tests = append(tests, map[string]any{
			"name":         testCase.name,
			"interval":     "1m",
			"input_series": testCase.series,
			"alert_rule_test": []map[string]any{{
				"eval_time":  testCase.evalTime,
				"alertname":  titles[testCase.rule],
				"exp_alerts": expected,
			}},
		})
	}
	encoded, err := yaml.Marshal(map[string]any{"rule_files": []string{"rules.yml"}, "evaluation_interval": "1m", "tests": tests})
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
	command := exec.CommandContext(ctx, promtool, "test", "rules", "tests.yml")
	command.Dir = directory
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("promtool: %v\n%s", err, output)
	}
}
