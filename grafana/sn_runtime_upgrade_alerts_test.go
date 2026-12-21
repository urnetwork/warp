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
	"text/template"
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
// watch stops completing passes, which also covers missing data. The page
// keeps the signal label, and its query C reads the pending spec version for
// the summary, falling back to 0 so that it always has data: in Grafana a
// query without data turns the whole rule to NoData, which this rule maps to
// OK, so a C without a fallback would silence a hash-only approval's page.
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
		queries := 2
		if rule.UID == "sn-runtime-upgrade-pending" {
			queries = 3
		}
		if rule.Condition != "B" || len(rule.Data) != queries || rule.Data[0].RefID != "A" || rule.Data[1].RefID != "B" ||
			rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" {
			t.Errorf("%s does not threshold a warp-mimir query A in expression B", rule.UID)
			continue
		}
		if queries == 3 {
			spec := rule.Data[2]
			if spec.RefID != "C" || spec.DatasourceUID != "warp-mimir" ||
				spec.Model.Expr != `max(urnetwork_sn_runtime_upgrade_pending_spec_version{env="main",host="snow"}) or vector(0)` {
				t.Errorf("%s query C = %s %s %q, want the pending spec version with a 0 fallback", rule.UID, spec.RefID, spec.DatasourceUID, spec.Model.Expr)
			}
			if !strings.HasPrefix(rule.Data[0].Model.Expr, "max by (signal) (") {
				t.Errorf("%s query A = %q, want the signal label kept", rule.UID, rule.Data[0].Model.Expr)
			}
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
		labels   map[string]string
	}{
		{"a multisig proposal appears at minute 12", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy, series("pending", `,signal="multisig"`, "0x11 1x20"), series("pending", `,signal="scheduler"`, "0x40")}, "12m", true,
			map[string]string{"signal": "multisig"}},
		{"nothing pending", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy, series("pending", `,signal="multisig"`, "0x40"), series("pending", `,signal="authorized_upgrade"`, "0x40")}, "30m", false, nil},
		{"the proposal was enacted or cancelled", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy, series("pending", `,signal="authorized_upgrade"`, "0x5 1x5 0x20")}, "20m", false, nil},
		{"no pending gauge before the first pass pages nothing", "sn-runtime-upgrade-pending",
			[]map[string]string{healthy}, "30m", false, nil},
		{"passes complete every minute", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{healthy}, "50m", false, nil},
		{"passes stopped at minute 10", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{series("last_success_timestamp_seconds", "", "0+60x10 600x50")}, "31m", true, map[string]string{}},
		{"passes stopped, not yet 15 minutes plus the hold", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{series("last_success_timestamp_seconds", "", "0+60x10 600x50")}, "29m", false, nil},
		{"the watch never published", "sn-runtime-upgrade-watch-stale",
			[]map[string]string{series("sample_timestamp_seconds", "", "0+60x30")}, "10m", true, map[string]string{}},
	}
	tests := []map[string]any{}
	for _, testCase := range cases {
		expected := []map[string]any{}
		if testCase.fires {
			// The page keeps only the signal; max() and absent() over an
			// expression drop every label of the stale rule.
			expected = append(expected, map[string]any{"exp_labels": testCase.labels})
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
	// The page's query C always has one sample: 0 when the watch publishes no
	// pending spec (a hash-only approval, 506 on 2026-12-15), else the spec.
	specQuery := ""
	for _, rule := range rules {
		if rule.UID == "sn-runtime-upgrade-pending" && len(rule.Data) == 3 {
			specQuery = rule.Data[2].Model.Expr
		}
	}
	if specQuery == "" {
		t.Fatal("sn-runtime-upgrade-pending has no query C")
	}
	pendingMultisig := series("pending", `,signal="multisig"`, "1x20")
	for _, specCase := range []struct {
		name   string
		series []map[string]string
		value  float64
	}{
		{"a hash-only approval names no spec", []map[string]string{healthy, pendingMultisig}, 0},
		{"pending code names its spec", []map[string]string{healthy, pendingMultisig, series("pending_spec_version", "", "507x20")}, 507},
	} {
		tests = append(tests, map[string]any{
			"name":         specCase.name,
			"interval":     "1m",
			"input_series": specCase.series,
			"promql_expr_test": []map[string]any{{
				"expr":        specQuery,
				"eval_time":   "10m",
				"exp_samples": []map[string]any{{"labels": "{}", "value": specCase.value}},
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

// The values Grafana gives an annotation template: the alert's labels, and
// each instant query's and expression's value for it.
type snRuntimeUpgradeTemplateValue struct {
	Labels map[string]string
	Value  float64
}

func (self snRuntimeUpgradeTemplateValue) String() string {
	return strconv.FormatFloat(self.Value, 'f', -1, 64)
}

// Renders an annotation the way Grafana does: its header binds $labels and
// $values. A missing $values key is the zero value, as in Grafana.
func renderSnRuntimeUpgradeAnnotation(t *testing.T, text string, labels map[string]string, values map[string]snRuntimeUpgradeTemplateValue) string {
	t.Helper()
	parsed, err := template.New("annotation").Option("missingkey=zero").Parse("{{- $labels := .Labels -}}{{- $values := .Values -}}" + text)
	if err != nil {
		t.Fatalf("annotation does not parse: %v", err)
	}
	var out strings.Builder
	data := map[string]any{"Labels": labels, "Values": values}
	if err := parsed.Execute(&out, data); err != nil {
		t.Fatalf("annotation does not render: %v", err)
	}
	return out.String()
}

// On 2026-12-15 the page fired 95 minutes before 506 was enacted and named
// neither the signal nor the spec, pointed at no procedure, and said
// enactment "often" came 20 to 40 minutes after the first approval, so the
// lead looked long. The page now names the signal and the pending spec (or
// that a hash-only approval names none), says enactment can come within
// minutes, and its description is the runbook: the xops runtime upgrade
// watch, the review of the upstream release tag in deployment.json, the sn
// fix with its release/validator and release/api builds, and the owner's go.
func TestSnRuntimeUpgradePendingNamesTheSpecAndTheRunbook(t *testing.T) {
	var pending *snValidatorRule
	rules := loadSnRuntimeUpgradeRules(t)
	for i := range rules {
		if rules[i].UID == "sn-runtime-upgrade-pending" {
			pending = &rules[i]
		}
	}
	if pending == nil {
		t.Fatal("no sn-runtime-upgrade-pending rule")
	}
	summary, description := pending.Annotations["summary"], pending.Annotations["description"]
	for _, text := range []string{summary, description} {
		if strings.Contains(text, "20 to 40 minutes") || strings.Contains(text, "often") {
			t.Errorf("annotation promises a lead time: %q", text)
		}
	}
	if !strings.Contains(summary, "within minutes") {
		t.Errorf("summary does not say enactment can come within minutes: %q", summary)
	}
	for _, step := range []string{"SN-MAINNET-VALIDATOR.md", "Runtime upgrade watch", "deployment.json", "release tag", "sn fix", "release/validator", "release/api", "owner's go", "journalctl -u sn-runtime-upgrade-watch"} {
		if !strings.Contains(description, step) {
			t.Errorf("description does not name %q: %q", step, description)
		}
	}

	labels := map[string]string{"signal": "multisig"}
	for _, values := range []map[string]snRuntimeUpgradeTemplateValue{
		{"A": {Labels: labels, Value: 1}, "B": {Labels: labels, Value: 1}, "C": {Labels: map[string]string{}, Value: 507}},
	} {
		rendered := renderSnRuntimeUpgradeAnnotation(t, summary, labels, values)
		if !strings.Contains(rendered, "signal multisig") || !strings.Contains(rendered, "pending spec 507") || strings.Contains(rendered, "{{") {
			t.Errorf("summary with spec 507 renders %q", rendered)
		}
	}
	for _, values := range []map[string]snRuntimeUpgradeTemplateValue{
		{"A": {Labels: labels, Value: 1}, "B": {Labels: labels, Value: 1}, "C": {Labels: map[string]string{}, Value: 0}},
		{"A": {Labels: labels, Value: 1}, "B": {Labels: labels, Value: 1}},
	} {
		rendered := renderSnRuntimeUpgradeAnnotation(t, summary, labels, values)
		if !strings.Contains(rendered, "signal multisig") || !strings.Contains(rendered, "pending spec not known yet") || strings.Contains(rendered, "pending spec 0") {
			t.Errorf("summary without a pending spec renders %q", rendered)
		}
	}
	if rendered := renderSnRuntimeUpgradeAnnotation(t, description, labels, nil); rendered != description {
		t.Errorf("description is templated: %q", rendered)
	}
}
