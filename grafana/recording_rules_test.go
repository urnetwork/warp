package main

import (
	"context"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"

	"gopkg.in/yaml.v3"
)

// One recording rule file, as Prometheus and the Mimir ruler read it.
type recordingRuleFile struct {
	Groups []struct {
		Name     string `yaml:"name"`
		Interval string `yaml:"interval"`
		Rules    []struct {
			Record string            `yaml:"record"`
			Alert  string            `yaml:"alert"`
			Expr   string            `yaml:"expr"`
			Labels map[string]string `yaml:"labels"`
		} `yaml:"rules"`
	} `yaml:"groups"`
}

func readRecordingRuleFiles(t *testing.T) map[string]recordingRuleFile {
	t.Helper()
	entries, err := recordingFs.ReadDir("recording")
	if err != nil {
		t.Fatal(err)
	}
	files := map[string]recordingRuleFile{}
	for _, entry := range entries {
		data, err := recordingFs.ReadFile("recording/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		var file recordingRuleFile
		if err := yaml.Unmarshal(data, &file); err != nil {
			t.Fatalf("parse recording/%s: %v", entry.Name(), err)
		}
		files[entry.Name()] = file
	}
	if len(files) == 0 {
		t.Fatal("the image carries no recording rules")
	}
	return files
}

func testPromtool(t *testing.T) string {
	t.Helper()
	promtool := os.Getenv("URNETWORK_PROMTOOL")
	if promtool == "" {
		var err error
		promtool, err = exec.LookPath("promtool")
		if err != nil {
			t.Skip("no promtool; set URNETWORK_PROMTOOL")
		}
	}
	return promtool
}

// The Mimir ruler reads the rules the image carries from its local rule store,
// evaluates them every minute, and advertises the external ring grpc port. On
// the internal port that it advertised before, the rulers could not reach one
// another and every rules API read failed with "connection refused".
func TestMimirRulerEvaluatesTheImageRecordingRules(t *testing.T) {
	hostSettings := &HostSettings{
		Routes: map[string]string{
			"edge-a": "192.0.2.10",
			"edge-b": "192.0.2.11",
			"minio":  "192.0.2.20",
		},
	}
	grafanaConfig := &GrafanaConfig{
		Minio: &MinioConfig{Hostname: "minio"},
	}
	rendered, err := yaml.Marshal(mimirConfig("edge-a", "192.0.2.10", 3201, 16491, 16493, hostSettings, []string{"edge-a", "edge-b"}, grafanaConfig))
	if err != nil {
		t.Fatal(err)
	}
	var parsed struct {
		RulerStorage struct {
			Backend       string `yaml:"backend"`
			StoragePrefix string `yaml:"storage_prefix"`
			Local         struct {
				Directory string `yaml:"directory"`
			} `yaml:"local"`
		} `yaml:"ruler_storage"`
		Ruler struct {
			RulePath           string `yaml:"rule_path"`
			EvaluationInterval string `yaml:"evaluation_interval"`
			Ring               struct {
				InstanceAddr string `yaml:"instance_addr"`
				InstancePort int    `yaml:"instance_port"`
			} `yaml:"ring"`
		} `yaml:"ruler"`
	}
	if err := yaml.Unmarshal(rendered, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed.RulerStorage.Backend != "local" || parsed.RulerStorage.Local.Directory != mimirRulesDir {
		t.Fatalf("the ruler reads %q %q, want the local rule store at %s:\n%s", parsed.RulerStorage.Backend, parsed.RulerStorage.Local.Directory, mimirRulesDir, rendered)
	}
	if parsed.RulerStorage.StoragePrefix != "" {
		t.Fatalf("the local rule store has no bucket prefix, got %q", parsed.RulerStorage.StoragePrefix)
	}
	if parsed.Ruler.RulePath != "/var/lib/mimir/ruler" {
		t.Fatalf("rule_path = %q; the default ./data-ruler/ is unwritable to the runtime uid", parsed.Ruler.RulePath)
	}
	if parsed.Ruler.EvaluationInterval != "1m" {
		t.Fatalf("evaluation_interval = %q, want 1m", parsed.Ruler.EvaluationInterval)
	}
	if parsed.Ruler.Ring.InstanceAddr != "192.0.2.10" || parsed.Ruler.Ring.InstancePort != defaultMimirGrpcPort {
		t.Fatalf("the ruler ring advertises %s:%d, want the lan address and the external ring grpc port %d", parsed.Ruler.Ring.InstanceAddr, parsed.Ruler.Ring.InstancePort, defaultMimirGrpcPort)
	}
}

// Each embedded rule file lands in the no-auth tenant's directory of the local
// rule store, byte for byte: Mimir reads each directory as a tenant and each
// file as a namespace.
func TestWriteMimirRecordingRulesStagesEachFileForTheNoAuthTenant(t *testing.T) {
	rulesDir := filepath.Join(t.TempDir(), "mimir-rules")
	if err := writeMimirRecordingRules(rulesDir); err != nil {
		t.Fatal(err)
	}
	tenants, err := os.ReadDir(rulesDir)
	if err != nil {
		t.Fatal(err)
	}
	if len(tenants) != 1 || tenants[0].Name() != mimirNoAuthTenant || !tenants[0].IsDir() {
		t.Fatalf("rule store holds %v, want only the %s tenant", tenants, mimirNoAuthTenant)
	}
	for name := range readRecordingRuleFiles(t) {
		want, err := recordingFs.ReadFile("recording/" + name)
		if err != nil {
			t.Fatal(err)
		}
		got, err := os.ReadFile(filepath.Join(rulesDir, mimirNoAuthTenant, name))
		if err != nil {
			t.Fatal(err)
		}
		if string(got) != string(want) {
			t.Fatalf("staged %s differs from the embedded rules", name)
		}
	}
}

// sum by (labels) (rate|increase(metric{selector}[window]))
var recordingRuleExprPattern = regexp.MustCompile(`^sum by \(([a-z_, ]+)\) \((rate|increase)\(([a-z0-9_]+)(\{[^{}]*\})?\[([0-9]+[smh])\]\)\)$`)

// Every rule is a recording rule evaluated each minute that aggregates one
// counter to the labels its panel uses, never per process, and is named
// level:metric:operation after them. The groups stay within Mimir's default
// per-tenant limits.
func TestRecordingRulesAreBoundedAggregationsNamedForTheirLabels(t *testing.T) {
	groups := 0
	names := map[string]bool{}
	for file, rules := range readRecordingRuleFiles(t) {
		for _, group := range rules.Groups {
			groups++
			if group.Interval != "1m" {
				t.Errorf("%s group %s evaluates every %q, want 1m", file, group.Name, group.Interval)
			}
			// -ruler.max-rules-per-rule-group
			if len(group.Rules) == 0 || 20 < len(group.Rules) {
				t.Errorf("%s group %s has %d rules", file, group.Name, len(group.Rules))
			}
			for _, rule := range group.Rules {
				if rule.Alert != "" || rule.Record == "" {
					t.Errorf("%s group %s: %q is not a recording rule; alert rules are grafana's (alerting/)", file, group.Name, rule.Alert)
					continue
				}
				if names[rule.Record] {
					t.Errorf("%s records %s twice", file, rule.Record)
				}
				names[rule.Record] = true
				if len(rule.Labels) != 0 {
					t.Errorf("%s: %s adds labels %v", file, rule.Record, rule.Labels)
				}
				match := recordingRuleExprPattern.FindStringSubmatch(rule.Expr)
				if match == nil {
					t.Errorf("%s: %s is not one sum by of a rate or increase: %s", file, rule.Record, rule.Expr)
					continue
				}
				labels := strings.Split(strings.ReplaceAll(match[1], " ", ""), ",")
				if slices.Contains(labels, "instance") {
					t.Errorf("%s: %s keeps the per-process instance label", file, rule.Record)
				}
				if !slices.Contains(labels, "env") {
					t.Errorf("%s: %s drops env, which every panel selects", file, rule.Record)
				}
				want := fmt.Sprintf("%s:%s:%s%s", strings.Join(labels, "_"), match[3], match[2], match[5])
				if rule.Record != want {
					t.Errorf("%s: record %s, want %s for %s", file, rule.Record, want, rule.Expr)
				}
			}
		}
	}
	// -ruler.max-rule-groups-per-tenant
	if 70 < groups {
		t.Errorf("%d rule groups; Mimir allows 70 per tenant", groups)
	}
}

// promtool parses and checks the rule files as Prometheus would.
func TestRecordingRulesPassPromtoolCheck(t *testing.T) {
	t.Parallel()
	promtool := testPromtool(t)
	directory := t.TempDir()
	if err := writeMimirRecordingRules(directory); err != nil {
		t.Fatal(err)
	}
	for name := range readRecordingRuleFiles(t) {
		ctx, cancel := context.WithTimeout(t.Context(), time.Minute)
		output, err := promtoolCommand(ctx, promtool, directory, "check", "rules", filepath.Join(directory, mimirNoAuthTenant, name)).CombinedOutput()
		cancel()
		if err != nil {
			t.Fatalf("promtool check rules %s: %v\n%s", name, err, output)
		}
	}
}

// A server dashboard panel before and after it reads a recorded series. The
// raw queries are the panels as the server repo had them (grafana/dashboards);
// the recorded ones are what the panels read once the rules have a day of
// history.
type recordedPanel struct {
	name     string
	raw      string
	recorded string
}

var recordedPanels = []recordedPanel{
	{
		name:     "providers 53 answers by result count",
		raw:      `sum by (rank_mode, result_count) (rate(urnetwork_findproviders2_outcomes_total{env="$env",force_minimum="false"}[5m]))`,
		recorded: `sum by (rank_mode, result_count) (env_force_minimum_rank_mode_result_count:urnetwork_findproviders2_outcomes_total:rate5m{env="$env",force_minimum="false"})`,
	},
	{
		name:     "providers 941 selector-mode requests",
		raw:      `sum by (rank_mode, ip, protocol) (rate(urnetwork_findproviders2_select_requests_total{env="$env"}[5m]))`,
		recorded: `sum by (rank_mode, ip, protocol) (env_rank_mode_ip_protocol:urnetwork_findproviders2_select_requests_total:rate5m{env="$env"})`,
	},
	{
		name:     "providers 942 selector-mode providers answered",
		raw:      `sum by (rank_mode, overflow_step, ip, protocol) (rate(urnetwork_findproviders2_select_answered_total{env="$env"}[5m]))`,
		recorded: `sum by (rank_mode, overflow_step, ip, protocol) (env_rank_mode_overflow_step_ip_protocol:urnetwork_findproviders2_select_answered_total:rate5m{env="$env"})`,
	},
	{
		name:     "providers 945 quality lookups by plan",
		raw:      `sum by (lookup, plan, served) (rate(urnetwork_findproviders2_quality_lookups_total{env="$env"}[5m]))`,
		recorded: `sum by (lookup, plan, served) (env_lookup_plan_served:urnetwork_findproviders2_quality_lookups_total:rate5m{env="$env"})`,
	},
	{
		name:     "egress-probes 177 URL DNS attempts by resolver and outcome",
		raw:      `sum by (resolver, outcome) (rate(urnetwork_url_probe_dns_attempts_total{env="$env",service="taskworker",instance!="",country=~"$country"}[$__rate_interval])) * 60`,
		recorded: `sum by (resolver, outcome) (avg_over_time(env_service_country_resolver_outcome:urnetwork_url_probe_dns_attempts_total:rate75s{env="$env",service="taskworker",country=~"$country"}[$__interval])) * 60`,
	},
	{
		name:     "egress-probes 178 resolver failure share by country",
		raw:      `topk(15, sum by (country, resolver) (increase(urnetwork_url_probe_dns_attempts_total{env="$env",service="taskworker",instance!="",country=~"$country",resolver!="none",outcome=~"timeout|reset|error"}[1h])) / (sum by (country, resolver) (increase(urnetwork_url_probe_dns_attempts_total{env="$env",service="taskworker",instance!="",country=~"$country",resolver!="none"}[1h])) >= 100))`,
		recorded: `topk(15, sum by (country, resolver) (env_service_country_resolver_outcome:urnetwork_url_probe_dns_attempts_total:increase1h{env="$env",service="taskworker",country=~"$country",resolver!="none",outcome=~"timeout|reset|error"}) / (sum by (country, resolver) (env_service_country_resolver_outcome:urnetwork_url_probe_dns_attempts_total:increase1h{env="$env",service="taskworker",country=~"$country",resolver!="none"}) >= 100))`,
	},
	{
		name:     "extenders 65 probe step time, p95",
		raw:      `histogram_quantile(0.95, sum by (le, step) (rate(urnetwork_extender_activation_step_seconds_bucket{env="$env",service="api"}[$__rate_interval])))`,
		recorded: `histogram_quantile(0.95, sum by (le, step) (avg_over_time(env_service_le_step:urnetwork_extender_activation_step_seconds_bucket:rate75s{env="$env",service="api"}[$__interval])))`,
	},
	{
		name:     "api 6 exact status codes by route",
		raw:      `sum by (route, status) (rate(urnetwork_http_requests_total{env="$env",service="api",block=~"$block",host=~"$host",instance!=""}[$__rate_interval]))`,
		recorded: `sum by (route, status) (avg_over_time(env_service_block_host_route_status:urnetwork_http_requests_total:rate75s{env="$env",service="api",block=~"$block",host=~"$host"}[$__interval]))`,
	},
	{
		name:     "api 10 mean response time by route",
		raw:      `sum by (route) (rate(urnetwork_http_request_duration_seconds_sum{env="$env",service="api",block=~"$block",host=~"$host",instance!=""}[$__rate_interval])) / sum by (route) (rate(urnetwork_http_request_duration_seconds_count{env="$env",service="api",block=~"$block",host=~"$host",instance!=""}[$__rate_interval]))`,
		recorded: `sum by (route) (avg_over_time(env_service_block_host_route:urnetwork_http_request_duration_seconds_sum:rate75s{env="$env",service="api",block=~"$block",host=~"$host"}[$__interval])) / sum by (route) (avg_over_time(env_service_block_host_route:urnetwork_http_request_duration_seconds_count:rate75s{env="$env",service="api",block=~"$block",host=~"$host"}[$__interval]))`,
	},
}

// irregularCounter is 400 samples of a counter that grows by step times 1 to 5,
// in a pattern seeded by seed, and resets once when reset is set.
func irregularCounter(step int, seed int, reset bool) string {
	values := make([]string, 400)
	total := 0
	for i := range values {
		if reset && i == 150 {
			total = 0
		} else {
			total += step * ((i*(seed+3)+seed)%5 + 1)
		}
		values[i] = fmt.Sprint(total)
	}
	return strings.Join(values, " ")
}

// cumulativeBuckets is count histogram buckets of 400 samples each: bucket b
// is bucket b-1 plus a counter of its own that grows irregularly. The last
// (+Inf) bucket adds almost nothing, so the p95 falls inside a finite bucket
// and moves with the window's rates.
func cumulativeBuckets(step int, count int) []string {
	below := make([]int, 400)
	buckets := make([]string, count)
	for b := range buckets {
		values := make([]string, 400)
		own := 0
		for i := range values {
			if b == count-1 {
				own += (i + b) % 2
			} else {
				own += step * ((i*(b+2)+b)%3 + 1)
			}
			below[i] += own
			values[i] = fmt.Sprint(below[i])
		}
		buckets[b] = strings.Join(values, " ")
	}
	return buckets
}

// Synthetic pushed series, a sample every 15 s for 100 minutes: three
// processes on two hosts, a counter reset, a series with no instance label, a
// second service and a second env, which the panels filter out.
func recordedPanelInputSeries() []map[string]string {
	series := []map[string]string{}
	add := func(name string, labels string, values string) {
		series = append(series, map[string]string{"series": name + "{" + labels + "}", "values": values})
	}
	type process struct {
		env, service, block, host, instance string
		scale                               int
	}
	processes := []process{
		{"main", "api", "beta", "edge-a", "1a", 1},
		{"main", "api", "beta", "edge-b", "2b", 2},
		{"main", "api", "g1", "edge-a", "3c", 3},
		{"local", "api", "beta", "edge-a", "4d", 5},
	}
	// increments per 15 s step that vary from step to step, so a rule over
	// another window than its panel's answers differently, and are distinct
	// per series, so no two answers tie
	values := func(process process, offset int, reset bool) string {
		return irregularCounter(process.scale*7+offset, offset, reset)
	}
	for _, p := range processes {
		base := fmt.Sprintf(`env="%s",service="%s",block="%s",host="%s",instance="%s"`, p.env, p.service, p.block, p.host, p.instance)
		offset := 0
		next := func() int { offset++; return offset }
		for _, rankMode := range []string{"quality", "online"} {
			for _, resultCount := range []string{"0", "1", "many"} {
				for _, forceMinimum := range []string{"false", "true"} {
					for _, callerCountry := range []string{"US", "DE"} {
						add("urnetwork_findproviders2_outcomes_total", base+fmt.Sprintf(`,rank_mode="%s",result_count="%s",force_minimum="%s",caller_country="%s"`, rankMode, resultCount, forceMinimum, callerCountry), values(p, next(), resultCount == "1" && p.instance == "2b"))
					}
				}
			}
			for _, ip := range []string{"ipv4", "dualstack"} {
				for _, protocol := range []string{"any", "h3"} {
					add("urnetwork_findproviders2_select_requests_total", base+fmt.Sprintf(`,rank_mode="%s",ip="%s",protocol="%s"`, rankMode, ip, protocol), values(p, next(), false))
					for _, overflowStep := range []string{"0", "1"} {
						add("urnetwork_findproviders2_select_answered_total", base+fmt.Sprintf(`,rank_mode="%s",overflow_step="%s",ip="%s",protocol="%s"`, rankMode, overflowStep, ip, protocol), values(p, next(), overflowStep == "1" && p.instance == "1a"))
					}
				}
			}
		}
		for _, lookup := range []string{"window", "find"} {
			for _, plan := range []string{"free", "pro"} {
				for _, served := range []string{"quality", "substituted"} {
					add("urnetwork_findproviders2_quality_lookups_total", base+fmt.Sprintf(`,lookup="%s",plan="%s",served="%s"`, lookup, plan, served), values(p, next(), false))
				}
			}
		}
		for _, route := range []string{"/auth/login", "/network/find-providers2"} {
			for _, status := range []string{"200", "500"} {
				add("urnetwork_http_requests_total", base+fmt.Sprintf(`,route="%s",status="%s"`, route, status), values(p, next(), route == "/auth/login" && p.instance == "3c"))
			}
			add("urnetwork_http_request_duration_seconds_sum", base+fmt.Sprintf(`,route="%s"`, route), values(p, next(), false))
			add("urnetwork_http_request_duration_seconds_count", base+fmt.Sprintf(`,route="%s"`, route), values(p, 20*next(), false))
		}
		for _, step := range []string{"dial", "auth"} {
			// cumulative buckets: each le holds the one below and more
			buckets := cumulativeBuckets(p.scale*3+len(step), 4)
			for i, le := range []string{"0.1", "1", "10", "+Inf"} {
				add("urnetwork_extender_activation_step_seconds_bucket", base+fmt.Sprintf(`,step="%s",le="%s"`, step, le), buckets[i])
			}
		}
		taskworker := fmt.Sprintf(`env="%s",service="taskworker",block="%s",host="%s",instance="%s"`, p.env, p.block, p.host, p.instance)
		for _, country := range []string{"US", "DE", "BR"} {
			for _, resolver := range []string{"system", "doh", "none"} {
				for _, outcome := range []string{"ok", "timeout", "error"} {
					rate := values(p, next(), country == "DE" && outcome == "ok" && p.instance == "1a")
					if country == "BR" {
						// under 100 tries an hour: the share panel leaves it out
						rate = "0+0.05x400"
					}
					add("urnetwork_url_probe_dns_attempts_total", taskworker+fmt.Sprintf(`,country="%s",resolver="%s",outcome="%s"`, country, resolver, outcome), rate)
				}
			}
		}
	}
	// a process that published no instance label, which the per-process
	// panels leave out
	add("urnetwork_http_requests_total", `env="main",service="api",block="beta",host="edge-a",route="/auth/login",status="200"`, "0+1000x400")
	add("urnetwork_url_probe_dns_attempts_total", `env="main",service="taskworker",block="beta",host="edge-a",country="US",resolver="doh",outcome="timeout"`, "0+1000x400")
	// another service's routes
	add("urnetwork_http_requests_total", `env="main",service="connect",block="beta",host="edge-a",instance="5e",route="/auth/login",status="200"`, "0+300x400")
	add("urnetwork_http_request_duration_seconds_sum", `env="main",service="connect",block="beta",host="edge-a",instance="5e",route="/auth/login"`, "0+300x400")
	add("urnetwork_http_request_duration_seconds_count", `env="main",service="connect",block="beta",host="edge-a",instance="5e",route="/auth/login"`, "0+30x400")
	return series
}

// Each recorded panel returns the series and values of the raw panel it
// replaces at the dashboards' default step (a 1m minimum interval, so
// $__interval is 1m and $__rate_interval 75s), with the template variables at
// All and at one value. The evaluation times fall on the rule evaluations, as
// the recorded samples' times do on Mimir, and past the hour the hourly rule
// needs.
func TestRecordedDashboardPanelsMatchTheirRawQueries(t *testing.T) {
	t.Parallel()
	promtool := testPromtool(t)
	directory := t.TempDir()
	if err := writeMimirRecordingRules(directory); err != nil {
		t.Fatal(err)
	}
	ruleFiles := []string{}
	for name := range readRecordingRuleFiles(t) {
		ruleFiles = append(ruleFiles, filepath.Join(directory, mimirNoAuthTenant, name))
	}
	variableSets := []map[string]string{
		{"$env": "main", "$country": ".*", "$block": ".*", "$host": ".*"},
		{"$env": "main", "$country": "DE", "$block": "beta", "$host": "edge-a"},
	}
	expand := func(expr string, variables map[string]string) string {
		replacements := []string{"$__rate_interval", "75s", "$__interval", "1m"}
		for name, value := range variables {
			replacements = append(replacements, name, value)
		}
		return strings.NewReplacer(replacements...).Replace(expr)
	}
	exprTests := []map[string]any{}
	for _, panel := range recordedPanels {
		for _, variables := range variableSets {
			raw := expand(panel.raw, variables)
			recorded := expand(panel.recorded, variables)
			if raw == recorded || !strings.Contains(recorded, ":") {
				t.Fatalf("%s reads no recorded series", panel.name)
			}
			for _, evalTime := range []string{"65m", "80m", "97m"} {
				exprTests = append(exprTests,
					// the recorded panel answers at all
					map[string]any{"expr": fmt.Sprintf("count(%s) > bool 0", recorded), "eval_time": evalTime, "exp_samples": []map[string]any{{"labels": "{}", "value": 1}}},
					// with the raw panel's series
					map[string]any{"expr": fmt.Sprintf("count(%s) - count(%s)", raw, recorded), "eval_time": evalTime, "exp_samples": []map[string]any{{"labels": "{}", "value": 0}}},
					map[string]any{"expr": fmt.Sprintf("(%s) unless (%s)", raw, recorded), "eval_time": evalTime, "exp_samples": []map[string]any{}},
					// and its values
					map[string]any{"expr": fmt.Sprintf("abs((%s) - (%s)) > 1e-9 * abs(%s) + 1e-12", raw, recorded, raw), "eval_time": evalTime, "exp_samples": []map[string]any{}},
				)
			}
		}
	}
	tests, err := yaml.Marshal(map[string]any{
		"rule_files":          ruleFiles,
		"evaluation_interval": "1m",
		"tests": []map[string]any{{
			"name":             "recorded panels",
			"interval":         "15s",
			"input_series":     recordedPanelInputSeries(),
			"promql_expr_test": exprTests,
		}},
	})
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(directory, "tests.yml"), tests, 0o600); err != nil {
		t.Fatal(err)
	}
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Minute)
	defer cancel()
	command := promtoolCommand(ctx, promtool, directory, "test", "rules", "tests.yml")
	if output, err := command.CombinedOutput(); err != nil {
		t.Fatalf("promtool: %v\n%s", err, output)
	}
}

// The recorded panels read only series that a rule records, so a renamed rule
// fails here instead of leaving a dashboard panel empty.
func TestRecordedDashboardPanelsReadOnlyRecordedSeries(t *testing.T) {
	recorded := map[string]bool{}
	for _, rules := range readRecordingRuleFiles(t) {
		for _, group := range rules.Groups {
			for _, rule := range group.Rules {
				recorded[rule.Record] = true
			}
		}
	}
	used := map[string]bool{}
	for _, panel := range recordedPanels {
		names := regexp.MustCompile(`[a-z_]+:[a-z0-9_]+:[a-z0-9]+`).FindAllString(panel.recorded, -1)
		if len(names) == 0 {
			t.Errorf("%s reads no recorded series", panel.name)
		}
		for _, name := range names {
			if !recorded[name] {
				t.Errorf("%s reads %s, which no rule records", panel.name, name)
			}
			used[name] = true
		}
	}
	for name := range recorded {
		if !used[name] {
			t.Errorf("%s is recorded for no panel", name)
		}
	}
}
