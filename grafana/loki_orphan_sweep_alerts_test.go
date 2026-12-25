package main

import (
	"strconv"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The Loki orphan sweep rules (xops files/minio/loki-orphan-sweep.py) are two
// warnings in one group, each a mimir query and one threshold, quiet on
// missing data, so they wait for the sweeper's first textfile.
func TestLokiOrphanSweepRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/loki-orphan-sweep.yml")
	group, ok := groups["loki-orphan-sweep"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "5m" || len(group.Rules) != 2 {
		t.Fatalf("loki-orphan-sweep group = %+v", group)
	}
	for _, c := range []struct {
		uid      string
		title    string
		value    float64
		forValue string
	}{
		{uid: "loki-chunks-past-retention", title: "LokiChunksPastRetention", value: 48, forValue: "1h"},
		{uid: "loki-orphan-sweep-stale", title: "LokiOrphanSweepStale", value: 30, forValue: "30m"},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "loki-orphan-sweep" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != "gt" || len(evaluator.Params) != 1 || evaluator.Params[0] != c.value {
			t.Errorf("%s threshold = %s %v, want gt %v", c.uid, evaluator.Type, evaluator.Params, c.value)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.env }}") || !strings.Contains(rule.Data[0].Model.Expr, `env="main"`) {
			t.Errorf("%s does not read and name env main", c.uid)
		}
	}
}

// edge-5's textfile series of a sweep metric, as its Fluent Bit labels it.
func lokiOrphanSweepAlertSeries(name string) string {
	return name + `{env="main",host="by-us-fmt-5-edge-5",job="node"}`
}

// The past-retention rule at 1-minute samples, in hours past the 168h
// retention: quiet for an oldest chunk an index period and the compactor's lag
// past it (28 hours) and before the sweeper is installed; warning for the
// orphans of 2026-10-30 to 11-08 (about 40 days old on 12-09).
func TestLokiChunksPastRetentionEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/loki-orphan-sweep.yml")["loki-orphan-sweep"], "loki-chunks-past-retention")
	age := lokiOrphanSweepAlertSeries("urnetwork_loki_orphan_sweep_oldest_chunk_age_seconds")
	retention := lokiOrphanSweepAlertSeries("urnetwork_loki_orphan_sweep_retention_seconds")
	hours := func(value int) string { return strconv.Itoa(value*3600) + "x120" }
	cases := []promtoolAlertCase{
		{name: "an index period and the compactor's lag past", series: map[string]string{age: hours(168 + 28), retention: hours(168)}, evalTime: "100m"},
		{name: "not installed", series: map[string]string{}, evalTime: "100m"},
		{name: "the October orphans", series: map[string]string{age: hours(40 * 24), retention: hours(168)}, evalTime: "100m", fires: true},
		{name: "past 48 hours for half an hour", series: map[string]string{age: strconv.Itoa(196*3600) + "x70 " + strconv.Itoa(220*3600) + "x50", retention: hours(168)}, evalTime: "100m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The stale rule warns once the newest successful sweep is over 30 hours old,
// and is quiet before the first one.
func TestLokiOrphanSweepStaleEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/loki-orphan-sweep.yml")["loki-orphan-sweep"], "loki-orphan-sweep-stale")
	success := lokiOrphanSweepAlertSeries("urnetwork_loki_orphan_sweep_last_success_timestamp_seconds")
	// evaluated at 40 hours, from 2400 minute samples
	evalSeconds := 40 * 3600
	sweptHoursBefore := func(hours int) string {
		return strconv.Itoa(evalSeconds-hours*3600) + "x2400"
	}
	cases := []promtoolAlertCase{
		{name: "swept 5 hours ago", series: map[string]string{success: sweptHoursBefore(5)}, evalTime: "40h"},
		{name: "not installed", series: map[string]string{}, evalTime: "40h"},
		{name: "no success for 31 hours", series: map[string]string{success: sweptHoursBefore(31)}, evalTime: "40h", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The orphan sweeper in xops (files/minio/loki-orphan-sweep.py, its defaults
// and playbook-minio-clusters.yml's arguments) reads the bucket as this config
// lays it out: one TSDB schema whose index tables are index_<day number>, one
// per 24h, and the single tenant "fake" of a Loki without auth. It deletes a
// chunk only when no table of the periods it spans exists, so a change here
// must change the sweeper first.
func TestLokiIndexLayoutIsTheOrphanSweepers(t *testing.T) {
	hostSettings := &HostSettings{Routes: map[string]string{"edge-a": "192.0.2.10", "minio": "192.0.2.20"}}
	grafanaConfig := &GrafanaConfig{
		Minio: &MinioConfig{Hostname: "minio", Bucket: "loki"},
		Loki:  &LokiConfig{ReplicationFactor: 3, Retention: "168h"},
	}
	rendered, err := yaml.Marshal(lokiChildConfig("edge-a", "192.0.2.10", 3101, 16490, 16492, hostSettings, []string{"edge-a"}, grafanaConfig))
	if err != nil {
		t.Fatal(err)
	}
	var document struct {
		AuthEnabled  bool `yaml:"auth_enabled"`
		SchemaConfig struct {
			Configs []struct {
				Store       string `yaml:"store"`
				ObjectStore string `yaml:"object_store"`
				Index       struct {
					Prefix string `yaml:"prefix"`
					Period string `yaml:"period"`
				} `yaml:"index"`
			} `yaml:"configs"`
		} `yaml:"schema_config"`
		LimitsConfig struct {
			RetentionPeriod string `yaml:"retention_period"`
		} `yaml:"limits_config"`
	}
	if err := yaml.Unmarshal(rendered, &document); err != nil {
		t.Fatal(err)
	}
	configs := document.SchemaConfig.Configs
	if document.AuthEnabled || len(configs) != 1 || configs[0].Store != "tsdb" || configs[0].ObjectStore != "s3" || configs[0].Index.Prefix != "index_" || configs[0].Index.Period != "24h" {
		t.Fatalf("the index layout changed (auth %t, schema %+v): change xops files/minio/loki-orphan-sweep.py and its playbook arguments first", document.AuthEnabled, configs)
	}
	if document.LimitsConfig.RetentionPeriod != "168h" || defaultRetention != "744h" {
		t.Fatalf("retention %q, default %q: the playbook passes grafana.yml's loki.retention, else 744h", document.LimitsConfig.RetentionPeriod, defaultRetention)
	}
}
