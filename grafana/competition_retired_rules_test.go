// The sim-latency competition ended on 2026-12-21. Its rules are deleted by
// alerting/competition-retired.yml, because Grafana keeps a file-provisioned
// rule whose file goes away and its API refuses to delete one.
package main

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// The eleven rules the two removed files provisioned.
var retiredCompetitionRuleUids = []string{
	"competition-artifact-archive-unready",
	"competition-runner-heartbeat-stale",
	"competition-worker-heartbeat-stale",
	"competition-grading-stalled",
	"competition-operational-errors",
	"competition-minio-capacity-warning",
	"competition-minio-capacity-critical",
	"competition-automation-closing-blocked",
	"competition-automation-receipt-lag",
	"competition-automation-capability-held",
	"competition-automation-supervisor-stale",
}

// Every retired rule is deleted in org 1, and no alerting file provisions it
// again or provisions another sim-latency rule.
func TestRetiredCompetitionRulesAreDeletedNotProvisioned(t *testing.T) {
	body, err := alertingFs.ReadFile("alerting/competition-retired.yml")
	if err != nil {
		t.Fatal(err)
	}
	var retired struct {
		ApiVersion  int `yaml:"apiVersion"`
		Groups      []any
		DeleteRules []struct {
			OrgId int    `yaml:"orgId"`
			Uid   string `yaml:"uid"`
		} `yaml:"deleteRules"`
	}
	if err := yaml.Unmarshal(body, &retired); err != nil {
		t.Fatal(err)
	}
	if retired.ApiVersion != 1 || len(retired.Groups) != 0 {
		t.Fatalf("competition-retired.yml must be apiVersion 1 with deleteRules only")
	}
	deleted := []string{}
	for _, rule := range retired.DeleteRules {
		if rule.OrgId != 1 {
			t.Errorf("%s is deleted in org %d, want 1", rule.Uid, rule.OrgId)
		}
		deleted = append(deleted, rule.Uid)
	}
	want := slices.Clone(retiredCompetitionRuleUids)
	slices.Sort(want)
	slices.Sort(deleted)
	if !slices.Equal(deleted, want) {
		t.Fatalf("deleted rules = %v, want %v", deleted, want)
	}

	entries, err := alertingFs.ReadDir("alerting")
	if err != nil {
		t.Fatal(err)
	}
	for _, entry := range entries {
		content, err := alertingFs.ReadFile("alerting/" + entry.Name())
		if err != nil {
			t.Fatal(err)
		}
		var provisioning struct {
			Groups []struct {
				Rules []struct {
					Uid    string            `yaml:"uid"`
					Labels map[string]string `yaml:"labels"`
				} `yaml:"rules"`
			} `yaml:"groups"`
		}
		if err := yaml.Unmarshal(content, &provisioning); err != nil {
			t.Fatalf("%s: %s", entry.Name(), err)
		}
		for _, group := range provisioning.Groups {
			for _, rule := range group.Rules {
				if slices.Contains(retiredCompetitionRuleUids, rule.Uid) {
					t.Errorf("%s provisions the deleted rule %s", entry.Name(), rule.Uid)
				}
				if rule.Labels["service"] == "sim-latency" || strings.HasPrefix(rule.Uid, "competition-") {
					t.Errorf("%s provisions the ended competition's rule %s", entry.Name(), rule.Uid)
				}
			}
		}
	}
}
