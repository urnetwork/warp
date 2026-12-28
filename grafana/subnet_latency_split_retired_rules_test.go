// The test of the latency split on half the subnets is over. Its rules are
// deleted by alerting/subnet-latency-split-retired.yml, because Grafana keeps
// a file-provisioned rule whose file goes away.
package main

import (
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
)

// Every rule of the test is deleted in org 1, and no alerting file provisions
// one again or reads the metrics the server no longer exports.
func TestRetiredSubnetLatencySplitRulesAreDeletedNotProvisioned(t *testing.T) {
	want := []string{
		"subnet-latency-split-capacity",
		"subnet-latency-split-latency",
		"subnet-latency-split-success",
	}
	body, err := alertingFs.ReadFile("alerting/subnet-latency-split-retired.yml")
	if err != nil {
		t.Fatal(err)
	}
	var retired struct {
		ApiVersion  int   `yaml:"apiVersion"`
		Groups      []any `yaml:"groups"`
		DeleteRules []struct {
			OrgId int    `yaml:"orgId"`
			Uid   string `yaml:"uid"`
		} `yaml:"deleteRules"`
	}
	if err := yaml.Unmarshal(body, &retired); err != nil {
		t.Fatal(err)
	}
	if retired.ApiVersion != 1 || len(retired.Groups) != 0 {
		t.Fatalf("subnet-latency-split-retired.yml must be apiVersion 1 with deleteRules only")
	}
	deleted := []string{}
	for _, rule := range retired.DeleteRules {
		if rule.OrgId != 1 {
			t.Errorf("%s is deleted in org %d, want 1", rule.Uid, rule.OrgId)
		}
		deleted = append(deleted, rule.Uid)
	}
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
		for _, metric := range []string{"urnetwork_subnet_latency_shadow_", "urnetwork_subnet_latency_split_arm_"} {
			if strings.Contains(string(content), metric) {
				t.Errorf("%s reads %s, which the server no longer exports", entry.Name(), metric)
			}
		}
		if entry.Name() == "subnet-latency-split-retired.yml" {
			continue
		}
		for _, uid := range want {
			if strings.Contains(string(content), uid) {
				t.Errorf("%s names the deleted rule %s", entry.Name(), uid)
			}
		}
	}
}
