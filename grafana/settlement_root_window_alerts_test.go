package main

import (
	"regexp"
	"testing"
)

// The settlement v2 commit window is each epoch's own, read from its
// coordinator policy: 1,200 blocks (about 4 hours) until the owner Safe widens
// it from a later epoch (owner 2026-12-14: 14,400 blocks, two days). The rules
// already follow the window through the server's deadline and window series;
// what an on-call reader is told must not say it closes at a fixed 4 hours.
// Before 2026-12-14 two summaries did: SnEpochCommitAttemptsFailing ("4 hours
// after the epoch's end") and StLedgerV2CommitWindowAtRisk ("about four hours
// after it opened").
func TestSettlementAlertSummariesNameNoFixedRootWindow(t *testing.T) {
	fixed := regexp.MustCompile(`(?i)\b(4|four|three) hours\b|1,200`)
	for path, group := range map[string]string{
		"alerting/sn-epoch-steps.yml": "sn-epoch-steps",
		"alerting/st-ledger-v2.yml":   "st-ledger-v2",
	} {
		groups := loadProvisionedAlertGroups(t, path)
		rules := groups[group].Rules
		if len(rules) == 0 {
			t.Fatalf("%s has no rules in group %s", path, group)
		}
		for _, rule := range rules {
			if summary := rule.Annotations["summary"]; fixed.MatchString(summary) {
				t.Errorf("%s %s says the commit window has a fixed length: %q", path, rule.UID, summary)
			}
		}
	}
}
