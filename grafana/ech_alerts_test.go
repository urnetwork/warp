package main

import (
	"strconv"
	"strings"
	"testing"
)

// The ECH rules (connect/ECH.md) are four warnings in one group, each a
// mimir query and one threshold, quiet on missing data, so a front without
// ech.yml never alerts.
func TestEchRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/ech.yml")
	group, ok := groups["ech"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 4 {
		t.Fatalf("ech group = %+v", group)
	}
	for _, c := range []struct {
		uid       string
		title     string
		threshold string
		value     float64
		forValue  string
	}{
		{uid: "ech-rejections-high", title: "EchRejectionsHigh", threshold: "gt", value: 0.2, forValue: "15m"},
		{uid: "ech-key-rotation-overdue", title: "EchKeyRotationOverdue", threshold: "gt", value: 45, forValue: "1h"},
		{uid: "ech-certificate-expiring", title: "EchCertificateExpiring", threshold: "lt", value: 21, forValue: "1h"},
		{uid: "ech-keys-uneven", title: "EchKeysUneven", threshold: "gt", value: 0, forValue: "3h"},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "ech" || rule.Labels["severity"] != "warn" {
			t.Errorf("%s title and labels = %s %v", c.uid, rule.Title, rule.Labels)
		}
		if rule.NoDataState != "OK" || rule.ExecErrState != "Error" || rule.For != c.forValue {
			t.Errorf("%s noDataState/execErrState/for = %s/%s/%s", c.uid, rule.NoDataState, rule.ExecErrState, rule.For)
		}
		if len(rule.Data) != 2 || rule.Data[0].DatasourceUID != "warp-mimir" || rule.Data[1].DatasourceUID != "__expr__" || len(rule.Data[1].Model.Conditions) != 1 {
			t.Fatalf("%s wants a mimir query and one threshold", c.uid)
		}
		evaluator := rule.Data[1].Model.Conditions[0].Evaluator
		if evaluator.Type != c.threshold || len(evaluator.Params) != 1 || evaluator.Params[0] != c.value {
			t.Errorf("%s threshold = %s %v, want %s %v", c.uid, evaluator.Type, evaluator.Params, c.threshold, c.value)
		}
		if !strings.Contains(rule.Annotations["summary"], "{{ $labels.env }}") || !strings.Contains(rule.Annotations["summary"], "{{ $values.A }}") && c.uid != "ech-keys-uneven" {
			t.Errorf("%s summary does not name the env and value: %q", c.uid, rule.Annotations["summary"])
		}
	}
}

// One front process's series of an ECH metric, as connect's stats push
// labels it.
func echAlertSeries(name string, block string, labels string) string {
	series := name + `{env="main",service="connect",block="` + block + `",host="h1",instance="i-` + block + `",job="connect"`
	if labels != "" {
		series += "," + labels
	}
	return series + "}"
}

// The rejection rule on synthetic counters at 1-minute samples, a key
// advertised on both blocks: quiet with only accepted handshakes, a small
// share of rejections and too few handshakes to judge; firing once
// rejections hold over a fifth of a busy front's handshakes for 15 minutes,
// across blocks.
func TestEchRejectionsHighEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ech.yml")["ech"], "ech-rejections-high")
	accepted := echAlertSeries("urnetwork_front_ech_handshakes_total", "g1", `transport="tcp",result="accepted"`)
	rejected := echAlertSeries("urnetwork_front_ech_handshakes_total", "g1", `transport="tcp",result="rejected"`)
	otherAccepted := echAlertSeries("urnetwork_front_ech_handshakes_total", "g2", `transport="quic",result="accepted"`)
	otherRejected := echAlertSeries("urnetwork_front_ech_handshakes_total", "g2", `transport="quic",result="rejected"`)
	advertised := echAlertSeries("urnetwork_front_ech_keys", "g1", `retry="true"`)
	otherAdvertised := echAlertSeries("urnetwork_front_ech_keys", "g2", `retry="true"`)
	cases := []promtoolAlertCase{
		{name: "only accepted", series: map[string]string{accepted: "0+60x120", rejected: "0x120", advertised: "1x120", otherAdvertised: "1x120"}, evalTime: "90m"},
		{name: "a tenth rejected", series: map[string]string{accepted: "0+54x120", rejected: "0+6x120", advertised: "1x120", otherAdvertised: "1x120"}, evalTime: "90m"},
		{name: "half rejected, too few to judge", series: map[string]string{accepted: "0+0.2x120", rejected: "0+0.2x120", advertised: "1x120", otherAdvertised: "1x120"}, evalTime: "90m"},
		{name: "half rejected", series: map[string]string{accepted: "0+30x120", rejected: "0+30x120", advertised: "1x120", otherAdvertised: "1x120"}, evalTime: "90m", fires: true},
		{name: "mostly rejected for only 10 minutes", series: map[string]string{accepted: "0+60x120", rejected: "0x80 0+300x40", advertised: "1x120", otherAdvertised: "1x120"}, evalTime: "90m"},
		{name: "rejected on another block", series: map[string]string{accepted: "0+60x120", rejected: "0x120", otherAccepted: "0+10x120", otherRejected: "0+40x120", advertised: "1x120", otherAdvertised: "1x120"}, evalTime: "90m", fires: true},
		{name: "rejected where the advertised key is missing", series: map[string]string{accepted: "0+60x120", rejected: "0x120", otherAccepted: "0x120", otherRejected: "0+40x120", advertised: "1x120", otherAdvertised: "0x120"}, evalTime: "90m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The rejection rule while no front advertises a key: ECH turned off
// (echctl retire --all) or keys loaded accepted only. Nothing can be accepted
// then, so every ECH handshake is a rejection: a client still holding a list
// from an earlier publish offers it, gets the edge's authenticated word that
// it has no ECH (a rejection with no retry configs), clears the list and
// dials without ECH. That is the rollback working, once per client, and the
// rule stays quiet however many there are, a burst of them included; the
// same rejections fire it once a front advertises a key.
func TestEchRejectionsHighQuietWhileNoKeyIsAdvertised(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ech.yml")["ech"], "ech-rejections-high")
	if !strings.Contains(rule.Data[0].Model.Expr, `urnetwork_front_ech_keys{retry="true"}`) {
		t.Errorf("ech-rejections-high does not wait for an advertised key: %s", rule.Data[0].Model.Expr)
	}
	rejected := echAlertSeries("urnetwork_front_ech_handshakes_total", "g1", `transport="tcp",result="rejected"`)
	otherRejected := echAlertSeries("urnetwork_front_ech_handshakes_total", "g2", `transport="tcp",result="rejected"`)
	advertised := func(block string) string {
		return echAlertSeries("urnetwork_front_ech_keys", block, `retry="true"`)
	}
	acceptedOnly := func(block string) string {
		return echAlertSeries("urnetwork_front_ech_keys", block, `retry="false"`)
	}
	cases := []promtoolAlertCase{
		{name: "no keys, clients clearing stale lists", series: map[string]string{rejected: "0+30x120", otherRejected: "0+10x120", advertised("g1"): "0x120", advertised("g2"): "0x120", acceptedOnly("g1"): "0x120", acceptedOnly("g2"): "0x120"}, evalTime: "90m"},
		{name: "no keys, a burst of stale lists on one block", series: map[string]string{rejected: "0x60 25 81x59", advertised("g1"): "0x120", advertised("g2"): "0x120", acceptedOnly("g1"): "0x120", acceptedOnly("g2"): "0x120"}, evalTime: "80m"},
		{name: "keys accepted only, none advertised", series: map[string]string{rejected: "0+30x120", advertised("g1"): "0x120", advertised("g2"): "0x120", acceptedOnly("g1"): "1x120", acceptedOnly("g2"): "1x120"}, evalTime: "90m"},
		{name: "a key advertised, the same rejections", series: map[string]string{rejected: "0+30x120", otherRejected: "0+10x120", advertised("g1"): "1x120", advertised("g2"): "1x120"}, evalTime: "90m", fires: true},
		{name: "a key advertised, the same burst", series: map[string]string{rejected: "0x60 25 81x59", advertised("g1"): "1x120", advertised("g2"): "1x120"}, evalTime: "80m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}

// The rotation rule at 1-hour samples: quiet for a key under 45 days old and
// without keys, firing once the newest key of the oldest front passed 45 days
// for an hour.
func TestEchKeyRotationOverdueEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ech.yml")["ech"], "ech-key-rotation-overdue")
	keyTime := echAlertSeries("urnetwork_front_ech_newest_key_timestamp_seconds", "g1", "")
	staleKeyTime := echAlertSeries("urnetwork_front_ech_newest_key_timestamp_seconds", "g2", "")
	// the samples' clock: evaluated at day 50, from 1300 hourly samples
	evalSeconds := 50 * 86400
	createdDaysBefore := func(days int) string {
		return strconv.Itoa(evalSeconds-days*86400) + "x1300"
	}
	cases := []promtoolAlertCase{
		{name: "a 10-day-old key", series: map[string]string{keyTime: createdDaysBefore(10)}, evalTime: "50d"},
		{name: "no keys", series: map[string]string{}, evalTime: "50d"},
		{name: "a 46-day-old key", series: map[string]string{keyTime: createdDaysBefore(46)}, evalTime: "50d", fires: true},
		{name: "one block still on the old key", series: map[string]string{keyTime: createdDaysBefore(3), staleKeyTime: createdDaysBefore(60)}, evalTime: "50d", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1h", map[string]string{"env": "main"}, cases)
}

// The certificate rule at 1-hour samples: quiet with 30 days left and
// without the file, firing under 21 days.
func TestEchCertificateExpiringEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ech.yml")["ech"], "ech-certificate-expiring")
	expiry := echAlertSeries("urnetwork_front_ech_certificate_expiry_timestamp_seconds", "g1", "")
	evalSeconds := 50 * 86400
	expiresInDays := func(days int) string {
		return strconv.Itoa(evalSeconds+days*86400) + "x1300"
	}
	cases := []promtoolAlertCase{
		{name: "30 days left", series: map[string]string{expiry: expiresInDays(30)}, evalTime: "50d"},
		{name: "no file", series: map[string]string{}, evalTime: "50d"},
		{name: "20 days left", series: map[string]string{expiry: expiresInDays(20)}, evalTime: "50d", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1h", map[string]string{"env": "main"}, cases)
}

// The uneven rule at 1-minute samples: quiet while every front loads the same
// keys, through a deploy that rolls a change in under three hours, and
// without ech anywhere; firing when one block stays apart for three hours.
func TestEchKeysUnevenEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/ech.yml")["ech"], "ech-keys-uneven")
	keys := func(block string) string {
		return echAlertSeries("urnetwork_front_ech_keys", block, `retry="true"`)
	}
	cases := []promtoolAlertCase{
		{name: "every front alike", series: map[string]string{keys("g1"): "1x300", keys("g2"): "1x300"}, evalTime: "290m"},
		{name: "a deploy rolls through in two hours", series: map[string]string{keys("g1"): "1x300", keys("g2"): "0x100 1x200"}, evalTime: "290m"},
		{name: "one block apart for four hours", series: map[string]string{keys("g1"): "1x300", keys("g2"): "0x300"}, evalTime: "290m", fires: true},
		{name: "no ech anywhere", series: map[string]string{keys("g1"): "0x300", keys("g2"): "0x300"}, evalTime: "290m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "retry": "true"}, cases)
}
