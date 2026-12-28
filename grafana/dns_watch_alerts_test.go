package main

import (
	"strings"
	"testing"
)

// The DNS watch rules (server taskworker/work/dns_watch.go) are one group: an
// NS, MX or SES DKIM change pages, any other change, a lasting unobserved
// check and a stopped watch warn. Each is a mimir query and one threshold,
// quiet on missing data.
func TestDnsWatchRulesShape(t *testing.T) {
	groups := loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")
	group, ok := groups["dns-watch"]
	if !ok || group.Folder != "urnetwork alerts" || group.Interval != "1m" || len(group.Rules) != 6 {
		t.Fatalf("dns-watch group = %+v", group)
	}
	for _, c := range []struct {
		uid       string
		title     string
		severity  string
		threshold string
		value     float64
		forValue  string
		labels    []string
	}{
		{uid: "dns-ns-changed", title: "DnsNsChanged", severity: "page", threshold: "gt", value: 0, forValue: "1m", labels: []string{"env", "domain", "source"}},
		{uid: "dns-mx-changed", title: "DnsMxChanged", severity: "page", threshold: "gt", value: 0, forValue: "1m", labels: []string{"env", "domain", "source"}},
		{uid: "dns-dkim-changed", title: "DnsDkimChanged", severity: "page", threshold: "gt", value: 0, forValue: "1m", labels: []string{"env", "domain", "source"}},
		{uid: "dns-record-changed", title: "DnsRecordChanged", severity: "warn", threshold: "gt", value: 0, forValue: "1m", labels: []string{"env", "domain", "record_type", "source"}},
		{uid: "dns-watch-unobserved", title: "DnsWatchUnobserved", severity: "warn", threshold: "gt", value: 0, forValue: "30m", labels: []string{"env", "domain", "source"}},
		{uid: "dns-watch-stopped", title: "DnsWatchStopped", severity: "warn", threshold: "gt", value: 0, forValue: "30m", labels: []string{"env"}},
	} {
		rule := provisionedAlertRuleByUID(t, group, c.uid)
		if rule.Title != c.title || rule.Labels["service"] != "dns-watch" || rule.Labels["severity"] != c.severity {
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
		for _, label := range c.labels {
			if !strings.Contains(rule.Annotations["summary"], "{{ $labels."+label+" }}") {
				t.Errorf("%s summary does not name the %s: %q", c.uid, label, rule.Annotations["summary"])
			}
		}
	}
}

// One taskworker's series of a DNS watch metric, as its stats push labels it.
func dnsWatchAlertSeries(name string, instance string, labels string) string {
	series := name + `{env="main",service="taskworker",block="g1",host="h1",instance="` + instance + `",job="taskworker"`
	if labels != "" {
		series += "," + labels
	}
	return series + "}"
}

func dnsWatchMismatchSeries(instance string, domain string, recordType string, source string) string {
	return dnsWatchAlertSeries("urnetwork_taskworker_dns_watch_mismatches", instance,
		`domain="`+domain+`",record_type="`+recordType+`",source="`+source+`"`)
}

// The NS rule at 1-minute samples: quiet while every check matches, for an MX
// change and without the watch; paging once an NS change holds for a minute,
// from any source and whichever taskworker exported it.
func TestDnsNsChangedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")["dns-watch"], "dns-ns-changed")
	ns := dnsWatchMismatchSeries("i-1", "ur.io", "NS", "9.9.9.9")
	mx := dnsWatchMismatchSeries("i-1", "ur.io", "MX", "9.9.9.9")
	otherNs := dnsWatchMismatchSeries("i-2", "ur.io", "NS", "9.9.9.9")
	cases := []promtoolAlertCase{
		{name: "every check matches", series: map[string]string{ns: "0x30", mx: "0x30"}, evalTime: "25m"},
		{name: "only mx changed", series: map[string]string{ns: "0x30", mx: "1x30"}, evalTime: "25m"},
		{name: "no watch", series: map[string]string{}, evalTime: "25m"},
		{name: "ns changed", series: map[string]string{ns: "0x10 1x20", mx: "0x30"}, evalTime: "25m", fires: true},
		{name: "ns changed for under a minute", series: map[string]string{ns: "0x24 1x6"}, evalTime: "25m"},
		{name: "changed in another taskworker's run", series: map[string]string{ns: "0x30", otherNs: "0x10 1x20"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "ur.io", "source": "9.9.9.9"}, cases)
}

// The MX rule pages on an MX change alone.
func TestDnsMxChangedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")["dns-watch"], "dns-mx-changed")
	ns := dnsWatchMismatchSeries("i-1", "ur.xyz", "NS", "authoritative")
	mx := dnsWatchMismatchSeries("i-1", "ur.xyz", "MX", "authoritative")
	cases := []promtoolAlertCase{
		{name: "every check matches", series: map[string]string{ns: "0x30", mx: "0x30"}, evalTime: "25m"},
		{name: "only ns changed", series: map[string]string{ns: "1x30", mx: "0x30"}, evalTime: "25m"},
		{name: "mx changed", series: map[string]string{ns: "0x30", mx: "0x10 1x20"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "ur.xyz", "source": "authoritative"}, cases)
}

// The DKIM rule pages on a missing or repointed SES DKIM CNAME alone, from
// any source: not on a key name's CNAME, not for under a minute.
func TestDnsDkimChangedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")["dns-watch"], "dns-dkim-changed")
	dkim := dnsWatchMismatchSeries("i-1", "ur.io", "DKIM", "authoritative")
	cname := dnsWatchMismatchSeries("i-1", "ur.io", "CNAME", "authoritative")
	mx := dnsWatchMismatchSeries("i-1", "ur.io", "MX", "authoritative")
	cases := []promtoolAlertCase{
		{name: "every check matches", series: map[string]string{dkim: "0x30", cname: "0x30"}, evalTime: "25m"},
		{name: "only a key name's cname changed", series: map[string]string{dkim: "0x30", cname: "1x30"}, evalTime: "25m"},
		{name: "only mx changed", series: map[string]string{dkim: "0x30", mx: "1x30"}, evalTime: "25m"},
		{name: "no watch", series: map[string]string{}, evalTime: "25m"},
		{name: "a dkim cname gone", series: map[string]string{dkim: "0x10 1x20", cname: "0x30"}, evalTime: "25m", fires: true},
		{name: "a dkim cname gone for under a minute", series: map[string]string{dkim: "0x24 1x6"}, evalTime: "25m"},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "ur.io", "source": "authoritative"}, cases)
}

// The other-records rule warns on an A, AAAA, CNAME, CAA, DS or HTTPS change,
// labeled with its type, and leaves NS, MX and DKIM to the paging rules.
func TestDnsRecordChangedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")["dns-watch"], "dns-record-changed")
	address := dnsWatchMismatchSeries("i-1", "ur.io", "A", "8.8.8.8")
	ns := dnsWatchMismatchSeries("i-1", "ur.io", "NS", "8.8.8.8")
	mx := dnsWatchMismatchSeries("i-1", "ur.io", "MX", "8.8.8.8")
	dkim := dnsWatchMismatchSeries("i-1", "ur.io", "DKIM", "8.8.8.8")
	cases := []promtoolAlertCase{
		{name: "every check matches", series: map[string]string{address: "0x30", ns: "0x30"}, evalTime: "25m"},
		{name: "ns and mx changed", series: map[string]string{address: "0x30", ns: "1x30", mx: "1x30"}, evalTime: "25m"},
		{name: "a dkim cname changed", series: map[string]string{address: "0x30", dkim: "1x30"}, evalTime: "25m"},
		{name: "an address changed", series: map[string]string{address: "0x10 2x20", ns: "0x30"}, evalTime: "25m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "ur.io", "record_type": "A", "source": "8.8.8.8"}, cases)
}

// The unobserved rule warns once a source has left a domain's checks
// unjudged for 30 minutes, not for a shorter outage.
func TestDnsWatchUnobservedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")["dns-watch"], "dns-watch-unobserved")
	unobserved := dnsWatchAlertSeries("urnetwork_taskworker_dns_watch_unobserved", "i-1", `domain="ur.io",record_type="NS",source="authoritative"`)
	cases := []promtoolAlertCase{
		{name: "everything observed", series: map[string]string{unobserved: "0x60"}, evalTime: "55m"},
		{name: "unobserved for 20 minutes", series: map[string]string{unobserved: "0x35 1x25"}, evalTime: "55m"},
		{name: "unobserved for 40 minutes", series: map[string]string{unobserved: "0x15 1x45"}, evalTime: "55m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main", "domain": "ur.io", "source": "authoritative"}, cases)
}

// The stopped rule warns once main has had no run for 30 minutes: quiet while
// runs are exported, and while the last one is recent.
func TestDnsWatchStoppedEvaluate(t *testing.T) {
	t.Parallel()
	rule := provisionedAlertRuleByUID(t, loadProvisionedAlertGroups(t, "alerting/dns-watch.yml")["dns-watch"], "dns-watch-stopped")
	runTimestamp := dnsWatchAlertSeries("urnetwork_taskworker_dns_watch_run_timestamp_seconds", "i-1", "")
	testRunTimestamp := strings.Replace(runTimestamp, `env="main"`, `env="test"`, 1)
	cases := []promtoolAlertCase{
		{name: "running", series: map[string]string{runTimestamp: "0+60x60"}, evalTime: "55m"},
		{name: "stopped 25 minutes ago", series: map[string]string{runTimestamp: "0+60x30"}, evalTime: "55m"},
		{name: "stopped 45 minutes ago", series: map[string]string{runTimestamp: "0+60x10"}, evalTime: "55m", fires: true},
		{name: "never ran in main", series: map[string]string{testRunTimestamp: "0+60x60"}, evalTime: "55m", fires: true},
	}
	evaluateAlertRuleWithPromtool(t, rule, "1m", map[string]string{"env": "main"}, cases)
}
