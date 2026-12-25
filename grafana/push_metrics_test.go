package main

// The front's metrics of the stats pushes: counted by job class and reason,
// sized, and by process only as a number.

import (
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang/snappy"
	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/encoding/protowire"
)

type testMetricFamilies []*dto.MetricFamily

// The metric of a family with exactly these label pairs.
func (self testMetricFamilies) metric(name string, labelPairs ...string) *dto.Metric {
	for _, metricFamily := range self {
		if metricFamily.GetName() != name {
			continue
		}
		for _, metric := range metricFamily.GetMetric() {
			if len(metric.GetLabel())*2 != len(labelPairs) {
				continue
			}
			matches := true
			for i, label := range metric.GetLabel() {
				if label.GetName() != labelPairs[2*i] || label.GetValue() != labelPairs[2*i+1] {
					matches = false
				}
			}
			if matches {
				return metric
			}
		}
	}
	return nil
}

// The value of a series, -1 without one.
func (self testMetricFamilies) value(name string, labelPairs ...string) float64 {
	metric := self.metric(name, labelPairs...)
	if metric == nil {
		return -1
	}
	if counter := metric.GetCounter(); counter != nil {
		return counter.GetValue()
	}
	return metric.GetGauge().GetValue()
}

// The names the front writes once a push was accepted and one refused.
func testFrontMetricNames() map[string]bool {
	metrics := newStatsPushMetrics(defaultStatsPushSettings())
	now := time.Unix(1796263200, 0)
	metrics.observe(testPush("taskworker", "g1", "h1", "i1", 100, 10, ""), now)
	metrics.observe(testPush("taskworker", "g1", "h1", "i1", 100, 10, statsPushReasonBodyTooLarge), now)
	names := map[string]bool{}
	for _, metricFamily := range metrics.metricFamilies(now) {
		names[metricFamily.GetName()] = true
	}
	return names
}

func testPush(job string, block string, host string, instance string, bodyBytes int64, seriesCount int, reason string) *statsPush {
	push := newStatsPush(map[string]string{"job": job, "block": block, "host": host, "instance": instance, "env": "test"}, bodyBytes)
	push.seriesCount = seriesCount
	push.reason = reason
	return push
}

// Each push counts once, accepted or under its reason, by job class. A class
// has every reason from its first push on, so an increase sees the first
// refusal.
func TestStatsPushMetricsCountByJobClassAndReason(t *testing.T) {
	metrics := newStatsPushMetrics(defaultStatsPushSettings())
	now := time.Unix(1796263200, 0)
	metrics.observe(testPush("taskworker", "g1", "h1", "i1", 100, 10, ""), now)
	families := testMetricFamilies(metrics.metricFamilies(now))
	for _, reason := range statsPushReasons {
		if count := families.value("urnetwork_stats_push_rejected_total", "job_class", "taskworker", "reason", reason); count != 0 {
			t.Errorf("reason %s before a refusal = %v, want a zero series", reason, count)
		}
	}
	for range 3 {
		metrics.observe(testPush("taskworker", "g1", "h1", "i1", 100, 10, "rate-limit"), now)
	}
	metrics.observe(testPush("api", "g1", "h1", "i2", 50, 5, ""), now)
	families = metrics.metricFamilies(now)
	for _, want := range []struct {
		name       string
		labelPairs []string
		value      float64
	}{
		{"urnetwork_stats_push_accepted_total", []string{"job_class", "taskworker"}, 1},
		{"urnetwork_stats_push_accepted_total", []string{"job_class", "api"}, 1},
		{"urnetwork_stats_push_rejected_total", []string{"job_class", "taskworker", "reason", "rate-limit"}, 3},
		{"urnetwork_stats_push_rejected_total", []string{"job_class", "api", "reason", "rate-limit"}, 0},
		{"urnetwork_stats_push_body_limit_bytes", nil, 16 * 1024 * 1024},
	} {
		if value := families.value(want.name, want.labelPairs...); value != want.value {
			t.Errorf("%s%v = %v, want %v", want.name, want.labelPairs, value, want.value)
		}
	}
}

// No label value names a process: a host or an instance is no label, a job that
// is no service is other, and a block that does not look like one is other.
func TestStatsPushMetricsNameNoProcess(t *testing.T) {
	metrics := newStatsPushMetrics(defaultStatsPushSettings())
	now := time.Unix(1796263200, 0)
	for _, block := range []string{"g1", "beta", "private block", "customer-7d1f", "", strings.Repeat("g", 40)} {
		metrics.observe(testPush("private-job", block, "host-private", "instance-private", 100, 10, "parse"), now)
		metrics.observe(testPush("taskworker", block, "host-private", "instance-private", 100, 10, ""), now)
	}
	allowed := map[string]bool{"taskworker": true, "other": true, "g1": true, "beta": true}
	for _, reason := range statsPushReasons {
		allowed[reason] = true
	}
	for _, metricFamily := range metrics.metricFamilies(now) {
		for _, metric := range metricFamily.GetMetric() {
			for _, label := range metric.GetLabel() {
				if !allowed[label.GetValue()] {
					t.Errorf("%s has %s=%q", metricFamily.GetName(), label.GetName(), label.GetValue())
				}
			}
		}
	}
}

// The largest push of a job class is kept for at least one window and at most
// two, refused ones included, and each class has its own.
func TestStatsPushPeaksKeepTheLargestPushOfTheWindow(t *testing.T) {
	settings := defaultStatsPushSettings()
	metrics := newStatsPushMetrics(settings)
	start := time.Unix(0, 0).Add(1000 * settings.PeakWindow)
	metrics.observe(testPush("taskworker", "g1", "h1", "i1", 4000, 40, ""), start)
	metrics.observe(testPush("taskworker", "g1", "h1", "i1", 17000, 0, statsPushReasonBodyTooLarge), start.Add(time.Minute))
	metrics.observe(testPush("api", "g1", "h1", "i2", 900, 9, ""), start.Add(time.Minute))
	sizes := func(now time.Time, jobClass string) [2]float64 {
		families := testMetricFamilies(metrics.metricFamilies(now))
		return [2]float64{
			families.value("urnetwork_stats_push_body_bytes", "job_class", jobClass),
			families.value("urnetwork_stats_push_series", "job_class", jobClass),
		}
	}
	for _, c := range []struct {
		now      time.Time
		jobClass string
		want     [2]float64
	}{
		{start.Add(2 * time.Minute), "taskworker", [2]float64{17000, 40}},
		{start.Add(2 * time.Minute), "api", [2]float64{900, 9}},
		// the next window still names it, the one after does not
		{start.Add(settings.PeakWindow + time.Minute), "taskworker", [2]float64{17000, 40}},
		{start.Add(2*settings.PeakWindow + time.Minute), "taskworker", [2]float64{0, 0}},
	} {
		if got := sizes(c.now, c.jobClass); got != c.want {
			t.Errorf("%s at +%s: body and series = %v, want %v", c.jobClass, c.now.Sub(start), got, c.want)
		}
	}
	// a window with no push between two others is not skipped over
	metrics.observe(testPush("api", "g1", "h1", "i2", 800, 8, ""), start.Add(4*settings.PeakWindow))
	if got := sizes(start.Add(4*settings.PeakWindow), "api"); got != [2]float64{800, 8} {
		t.Errorf("after an idle window: %v", got)
	}
}

// A process whose every push is refused for 5 minutes is refused; one that has
// a push accepted now and then is not, nor is one that stopped pushing, and
// the count is by job class and block.
func TestStatsPushRefusedSourcesAreTheBlindProcesses(t *testing.T) {
	settings := defaultStatsPushSettings()
	metrics := newStatsPushMetrics(settings)
	start := time.Unix(1796263200, 0)
	push := func(elapsed time.Duration, instance string, reason string) {
		metrics.observe(testPush("taskworker", "g1", "h1", instance, 100, 10, reason), start.Add(elapsed))
	}
	counts := func(elapsed time.Duration) [2]float64 {
		families := testMetricFamilies(metrics.metricFamilies(start.Add(elapsed)))
		return [2]float64{
			families.value("urnetwork_stats_push_sources", "job_class", "taskworker", "source_block", "g1"),
			families.value("urnetwork_stats_push_refused_sources", "job_class", "taskworker", "source_block", "g1"),
		}
	}
	for elapsed := time.Duration(0); elapsed <= 10*time.Minute; elapsed += 15 * time.Second {
		// refused from the start, refused after two minutes, refused in turn,
		// and one that stops at four minutes
		push(elapsed, "blind", statsPushReasonBodyTooLarge)
		if elapsed < 2*time.Minute {
			push(elapsed, "goes-blind", "")
		} else {
			push(elapsed, "goes-blind", statsPushReasonBodyTooLarge)
		}
		if elapsed%time.Minute == 0 {
			push(elapsed, "limited", "")
		} else {
			push(elapsed, "limited", "rate-limit")
		}
		if elapsed <= 4*time.Minute {
			push(elapsed, "stopped", statsPushReasonBodyTooLarge)
		}
		want := [2]float64{4, 0}
		switch {
		case settings.SourceIdleTimeout+4*time.Minute <= elapsed:
			want[0] = 3
		}
		switch {
		// the last accepted push of goes-blind was at 1m45s
		case 1*time.Minute+45*time.Second+settings.SourceRefusedTimeout <= elapsed:
			want[1] = 2
		case 5*time.Minute <= elapsed && elapsed < settings.SourceIdleTimeout+4*time.Minute:
			// blind, and stopped until it is idle
			want[1] = 2
		case settings.SourceRefusedTimeout <= elapsed:
			want[1] = 1
		}
		if got := counts(elapsed); got != want {
			t.Fatalf("at %s: sources and refused = %v, want %v", elapsed, got, want)
		}
	}
	// one accepted push ends it
	push(10*time.Minute+15*time.Second, "blind", "")
	if got := counts(10*time.Minute + 15*time.Second); got != [2]float64{3, 1} {
		t.Errorf("after an accepted push: %v", got)
	}
}

// The processes followed are bounded, and one that stops makes room.
func TestStatsPushSourcesAreBounded(t *testing.T) {
	settings := defaultStatsPushSettings()
	settings.MaxSources = 8
	metrics := newStatsPushMetrics(settings)
	start := time.Unix(1796263200, 0)
	for i := range 100 {
		metrics.observe(testPush("taskworker", "g1", "h1", fmt.Sprintf("i%d", i), 100, 10, ""), start)
	}
	families := testMetricFamilies(metrics.metricFamilies(start))
	if count := families.value("urnetwork_stats_push_sources", "job_class", "taskworker", "source_block", "g1"); count != 8 {
		t.Errorf("%v sources followed, want 8", count)
	}
	if count := families.value("urnetwork_stats_push_accepted_total", "job_class", "taskworker"); count != 100 {
		t.Errorf("%v pushes counted, want 100", count)
	}
	later := start.Add(settings.SourceIdleTimeout)
	metrics.metricFamilies(later)
	metrics.observe(testPush("api", "g2", "h1", "new", 100, 10, ""), later)
	if count := testMetricFamilies(metrics.metricFamilies(later)).value("urnetwork_stats_push_sources", "job_class", "api", "source_block", "g2"); count != 1 {
		t.Errorf("a source after the others stopped: %v, want 1", count)
	}
}

// The front writes its metrics to its own mimir as series of job grafana with
// the labels the services key theirs by, and says when mimir refuses them.
func TestFrontMetricsAreWrittenToMimir(t *testing.T) {
	status := http.StatusOK
	written := make(chan []byte, 1)
	mimir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		compressed, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read: %s", err)
		}
		if r.URL.Path != "/api/v1/push" || r.Header.Get("Content-Encoding") != "snappy" {
			t.Errorf("remote write to %s as %s", r.URL.Path, r.Header.Get("Content-Encoding"))
		}
		writeRequest, err := snappy.Decode(nil, compressed)
		if err != nil {
			t.Errorf("decode: %s", err)
		}
		written <- writeRequest
		w.WriteHeader(status)
	}))
	defer mimir.Close()
	mimirUrl, err := url.Parse(mimir.URL)
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("WARP_BLOCK", "g1")
	handler := newStatsPushHandler(mimirUrl)
	now := time.Unix(1796263200, 0)
	handler.metrics.observe(testPush("taskworker", "g1", "host-private", "instance-private", 17000, 0, statsPushReasonBodyTooLarge), now)

	labels := frontMetricsLabels("test", "h1")
	if err := handler.publishMetrics(t.Context(), labels, now); err != nil {
		t.Fatal(err)
	}
	series := testWrittenSeries(t, <-written)
	found := false
	for _, seriesLabels := range series {
		if seriesLabels["job"] != "grafana" || seriesLabels["service"] != "grafana" || seriesLabels["env"] != "test" ||
			seriesLabels["block"] != "g1" || seriesLabels["host"] != "h1" || len(seriesLabels["instance"]) != 8 {
			t.Errorf("series labels = %v", seriesLabels)
		}
		if seriesLabels["__name__"] == "urnetwork_stats_push_rejected_total" && seriesLabels["job_class"] == "taskworker" && seriesLabels["reason"] == "body-too-large" {
			found = true
		}
	}
	if !found {
		t.Errorf("the refusal is not written: %v", series)
	}
	if other := frontMetricsLabels("test", "h1"); other["instance"] == labels["instance"] {
		t.Errorf("two processes share instance %s", other["instance"])
	}

	status = http.StatusTooManyRequests
	if err := handler.publishMetrics(t.Context(), labels, now); err == nil {
		t.Error("a write mimir refused is no error")
	}
	<-written
}

// The label sets of an encoded prompb.WriteRequest.
func testWrittenSeries(t *testing.T, writeRequest []byte) []map[string]string {
	t.Helper()
	series := []map[string]string{}
	for 0 < len(writeRequest) {
		_, _, n := protowire.ConsumeTag(writeRequest)
		writeRequest = writeRequest[n:]
		tsBytes, n := protowire.ConsumeBytes(writeRequest)
		if n < 0 {
			t.Fatal(protowire.ParseError(n))
		}
		writeRequest = writeRequest[n:]
		labels := map[string]string{}
		for 0 < len(tsBytes) {
			fieldNumber, _, n := protowire.ConsumeTag(tsBytes)
			tsBytes = tsBytes[n:]
			fieldBytes, n := protowire.ConsumeBytes(tsBytes)
			if n < 0 {
				t.Fatal(protowire.ParseError(n))
			}
			tsBytes = tsBytes[n:]
			if fieldNumber != 1 {
				continue
			}
			pair := []string{}
			for 0 < len(fieldBytes) {
				_, _, n := protowire.ConsumeTag(fieldBytes)
				fieldBytes = fieldBytes[n:]
				value, n := protowire.ConsumeString(fieldBytes)
				if n < 0 {
					t.Fatal(protowire.ParseError(n))
				}
				fieldBytes = fieldBytes[n:]
				pair = append(pair, value)
			}
			labels[pair[0]] = pair[1]
		}
		series = append(series, labels)
	}
	return series
}
