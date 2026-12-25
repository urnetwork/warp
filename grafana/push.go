package main

// stats push receiver.
// implements the pushgateway push api surface
// (PUT/POST /metrics/job/<job>[/<label>/<value>...], exposition format body)
// and forwards the metrics to mimir as prometheus remote write,
// stamped with the receive time.
// services push with the standard prometheus client push package
// (see server/grafana.go in the server repo).
// unlike a pushgateway, nothing is stored here: series go stale in mimir
// when a service stops pushing
//
// a push is one process's whole registry, so a refused push is every metric of
// that process. The front therefore says why it refused one, to the process
// and in its own metrics, and counts how large the pushes are (push_metrics.go,
// which alerting/stats-push.yml reads).

import (
	"bytes"
	"context"
	"encoding/base64"
	"errors"
	"fmt"
	"io"
	"math"
	"mime"
	"net/http"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"github.com/golang/snappy"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"google.golang.org/protobuf/encoding/protowire"

	"github.com/urnetwork/warp"
)

const (
	maxMimirRejectionBodyBytes  = 4 * 1024
	maxRejectedFamilyClassCount = 16
)

// The limits of the stats push receiver and the windows of its metrics.
type statsPushSettings struct {
	// The largest push body, in bytes of the format the client sends (the
	// services send length-delimited protobuf). The only limit on a push: the
	// routes do not bound its body a second time. On 2026-12-03 the last
	// taskworker push accepted was 49,447 series in 3.94 MiB, 84 bytes a
	// series (5.08 MiB as text); the next was over the 4 MiB the routes then
	// admitted, and nine of ten taskworkers had no metrics. The largest push
	// of another service was an api process's, 1.1 MiB. 16 MiB is four of
	// that taskworker push, about 195,000 series. The server repo's
	// grafana.go states the same limit for its registry tests.
	MaxBodyBytes int64
	// The bodies being decoded and forwarded at once, in bytes, over every
	// push of this front. It is what bounds the front's memory: a push in
	// progress holds about 12 times its body (its families, the remote write
	// made of them and the compressed copy). The pushes of a host's processes,
	// all at once, are under 20 MiB of bodies. A push that does not fit is
	// answered 503 at once; its process pushes again 15 seconds later.
	MaxInflightBodyBytes int64
	// How often the front writes its own metrics to mimir, as often as the
	// services push theirs.
	PublishInterval time.Duration
	// How long the largest push of a job class is remembered. At most twice
	// this, and at least this.
	PeakWindow time.Duration
	// A source (one process) with no push for this long no longer pushes.
	SourceIdleTimeout time.Duration
	// A source that still pushes and had none accepted for this long is
	// refused.
	SourceRefusedTimeout time.Duration
	// The sources followed at once. A host has tens of processes, twice that
	// through a deploy. A source over the cap is served and not followed.
	MaxSources int
}

func defaultStatsPushSettings() *statsPushSettings {
	return &statsPushSettings{
		MaxBodyBytes:         16 * 1024 * 1024,
		MaxInflightBodyBytes: 64 * 1024 * 1024,
		PublishInterval:      15 * time.Second,
		PeakWindow:           5 * time.Minute,
		SourceIdleTimeout:    2 * time.Minute,
		SourceRefusedTimeout: 5 * time.Minute,
		MaxSources:           1024,
	}
}

// Job labels of the services that push here. A rejection diagnostic names only
// these; any other caller-chosen label is logged as "other".
var statsPushJobClasses = map[string]struct{}{
	"alt": {}, "api": {}, "app": {}, "config-updater": {}, "connect": {},
	"gossip": {}, "grafana": {}, "lb": {}, "mcp": {}, "mmm": {}, "proxy": {},
	"taskworker": {}, "web": {},
}

// Mimir 3.1.1 (a3d6c90f25) exposes these immutable error IDs in fixed
// distributor/ingester messages. Anchored structure prevents an echoed caller
// label from impersonating a capacity error. Unknown revisions fail untyped.
// The ingester samples its series-limit errors (-ingester.error-sample-rate,
// 10 by default) and appends the rate, " (sampled 1/10)", to the error it
// returns, so the distributor's body ends with it.
var (
	mimirSeriesLimitBodyRe    = regexp.MustCompile(`^(?:(?:send data to ingesters: )?failed pushing to ingester [^[:space:]]+: )?(?:user=[^[:space:]:]+: )?per-user series limit of [1-9][0-9]* exceeded \(err-mimir-max-series-per-user\)\. To adjust the related per-tenant limit, configure -ingester\.max-global-series-per-user, or contact your service administrator\.(?: \(sampled 1/[1-9][0-9]*\))?$`)
	mimirIngestionRateBodyRe  = regexp.MustCompile(`^the request has been rejected because the tenant exceeded the ingestion rate limit, set to [0-9]+(?:\.[0-9]+)?(?:[eE][+-]?[0-9]+)? items/s with a maximum allowed burst of [0-9]+\. This limit is applied on the total number of samples, exemplars and metadata received across all distributors \(err-mimir-tenant-max-ingestion-rate\)\. To adjust the related per-tenant limits, configure -distributor\.ingestion-rate-limit and -distributor\.ingestion-burst-size, or contact your service administrator\.$`)
	mimirIngestionBurstBodyRe = regexp.MustCompile(`^the request has been rejected because the tenant exceeded the ingestion burst size limit, set to [0-9]+, with [0-9]+ items\. This limit is applied on the total number of samples, exemplars and metadata received across all distributors \(err-mimir-tenant-max-ingestion-rate\)\. To adjust the related per-tenant limit, configure -distributor\.ingestion-burst-size, or contact your service administrator\.$`)
)

type statsPushHandler struct {
	mimirPushUrl string
	httpClient   *http.Client
	settings     *statsPushSettings
	metrics      *statsPushMetrics
	inflight     *pushByteBudget
}

func newStatsPushHandler(mimirUrl *url.URL) *statsPushHandler {
	return newStatsPushHandlerWithSettings(mimirUrl, defaultStatsPushSettings())
}

func newStatsPushHandlerWithSettings(mimirUrl *url.URL, settings *statsPushSettings) *statsPushHandler {
	return &statsPushHandler{
		mimirPushUrl: mimirUrl.JoinPath("/api/v1/push").String(),
		httpClient: &http.Client{
			Timeout: 30 * time.Second,
		},
		settings: settings,
		metrics:  newStatsPushMetrics(settings),
		inflight: &pushByteBudget{capacity: settings.MaxInflightBodyBytes},
	}
}

func (self *statsPushHandler) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case "PUT", "POST":
	default:
		http.Error(w, "Method not allowed.", http.StatusMethodNotAllowed)
		return
	}

	groupingLabels, err := parsePushPath(r.URL.EscapedPath())
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadRequest)
		return
	}
	push := newStatsPush(groupingLabels, r.ContentLength)
	defer func() {
		self.metrics.observe(push, time.Now())
	}()

	// a body known to be over the limit is refused unread
	if self.settings.MaxBodyBytes < r.ContentLength {
		self.refuseTooLarge(w, push)
		return
	}
	inflightBytes := r.ContentLength
	if inflightBytes < 0 {
		inflightBytes = self.settings.MaxBodyBytes
	}
	if !self.inflight.tryAcquire(inflightBytes) {
		push.reason = statsPushReasonBusy
		warp.Err.Printf(
			"Stats push refused status=%d reason=%s job=%s body_bytes=%d inflight_limit_bytes=%d\n",
			http.StatusServiceUnavailable,
			push.reason,
			push.jobClass,
			push.bodyBytes,
			self.settings.MaxInflightBodyBytes,
		)
		http.Error(w, "Too many pushes in progress.", http.StatusServiceUnavailable)
		return
	}
	defer self.inflight.release(inflightBytes)

	body := &countingReader{reader: http.MaxBytesReader(w, r.Body, self.settings.MaxBodyBytes)}
	write := newRemoteWrite(groupingLabels, time.Now().UnixMilli())
	err = decodeExposition(r.Header.Get("Content-Type"), body, write.addFamily)
	push.bodyBytes = max(push.bodyBytes, body.byteCount)
	push.seriesCount = write.seriesCount
	if err != nil {
		var maxBytesError *http.MaxBytesError
		if errors.As(err, &maxBytesError) {
			self.refuseTooLarge(w, push)
			return
		}
		push.reason = statsPushReasonParse
		http.Error(w, fmt.Sprintf("Could not parse metrics (%s).", err), http.StatusBadRequest)
		return
	}
	if write.seriesCount == 0 {
		w.WriteHeader(http.StatusAccepted)
		return
	}

	pushResponse, err := self.send(r.Context(), write)
	if err != nil {
		push.reason = statsPushReasonUnavailable
		warp.Err.Printf("Stats push error (%s)\n", err)
		http.Error(w, "Bad gateway.", http.StatusBadGateway)
		return
	}
	defer pushResponse.Body.Close()
	if 400 <= pushResponse.StatusCode {
		responseBody, bodyError := io.ReadAll(io.LimitReader(pushResponse.Body, maxMimirRejectionBodyBytes+1))
		if bodyError != nil {
			responseBody = nil
		}
		push.reason = mimirRejectionReason(pushResponse.StatusCode, responseBody)
		familyClasses, truncated := rejectedFamilyClasses(write.familyClassCounts)
		warp.Err.Printf(
			"Stats push rejected status=%d reason=%s job=%s metric_families=%d time_series=%d family_classes=%s family_classes_truncated=%t\n",
			pushResponse.StatusCode,
			push.reason,
			push.jobClass,
			write.familyCount,
			write.seriesCount,
			familyClasses,
			truncated,
		)
		http.Error(w, "Bad gateway.", http.StatusBadGateway)
		return
	}

	w.WriteHeader(http.StatusAccepted)
}

// refuseTooLarge answers a push whose body is over the limit. The line says
// refused, not rejected: the monitor reads a "Stats push rejected" line as
// Mimir's answer, in a fixed schema that has no reason of this front's own.
func (self *statsPushHandler) refuseTooLarge(w http.ResponseWriter, push *statsPush) {
	push.reason = statsPushReasonBodyTooLarge
	warp.Err.Printf(
		"Stats push refused status=%d reason=%s job=%s body_bytes=%d body_limit_bytes=%d\n",
		http.StatusRequestEntityTooLarge,
		push.reason,
		push.jobClass,
		push.bodyBytes,
		self.settings.MaxBodyBytes,
	)
	http.Error(
		w,
		fmt.Sprintf("Push body is larger than the limit of %d bytes.", self.settings.MaxBodyBytes),
		http.StatusRequestEntityTooLarge,
	)
}

// send forwards a remote write to mimir.
func (self *statsPushHandler) send(ctx context.Context, write *remoteWrite) (*http.Response, error) {
	request, err := http.NewRequestWithContext(ctx, http.MethodPost, self.mimirPushUrl, bytes.NewReader(snappy.Encode(nil, write.encoded)))
	if err != nil {
		return nil, err
	}
	request.Header.Set("Content-Type", "application/x-protobuf")
	request.Header.Set("Content-Encoding", "snappy")
	request.Header.Set("X-Prometheus-Remote-Write-Version", "0.1.0")
	return self.httpClient.Do(request)
}

// pushByteBudget admits work up to a fixed number of bytes at once and refuses
// the rest at once. Safe for concurrent use.
type pushByteBudget struct {
	capacity int64

	stateLock sync.Mutex
	used      int64
}

func (self *pushByteBudget) tryAcquire(byteCount int64) bool {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.capacity < self.used+byteCount {
		return false
	}
	self.used += byteCount
	return true
}

func (self *pushByteBudget) release(byteCount int64) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	self.used -= byteCount
}

// countingReader counts the bytes read through it.
type countingReader struct {
	reader    io.Reader
	byteCount int64
}

func (self *countingReader) Read(b []byte) (int, error) {
	n, err := self.reader.Read(b)
	self.byteCount += int64(n)
	return n, err
}

func mimirRejectionReason(status int, body []byte) string {
	message := ""
	if len(body) <= maxMimirRejectionBodyBytes {
		message = strings.TrimSpace(string(body))
	}
	switch {
	case status == http.StatusBadRequest && mimirSeriesLimitBodyRe.MatchString(message):
		return "series-limit"
	case status == http.StatusTooManyRequests &&
		(mimirIngestionRateBodyRe.MatchString(message) || mimirIngestionBurstBodyRe.MatchString(message)):
		return "rate-limit"
	case 400 <= status && status < 500:
		return "other-client"
	default:
		return "server"
	}
}

func statsPushJobClass(job string) string {
	if _, ok := statsPushJobClasses[job]; ok {
		return job
	}
	return "other"
}

func rejectedFamilyClass(name string) string {
	switch {
	case name == "redis_commands_latencies_usec":
		return "redis-command-latency"
	case strings.HasPrefix(name, "redis_"):
		return "redis"
	case strings.HasPrefix(name, "pg_") || strings.HasPrefix(name, "postgres_"):
		return "postgres"
	case strings.HasPrefix(name, "node_"):
		return "node"
	case strings.HasPrefix(name, "fluentbit_"):
		return "fluent-bit"
	case strings.HasPrefix(name, "go_"):
		return "go"
	case strings.HasPrefix(name, "process_"):
		return "process"
	case strings.HasPrefix(name, "warp_"):
		return "warp"
	case strings.HasPrefix(name, "backup_"):
		return "backup"
	case strings.HasPrefix(name, "subtensor_"):
		return "subtensor"
	default:
		return "other"
	}
}

// rejectedFamilyClasses deliberately emits a fixed vocabulary rather than
// metric names. Exposition names are controlled by the caller and therefore
// cannot be copied into logs even when they are syntactically valid.
func rejectedFamilyClasses(counts map[string]int) (string, bool) {
	classes := make([]string, 0, len(counts))
	for class := range counts {
		classes = append(classes, class)
	}
	sort.Strings(classes)
	truncated := len(classes) > maxRejectedFamilyClassCount
	if truncated {
		classes = classes[:maxRejectedFamilyClassCount]
	}
	parts := make([]string, 0, len(classes))
	for _, class := range classes {
		parts = append(parts, fmt.Sprintf("%s:%d", class, counts[class]))
	}
	if len(parts) == 0 {
		return "none", false
	}
	return strings.Join(parts, ","), truncated
}

// parsePushPath parses the pushgateway url scheme
// /metrics/job/<job>[/<label>/<value>...]
// a label name with an @base64 suffix has a base64 (url safe) encoded value
func parsePushPath(escapedPath string) (map[string]string, error) {
	labelsPath, ok := strings.CutPrefix(escapedPath, "/metrics/job/")
	if !ok {
		return nil, errors.New("Push path must be /metrics/job/<job>/...")
	}
	parts := strings.Split(labelsPath, "/")
	if len(parts)%2 != 1 {
		return nil, errors.New("Push path labels must be pairs.")
	}

	labels := map[string]string{}
	decodeValue := func(name string, escapedValue string) (string, string, error) {
		if base64Name, ok := strings.CutSuffix(name, "@base64"); ok {
			// pushgateway pads with = to a multiple of 4, or accepts unpadded
			value, err := base64.RawURLEncoding.DecodeString(strings.TrimRight(escapedValue, "="))
			if err != nil {
				return "", "", err
			}
			return base64Name, string(value), nil
		}
		value, err := url.PathUnescape(escapedValue)
		if err != nil {
			return "", "", err
		}
		return name, value, nil
	}

	_, job, err := decodeValue("job", parts[0])
	if err != nil {
		return nil, err
	}
	labels["job"] = job
	for i := 1; i+1 < len(parts); i += 2 {
		name, value, err := decodeValue(parts[i], parts[i+1])
		if err != nil {
			return nil, err
		}
		labels[name] = value
	}
	return labels, nil
}

func parseExposition(contentType string, body io.Reader) ([]*dto.MetricFamily, error) {
	metricFamilies := []*dto.MetricFamily{}
	err := decodeExposition(contentType, body, func(metricFamily *dto.MetricFamily) {
		metricFamilies = append(metricFamilies, metricFamily)
	})
	if err != nil {
		return nil, err
	}
	return metricFamilies, nil
}

// decodeExposition hands each family of an exposition to add as it is decoded.
// A protobuf exposition is read family by family; a text one is parsed whole
// before its first family (expfmt's text decoder).
func decodeExposition(contentType string, body io.Reader, add func(metricFamily *dto.MetricFamily)) error {
	format := expfmt.NewFormat(expfmt.TypeTextPlain)
	if mediaType, _, err := mime.ParseMediaType(contentType); err == nil {
		if mediaType == "application/vnd.google.protobuf" {
			format = expfmt.NewFormat(expfmt.TypeProtoDelim)
		}
	}

	decoder := expfmt.NewDecoder(body, format)
	for {
		metricFamily := &dto.MetricFamily{}
		if err := decoder.Decode(metricFamily); err != nil {
			if errors.Is(err, io.EOF) {
				return nil
			}
			return err
		}
		add(metricFamily)
	}
}

type timeSeries struct {
	// sorted by name, including __name__
	labels []label
	value  float64
	millis int64
}

type label struct {
	name  string
	value string
}

// convertToTimeSeries flattens metric families into remote write series.
// the grouping labels override any metric labels with the same name,
// and every sample is stamped with the receive time
func convertToTimeSeries(metricFamilies []*dto.MetricFamily, groupingLabels map[string]string, millis int64) []timeSeries {
	allTimeSeries := []timeSeries{}

	add := func(name string, metric *dto.Metric, extraLabels map[string]string, value float64) {
		if math.IsNaN(value) {
			// grafana handles missing points better than nan
			return
		}
		labelValues := map[string]string{}
		for _, labelPair := range metric.GetLabel() {
			labelValues[labelPair.GetName()] = labelPair.GetValue()
		}
		for labelName, labelValue := range extraLabels {
			labelValues[labelName] = labelValue
		}
		for labelName, labelValue := range groupingLabels {
			labelValues[labelName] = labelValue
		}
		labelValues["__name__"] = name

		labels := []label{}
		for labelName, labelValue := range labelValues {
			labels = append(labels, label{name: labelName, value: labelValue})
		}
		sort.Slice(labels, func(i int, j int) bool {
			return labels[i].name < labels[j].name
		})

		allTimeSeries = append(allTimeSeries, timeSeries{
			labels: labels,
			value:  value,
			millis: millis,
		})
	}

	for _, metricFamily := range metricFamilies {
		name := metricFamily.GetName()
		for _, metric := range metricFamily.GetMetric() {
			switch metricFamily.GetType() {
			case dto.MetricType_COUNTER:
				add(name, metric, nil, metric.GetCounter().GetValue())
			case dto.MetricType_GAUGE:
				add(name, metric, nil, metric.GetGauge().GetValue())
			case dto.MetricType_UNTYPED:
				add(name, metric, nil, metric.GetUntyped().GetValue())
			case dto.MetricType_SUMMARY:
				summary := metric.GetSummary()
				for _, quantile := range summary.GetQuantile() {
					add(name, metric, map[string]string{
						"quantile": fmt.Sprintf("%v", quantile.GetQuantile()),
					}, quantile.GetValue())
				}
				add(name+"_sum", metric, nil, summary.GetSampleSum())
				add(name+"_count", metric, nil, float64(summary.GetSampleCount()))
			case dto.MetricType_HISTOGRAM:
				histogram := metric.GetHistogram()
				infBucket := false
				for _, bucket := range histogram.GetBucket() {
					upperBound := bucket.GetUpperBound()
					if math.IsInf(upperBound, 1) {
						infBucket = true
					}
					add(name+"_bucket", metric, map[string]string{
						"le": fmt.Sprintf("%v", upperBound),
					}, float64(bucket.GetCumulativeCount()))
				}
				if !infBucket {
					add(name+"_bucket", metric, map[string]string{
						"le": "+Inf",
					}, float64(histogram.GetSampleCount()))
				}
				add(name+"_sum", metric, nil, histogram.GetSampleSum())
				add(name+"_count", metric, nil, float64(histogram.GetSampleCount()))
			}
		}
	}
	return allTimeSeries
}

// remoteWrite accumulates the remote write request of one push, family by
// family, with the counts its diagnostics name. Only the encoded series are
// kept, never the decoded ones.
type remoteWrite struct {
	groupingLabels map[string]string
	millis         int64

	encoded           []byte
	familyCount       int
	seriesCount       int
	familyClassCounts map[string]int
}

func newRemoteWrite(groupingLabels map[string]string, millis int64) *remoteWrite {
	return &remoteWrite{
		groupingLabels:    groupingLabels,
		millis:            millis,
		familyClassCounts: map[string]int{},
	}
}

func (self *remoteWrite) addFamily(metricFamily *dto.MetricFamily) {
	self.familyCount += 1
	self.familyClassCounts[rejectedFamilyClass(metricFamily.GetName())] += 1
	allTimeSeries := convertToTimeSeries([]*dto.MetricFamily{metricFamily}, self.groupingLabels, self.millis)
	self.seriesCount += len(allTimeSeries)
	self.encoded = appendWriteRequest(self.encoded, allTimeSeries)
}

// encodeWriteRequest encodes the prometheus remote write protobuf,
// prompb.WriteRequest:
//
//	WriteRequest { repeated TimeSeries timeseries = 1 }
//	TimeSeries { repeated Label labels = 1, repeated Sample samples = 2 }
//	Label { string name = 1, string value = 2 }
//	Sample { double value = 1, int64 timestamp = 2 }
func encodeWriteRequest(allTimeSeries []timeSeries) []byte {
	return appendWriteRequest([]byte{}, allTimeSeries)
}

// appendWriteRequest appends the series to an encoded request: the fields of a
// message concatenate (encodeWriteRequest).
func appendWriteRequest(out []byte, allTimeSeries []timeSeries) []byte {
	tsBytes := []byte{}
	labelBytes := []byte{}
	sampleBytes := []byte{}
	for _, ts := range allTimeSeries {
		tsBytes = tsBytes[:0]
		for _, label := range ts.labels {
			labelBytes = labelBytes[:0]
			labelBytes = protowire.AppendTag(labelBytes, 1, protowire.BytesType)
			labelBytes = protowire.AppendString(labelBytes, label.name)
			labelBytes = protowire.AppendTag(labelBytes, 2, protowire.BytesType)
			labelBytes = protowire.AppendString(labelBytes, label.value)

			tsBytes = protowire.AppendTag(tsBytes, 1, protowire.BytesType)
			tsBytes = protowire.AppendBytes(tsBytes, labelBytes)
		}
		sampleBytes = sampleBytes[:0]
		sampleBytes = protowire.AppendTag(sampleBytes, 1, protowire.Fixed64Type)
		sampleBytes = protowire.AppendFixed64(sampleBytes, math.Float64bits(ts.value))
		sampleBytes = protowire.AppendTag(sampleBytes, 2, protowire.VarintType)
		sampleBytes = protowire.AppendVarint(sampleBytes, uint64(ts.millis))
		tsBytes = protowire.AppendTag(tsBytes, 2, protowire.BytesType)
		tsBytes = protowire.AppendBytes(tsBytes, sampleBytes)

		out = protowire.AppendTag(out, 1, protowire.BytesType)
		out = protowire.AppendBytes(out, tsBytes)
	}
	return out
}
