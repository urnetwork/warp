package main

// the front's own metrics: how the stats pushes of this host's processes are
// answered and how large they are. read by alerting/stats-push.yml and the
// services overview dashboard (server repo, grafana/dashboards).
//
//	urnetwork_stats_push_accepted_total{job_class}            pushes stored
//	urnetwork_stats_push_rejected_total{job_class,reason}     pushes refused, each the whole registry of its process
//	urnetwork_stats_push_body_bytes{job_class}                the largest push body of the last minutes, refused ones too
//	urnetwork_stats_push_series{job_class}                    the series of the largest push of the last minutes
//	urnetwork_stats_push_body_limit_bytes                     the limit on a body (statsPushSettings.MaxBodyBytes)
//	urnetwork_stats_push_sources{job_class,source_block}      processes that push here now
//	urnetwork_stats_push_refused_sources{job_class,source_block}  of those, the ones whose every push is refused
//
// a process whose push is refused has no metrics, so nothing it exports can say
// so: these are the only metrics of a process that runs and is blind. They
// carry no id. A job class is one of statsPushJobClasses, a block class is
// statsPushBlockClass, and a reason is one of the statsPushReason values or
// mimir's rejection reasons (mimirRejectionReason).
//
// the front is no prometheus client. It writes them to its own mimir every
// PublishInterval as the series of job grafana, under the same env, service,
// block, host and instance labels the services push theirs with.

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/http"
	"os"
	"regexp"
	"slices"
	"strings"
	"sync"
	"time"

	dto "github.com/prometheus/client_model/go"
	"google.golang.org/protobuf/proto"

	"github.com/urnetwork/warp"
)

// The reasons this front refuses a push for, beside mimir's.
const (
	statsPushReasonBodyTooLarge = "body-too-large"
	statsPushReasonBusy         = "busy"
	statsPushReasonParse        = "parse"
	statsPushReasonUnavailable  = "unavailable"
)

// Every reason a push can be refused for, in publication order. A job class
// publishes each from its first push on, so an increase sees the first
// refusal.
var statsPushReasons = []string{
	statsPushReasonBodyTooLarge,
	statsPushReasonBusy,
	statsPushReasonParse,
	statsPushReasonUnavailable,
	"series-limit",
	"rate-limit",
	"other-client",
	"server",
}

// The warp block of a push as a label: what a block name looks like (g1,
// beta), else other, so a caller cannot choose the label's values.
var statsPushBlockRe = regexp.MustCompile(`^[a-z][a-z0-9]{0,7}$`)

func statsPushBlockClass(block string) string {
	if statsPushBlockRe.MatchString(block) {
		return block
	}
	return "other"
}

// statsPush is what the metrics keep of one push.
type statsPush struct {
	jobClass   string
	blockClass string
	// names the process, for the front only: never a label
	sourceKey   string
	bodyBytes   int64
	seriesCount int
	// why it was refused; empty for an accepted push
	reason string
}

// A push of unknown length (a negative content length) has no body bytes until
// they are read.
func newStatsPush(groupingLabels map[string]string, contentLength int64) *statsPush {
	return &statsPush{
		jobClass:   statsPushJobClass(groupingLabels["job"]),
		blockClass: statsPushBlockClass(groupingLabels["block"]),
		sourceKey: strings.Join([]string{
			groupingLabels["job"],
			groupingLabels["block"],
			groupingLabels["host"],
			groupingLabels["instance"],
		}, "\x00"),
		bodyBytes: max(0, contentLength),
	}
}

// statsPushClassMetrics are the metrics of one job class.
type statsPushClassMetrics struct {
	acceptedCount        uint64
	reasonRejectedCounts map[string]uint64
	bodyBytesPeak        statsPushPeak
	seriesPeak           statsPushPeak
}

// statsPushPeak is the largest value of the current and the previous window.
// Not safe for concurrent use.
type statsPushPeak struct {
	window   int64
	current  int64
	previous int64
}

func (self *statsPushPeak) add(window int64, value int64) {
	self.roll(window)
	self.current = max(self.current, value)
}

func (self *statsPushPeak) value(window int64) int64 {
	self.roll(window)
	return max(self.current, self.previous)
}

func (self *statsPushPeak) roll(window int64) {
	if window == self.window {
		return
	}
	previous := int64(0)
	if window == self.window+1 {
		previous = self.current
	}
	self.window = window
	self.current = 0
	self.previous = previous
}

// statsPushSource is one process that pushes here.
type statsPushSource struct {
	jobClass   string
	blockClass string
	firstTime  time.Time
	lastTime   time.Time
	// zero until a push was accepted
	acceptedTime time.Time
}

// statsPushMetrics counts the pushes of this front. Safe for concurrent use.
type statsPushMetrics struct {
	settings *statsPushSettings

	stateLock        sync.Mutex
	jobClassMetrics  map[string]*statsPushClassMetrics
	sourceKeySources map[string]*statsPushSource
}

func newStatsPushMetrics(settings *statsPushSettings) *statsPushMetrics {
	return &statsPushMetrics{
		settings:         settings,
		jobClassMetrics:  map[string]*statsPushClassMetrics{},
		sourceKeySources: map[string]*statsPushSource{},
	}
}

func (self *statsPushMetrics) observe(push *statsPush, now time.Time) {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()

	classMetrics := self.jobClassMetrics[push.jobClass]
	if classMetrics == nil {
		classMetrics = &statsPushClassMetrics{reasonRejectedCounts: map[string]uint64{}}
		self.jobClassMetrics[push.jobClass] = classMetrics
	}
	if push.reason == "" {
		classMetrics.acceptedCount += 1
	} else {
		classMetrics.reasonRejectedCounts[push.reason] += 1
	}
	window := self.windowWithLock(now)
	classMetrics.bodyBytesPeak.add(window, push.bodyBytes)
	classMetrics.seriesPeak.add(window, int64(push.seriesCount))

	source := self.sourceKeySources[push.sourceKey]
	if source == nil {
		if self.settings.MaxSources <= len(self.sourceKeySources) {
			return
		}
		source = &statsPushSource{
			jobClass:   push.jobClass,
			blockClass: push.blockClass,
			firstTime:  now,
		}
		self.sourceKeySources[push.sourceKey] = source
	}
	source.lastTime = now
	if push.reason == "" {
		source.acceptedTime = now
	}
}

func (self *statsPushMetrics) windowWithLock(now time.Time) int64 {
	return now.UnixNano() / int64(self.settings.PeakWindow)
}

// metricFamilies is the metrics now. Sources that stopped pushing are dropped.
func (self *statsPushMetrics) metricFamilies(now time.Time) []*dto.MetricFamily {
	self.stateLock.Lock()
	defer self.stateLock.Unlock()

	accepted := newStatsPushFamily("urnetwork_stats_push_accepted_total", dto.MetricType_COUNTER, "Pushes stored, by job class")
	rejected := newStatsPushFamily("urnetwork_stats_push_rejected_total", dto.MetricType_COUNTER, "Pushes refused, each every metric of its process, by job class and reason")
	bodyBytes := newStatsPushFamily("urnetwork_stats_push_body_bytes", dto.MetricType_GAUGE, "The largest push body of the last minutes, refused pushes included, by job class")
	series := newStatsPushFamily("urnetwork_stats_push_series", dto.MetricType_GAUGE, "The most series in a push of the last minutes, by job class")
	bodyLimitBytes := newStatsPushFamily("urnetwork_stats_push_body_limit_bytes", dto.MetricType_GAUGE, "The limit on a push body")
	sources := newStatsPushFamily("urnetwork_stats_push_sources", dto.MetricType_GAUGE, "Processes that push here now, by job class and block")
	refusedSources := newStatsPushFamily("urnetwork_stats_push_refused_sources", dto.MetricType_GAUGE, "Processes that push here now and had no push accepted for minutes, by job class and block")

	window := self.windowWithLock(now)
	for _, jobClass := range sortedKeys(self.jobClassMetrics) {
		classMetrics := self.jobClassMetrics[jobClass]
		accepted.add(float64(classMetrics.acceptedCount), "job_class", jobClass)
		for _, reason := range statsPushReasons {
			rejected.add(float64(classMetrics.reasonRejectedCounts[reason]), "job_class", jobClass, "reason", reason)
		}
		bodyBytes.add(float64(classMetrics.bodyBytesPeak.value(window)), "job_class", jobClass)
		series.add(float64(classMetrics.seriesPeak.value(window)), "job_class", jobClass)
	}
	bodyLimitBytes.add(float64(self.settings.MaxBodyBytes))

	type blockKey struct {
		jobClass   string
		blockClass string
	}
	blockSourceCounts := map[blockKey]int{}
	blockRefusedCounts := map[blockKey]int{}
	for sourceKey, source := range self.sourceKeySources {
		if self.settings.SourceIdleTimeout <= now.Sub(source.lastTime) {
			delete(self.sourceKeySources, sourceKey)
			continue
		}
		key := blockKey{jobClass: source.jobClass, blockClass: source.blockClass}
		blockSourceCounts[key] += 1
		// a source with no accepted push yet counts from its first push
		since := source.firstTime
		if since.Before(source.acceptedTime) {
			since = source.acceptedTime
		}
		if self.settings.SourceRefusedTimeout <= now.Sub(since) {
			blockRefusedCounts[key] += 1
		}
	}
	blockKeys := []blockKey{}
	for key := range blockSourceCounts {
		blockKeys = append(blockKeys, key)
	}
	slices.SortFunc(blockKeys, func(a blockKey, b blockKey) int {
		if c := strings.Compare(a.jobClass, b.jobClass); c != 0 {
			return c
		}
		return strings.Compare(a.blockClass, b.blockClass)
	})
	for _, key := range blockKeys {
		sources.add(float64(blockSourceCounts[key]), "job_class", key.jobClass, "source_block", key.blockClass)
		refusedSources.add(float64(blockRefusedCounts[key]), "job_class", key.jobClass, "source_block", key.blockClass)
	}

	metricFamilies := []*dto.MetricFamily{}
	for _, family := range []*statsPushFamily{accepted, rejected, bodyBytes, series, bodyLimitBytes, sources, refusedSources} {
		if 0 < len(family.metricFamily.Metric) {
			metricFamilies = append(metricFamilies, family.metricFamily)
		}
	}
	return metricFamilies
}

// statsPushFamily builds one metric family.
type statsPushFamily struct {
	metricFamily *dto.MetricFamily
}

func newStatsPushFamily(name string, metricType dto.MetricType, help string) *statsPushFamily {
	return &statsPushFamily{
		metricFamily: &dto.MetricFamily{
			Name: proto.String(name),
			Help: proto.String(help),
			Type: metricType.Enum(),
		},
	}
}

// Adds one series. labelPairs alternates names and values.
func (self *statsPushFamily) add(value float64, labelPairs ...string) {
	metric := &dto.Metric{}
	for i := 0; i+1 < len(labelPairs); i += 2 {
		metric.Label = append(metric.Label, &dto.LabelPair{
			Name:  proto.String(labelPairs[i]),
			Value: proto.String(labelPairs[i+1]),
		})
	}
	if self.metricFamily.GetType() == dto.MetricType_COUNTER {
		metric.Counter = &dto.Counter{Value: proto.Float64(value)}
	} else {
		metric.Gauge = &dto.Gauge{Value: proto.Float64(value)}
	}
	self.metricFamily.Metric = append(self.metricFamily.Metric, metric)
}

func sortedKeys[T any](keyValues map[string]T) []string {
	keys := make([]string, 0, len(keyValues))
	for key := range keyValues {
		keys = append(keys, key)
	}
	slices.Sort(keys)
	return keys
}

// frontMetricsLabels are the labels of this front's own series, as the services
// key theirs: the instance is a nonce of the process, because the old and the
// new container of a deploy both write for a while (server repo, grafana.go).
func frontMetricsLabels(env string, host string) map[string]string {
	instanceBytes := make([]byte, 4)
	if _, err := rand.Read(instanceBytes); err != nil {
		panic(err)
	}
	return map[string]string{
		"job":      "grafana",
		"env":      env,
		"service":  "grafana",
		"block":    os.Getenv("WARP_BLOCK"),
		"host":     host,
		"instance": hex.EncodeToString(instanceBytes),
	}
}

// runMetricsPublisher writes this front's metrics to mimir every
// PublishInterval until the context is done.
func (self *statsPushHandler) runMetricsPublisher(ctx context.Context, groupingLabels map[string]string) {
	publishOk := true
	for {
		select {
		case <-ctx.Done():
			return
		case <-time.After(self.settings.PublishInterval):
		}
		// log on state change only, as the services' pushers do
		if err := self.publishMetrics(ctx, groupingLabels, time.Now()); err != nil {
			if publishOk {
				warp.Err.Printf("Front metrics not written (%s)\n", err)
			}
			publishOk = false
		} else {
			if !publishOk {
				warp.Err.Printf("Front metrics written\n")
			}
			publishOk = true
		}
	}
}

func (self *statsPushHandler) publishMetrics(ctx context.Context, groupingLabels map[string]string, now time.Time) error {
	write := newRemoteWrite(groupingLabels, now.UnixMilli())
	for _, metricFamily := range self.metrics.metricFamilies(now) {
		write.addFamily(metricFamily)
	}
	response, err := self.send(ctx, write)
	if err != nil {
		return err
	}
	defer response.Body.Close()
	if response.StatusCode < 200 || 300 <= response.StatusCode {
		return fmt.Errorf("mimir answered %s", http.StatusText(response.StatusCode))
	}
	return nil
}
