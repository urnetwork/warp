package main

// How large a stats push may be, at the routes that take them: the limit is
// the one the push settings name, and a push over it is told so.

import (
	"bytes"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"github.com/golang/snappy"
	dto "github.com/prometheus/client_model/go"
	"github.com/prometheus/common/expfmt"
	"google.golang.org/protobuf/encoding/protowire"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/timestamppb"

	"github.com/urnetwork/warp"
)

// The series of the last taskworker push the front accepted on 2026-12-03,
// and the most one of its counters had for one target extender.
const testTaskworkerPushSeries = 49447

// A push body in the format and shape of a taskworker's that day: counters
// with a 36-character id label, each with its created timestamp, in the
// length-delimited protobuf the services' push client sends.
func testTaskworkerPushBody(t *testing.T, seriesCount int) []byte {
	t.Helper()
	created := timestamppb.New(time.Date(2026, 12, 2, 2, 31, 30, 123456789, time.UTC))
	var body bytes.Buffer
	encoder := expfmt.NewEncoder(&body, expfmt.NewFormat(expfmt.TypeProtoDelim))
	const familySeriesCount = 10000
	for start := 0; start < seriesCount; start += familySeriesCount {
		metricFamily := &dto.MetricFamily{
			Name: proto.String(fmt.Sprintf("urnetwork_test_extender_pings_%d_total", start/familySeriesCount)),
			Help: proto.String("A synthetic counter per extender"),
			Type: dto.MetricType_COUNTER.Enum(),
		}
		for index := start; index < min(start+familySeriesCount, seriesCount); index += 1 {
			metricFamily.Metric = append(metricFamily.Metric, &dto.Metric{
				Label: []*dto.LabelPair{{
					Name:  proto.String("extender_id"),
					Value: proto.String(fmt.Sprintf("00000000-0000-7000-8000-%012d", index)),
				}},
				Counter: &dto.Counter{Value: proto.Float64(float64(index)), CreatedTimestamp: created},
			})
		}
		if err := encoder.Encode(metricFamily); err != nil {
			t.Fatal(err)
		}
	}
	return body.Bytes()
}

// A Mimir that accepts every remote write and hands out each one's series
// count.
func newTestMimir(t *testing.T) (*url.URL, <-chan int) {
	t.Helper()
	seriesCounts := make(chan int, 16)
	mimir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		compressed, err := io.ReadAll(r.Body)
		if err != nil {
			t.Errorf("read the remote write: %s", err)
		}
		writeRequest, err := snappy.Decode(nil, compressed)
		if err != nil {
			t.Errorf("decode the remote write: %s", err)
		}
		seriesCounts <- testWriteRequestSeriesCount(t, writeRequest)
		w.WriteHeader(http.StatusOK)
	}))
	t.Cleanup(mimir.Close)
	mimirUrl, err := url.Parse(mimir.URL)
	if err != nil {
		t.Fatal(err)
	}
	return mimirUrl, seriesCounts
}

// The time series of an encoded prompb.WriteRequest.
func testWriteRequestSeriesCount(t *testing.T, writeRequest []byte) int {
	t.Helper()
	seriesCount := 0
	for 0 < len(writeRequest) {
		fieldNumber, fieldType, n := protowire.ConsumeTag(writeRequest)
		if n < 0 || fieldNumber != 1 || fieldType != protowire.BytesType {
			t.Errorf("remote write field %d of type %d", fieldNumber, fieldType)
			return seriesCount
		}
		writeRequest = writeRequest[n:]
		_, n = protowire.ConsumeBytes(writeRequest)
		if n < 0 {
			t.Errorf("remote write series: %s", protowire.ParseError(n))
			return seriesCount
		}
		writeRequest = writeRequest[n:]
		seriesCount += 1
	}
	return seriesCount
}

// One push to the publish listener's routes, with its credential.
func testPublishPush(statsPushHandler http.Handler, body io.Reader) *httptest.ResponseRecorder {
	mux := newPublishMux(publishHandlers{
		users:            []*ServiceUser{{Name: "writer", Password: "secret", Roles: []string{"push"}}},
		lokiProxy:        http.NotFoundHandler(),
		mimirProxy:       http.NotFoundHandler(),
		statsPushHandler: statsPushHandler,
	})
	request := httptest.NewRequest(http.MethodPut, "/metrics/job/taskworker/env/test/service/taskworker/block/g1/host/host-test/instance/00000000", body)
	request.Header.Set("Content-Type", string(expfmt.NewFormat(expfmt.TypeProtoDelim)))
	request.SetBasicAuth("writer", "secret")
	response := httptest.NewRecorder()
	mux.ServeHTTP(response, request)
	return response
}

// A taskworker registry one series batch larger than the last one accepted on
// 2026-12-03 is past the 4 MiB the route then admitted, though the handler
// behind it allowed 8 MiB: the front answered 400 and nine of ten taskworkers
// had no metrics. The route admits it whole.
func TestStatsPushRouteAcceptsAGrownTaskworkerRegistry(t *testing.T) {
	mimirUrl, seriesCounts := newTestMimir(t)
	const seriesCount = testTaskworkerPushSeries * 6 / 5
	body := testTaskworkerPushBody(t, seriesCount)
	if len(body) <= 4*1024*1024 {
		t.Fatalf("the push is %d bytes, not past the old limit", len(body))
	}
	response := testPublishPush(newStatsPushHandler(mimirUrl), bytes.NewReader(body))
	if response.Code != http.StatusAccepted {
		t.Fatalf("a push of %d series in %d bytes was answered %d: %s", seriesCount, len(body), response.Code, response.Body.String())
	}
	if forwarded := <-seriesCounts; forwarded != seriesCount {
		t.Fatalf("forwarded %d series, want %d", forwarded, seriesCount)
	}
}

// Settings with a small limit, for the tests of the refusals.
func testSmallStatsPushSettings() *statsPushSettings {
	settings := defaultStatsPushSettings()
	settings.MaxBodyBytes = 64 * 1024
	settings.MaxInflightBodyBytes = 128 * 1024
	return settings
}

// Collects what the front logs, until the test ends.
func captureFrontLog(t *testing.T) *bytes.Buffer {
	t.Helper()
	var diagnostic bytes.Buffer
	previousLogger := warp.Err
	warp.Err = log.New(&diagnostic, "", 0)
	t.Cleanup(func() { warp.Err = previousLogger })
	return &diagnostic
}

// A push over the limit is answered 413 with the limit, over a real
// connection, with a declared length (refused unread) and without one, where it
// is refused at the limit. Nothing of it reaches mimir. The front's line names
// the job class, the size and the limit, and nothing else of the process. It
// does not start as the line of mimir's rejections does: the monitor would read
// it as one of a schema it does not know.
func TestStatsPushOverTheLimitAnswers413WithTheLimit(t *testing.T) {
	settings := testSmallStatsPushSettings()
	body := testTaskworkerPushBody(t, 20000)
	if int64(len(body)) < 16*settings.MaxBodyBytes {
		t.Fatalf("the push is %d bytes, not well past the limit", len(body))
	}
	for _, c := range []struct {
		name string
		body io.Reader
		// the size the line and the metrics can know
		bodyBytes func(bodyBytes int64) bool
	}{
		{
			name:      "declared length",
			body:      bytes.NewReader(body),
			bodyBytes: func(bodyBytes int64) bool { return bodyBytes == int64(len(body)) },
		},
		{
			name: "chunked",
			// a reader with no length
			body:      io.MultiReader(bytes.NewReader(body)),
			bodyBytes: func(bodyBytes int64) bool { return bodyBytes == settings.MaxBodyBytes },
		},
	} {
		diagnostic := captureFrontLog(t)
		mimirUrl, seriesCounts := newTestMimir(t)
		handler := newStatsPushHandlerWithSettings(mimirUrl, settings)
		front := httptest.NewServer(newPublishMux(publishHandlers{
			users:            []*ServiceUser{{Name: "writer", Password: "secret", Roles: []string{"push"}}},
			lokiProxy:        http.NotFoundHandler(),
			mimirProxy:       http.NotFoundHandler(),
			statsPushHandler: handler,
		}))
		request, err := http.NewRequest(http.MethodPut, front.URL+"/metrics/job/taskworker/env/test/block/g1/host/host-private/instance/instance-private", c.body)
		if err != nil {
			t.Fatal(err)
		}
		request.Header.Set("Content-Type", string(expfmt.NewFormat(expfmt.TypeProtoDelim)))
		request.SetBasicAuth("writer", "secret")
		response, err := front.Client().Do(request)
		if err != nil {
			t.Fatalf("%s: the client saw no answer: %s", c.name, err)
		}
		answer, err := io.ReadAll(response.Body)
		response.Body.Close()
		front.Close()
		if err != nil {
			t.Fatal(err)
		}
		if response.StatusCode != http.StatusRequestEntityTooLarge || !strings.Contains(string(answer), "larger than the limit of 65536 bytes") {
			t.Errorf("%s: answered %d %q, want 413 with the limit", c.name, response.StatusCode, answer)
		}
		select {
		case <-seriesCounts:
			t.Errorf("%s: a refused push reached mimir", c.name)
		default:
		}

		logged := diagnostic.String()
		for _, want := range []string{"Stats push refused status=413", "reason=body-too-large", "job=taskworker", "body_limit_bytes=65536"} {
			if !strings.Contains(logged, want) {
				t.Errorf("%s: the front's line lacks %q: %q", c.name, want, logged)
			}
		}
		for _, forbidden := range []string{"Stats push rejected", "host-private", "instance-private", "extender"} {
			if strings.Contains(logged, forbidden) {
				t.Errorf("%s: the front's line has %q: %q", c.name, forbidden, logged)
			}
		}
		families := testMetricFamilies(handler.metrics.metricFamilies(time.Now()))
		if count := families.value("urnetwork_stats_push_rejected_total", "job_class", "taskworker", "reason", "body-too-large"); count != 1 {
			t.Errorf("%s: %v refusals counted, want 1", c.name, count)
		}
		if bodyBytes := families.value("urnetwork_stats_push_body_bytes", "job_class", "taskworker"); !c.bodyBytes(int64(bodyBytes)) {
			t.Errorf("%s: the refused body counts as %v bytes", c.name, bodyBytes)
		}
	}
}

// The limit is the largest body admitted, and one byte over it is refused.
func TestStatsPushLimitIsTheLargestBodyAdmitted(t *testing.T) {
	captureFrontLog(t)
	mimirUrl, _ := newTestMimir(t)
	body := testTaskworkerPushBody(t, 100)
	settings := testSmallStatsPushSettings()
	settings.MaxBodyBytes = int64(len(body))
	if response := testPublishPush(newStatsPushHandlerWithSettings(mimirUrl, settings), bytes.NewReader(body)); response.Code != http.StatusAccepted {
		t.Errorf("a push at the limit was answered %d", response.Code)
	}
	settings.MaxBodyBytes -= 1
	if response := testPublishPush(newStatsPushHandlerWithSettings(mimirUrl, settings), bytes.NewReader(body)); response.Code != http.StatusRequestEntityTooLarge {
		t.Errorf("a push over the limit was answered %d, want 413", response.Code)
	}
}

// The bodies in progress at once are bounded, whatever their number: while one
// push holds most of the bytes another is refused at once with 503, a small one
// still fits, and the refused one is accepted once the first is done.
func TestStatsPushInflightBytesAreBounded(t *testing.T) {
	captureFrontLog(t)
	body := testTaskworkerPushBody(t, 1000)
	settings := testSmallStatsPushSettings()
	settings.MaxBodyBytes = int64(len(body))
	settings.MaxInflightBodyBytes = int64(len(body)) * 3 / 2

	arrived := make(chan struct{}, 1)
	release := make(chan struct{})
	mimir := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		io.Copy(io.Discard, r.Body)
		select {
		case arrived <- struct{}{}:
			<-release
		default:
		}
		w.WriteHeader(http.StatusOK)
	}))
	defer mimir.Close()
	mimirUrl, err := url.Parse(mimir.URL)
	if err != nil {
		t.Fatal(err)
	}
	handler := newStatsPushHandlerWithSettings(mimirUrl, settings)

	firstAnswered := make(chan int)
	go func() {
		firstAnswered <- testPublishPush(handler, bytes.NewReader(body)).Code
	}()
	<-arrived
	// hold the one slot of arrived, so later pushes pass mimir through
	arrived <- struct{}{}
	if response := testPublishPush(handler, bytes.NewReader(body)); response.Code != http.StatusServiceUnavailable {
		t.Errorf("a second push over the bytes in progress was answered %d, want 503", response.Code)
	}
	if response := testPublishPush(handler, bytes.NewReader(testTaskworkerPushBody(t, 10))); response.Code != http.StatusAccepted {
		t.Errorf("a push that fits was answered %d", response.Code)
	}
	close(release)
	if code := <-firstAnswered; code != http.StatusAccepted {
		t.Errorf("the first push was answered %d", code)
	}
	if response := testPublishPush(handler, bytes.NewReader(body)); response.Code != http.StatusAccepted {
		t.Errorf("a push after the first is done was answered %d", response.Code)
	}
	families := testMetricFamilies(handler.metrics.metricFamilies(time.Now()))
	if count := families.value("urnetwork_stats_push_rejected_total", "job_class", "taskworker", "reason", "busy"); count != 1 {
		t.Errorf("%v busy refusals counted, want 1", count)
	}
}

// The stats push routes still take a credential with the push role first.
func TestStatsPushRouteRequiresThePushRole(t *testing.T) {
	mimirUrl, _ := newTestMimir(t)
	handler := newStatsPushHandler(mimirUrl)
	for _, users := range [][]*ServiceUser{
		{},
		{{Name: "writer", Password: "secret", Roles: []string{"query"}}},
		{{Name: "writer", Password: "other", Roles: []string{"push"}}},
	} {
		mux := newPublishMux(publishHandlers{
			users:            users,
			lokiProxy:        http.NotFoundHandler(),
			mimirProxy:       http.NotFoundHandler(),
			statsPushHandler: handler,
		})
		request := httptest.NewRequest(http.MethodPut, "/metrics/job/taskworker", bytes.NewReader(testTaskworkerPushBody(t, 1)))
		request.SetBasicAuth("writer", "secret")
		response := httptest.NewRecorder()
		mux.ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized && response.Code != http.StatusForbidden {
			t.Errorf("users %v: a push was answered %d", users, response.Code)
		}
	}
	if families := handler.metrics.metricFamilies(time.Now()); len(families) != 1 {
		t.Errorf("an unauthorized push is counted: %v", families)
	}
}

// The default limits stand in the relations their comments give: four of the
// largest push measured, several at once, and fewer series than mimir's default
// burst takes in one request.
func TestStatsPushDefaultLimits(t *testing.T) {
	settings := defaultStatsPushSettings()
	body := testTaskworkerPushBody(t, testTaskworkerPushSeries)
	if settings.MaxBodyBytes < 4*int64(len(body)) {
		t.Errorf("the limit of %d bytes is under four of a taskworker push of %d", settings.MaxBodyBytes, len(body))
	}
	if settings.MaxInflightBodyBytes < 4*settings.MaxBodyBytes {
		t.Errorf("the bytes in progress, %d, are under four pushes at the limit", settings.MaxInflightBodyBytes)
	}
	bytesPerSeries := float64(len(body)) / testTaskworkerPushSeries
	if limitSeries := float64(settings.MaxBodyBytes) / bytesPerSeries; defaultMimirIngestionBurstSize*12/10 < limitSeries {
		t.Errorf("a push at the limit is about %.0f series, over mimir's default burst of %d", limitSeries, defaultMimirIngestionBurstSize)
	}
}
