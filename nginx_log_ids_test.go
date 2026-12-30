package warp

import (
	"bytes"
	"encoding/base64"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/urnetwork/connect/v2026"
)

const testingLogIdKey = "synthetic-log-id-key-for-tests-only-0123456789"

// an onboarding link's token for the vector's id, with a synthetic signature
// (connect TestLogIdHasherTokenVector)
const testingOnboardingToken = "eyJuIjoiMDEyMzQ1NjctODlhYi1jZGVmLTAxMjMtNDU2Nzg5YWJjZGVmIiwicyI6ImUxIiwiZSI6MTc2NTE5NTIwMH0.c3ludGhldGljLXNpZ25hdHVyZS1mb3ItdGVzdHMtMDE"

// connect's hasher adapted as the lb adapts it (lb main.go)
type testingLogIdHasher struct {
	hasher *connect.LogIdHasher
}

func newTestingLogIdScrubber(key []byte, rotationPeriod time.Duration) LogIdScrubber {
	return &testingLogIdHasher{
		hasher: connect.NewLogIdHasher(&connect.LogIdHashSettings{
			Key:            key,
			RotationPeriod: rotationPeriod,
		}),
	}
}

func (self *testingLogIdHasher) Scrub(text []byte, now time.Time) []byte {
	return self.hasher.Scrub(text, now)
}

func (self *testingLogIdHasher) Token(kind string, value []byte, now time.Time) []byte {
	return self.hasher.Token(connect.LogIdKind(kind), value, now)
}

// the scrubber of the synthetic key
func testingLogIds() LogIdScrubber {
	return newTestingLogIdScrubber([]byte(testingLogIdKey), 7*24*time.Hour)
}

func testingLogYml(key string) string {
	return "id_hash_key: " + base64.StdEncoding.EncodeToString([]byte(key)) + "\n"
}

// What a stream's lines become through a scrubber made by newScrubber.
func scrubNginxLines(newScrubber func(out io.Writer) *NginxLogScrubber, lines ...string) string {
	out := &bytes.Buffer{}
	scrubber := newScrubber(out)
	for _, line := range lines {
		io.WriteString(scrubber, line+"\n")
	}
	scrubber.Flush()
	return out.String()
}

func newTestingAccessLogScrubber(out io.Writer) *NginxLogScrubber {
	return newNginxAccessLogScrubber(out, testingLogIds(), DefaultNginxLogScrubberSettings())
}

func newTestingErrorLogScrubber(out io.Writer) *NginxLogScrubber {
	return newNginxErrorLogScrubber(out, testingLogIds(), DefaultNginxLogScrubberSettings())
}

// Nothing a client wrote is logged raw for being glued to its neighbor, in
// either stream: an escape the decoder cannot write as itself (a space, a
// quote, a non-ascii byte) reads as a separator rather than gluing its last
// hex digit to an id or an address, and an id glued to an address is hashed
// once the address is gone.
func TestNginxLogsKeepNothingGluedRaw(t *testing.T) {
	week := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ids := testingLogIds()
	settings := DefaultNginxLogScrubberSettings()
	id := "01234567-89ab-cdef-0123-456789abcdef"
	digitId := "01234567-89ab-cdef-0123-456789abcde7"
	for _, test := range []struct {
		path string
		raw  []string
		// the token or marker it is logged as
		want string
	}{
		{"/key/%20" + id, []string{id}, "h:c0ace005ca49"},
		{"/key/%22" + id + "%22", []string{id}, "h:c0ace005ca49"},
		{"/onboarding/feedback/%20" + testingOnboardingToken, []string{"eyJuIjoi"}, "h:455e54ad44e3"},
		{"/peers/192.0.2.1%20198.51.100.7", []string{"192.0.2.1", "198.51.100.7"}, "[scrubbed]"},
		{"/peers/%C2%A0192.0.2.1", []string{"192.0.2.1"}, "[scrubbed]"},
		{"/x/" + id + "192.0.2.1", []string{id, "192.0.2.1"}, "h:c0ace005ca49"},
		// an id that ends in a decimal digit, whose token this week does too,
		// so the address is glued after a digit
		{"/x/" + digitId + "192.0.2.1", []string{digitId, "192.0.2.1"}, "h:2030f77faf03"},
	} {
		access := "2026-12-08T12:00:00+00:00 3 1 api.example.com \"GET " + test.path + " HTTP/1.1\" 404 2 0.001 172.18.0.5:80 404 0.001"
		errorEntry := "2026/12/08 12:00:00 [error] 7#7: *1 open() failed, request: \"GET " + test.path + " HTTP/1.1\""
		for _, got := range []string{
			string(appendNginxAccessEntry(nil, []byte(access), ids, week, settings)),
			string(scrubNginxErrorEntry([]byte(errorEntry), ids, week, settings)),
		} {
			for _, raw := range test.raw {
				if strings.Contains(got, raw) {
					t.Errorf("%s logged %q raw:\n  %s", test.path, raw, got)
				}
			}
			if !strings.Contains(got, test.want) {
				t.Errorf("%s lacks %s:\n  %s", test.path, test.want, got)
			}
		}
	}
}

// The lb reads log.yml with the services' defaults: the same rotation period
// (connect's) and the same shortest key (server scrub.go).
func TestLogIdKeyDefaultsAreTheServices(t *testing.T) {
	settings := DefaultLogIdKeySettings()
	if settings.DefaultRotationPeriod != connect.DefaultLogIdHashSettings().RotationPeriod {
		t.Errorf("rotation %s, the services' %s", settings.DefaultRotationPeriod, connect.DefaultLogIdHashSettings().RotationPeriod)
	}
	if settings.MinKeyLength != 32 {
		t.Errorf("shortest key %d bytes, the services' 32", settings.MinKeyLength)
	}
}

// The tokens of the shared test vector (connect TestLogIdHasherTokenVector),
// and of each shape connect recognizes, as the lb writes them through its
// access log: one identifier reads as one token in the lb's and the services'
// logs, also when the path percent-encodes it. The lb used to carry its own
// copy of the hashing with ids and emails alone, and its email matcher was not
// connect's; it uses connect's hasher now (lb main.go).
func TestNginxLogScrubbersMatchConnectVector(t *testing.T) {
	week := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	nextWeek := week.Add(7 * 24 * time.Hour)
	access := func(target string) string {
		return "2026-12-08T12:00:00+00:00 3 1 api.example.com \"GET " + target + " HTTP/1.1\" 200 2 0.001 172.18.0.5:80 200 0.001"
	}
	ids := newTestingLogIdScrubber([]byte(testingLogIdKey), 7*24*time.Hour)
	for _, test := range []struct {
		target string
		at     time.Time
		want   string
	}{
		// connect's vector
		{"/key/01234567-89ab-cdef-0123-456789abcdef", week, "/key/h:c0ace005ca49"},
		{"/key/01234567-89AB-CDEF-0123-456789ABCDEF/history", week, "/key/h:c0ace005ca49/history"},
		{"/user/Synthetic.Owner@Example.com", week, "/user/h:bbbc348b6925"},
		{"/key/01234567-89ab-cdef-0123-456789abcdef", nextWeek, "/key/h:7e2028629a55"},
		{"/network_01234567-89ab-cdef-0123-456789abcdef", week, "/network_h:c0ace005ca49"},
		// percent-encoded, once and twice
		{"/user/synthetic.owner%40example.com/profile", week, "/user/h:bbbc348b6925/profile"},
		{"/user/synthetic.owner%2540example.com", week, "/user/h:bbbc348b6925"},
		{"/key/01234567%2D89ab-cdef-0123-456789abcdef", week, "/key/h:c0ace005ca49"},
		// the shapes beyond ids and emails
		{"/phone/%2B14155550123", week, "/phone/h:d4a953c43e64"},
		{"/wallet/0x1111111111111111111111111111111111111111", week, "/wallet/h:2a9059fb5bcf"},
		{"/stripe/cus_SyntheticTest01", week, "/stripe/h:cd9f75eece4b"},
		{"/play/GPA.1234-5678-9012-34567", week, "/play/h:9d5c2dded2e6"},
		{"/apple/2000000123456789", week, "/apple/h:276527110eb5"},
		{"/solana/SynthetickeyForTests1111111111111111111111111", week, "/solana/h:f64fa565007f"},
		// a share code, which connect has no shape for
		{"/device/share-code/abandon%20ability%20able%20about%20above%20absent/qr.png", week, "/device/share-code/h:1febfeb2a599/qr.png"},
		{"/device/adopt-code/Abandon+Ability+Able+About+Above+Absent/qr.png", week, "/device/adopt-code/h:1febfeb2a599/qr.png"},
		// and its words found only once decoded, where a space is written "~"
		{"/device/share-code/aband%6Fn%20ability%20able%20about%20above%20absent/qr.png", week, "/device/share-code/h:1febfeb2a599/qr.png"},
		{"/device/share-code/abandon%20ability%2520able%20about%20above%20absent/qr.png", week, "/device/share-code/h:1febfeb2a599/qr.png"},
		// addresses in the path, plain and encoded
		{"/peer/203.0.113.9/status", week, "/peer/[scrubbed]/status"},
		{"/peer/2001:db8::1/status", week, "/peer/[scrubbed]/status"},
		{"/peer/2001%3Adb8%3A%3A1/status", week, "/peer/[scrubbed]/status"},
		// what is none of these stays as sent, encoding included
		{"/network/provider-locations", week, "/network/provider-locations"},
		{"/files/a%20b%22c.txt", week, "/files/a%20b%22c.txt"},
		{"/docs/the%20quick%20fox", week, "/docs/the%20quick%20fox"},
		{"/release/v1.2.3/notes", week, "/release/v1.2.3/notes"},
		// a query, which an older format still carries
		{"/auth/callback?code=synthetic-oauth-code", week, "/auth/callback?[query]"},
		// a base64url JSON token, hashed whole
		{"/onboarding/feedback/" + testingOnboardingToken, week, "/onboarding/feedback/h:455e54ad44e3"},
	} {
		got := string(appendNginxAccessEntry(nil, []byte(access(test.target)), ids, test.at, DefaultNginxLogScrubberSettings()))
		if got != access(test.want) {
			t.Errorf("scrubbing %s gave\n  %s\nwant\n  %s", test.target, got, access(test.want))
		}
	}

	// without a key, the token is a marker
	noKey := newTestingLogIdScrubber(nil, 7*24*time.Hour)
	tokenLine := access("/onboarding/feedback/" + testingOnboardingToken)
	if got := string(appendNginxAccessEntry(nil, []byte(tokenLine), noKey, week, DefaultNginxLogScrubberSettings())); got != access("/onboarding/feedback/[token]") {
		t.Errorf("scrubbing the token without a key gave\n  %s", got)
	}

	// and through the stream, split anywhere
	line := access("/user/synthetic.owner%40example.com/profile") + "\n"
	out := &bytes.Buffer{}
	scrubber := newTestingAccessLogScrubber(out)
	for i := range line {
		io.WriteString(scrubber, line[i:i+1])
	}
	if got := out.String(); strings.Contains(got, "synthetic.owner") || !strings.Contains(got, "/user/h:") {
		t.Errorf("a line written a byte at a time gave %q", got)
	}
}

// Decoding shows what percent-encoding hid, and must never give back what the
// text as sent already hashed: a uuid followed by an encoded hex letter, or an
// Apple id followed by an encoded digit, has its shape only before decoding.
// Each decoding is scrubbed in turn, starting from the scrubbed text as sent.
func TestNginxLogDecodingKeepsWhatWasHashed(t *testing.T) {
	week := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ids := newTestingLogIdScrubber([]byte(testingLogIdKey), 7*24*time.Hour)
	access := func(target string) string {
		return "2026-12-08T12:00:00+00:00 3 1 api.example.com \"GET " + target + " HTTP/1.1\" 404 2 0.001 172.18.0.5:80 404 0.001"
	}
	email := string(ids.Scrub([]byte("b@c.example"), week))
	for _, test := range []struct {
		target string
		want   string
	}{
		{"/x/01234567-89ab-cdef-0123-456789abcdef%41/b%40c.example", "/x/h:c0ace005ca49A/" + email},
		{"/apple/2000000123456789%30/b%40c.example", "/apple/h:276527110eb50/" + email},
	} {
		got := string(appendNginxAccessEntry(nil, []byte(access(test.target)), ids, week, DefaultNginxLogScrubberSettings()))
		if got != access(test.want) {
			t.Errorf("scrubbing %s gave\n  %s\nwant\n  %s", test.target, got, access(test.want))
		}
	}
}

// A plain space never joins the words of a code: nginx's own error messages
// are written with spaces, and six short words in a row are common there.
func TestNginxErrorLogKeepsItsOwnWords(t *testing.T) {
	entry := "2026/12/08 12:00:00 [error] 7#7: *3 upstream timed out (110: Connection timed out) while reading response header from upstream, server: api.example.com"
	if got := scrubNginxLines(newTestingErrorLogScrubber, entry); got != entry+"\n" {
		t.Errorf("an entry without client text changed:\n  %s\nto\n  %s", entry, got)
	}
}

// nginx writes the Host and Referer headers into a request's error entry as
// the client sent them, and the raw request line, whose absolute-form target
// names the host the client chose. The entry loses all three, the queries,
// the client field and every address, and keeps what says what failed.
func TestNginxErrorLogDropsHeadersAndHosts(t *testing.T) {
	// the week the tokens below are hashed in: the scrubber hashes at the
	// time it is given, and a token changes with each week
	week := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	ids := testingLogIds()
	settings := DefaultNginxLogScrubberSettings()
	id := "01234567-89ab-cdef-0123-456789abcdef"
	entry := "2026/12/08 12:00:00 [error] 7#7: *3 connect() failed (111: Connection refused) while connecting to upstream, " +
		"client: 203.0.113.5, server: api.example.com, request: \"GET http://victim.example:8080/key/" + id + "/history?code=synthetic-oauth-code HTTP/1.1\", " +
		"upstream: \"http://172.18.0.5:80/key/" + id + "/history?code=synthetic-oauth-code\", host: \"client-host.example\", " +
		"referrer: \"https://referrer.example/page/synthetic.owner@example.com?x=\"y, host: \\\"z\""
	want := "2026/12/08 12:00:00 [error] 7#7: *3 connect() failed (111: Connection refused) while connecting to upstream, " +
		"server: api.example.com, request: \"GET http://[host]/key/h:c0ace005ca49/history?[query] HTTP/1.1\", " +
		"upstream: \"http://[scrubbed]:80/key/h:c0ace005ca49/history?[query]\""
	if got := string(scrubNginxErrorEntry([]byte(entry), ids, week, settings)); got != want {
		t.Errorf("scrubbing\n  %s\ngave\n  %s\nwant\n  %s", entry, got, want)
	}

	for _, test := range []struct {
		entry string
		want  string
	}{
		// a referrer without a host header, and a stream session's entry
		{
			`[error] *1 open() failed, server: api.example.com, request: "GET /dead HTTP/1.1", referrer: "https://referrer.example/a"`,
			`[error] *1 open() failed, server: api.example.com, request: "GET /dead HTTP/1.1"`,
		},
		{
			`[error] *1 connect() failed, client: 203.0.113.9, server: 0.0.0.0:443, upstream: "10.0.0.4:80", bytes from/to client:0/0, bytes from/to upstream:0/0`,
			`[error] *1 connect() failed, server: [scrubbed]:443, upstream: "[scrubbed]:80", bytes from/to client:0/0, bytes from/to upstream:0/0`,
		},
		// an authority-form target, and one nginx could not parse
		{
			`[info] *1 client sent invalid request, server: api.example.com, request: "CONNECT victim.example:443 HTTP/1.1"`,
			`[info] *1 client sent invalid request, server: api.example.com, request: "CONNECT [target] HTTP/1.1"`,
		},
		{
			`[info] *1 client sent invalid request, server: api.example.com, request: "GET x/synthetic.owner%40example.com y"`,
			`[info] *1 client sent invalid request, server: api.example.com, request: "GET [target] y"`,
		},
		// a percent-encoded identifier in the upstream's url
		{
			`[error] *1 no live upstreams, server: api.example.com, request: "GET /user/synthetic.owner%40example.com HTTP/1.1", upstream: "http://api/user/synthetic.owner%40example.com"`,
			`[error] *1 no live upstreams, server: api.example.com, request: "GET /user/h:bbbc348b6925 HTTP/1.1", upstream: "http://api/user/h:bbbc348b6925"`,
		},
	} {
		if got := string(scrubNginxErrorEntry([]byte(test.entry), ids, week, settings)); got != test.want {
			t.Errorf("scrubbing\n  %s\ngave\n  %s\nwant\n  %s", test.entry, got, test.want)
		}
	}
}

// The key is read as the services read it: log.yml in the vault's root, its
// env's directory, or all, the first that has it; a key shorter than 32 bytes,
// or a file that is not yaml, is no key.
func TestReadLogVaultResourceSearchesAsTheServices(t *testing.T) {
	vault := t.TempDir()
	homes := vaultHomes(vault, "synthetic")
	if _, err := readLogVaultResource(homes); err == nil {
		t.Fatal("a vault without log.yml gave one")
	}
	for _, dir := range []string{"all", "synthetic"} {
		if err := os.MkdirAll(filepath.Join(vault, dir), 0700); err != nil {
			t.Fatal(err)
		}
	}
	write := func(path string, content string) {
		if err := os.WriteFile(path, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	write(filepath.Join(vault, "all", LogVaultResourceName), testingLogYml("synthetic-all-key-for-tests-only-0123456789"))
	write(filepath.Join(vault, "synthetic", LogVaultResourceName), testingLogYml(testingLogIdKey))
	content, err := readLogVaultResource(homes)
	if err != nil {
		t.Fatal(err)
	}
	key, rotation, err := parseLogIdKey(content, DefaultLogIdKeySettings())
	if err != nil || string(key) != testingLogIdKey || rotation != 7*24*time.Hour {
		t.Errorf("the env's key was not read first (err %v)", err)
	}

	for _, logYml := range []string{
		testingLogYml("short"),
		"id_hash_key: not base64!\n",
		"id_hash_key: [\n",
		"id_hash_rotation: 1h\n",
		testingLogYml(testingLogIdKey) + "id_hash_rotation: weekly\n",
	} {
		if _, _, err := parseLogIdKey([]byte(logYml), DefaultLogIdKeySettings()); err == nil {
			t.Errorf("%q gave a key", logYml)
		}
	}
	key, rotation, err = parseLogIdKey([]byte(testingLogYml(testingLogIdKey)+"id_hash_rotation: 24h\n"), DefaultLogIdKeySettings())
	if err != nil || string(key) != testingLogIdKey || rotation != 24*time.Hour {
		t.Errorf("the rotation was not read (err %v)", err)
	}
}

// The services hold the key they read as they start (server scrub.go
// ScrubProcessLogs) until they restart, and so does the lb: a changed log.yml
// takes effect when the lb restarts, as it does for the services, so between
// restarts one identifier reads as one token in the lb's and their logs.
func TestLogIdKeyIsReadAtStart(t *testing.T) {
	vault := t.TempDir()
	logYmlPath := filepath.Join(vault, LogVaultResourceName)
	write := func(content string) {
		if err := os.WriteFile(logYmlPath, []byte(content), 0600); err != nil {
			t.Fatal(err)
		}
	}
	week := time.Date(2026, 12, 8, 12, 0, 0, 0, time.UTC)
	line := []byte("/key/01234567-89ab-cdef-0123-456789abcdef")
	rotatedKey := "synthetic-rotated-key-for-tests-only-0123456789"

	write(testingLogYml(testingLogIdKey))
	load := func() LogIdScrubber {
		return loadLogIdScrubber(vaultHomes(vault, ""), newTestingLogIdScrubber, DefaultLogIdKeySettings())
	}
	scrub := func(ids LogIdScrubber) string {
		// tokens are compared within the vector's period
		return string(ids.Scrub(line, week))
	}
	ids := load()
	if got := scrub(ids); got != "/key/h:c0ace005ca49" {
		t.Fatalf("the vault's key hashed the id as %q", got)
	}
	// a new key, then none: the running lb keeps the key it started with
	write(testingLogYml(rotatedKey))
	if got := scrub(ids); got != "/key/h:c0ace005ca49" {
		t.Errorf("the running lb took log.yml's new key: %q", got)
	}
	if err := os.Remove(logYmlPath); err != nil {
		t.Fatal(err)
	}
	if got := scrub(ids); got != "/key/h:c0ace005ca49" {
		t.Errorf("the running lb dropped its key with log.yml: %q", got)
	}

	// a restart reads what log.yml holds then: no key, a short key, a new key
	if got := scrub(load()); got != "/key/[id]" {
		t.Errorf("an lb started without log.yml hashed the id as %q", got)
	}
	write(testingLogYml("short"))
	if got := scrub(load()); got != "/key/[id]" {
		t.Errorf("an lb started with a short key hashed the id as %q", got)
	}
	write(testingLogYml(rotatedKey))
	if got := scrub(load()); got == "/key/h:c0ace005ca49" || !strings.HasPrefix(got, "/key/h:") {
		t.Errorf("an lb started with a new key hashed the id as %q", got)
	}
}

// Without a key, nginx's logs drop every identifier for a marker, through the
// wiring Nginx() uses (newNginxCmd and loadLogIdScrubber) and a real
// nginx, on both streams.
func TestNginxLogsWithoutKeyDropIdentifiers(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("nginx not found in PATH")
	}
	httpPort := freePort(t)
	deadPort := freePort(t)
	dir := t.TempDir()
	confPath := filepath.Join(dir, "nginx.conf")
	conf := fmt.Sprintf(`
pid %s;
error_log stderr;
events { worker_connections 16; }
http {
    map $request_uri $warp_request_path {
        "~^(?<warp_request_path_match>[^?]*)" $warp_request_path_match;
    }
    log_format noclientaddr '$time_iso8601 $connection $connection_requests '
                            '$server_name "$request_method $warp_request_path $server_protocol" $status $body_bytes_sent $request_time '
                            '$upstream_addr $upstream_status $upstream_response_time';
    access_log /dev/stdout noclientaddr;
    error_log stderr;
    upstream dead { server 127.0.0.1:%d; }
    server {
        listen %d;
        server_name lb.example.com;
        location /ok { return 200 "ok\n"; }
        location /dead { proxy_pass http://dead; }
    }
}
`, filepath.Join(dir, "nginx.pid"), deadPort, httpPort)
	if err := os.WriteFile(confPath, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}

	// an empty vault: no log.yml
	ids := loadLogIdScrubber(vaultHomes(t.TempDir(), ""), newTestingLogIdScrubber, DefaultLogIdKeySettings())
	stdoutReader, stdoutWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	stderrReader, stderrWriter, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	// the command's streams are the process's, as they are when nginx runs
	stdout, stderr := os.Stdout, os.Stderr
	os.Stdout, os.Stderr = stdoutWriter, stderrWriter
	cmd, logScrubbers := newNginxCmd(confPath, ids, DefaultNginxLogScrubberSettings())
	os.Stdout, os.Stderr = stdout, stderr
	cmd.Args = append(cmd.Args, "-p", dir, "-e", filepath.Join(dir, "default-error.log"))
	stdoutWritten := make(chan []byte, 1)
	stderrWritten := make(chan []byte, 1)
	go func() {
		b, _ := io.ReadAll(stdoutReader)
		stdoutWritten <- b
	}()
	go func() {
		b, _ := io.ReadAll(stderrReader)
		stderrWritten <- b
	}()
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	defer cmd.Process.Kill()
	if !waitForHttp(fmt.Sprintf("http://127.0.0.1:%d/ok", httpPort)) {
		t.Fatal("nginx did not start")
	}

	id := "01234567-89ab-cdef-0123-456789abcdef"
	for _, target := range []string{
		"/ok/" + id + "/synthetic.owner%40example.com",
		"/dead/" + id + "/synthetic.owner%40example.com",
	} {
		conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
		if err != nil {
			t.Fatal(err)
		}
		io.WriteString(conn, "GET "+target+" HTTP/1.1\r\nHost: lb.example.com\r\nConnection: close\r\n\r\n")
		io.ReadAll(conn)
		conn.Close()
	}

	// a graceful shutdown waits for the client's idle keepalive connections
	http.DefaultClient.CloseIdleConnections()
	cmd.Process.Signal(syscall.SIGQUIT)
	cmd.Wait()
	if err := logScrubbers.Flush(); err != nil {
		t.Fatal(err)
	}
	stdoutWriter.Close()
	stderrWriter.Close()
	logs := string(<-stdoutWritten) + string(<-stderrWritten)

	for _, raw := range []string{id, "synthetic.owner"} {
		if strings.Contains(logs, raw) {
			t.Errorf("nginx's logs carry %q:\n%s", raw, logs)
		}
	}
	for _, want := range []string{
		`"GET /ok/[id]/[email] HTTP/1.1" 200`,
		`"GET /dead/[id]/[email] HTTP/1.1" 502`,
		`request: "GET /dead/[id]/[email] HTTP/1.1"`,
	} {
		if !strings.Contains(logs, want) {
			t.Errorf("nginx's logs lack %q:\n%s", want, logs)
		}
	}
}
