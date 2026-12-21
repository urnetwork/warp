package warp

import (
	"io"
	"strings"
	"testing"
)

// Access log lines as nginx writes them, one per write: a plain route, the
// 429 a rate limited flood writes, a path with an id, and a path with a
// percent-encoded email. Synthetic.
var benchmarkAccessLogLines = [][]byte{
	[]byte("2026-12-08T12:00:00+00:00 3407 1 api.example.com \"GET /network/provider-locations HTTP/1.1\" 200 1532 0.004 172.18.0.5:80 200 0.004\n"),
	[]byte("2026-12-08T12:00:00+00:00 3408 7 api.example.com \"POST /connect/control HTTP/1.1\" 429 162 0.000 - - -\n"),
	[]byte("2026-12-08T12:00:00+00:00 3409 1 api.example.com \"GET /key/01234567-89ab-cdef-0123-456789abcdef/history HTTP/1.1\" 200 88 0.002 172.18.0.5:80 200 0.002\n"),
	[]byte("2026-12-08T12:00:00+00:00 3410 2 api.example.com \"GET /user/synthetic.owner%40example.com/profile HTTP/2.0\" 404 0 0.001 172.18.0.5:80 404 0.001\n"),
}

// The lb's access log scrubber with the services' hasher, as Nginx() wires it.
// One goroutine drains nginx's stdout, so the cost of a line bounds the lines
// a second the lb keeps up with before nginx's workers block on the pipe.
func BenchmarkNginxAccessLogScrubber(b *testing.B) {
	scrubber := newNginxAccessLogScrubber(io.Discard, testingLogIds(), DefaultNginxLogScrubberSettings())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i += 1 {
		scrubber.Write(benchmarkAccessLogLines[i%len(benchmarkAccessLogLines)])
	}
}

// A client chooses its path, and a path of address-shaped text as long as
// nginx admits (large_client_header_buffers 8k) must not hold the drain: the
// address scan reads at most maxAddrTextLength bytes from each place an address
// can start.
func BenchmarkNginxAccessLogScrubberAddressShapedPath(b *testing.B) {
	line := []byte("2026-12-08T12:00:00+00:00 3407 1 api.example.com \"GET /" + strings.Repeat("1.1.1.1.", 1000) + " HTTP/1.1\" 404 0 0.000 - - -\n")
	scrubber := newNginxAccessLogScrubber(io.Discard, testingLogIds(), DefaultNginxLogScrubberSettings())
	b.ReportAllocs()
	b.ResetTimer()
	for i := 0; i < b.N; i += 1 {
		scrubber.Write(line)
	}
}

// 8k paths of address bytes, as long as nginx admits, in the shapes that make
// the address scan work hardest: runs of addresses, of groups that never make
// one, of hex digits, of colons, and of addresses glued to hex letters.
var hostileAddrPaths = [][]byte{
	[]byte("/" + strings.Repeat("1.1.1.1.", 1000)),
	[]byte("/" + strings.Repeat("ab:", 2700)),
	[]byte("/" + strings.Repeat("0", 8000)),
	[]byte("/" + strings.Repeat("f", 8000) + "::1"),
	[]byte("/" + strings.Repeat(":", 8000) + "1"),
	[]byte("/" + strings.Repeat("1:1:1:1:1:1:1.", 570)),
	[]byte("/" + strings.Repeat("ab1.", 2000)),
}

// A run of address bytes as long as a client can send cost a parse of each of
// its prefixes, so one 8k path held the error log's scrubber for seconds. The
// scan reads at most maxAddrTextLength bytes from each place an address can
// start now, and parses nothing: a parse allocates its candidate, so a return
// to parsing shows in the allocations without timing anything.
func TestScrubAddrsBoundsItsWork(t *testing.T) {
	for _, path := range hostileAddrPaths {
		allocs := testing.AllocsPerRun(1, func() {
			scrubAddrs(path)
		})
		if 1000 < allocs {
			t.Errorf("scrubbing an 8k run of %q made %.0f allocations", path[1:4], allocs)
		}
	}
}

// What the address scan costs on each hostile path.
func BenchmarkScrubAddrsHostilePaths(b *testing.B) {
	for _, path := range hostileAddrPaths {
		b.Run(string(path[1:4]), func(b *testing.B) {
			b.ReportAllocs()
			for range b.N {
				scrubAddrs(path)
			}
		})
	}
}
