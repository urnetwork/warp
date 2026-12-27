package warp

import (
	"bufio"
	"bytes"
	"context"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strings"
	"syscall"
	"testing"
	"time"

	"github.com/go-playground/assert/v2"
)

// the lb must not record the addresses of the users passing through it. nginx
// writes them into error entries itself, so these are real entries captured
// from nginx 1.31.3 and must come out the other side without an address.
func TestClientAddrScrubber(t *testing.T) {
	out := &bytes.Buffer{}
	scrubber := NewClientAddrScrubber(out)

	// http request error
	_, err := scrubber.Write([]byte(`2026/08/12 15:42:35 [error] 73966#0: *2 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.9, server: , request: "GET /dead HTTP/1.1", upstream: "http://10.0.0.4:80/dead", host: "main-lb.primary.example"` + "\n"))
	assert.Equal(t, err, nil)

	// stream proxy error. `bytes from/to client:0/0` is a byte count, not an
	// address, and has to survive
	_, err = scrubber.Write([]byte(`2026/08/12 15:43:33 [error] 74084#0: *1 connect() failed (111: Connection refused) while connecting to upstream, client: 203.0.113.9, server: 0.0.0.0:443, upstream: "10.0.0.4:80", bytes from/to client:0/0, bytes from/to upstream:0/0` + "\n"))
	assert.Equal(t, err, nil)

	// ipv6 address, and the client field last on the line
	_, err = scrubber.Write([]byte(`2026/08/12 15:44:01 [info] 74084#0: *3 client closed connection while waiting for request, client: 2001:db8::dead:beef` + "\n"))
	assert.Equal(t, err, nil)

	// startup entry with no client at all
	_, err = scrubber.Write([]byte("2026/08/12 15:44:02 [notice] 74084#0: using the \"epoll\" event method\n"))
	assert.Equal(t, err, nil)

	err = scrubber.Flush()
	assert.Equal(t, err, nil)

	lines := strings.Split(strings.TrimSuffix(out.String(), "\n"), "\n")
	assert.Equal(t, len(lines), 4)

	assert.Equal(t, strings.Contains(out.String(), "203.0.113.9"), false)
	assert.Equal(t, strings.Contains(out.String(), "2001:db8::dead:beef"), false)
	assert.Equal(t, strings.Contains(out.String(), "client:"), true)

	assert.Equal(t, lines[0], `2026/08/12 15:42:35 [error] 73966#0: *2 connect() failed (111: Connection refused) while connecting to upstream, server: , request: "GET /dead HTTP/1.1", upstream: "http://[scrubbed]:80/dead", host: "main-lb.primary.example"`)
	assert.Equal(t, lines[1], `2026/08/12 15:43:33 [error] 74084#0: *1 connect() failed (111: Connection refused) while connecting to upstream, server: [scrubbed]:443, upstream: "[scrubbed]:80", bytes from/to client:0/0, bytes from/to upstream:0/0`)
	assert.Equal(t, lines[2], `2026/08/12 15:44:01 [info] 74084#0: *3 client closed connection while waiting for request`)
	assert.Equal(t, lines[3], "2026/08/12 15:44:02 [notice] 74084#0: using the \"epoll\" event method")
}

// a user reaches the lb over either family, so both have to be recognized
// wherever they turn up in an entry. Every address goes, whatever range it is
// in -- only the port and text that merely looks address shaped survive
func TestClientAddrScrubberMatchesBothFamilies(t *testing.T) {
	entries := []struct {
		entry    string
		scrubbed string
	}{
		// the client field, whichever family nginx wrote in it
		{
			`[error] *1 upstream timed out, client: 203.0.113.9, server: 0.0.0.0:443`,
			`[error] *1 upstream timed out, server: [scrubbed]:443`,
		},
		{
			`[error] *1 upstream timed out, client: 2001:db8::dead:beef, server: [::]:443`,
			`[error] *1 upstream timed out, server: [scrubbed]:443`,
		},
		{
			`[error] *1 upstream timed out, client: 2001:0db8:0000:0000:0000:0000:dead:beef, server: [::]:443`,
			`[error] *1 upstream timed out, server: [scrubbed]:443`,
		},
		{
			`[error] *1 upstream timed out, client: ::ffff:203.0.113.9, server: [::]:443`,
			`[error] *1 upstream timed out, server: [scrubbed]:443`,
		},
		// nginx has its own formats for a peer that is not ip at all
		{
			`[error] *1 upstream timed out, client: unix:, server: `,
			`[error] *1 upstream timed out, server: `,
		},
		// loose in the request line, which the client wrote
		{
			`[error] *1 open() failed, request: "GET /probe/203.0.113.9 HTTP/1.1"`,
			`[error] *1 open() failed, request: "GET /probe/[scrubbed] HTTP/1.1"`,
		},
		{
			`[error] *1 open() failed, request: "GET /probe/2001:db8::1 HTTP/1.1"`,
			`[error] *1 open() failed, request: "GET /probe/[scrubbed] HTTP/1.1"`,
		},
		// loose in the Host header, which the client also wrote
		{
			`[error] *1 no live upstreams, host: "203.0.113.9"`,
			`[error] *1 no live upstreams, host: "[scrubbed]"`,
		},
		// the port is not an address and says which service block the entry is
		// about, so it stays. The punctuation around it is text
		{
			`[error] *1 recv() failed, peer 203.0.113.9:51234.`,
			`[error] *1 recv() failed, peer [scrubbed]:51234.`,
		},
		// no range is exempt: the private addresses the service blocks live on,
		// loopback, the unspecified listen address and the resolvers all go
		{
			`[error] *1 connect() failed while connecting to upstream, upstream: "http://10.0.0.4:80/status", host: "lb.example.com"`,
			`[error] *1 connect() failed while connecting to upstream, upstream: "http://[scrubbed]:80/status", host: "lb.example.com"`,
		},
		{
			`[error] *1 connect() failed, upstream: "http://172.17.0.2:80/", server: 0.0.0.0:443`,
			`[error] *1 connect() failed, upstream: "http://[scrubbed]:80/", server: [scrubbed]:443`,
		},
		{
			`[error] *1 connect() failed, upstream: "http://192.168.1.9:80/", server: [::]:443`,
			`[error] *1 connect() failed, upstream: "http://[scrubbed]:80/", server: [scrubbed]:443`,
		},
		{
			`[error] *1 connect() failed, upstream: "http://127.0.0.1:19999/dead"`,
			`[error] *1 connect() failed, upstream: "http://[scrubbed]:19999/dead"`,
		},
		{
			`[error] *1 recv() failed while resolving, resolver: 1.1.1.1`,
			`[error] *1 recv() failed while resolving, resolver: [scrubbed]`,
		},
		// the brackets of `[addr]:port` belong to the address, and a zone is an
		// interface name rather than part of one
		{
			`[error] *1 connect() failed, upstream: "[fc00::4]:80", peer fe80::1%eth0, self ::1`,
			`[error] *1 connect() failed, upstream: "[scrubbed]:80", peer [scrubbed]%eth0, self [scrubbed]`,
		},
		{
			`[error] *1 upstream timed out, server: [2001:db8:beef::5]:443`,
			`[error] *1 upstream timed out, server: [scrubbed]:443`,
		},
		// text that is merely address shaped
		{
			`2026/08/12 15:42:35 [error] 73966#0: *2 recv() failed (104: Connection reset by peer)`,
			`2026/08/12 15:42:35 [error] 73966#0: *2 recv() failed (104: Connection reset by peer)`,
		},
		{
			`[error] *1 upstream timed out, bytes from/to client:0/0, bytes from/to upstream:0/0`,
			`[error] *1 upstream timed out, bytes from/to client:0/0, bytes from/to upstream:0/0`,
		},
		// percent encoding in a request line is not a zone
		{
			`[error] *1 open() failed, request: "GET /a%20b.c%2ed HTTP/1.1"`,
			`[error] *1 open() failed, request: "GET /a%20b.c%2ed HTTP/1.1"`,
		},
	}

	for _, entry := range entries {
		out := &bytes.Buffer{}
		scrubber := NewClientAddrScrubber(out)

		_, err := scrubber.Write([]byte(entry.entry + "\n"))
		assert.Equal(t, err, nil)

		if out.String() != entry.scrubbed+"\n" {
			t.Errorf("scrubbing\n  %s\ngave\n  %s\nwant\n  %s", entry.entry, strings.TrimSuffix(out.String(), "\n"), entry.scrubbed)
		}
	}
}

// nginx writes each url of a request scoped entry with its query string, and
// no access log format reaches these (DESIGN 19.13, D-OPS-8). These are the
// shapes real nginx 1.31.6 writes, and every query comes out whatever is in it.
func TestNginxErrorLogDropsQueryStrings(t *testing.T) {
	for _, test := range []struct {
		entry string
		want  string
	}{
		// a failed upstream writes the request line and the url it proxied to
		{
			`[error] 7#7: *1 connect() failed, client: 203.0.113.9, server: , request: "GET /dead?q=secret HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?q=secret", host: "evs.example.com"`,
			`[error] 7#7: *1 connect() failed, server: , request: "GET /dead?[query] HTTP/1.1", upstream: "http://[scrubbed]:7001/dead?[query]"`,
		},
		// the referrer is the client's own header, which may hold a space
		{
			`[error] *1 connect() failed, request: "GET /dead?q=secret HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?q=secret", host: "evs.example.com", referrer: "https://page.example.com/start?q=secret two"`,
			`[error] *1 connect() failed, request: "GET /dead?[query] HTTP/1.1", upstream: "http://[scrubbed]:7001/dead?[query]"`,
		},
		// nginx refuses a body past the limit with no upstream at all
		{
			`[error] *5 client intended to send too large body: 4 bytes, client: 203.0.113.9, server: , request: "POST /big?q=secret HTTP/1.1", host: "evs.example.com"`,
			`[error] *5 client intended to send too large body: 4 bytes, server: , request: "POST /big?[query] HTTP/1.1"`,
		},
		// the client wrote the query, so a quote or a comma in it proves nothing
		{
			`[error] *1 connect() failed, request: "GET /dead?q="secret",x HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?q="secret",x", host: "evs.example.com"`,
			`[error] *1 connect() failed, request: "GET /dead?[query] HTTP/1.1", upstream: "http://[scrubbed]:7001/dead?[query]"`,
		},
		// HTTP/0.9 has no protocol to end the line
		{
			`[error] *1 connect() failed, request: "GET /dead?q=secret", upstream: "http://10.0.0.4:7001/dead?q=secret", host: "evs.example.com"`,
			`[error] *1 connect() failed, request: "GET /dead?[query] upstream: "http://[scrubbed]:7001/dead?[query]"`,
		},
		// nginx accepts runs of spaces around the url
		{
			`[error] *1 connect() failed, request: "GET   /dead?q=secret  HTTP/1.1", host: "evs.example.com"`,
			`[error] *1 connect() failed, request: "GET   /dead?[query]  HTTP/1.1"`,
		},
		// h3 lines, and the absolute form
		{
			`[error] *1 connect() failed, request: "PUT /evs/v1?q=secret HTTP/3.0", host: "evs.example.com"`,
			`[error] *1 connect() failed, request: "PUT /evs/v1?[query] HTTP/3.0"`,
		},
		{
			`[error] *1 connect() failed, request: "GET http://evs.example.com/dead?q=secret HTTP/1.1", host: "evs.example.com"`,
			`[error] *1 connect() failed, request: "GET http://[host]/dead?[query] HTTP/1.1"`,
		},
		// an empty query, and more than one question mark
		{
			`[error] *1 connect() failed, request: "GET /dead? HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?a?b", host: "evs.example.com"`,
			`[error] *1 connect() failed, request: "GET /dead?[query] HTTP/1.1", upstream: "http://[scrubbed]:7001/dead?[query]"`,
		},
		// a question mark outside a url field stays
		{
			`[error] *1 open() "/srv/what?" failed (2: No such file or directory), request: "GET /what HTTP/1.1", host: "evs.example.com"`,
			`[error] *1 open() "/srv/what?" failed (2: No such file or directory), request: "GET /what HTTP/1.1"`,
		},
	} {
		if got := scrubNginxLines(newTestingErrorLogScrubber, test.entry); got != test.want+"\n" {
			t.Errorf("scrubbing\n  %s\ngave\n  %s\nwant\n  %s", test.entry, strings.TrimSuffix(got, "\n"), test.want)
		}
	}
}

// A query that arrives across writes comes out the same, and nothing of one
// entry reaches into the next.
func TestNginxErrorLogDropsQueryStringsAcrossWrites(t *testing.T) {
	entries := `[error] *1 connect() failed, request: "GET /one?q=secret HTTP/1.1", host: "evs.example.com"` + "\n" +
		`[error] *2 connect() failed, request: "GET /two?q=secret", upstream: "http://10.0.0.4:7001/two?q=secret"` + "\n"
	want := `[error] *1 connect() failed, request: "GET /one?[query] HTTP/1.1"` + "\n" +
		`[error] *2 connect() failed, request: "GET /two?[query] upstream: "http://[scrubbed]:7001/two?[query]"` + "\n"
	for _, writeByteCount := range []int{1, len(entries)} {
		out := &bytes.Buffer{}
		scrubber := newTestingErrorLogScrubber(out)
		for i := 0; i < len(entries); i += writeByteCount {
			_, err := scrubber.Write([]byte(entries[i : i+writeByteCount]))
			assert.Equal(t, err, nil)
		}
		assert.Equal(t, out.String(), want)
	}
}

// A run of address bytes can hold more than one address, as a client can
// write them: `192.0.2.1.198.51.100.7` is two, and `0.2.1.198` between them
// a third. Each goes, and what holds no address stays as it was.
func TestScrubAddrsScrubsEachAddressInARun(t *testing.T) {
	for _, test := range []struct {
		text string
		want string
	}{
		{"192.0.2.1.198.51.100.7", "[scrubbed]"},
		{"GET /peer/192.0.2.1.198.51.100.7/status", "GET /peer/[scrubbed]/status"},
		{"self 2001:db8::1.2001:db8::2", "self [scrubbed].[scrubbed]"},
		// an address that reads as a port (198)
		{"peers 192.0.2.1:198.51.100.7", "peers [scrubbed]:[scrubbed]"},
		// what holds no address stays
		{"peer 203.0.113.9:51234.", "peer [scrubbed]:51234."},
		{"peer fe80::1%eth0", "peer [scrubbed]%eth0"},
		{"peer 203.0.113.9...", "peer [scrubbed]..."},
	} {
		if got := string(ScrubAddrs([]byte(test.text))); got != test.want {
			t.Errorf("scrubbing %q gave %q, want %q", test.text, got, test.want)
		}
	}
}

// Addresses can overlap: in `1.25.3.192.0.2.1` the longest address at the
// start is `1.25.3.192`, and `192.0.2.1` starts inside it. Every address goes
// whole, so no octet of one is left behind.
func TestScrubAddrsScrubsOverlappingAddresses(t *testing.T) {
	for _, test := range []struct {
		text string
		want string
	}{
		{"nginx/1.25.3.192.0.2.1", "nginx/[scrubbed]"},
		{"version 1.2.3.4.5", "version [scrubbed]"},
		{"peers 1.2.3.4.5.6.7", "peers [scrubbed]"},
		{"peers 10.0.0.4:80.10.0.0.5", "peers [scrubbed]:[scrubbed]"},
		{"peers 1:2:3:4:5:6:7:8:9", "peers [scrubbed]"},
		{"peers 1:2:3:4:5:6:7:8.1.2.3", "peers [scrubbed]"},
	} {
		if got := string(ScrubAddrs([]byte(test.text))); got != test.want {
			t.Errorf("scrubbing %q gave %q, want %q", test.text, got, test.want)
		}
	}
}

// An address can be glued to the text before it in its run of address bytes:
// after a colon or a dot, as `host:192.0.2.1` and a `%+v` of a struct write
// it, after hex letters, or after an address. Each goes, and the text around
// it stays.
func TestScrubAddrsFindsGluedAddresses(t *testing.T) {
	for _, test := range []struct {
		text string
		want string
	}{
		{"host:192.0.2.1", "host:[scrubbed]"},
		{"addr.192.0.2.1", "addr.[scrubbed]"},
		{"Src:192.0.2.1", "Src:[scrubbed]"},
		{"peer=ab192.0.2.1", "peer=ab[scrubbed]"},
		{"peer=deadbeef192.0.2.1", "peer=deadbeef[scrubbed]"},
		{"&{IP:192.0.2.1 Port:443 Zone:}", "&{IP:[scrubbed] Port:443 Zone:}"},
		{"{Addr:192.0.2.1:443}", "{Addr:[scrubbed]:443}"},
		{"host:2001:db8::1", "host:[scrubbed]"},
		{"addr.2001:db8::1", "addr.[scrubbed]"},
		{"id=cafe2001:db8::1", "id=cafe[scrubbed]"},
		{"&{IP:2001:db8::5 Port:443 Zone:eth0}", "&{IP:[scrubbed] Port:443 Zone:eth0}"},
		{"&{IP:::1 Port:443}", "&{IP:[scrubbed] Port:443}"},
		{"&{IP:::ffff:192.0.2.1 Port:443}", "&{IP:[scrubbed] Port:443}"},
		{"&{IP:::2001:db8:1:2 Port:443}", "&{IP:[scrubbed] Port:443}"},
		{"{Addr:[2001:db8::1]:443}", "{Addr:[scrubbed]:443}"},
		// an address right after another, without a separator: `1.2.3.45` is
		// the longest address at the start, and `67.8.9.10` follows it
		{"peer 1.2.3.4567.8.9.10", "peer [scrubbed]"},
		{"peer ::12345.6.7.8", "peer [scrubbed]"},
		// right after an id's token, connect's "h:" and 12 lowercase hex
		// digits, also when the token ends in a decimal digit
		{"/x/h:5ca1ab1e0007192.0.2.1", "/x/h:5ca1ab1e0007[scrubbed]"},
		{"/x/h:5ca1ab1e0007192.0.2.1:443", "/x/h:5ca1ab1e0007[scrubbed]:443"},
		{"peer=h:5ca1ab1e00072001:db8::1", "peer=h:5ca1ab1e0007[scrubbed]"},
		// what is not an address stays, glued or not: a quad glued after a
		// digit that ends no token reads as part of a longer number
		{"/x/g:5ca1ab1e0007192.0.2.1", "/x/g:5ca1ab1e0007192.0.2.1"},
		{"at 2026/08/12 15:42:35.123 (104: reset)", "at 2026/08/12 15:42:35.123 (104: reset)"},
		{"mac aa:bb:cc:dd:ee:ff, hash sha256:0123456789abcdef", "mac aa:bb:cc:dd:ee:ff, hash sha256:0123456789abcdef"},
		{"key h:c0ace005ca49/h:bbbc348b6925", "key h:c0ace005ca49/h:bbbc348b6925"},
	} {
		if got := string(ScrubAddrs([]byte(test.text))); got != test.want {
			t.Errorf("scrubbing %q gave %q, want %q", test.text, got, test.want)
		}
	}
}

// The address matchers read text as netip.ParseAddr does: at the start of any
// text, the longest prefix they match is the longest one netip parses. Texts
// are made from addresses of every form, cut, joined and mutated with address
// bytes, from a fixed seed.
func TestAddrMatchersAgreeWithNetip(t *testing.T) {
	random := rand.New(rand.NewPCG(1, 2))
	for range 50000 {
		text := randomAddrText(random)
		// a zone is text that stays, so netip reads up to it
		zoneStart := len(text)
		if i := bytes.IndexByte(text, '%'); 0 <= i {
			zoneStart = i
		}
		want := 0
		for end := min(zoneStart, maxAddrTextLength); 0 < end; end -= 1 {
			if _, err := netip.ParseAddr(string(text[:end])); err == nil {
				want = end
				break
			}
		}
		got := 0
		if isDigit(text[0]) {
			got = matchIPv4(text[:min(len(text), maxAddrTextLength)])
		}
		if got == 0 {
			got, _ = matchIPv6(text[:min(len(text), maxAddrTextLength)])
		}
		if got != want {
			t.Fatalf("in %q the matchers read an address of %d bytes, netip one of %d", text, got, want)
		}
	}
}

// Whatever addresses are glued into text, none is left after a scrub: every
// address in the text is inside what the scan replaces, and no span of what
// comes out parses as an address, except an ipv4 address glued after a digit,
// which reads as part of a longer number. A second scrub changes nothing.
func TestScrubAddrsLeavesNoAddress(t *testing.T) {
	random := rand.New(rand.NewPCG(3, 4))
	glue := []string{"", ":", ".", "::", ":::", "%", "ab", "cafe", "f", "0", "x", " ", "[", "]", "/", "{IP:", " Port:443}"}
	for range 3000 {
		var text []byte
		for range 1 + random.IntN(5) {
			text = append(text, glue[random.IntN(len(glue))]...)
			text = append(text, randomAddrText(random)...)
		}
		// what the scan replaces, as scrubAddrs finds it, against every address
		// that starts anywhere in the text
		covered := make([]bool, len(text))
		for i := 0; i < len(text); {
			if !isAddrByte(text[i]) {
				i += 1
				continue
			}
			j := i
			for j < len(text) && isAddrByte(text[j]) {
				j += 1
			}
			for start, end := nextAddr(text[i:j], 0, idTokenLength(text, i)); 0 <= start; start, end = nextAddr(text[i:j], end, idTokenLength(text, i)) {
				for k := i + start; k < i+end; k += 1 {
					covered[k] = true
				}
			}
			i = j
		}
		for start := range text {
			for end := min(len(text), start+maxAddrTextLength); start < end; end -= 1 {
				addr, err := netip.ParseAddr(string(text[start:end]))
				if err != nil || bytes.IndexByte(text[start:end], '%') != -1 {
					continue
				}
				if addr.Is4() && 0 < start && isDigit(text[start-1]) || strings.Trim(string(text[start:end]), ":") == "" {
					break
				}
				for k := start; k < end; k += 1 {
					if !covered[k] {
						t.Fatalf("in %q the address %q at %d is not all replaced", text, text[start:end], start)
					}
				}
				break
			}
		}

		scrubbed := scrubAddrs(bytes.Clone(text))
		for start := range scrubbed {
			for end := start + 1; end <= min(len(scrubbed), start+maxAddrTextLength); end += 1 {
				addr, err := netip.ParseAddr(string(scrubbed[start:end]))
				if err != nil || bytes.IndexByte(scrubbed[start:end], '%') != -1 {
					continue
				}
				if addr.Is4() && 0 < start && isDigit(scrubbed[start-1]) {
					continue
				}
				t.Fatalf("scrubbing %q left the address %q: %q", text, scrubbed[start:end], scrubbed)
			}
		}
		if again := scrubAddrs(bytes.Clone(scrubbed)); !bytes.Equal(again, scrubbed) {
			t.Fatalf("scrubbing %q twice gave %q, then %q", text, scrubbed, again)
		}
	}
}

// Text for the address tests: an address of any form, often cut short, joined
// to more address bytes or mutated with them.
func randomAddrText(random *rand.Rand) []byte {
	var addr netip.Addr
	switch random.IntN(4) {
	case 0:
		addr = netip.AddrFrom4([4]byte{byte(random.IntN(256)), byte(random.IntN(256)), byte(random.IntN(4)), byte(random.IntN(256))})
	case 1:
		var a [16]byte
		for i := range a {
			// zero groups make "::" forms
			if random.IntN(3) != 0 {
				a[i] = byte(random.IntN(256))
			}
		}
		addr = netip.AddrFrom16(a)
	case 2:
		addr = netip.AddrFrom16([16]byte{10: 0xff, 11: 0xff, 12: byte(random.IntN(256)), 13: 1, 14: 2, 15: byte(random.IntN(256))})
	default:
		addr = netip.IPv6Loopback()
	}
	var text []byte
	switch random.IntN(3) {
	case 0:
		text = []byte(addr.String())
	case 1:
		text = []byte(addr.StringExpanded())
	default:
		if addr.Is4() {
			text = []byte(addr.String())
		} else {
			// an embedded ipv4 address in place of the last two groups
			a := addr.As16()
			text = fmt.Appendf(nil, "%s%d.%d.%d.%d", strings.TrimSuffix(netip.AddrFrom16(a).StringExpanded(), netip.AddrFrom16(a).StringExpanded()[30:]), a[12], a[13], a[14], a[15])
		}
	}
	const addrBytes = "0123456789abcdefABCDEF:.%"
	for range random.IntN(4) {
		i := random.IntN(len(text) + 1)
		switch random.IntN(3) {
		case 0:
			text = append(text[:i:i], append([]byte{addrBytes[random.IntN(len(addrBytes))]}, text[i:]...)...)
		case 1:
			if i < len(text) {
				text = append(text[:i:i], text[i+1:]...)
			}
		default:
			text = text[:i]
		}
	}
	if len(text) == 0 {
		text = []byte{addrBytes[random.IntN(len(addrBytes))]}
	}
	return text
}

// nginx writes each url of a request scoped entry with its query string, and
// no access log format reaches these (DESIGN 19.13, D-OPS-8). These are the
// shapes real nginx 1.31.6 writes, and every query comes out of the error
// log's scrubber whatever is in it, as does every client address, while the
// path that says which route failed stays.
func TestNginxErrorLogScrubberDropsQueryStrings(t *testing.T) {
	entries := []struct {
		entry string
		// what stays: the path of the request line
		path string
	}{
		// a failed upstream writes the request line and the url it proxied to
		{`2026/11/06 21:16:12 [error] 19842#0: *1 connect() failed (61: Connection refused) while connecting to upstream, client: 203.0.113.9, server: , request: "GET /dead?q=secret HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?q=secret", host: "evs.example.com"`, "/dead"},
		// the referrer is the client's own header, which may hold a space
		{`[error] *1 connect() failed, request: "GET /dead?q=secret HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?q=secret", host: "evs.example.com", referrer: "https://page.example.com/start?q=secret two"`, "/dead"},
		// nginx refuses a body past the limit with no upstream at all
		{`[error] *5 client intended to send too large body: 4 bytes, client: 203.0.113.9, server: , request: "POST /big?q=secret HTTP/1.1", host: "evs.example.com"`, "/big"},
		// the client wrote the query, so a quote or a comma in it proves nothing
		{`[error] *1 connect() failed, request: "GET /dead?q="secret",x HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?q="secret",x", host: "evs.example.com"`, "/dead"},
		// HTTP/0.9 has no protocol to end the line
		{`[error] *1 connect() failed, request: "GET /dead?q=secret", upstream: "http://10.0.0.4:7001/dead?q=secret", host: "evs.example.com"`, "/dead"},
		// nginx accepts runs of spaces around the url
		{`[error] *1 connect() failed, request: "GET   /dead?q=secret  HTTP/1.1", host: "evs.example.com"`, "/dead"},
		// h2 and h3 lines, and the absolute form
		{`[error] *1 connect() failed, request: "PUT /evs/v1?q=secret HTTP/2.0", host: "evs.example.com"`, "/evs/v1"},
		{`[error] *1 connect() failed, request: "PUT /evs/v1?q=secret HTTP/3.0", host: "evs.example.com"`, "/evs/v1"},
		{`[error] *1 connect() failed, request: "GET http://evs.example.com/dead?q=secret HTTP/1.1", host: "evs.example.com"`, "/dead"},
		// an empty query, and more than one question mark
		{`[error] *1 connect() failed, request: "GET /dead?secret HTTP/1.1", upstream: "http://10.0.0.4:7001/dead?a?secret", host: "evs.example.com"`, "/dead"},
		// an entry with no query keeps its path
		{`[error] *1 connect() failed, request: "GET /dead HTTP/1.1", upstream: "http://10.0.0.4:7001/dead", host: "evs.example.com"`, "/dead"},
	}

	for _, entry := range entries {
		out := &bytes.Buffer{}
		scrubber := newNginxErrorLogScrubber(out, testingLogIds(), DefaultNginxLogScrubberSettings())

		_, err := scrubber.Write([]byte(entry.entry + "\n"))
		assert.Equal(t, err, nil)

		scrubbed := out.String()
		for _, leak := range []string{"secret", "203.0.113.9", "10.0.0.4", "page.example.com"} {
			if strings.Contains(scrubbed, leak) {
				t.Errorf("scrubbing\n  %s\ngave\n  %s\nwhich still holds %q", entry.entry, strings.TrimSuffix(scrubbed, "\n"), leak)
			}
		}
		if !strings.Contains(scrubbed, entry.path) {
			t.Errorf("scrubbing\n  %s\ngave\n  %s\nwhich lost the path %s", entry.entry, strings.TrimSuffix(scrubbed, "\n"), entry.path)
		}
		if strings.Count(scrubbed, "\n") != 1 || !strings.HasSuffix(scrubbed, "\n") {
			t.Errorf("scrubbing one entry gave %q", scrubbed)
		}
	}
}

// Entries pass through whole, so a query that arrives across writes, or beside
// other entries in one write, comes out the same, and a query stops at the end
// of its own entry.
func TestNginxErrorLogScrubberDropsQueryStringsAcrossWrites(t *testing.T) {
	entries := `[error] *1 connect() failed, request: "GET /one?q=secret HTTP/1.1", host: "evs.example.com", referrer: "https://page.example.com/start?q=secret"` + "\n" +
		`[error] *2 connect() failed, request: "GET /two?q=secret", upstream: "http://10.0.0.4:7001/two?q=secret"` + "\n"

	whole := &bytes.Buffer{}
	_, err := newNginxErrorLogScrubber(whole, testingLogIds(), DefaultNginxLogScrubberSettings()).Write([]byte(entries))
	assert.Equal(t, err, nil)

	out := &bytes.Buffer{}
	scrubber := newNginxErrorLogScrubber(out, testingLogIds(), DefaultNginxLogScrubberSettings())
	for i := range entries {
		_, err := scrubber.Write([]byte(entries[i : i+1]))
		assert.Equal(t, err, nil)
	}
	assert.Equal(t, out.String(), whole.String())

	if strings.Contains(out.String(), "secret") {
		t.Errorf("a query string survived in\n%s", out.String())
	}
	assert.Equal(t, strings.Count(out.String(), "\n"), 2)
	if !strings.Contains(out.String(), "/one") || !strings.Contains(out.String(), "/two") {
		t.Errorf("a path was lost in\n%s", out.String())
	}
}

// nginx writes to the pipe in whatever chunks it likes, so an address can
// arrive split across writes
func TestClientAddrScrubberSplitWrites(t *testing.T) {
	out := &bytes.Buffer{}
	scrubber := NewClientAddrScrubber(out)

	entry := `2026/08/12 15:42:35 [error] 73966#0: *2 upstream timed out, client: 203.0.113.9, server: 0.0.0.0:443` + "\n"
	for i := range entry {
		_, err := scrubber.Write([]byte(entry[i : i+1]))
		assert.Equal(t, err, nil)
	}

	assert.Equal(t, out.String(), `2026/08/12 15:42:35 [error] 73966#0: *2 upstream timed out, server: [scrubbed]:443`+"\n")
}

// a partial entry is held for its newline, so what nginx wrote before exiting
// still has to reach stderr -- scrubbed -- when the pipe closes
func TestClientAddrScrubberFlushesPartialEntry(t *testing.T) {
	out := &bytes.Buffer{}
	scrubber := NewClientAddrScrubber(out)

	_, err := scrubber.Write([]byte(`2026/08/12 15:42:35 [error] 73966#0: *2 upstream timed out, client: 203.0.113.9`))
	assert.Equal(t, err, nil)
	assert.Equal(t, out.String(), "")

	err = scrubber.Flush()
	assert.Equal(t, err, nil)
	assert.Equal(t, out.String(), `2026/08/12 15:42:35 [error] 73966#0: *2 upstream timed out`)

	// flushing an empty scrubber writes nothing more
	err = scrubber.Flush()
	assert.Equal(t, err, nil)
	assert.Equal(t, out.String(), `2026/08/12 15:42:35 [error] 73966#0: *2 upstream timed out`)
}

// a writer that never sends a newline must not grow the buffer without bound
func TestClientAddrScrubberBoundsPartialEntry(t *testing.T) {
	out := &bytes.Buffer{}
	scrubber := NewClientAddrScrubber(out)

	_, err := scrubber.Write(bytes.Repeat([]byte("x"), DefaultNginxLogScrubberSettings().MaxEntrySize))
	assert.Equal(t, err, nil)
	assert.Equal(t, out.Len(), DefaultNginxLogScrubberSettings().MaxEntrySize)
	assert.Equal(t, len(scrubber.buf), 0)
}

// none of the rewriting matters if nginx's streams do not pass through it.
// stdout carries the access log, which nginx writes without the address but
// with the request line's path, so it passes through a scrubber too. The key
// comes from the vault the test makes, never the host's (/srv/warp/vault).
func TestNginxCmdScrubsStderr(t *testing.T) {
	ids := loadLogIdScrubber(vaultHomes(t.TempDir(), ""), newTestingLogIdScrubber, DefaultLogIdKeySettings())
	cmd, logScrubbers := newNginxCmd("/srv/warp/nginx.conf/test.conf", ids, DefaultNginxLogScrubberSettings())

	stdout, isScrubber := cmd.Stdout.(*NginxLogScrubber)
	assert.Equal(t, isScrubber, true)
	stderr, isScrubber := cmd.Stderr.(*NginxLogScrubber)
	assert.Equal(t, isScrubber, true)
	// both are flushed when nginx exits
	assert.Equal(t, []*NginxLogScrubber(logScrubbers), []*NginxLogScrubber{stdout, stderr})
}

// Without the identifier scrubber the lb passes in, nginx would log
// identifiers as sent, so it is not started.
func TestNginxRefusesToRunWithoutLogIdScrubber(t *testing.T) {
	err, exitCode := Nginx(filepath.Join(t.TempDir(), "nginx.conf"), filepath.Join(t.TempDir(), "nginx_host.conf"), nil, DefaultNginxSettings())
	if err == nil || exitCode != -1 {
		t.Fatalf("nginx ran without an identifier scrubber (exit %d)", exitCode)
	}
}

// the unit tests above pin the rewriting against captured entries, which only
// holds while nginx keeps writing them that way. This drives a real nginx the
// way Nginx() does -- http and stream both failing to reach an upstream, the
// two paths that carry the client address -- and checks nothing identifying
// survives on any of the three sinks: stdout, stderr, and the main level error
// log file that stream errors fall back to.
func TestNginxLogsOmitClientAddr(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("nginx not found in PATH")
	}

	httpPort := freePort(t)
	streamPort := freePort(t)
	// nothing listens here, so both proxies fail to connect and log an error
	deadPort := freePort(t)

	dir := t.TempDir()
	confPath := filepath.Join(dir, "nginx.conf")
	// the logging directives are the ones warpctl NginxConfig generates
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
stream {
    upstream deadstream { server 127.0.0.1:%d; }
    server {
        listen %d;
        proxy_pass deadstream;
    }
}
`, filepath.Join(dir, "nginx.pid"), deadPort, httpPort, deadPort, streamPort)
	err := os.WriteFile(confPath, []byte(conf), 0644)
	assert.Equal(t, err, nil)

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}

	// -e sets the main level default, which is where stream errors would land
	// if the config did not send them to stderr
	defaultErrorLogPath := filepath.Join(dir, "default-error.log")
	cmd := exec.Command("nginx", "-g", "daemon off;", "-c", confPath, "-p", dir, "-e", defaultErrorLogPath)
	// wired exactly as Nginx() wires it
	stdoutScrubber := newTestingAccessLogScrubber(stdout)
	cmd.Stdout = stdoutScrubber
	scrubber := newTestingErrorLogScrubber(stderr)
	cmd.Stderr = scrubber

	err = cmd.Start()
	assert.Equal(t, err, nil)
	defer cmd.Process.Kill()

	okUrl := fmt.Sprintf("http://127.0.0.1:%d/ok", httpPort)
	if !waitForHttp(okUrl) {
		t.Fatalf("nginx did not start: %s", stderr.String())
	}

	// a request that succeeds, so the access log has an entry whose only
	// address could be the client's
	// its path names a client and its query carries a code and an email
	id := "01234567-89ab-cdef-0123-456789abcdef"
	request, err := http.NewRequest("GET", okUrl+"/"+id+"?code=synthetic-oauth-code&email=synthetic.owner@example.com", nil)
	assert.Equal(t, err, nil)
	// a client-chosen host the entry must not carry: the entry names the
	// server block that answered ($server_name), never the request's Host
	request.Host = "client-chosen.example"
	// a client detail the entry must not carry either
	request.Header.Set("User-Agent", "nolog-test-agent/1")
	response, err := http.DefaultClient.Do(request)
	assert.Equal(t, err, nil)
	response.Body.Close()

	// an http error entry
	response, err = http.Get(fmt.Sprintf("http://127.0.0.1:%d/dead/%s?code=synthetic-oauth-code", httpPort, id))
	assert.Equal(t, err, nil)
	response.Body.Close()

	// an http error entry for an absolute-form request, with a Host and a
	// Referer the entry must not carry, and a path with an encoded email and
	// an address the access log must not carry
	absoluteConn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", httpPort))
	assert.Equal(t, err, nil)
	io.WriteString(absoluteConn, "GET http://victim.example/dead/synthetic.owner%40example.com/203.0.113.7?code=synthetic-oauth-code HTTP/1.1\r\n"+
		"Host: client-host.example\r\nReferer: https://referrer.example/page/"+id+"\r\nConnection: close\r\n\r\n")
	io.ReadAll(absoluteConn)
	absoluteConn.Close()

	// a stream error entry
	conn, err := net.Dial("tcp", fmt.Sprintf("127.0.0.1:%d", streamPort))
	assert.Equal(t, err, nil)
	conn.Read(make([]byte, 1))
	conn.Close()

	// a graceful shutdown waits for the client's idle keepalive connections
	http.DefaultClient.CloseIdleConnections()
	cmd.Process.Signal(syscall.SIGQUIT)
	cmd.Wait()
	err = scrubber.Flush()
	assert.Equal(t, err, nil)
	err = stdoutScrubber.Flush()
	assert.Equal(t, err, nil)

	// no id, query, email, address, client-chosen host or referrer is written
	// as sent, on either stream
	for _, raw := range []string{id, "synthetic-oauth-code", "synthetic.owner", "203.0.113.7", "victim.example", "client-host.example", "referrer.example", ", host: ", ", referrer: "} {
		if strings.Contains(stdout.String(), raw) || strings.Contains(stderr.String(), raw) {
			t.Errorf("nginx logs carry %q:\nstdout:\n%s\nstderr:\n%s", raw, stdout.String(), stderr.String())
		}
	}

	// nginx appends the client address as a `, client: <addr>` field, so the
	// absence of the field is the contract, whatever the address was
	if strings.Contains(stderr.String(), ", client: ") {
		t.Errorf("nginx error entries still carry the client address:\n%s", stderr.String())
	}
	// the test client, the upstream and the listen address are all written into
	// these entries by nginx, and no address survives anywhere
	if strings.Contains(stderr.String(), "127.0.0.1") || strings.Contains(stderr.String(), "0.0.0.0") {
		t.Errorf("nginx error entries still carry an address:\n%s", stderr.String())
	}
	// and the entries still have to be worth reading
	if !strings.Contains(stderr.String(), "connecting to upstream") {
		t.Errorf("upstream diagnostics lost from the error log:\n%s", stderr.String())
	}

	// stream errors go to stderr, not to a file inside the container
	defaultErrorLog, err := os.ReadFile(defaultErrorLogPath)
	assert.Equal(t, err, nil)
	assert.Equal(t, len(defaultErrorLog), 0)
	assert.Equal(t, strings.Count(stderr.String(), "connecting to upstream"), 3)
	// the absolute-form request's entry still says which route failed
	if !strings.Contains(stderr.String(), `request: "GET http://[host]/dead/h:`) || !strings.Contains(stdout.String(), `"GET /dead/h:`) {
		t.Errorf("the absolute-form request lost its route:\nstdout:\n%s\nstderr:\n%s", stdout.String(), stderr.String())
	}

	// the client connected from 127.0.0.1, and every other address in this
	// entry is one the test supplied
	okEntry := ""
	for _, line := range strings.Split(stdout.String(), "\n") {
		if strings.Contains(line, "GET /ok/h:") {
			okEntry = line
		}
	}
	assert.NotEqual(t, okEntry, "")
	if strings.Contains(okEntry, "127.0.0.1") {
		t.Errorf("access log entry carries the client address: %q", okEntry)
	}
	// owner 2026-12-01: no logs, full stop
	if strings.Contains(okEntry, "nolog-test-agent") {
		t.Errorf("access log entry carries the client's User-Agent: %q", okEntry)
	}
	if strings.Contains(okEntry, "client-chosen.example") {
		t.Errorf("access log entry carries the client's Host: %q", okEntry)
	}
	assert.Equal(t, strings.Contains(okEntry, "lb.example.com"), true)
}

// Drives a real nginx with the logging warpctl NginxConfig generates. A request
// with a query string whose upstream fails, and one nginx itself refuses for
// its body's size, leave no query and no Referer on any sink, and their error
// entries still say which route failed, and how.
func TestNginxRefusedRequestsLogNoQueryString(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("nginx not found in PATH")
	}

	httpPort := freePort(t)
	// nothing listens here, so the proxy fails to connect and logs an error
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
        client_max_body_size 1;
        location /ok { return 200 "ok\n"; }
        location /dead { proxy_pass http://dead; }
    }
}
`, filepath.Join(dir, "nginx.pid"), deadPort, httpPort)
	err := os.WriteFile(confPath, []byte(conf), 0644)
	assert.Equal(t, err, nil)

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	defaultErrorLogPath := filepath.Join(dir, "default-error.log")
	cmd := exec.Command("nginx", "-g", "daemon off;", "-c", confPath, "-p", dir, "-e", defaultErrorLogPath)
	// wired exactly as Nginx() wires it
	stdoutScrubber := newTestingAccessLogScrubber(stdout)
	cmd.Stdout = stdoutScrubber
	scrubber := newTestingErrorLogScrubber(stderr)
	cmd.Stderr = scrubber

	err = cmd.Start()
	assert.Equal(t, err, nil)
	defer cmd.Process.Kill()

	okUrl := fmt.Sprintf("http://127.0.0.1:%d/ok", httpPort)
	if !waitForHttp(okUrl) {
		t.Fatalf("nginx did not start: %s", stderr.String())
	}

	send := func(method string, host string, path string, body string) {
		t.Helper()
		request, err := http.NewRequest(method, fmt.Sprintf("http://127.0.0.1:%d%s", httpPort, path), strings.NewReader(body))
		assert.Equal(t, err, nil)
		request.Host = host
		request.Header.Set("Referer", "https://page.example.com/start?referrer-marker")
		response, err := http.DefaultClient.Do(request)
		assert.Equal(t, err, nil)
		response.Body.Close()
	}

	// the access log alone, an upstream failure, and nginx's own refusal, on
	// the server's own name and on another
	send("GET", "lb.example.com", "/ok?unlogged-marker", "")
	send("GET", "lb.example.com", "/dead?unlogged-marker", "")
	send("POST", "lb.example.com", "/dead?unlogged-marker", "too large")
	send("GET", "other.example.com", "/ok?other-marker", "")

	// a graceful shutdown waits for the client's idle keepalive connections
	http.DefaultClient.CloseIdleConnections()
	cmd.Process.Signal(syscall.SIGQUIT)
	cmd.Wait()
	err = scrubber.Flush()
	assert.Equal(t, err, nil)
	err = stdoutScrubber.Flush()
	assert.Equal(t, err, nil)

	for _, sink := range []string{stdout.String(), stderr.String()} {
		for _, marker := range []string{"unlogged-marker", "other-marker", "referrer-marker", "page.example.com"} {
			if strings.Contains(sink, marker) {
				t.Errorf("a query string or the Referer survived:\n%s", sink)
			}
		}
	}
	for _, entry := range []string{
		`lb.example.com "GET /ok HTTP/1.1" 200 `,
		`lb.example.com "GET /dead HTTP/1.1" 502 `,
		`lb.example.com "POST /dead HTTP/1.1" 413 `,
	} {
		if !strings.Contains(stdout.String(), entry) {
			t.Errorf("the access log lacks %q:\n%s", entry, stdout.String())
		}
	}
	for _, entry := range []string{
		`request: "GET /dead?[query] HTTP/1.1", upstream: "http://[scrubbed]:`,
		`client intended to send too large body`,
		`request: "POST /dead?[query] HTTP/1.1"`,
	} {
		if !strings.Contains(stderr.String(), entry) {
			t.Errorf("the error log lacks %q:\n%s", entry, stderr.String())
		}
	}
	// the server's own name, never the Host the client sent: the start
	// probe's, the lb name's and the other name's requests
	assert.Equal(t, strings.Count(stdout.String(), `lb.example.com "GET /ok HTTP/1.1" 200 `), 3)
	assert.Equal(t, strings.Contains(stdout.String(), "other.example.com"), false)
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func waitForHttp(url string) bool {
	endTime := time.Now().Add(10 * time.Second)
	for time.Now().Before(endTime) {
		response, err := http.Get(url)
		if err == nil {
			response.Body.Close()
			return true
		}
		time.Sleep(50 * time.Millisecond)
	}
	return false
}

// A fresh run directory gets the directory and both includes, empty, so nginx
// -t passes on a split config before lbmap has written anything.
func TestPrepareLbRunDirMakesTheIncludes(t *testing.T) {
	runDir := filepath.Join(t.TempDir(), "warp-lb")
	if err := PrepareLbRunDir(runDir); err != nil {
		t.Fatal(err)
	}
	info, err := os.Stat(runDir)
	if err != nil || !info.IsDir() || info.Mode().Perm()&0055 != 0055 {
		t.Fatalf("run dir %v, %v", info, err)
	}
	for _, includePath := range []string{LbTlsCustomHostsMapPath, LbTlsCustomHosts80Path} {
		content, err := os.ReadFile(filepath.Join(runDir, filepath.Base(includePath)))
		if err != nil || len(content) != 0 {
			t.Errorf("%s: %q, %v", includePath, content, err)
		}
	}
	if _, err := os.Lstat(filepath.Join(runDir, filepath.Base(LbHttpsSocketPath))); !os.IsNotExist(err) {
		t.Errorf("a socket file appeared: %v", err)
	}
}

// What lbmap wrote stays across a restart; only the socket goes.
func TestPrepareLbRunDirKeepsLbmapsIncludes(t *testing.T) {
	runDir := t.TempDir()
	written := map[string]string{
		LbTlsCustomHostsMapPath: "shop.customer.example stream-service-block-tlsedge-443;\n",
		LbTlsCustomHosts80Path:  "server { listen 80; server_name shop.customer.example; access_log off; return 301 https://$host$request_uri; }\n",
	}
	for includePath, content := range written {
		if err := os.WriteFile(filepath.Join(runDir, filepath.Base(includePath)), []byte(content), 0644); err != nil {
			t.Fatal(err)
		}
	}
	if err := PrepareLbRunDir(runDir); err != nil {
		t.Fatal(err)
	}
	for includePath, content := range written {
		got, err := os.ReadFile(filepath.Join(runDir, filepath.Base(includePath)))
		if err != nil || string(got) != content {
			t.Errorf("%s: %q, %v", includePath, got, err)
		}
	}
}

// A socket a killed nginx left is removed, so the next nginx can bind; a file
// at that path that is not a socket is refused and kept.
func TestPrepareLbRunDirRemovesAStaleSocket(t *testing.T) {
	// a short directory: a unix socket's path has a small bound
	runDir, err := os.MkdirTemp("", "warp-lb")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(runDir) })
	socketPath := filepath.Join(runDir, filepath.Base(LbHttpsSocketPath))
	listener, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatal(err)
	}
	// as a kill leaves it: the file stays after the listener is gone
	listener.SetUnlinkOnClose(false)
	listener.Close()
	if info, err := os.Lstat(socketPath); err != nil || info.Mode().Type() != os.ModeSocket {
		t.Fatalf("no stale socket to test: %v", err)
	}
	if _, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"}); err == nil {
		t.Fatal("bind over a stale socket succeeded, so there is nothing to remove")
	}
	if err := PrepareLbRunDir(runDir); err != nil {
		t.Fatal(err)
	}
	rebound, err := net.ListenUnix("unix", &net.UnixAddr{Name: socketPath, Net: "unix"})
	if err != nil {
		t.Fatalf("bind after prepare: %v", err)
	}
	rebound.Close()

	if err := os.WriteFile(socketPath, []byte("synthetic not a socket"), 0644); err != nil {
		t.Fatal(err)
	}
	if err := PrepareLbRunDir(runDir); err == nil || !strings.Contains(err.Error(), "not a socket") {
		t.Fatalf("a regular file at the socket's path: %v", err)
	}
	if content, err := os.ReadFile(socketPath); err != nil || string(content) != "synthetic not a socket" {
		t.Error("a file that is not a socket was removed")
	}
}

// Host networking rewrites every ip listen to the host's address and port and
// leaves the split's unix listens alone: the stream server's 443 on both
// families and H3's udp 443 move to the host port, which therefore must be in
// WARP_PORTS, and the http servers' socket listens and the socket's upstream
// stay as written.
func TestConvertNginxConfigToHostNetworkLeavesTheSplitSocketAlone(t *testing.T) {
	config := `http {
    set_real_ip_from unix:;
    real_ip_header proxy_protocol;
    server {
        listen 80 default_server reuseport backlog=65535;
        listen [::]:80 default_server reuseport backlog=65535;
    }
    server {
        listen unix:/run/warp-lb/https.sock ssl proxy_protocol backlog=65535;
        listen 443 quic;
        listen [::]:443 quic;
    }
    server {
        listen unix:/run/warp-lb/https.sock ssl proxy_protocol;
    }
}
stream {
    upstream lb-https {
        server unix:/run/warp-lb/https.sock;
    }
    server {
        listen 443 reuseport backlog=65535;
        listen [::]:443 reuseport backlog=65535;
        ssl_preread on;
        proxy_protocol on;
        proxy_pass $tls_split_upstream;
    }
}
`
	dir := t.TempDir()
	path := filepath.Join(dir, "split.conf")
	if err := os.WriteFile(path, []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	ipv4 := netip.MustParseAddr("192.0.2.10")
	ipv6 := netip.MustParseAddr("2001:db8::10")
	hostNetwork := &HostNetwork{Ipv4: &ipv4, Ipv6: &ipv6, HostPorts: map[int]int{80: 7080, 443: 7443}}
	outPath := filepath.Join(dir, "split_host.conf")
	if err := convertNginxConfigToHostNetwork(path, outPath, hostNetwork); err != nil {
		t.Fatal(err)
	}
	converted, err := os.ReadFile(outPath)
	if err != nil {
		t.Fatal(err)
	}
	want := strings.NewReplacer(
		"listen 80 default_server", "listen 192.0.2.10:7080 default_server",
		"listen [::]:80 default_server", "listen [2001:db8::10]:7080 default_server",
		"listen 443 quic;", "listen 192.0.2.10:7443 quic;",
		"listen [::]:443 quic;", "listen [2001:db8::10]:7443 quic;",
		"listen 443 reuseport", "listen 192.0.2.10:7443 reuseport",
		"listen [::]:443 reuseport", "listen [2001:db8::10]:7443 reuseport",
	).Replace(config)
	if string(converted) != want {
		t.Fatalf("converted:\n%s\nwant:\n%s", converted, want)
	}
	if strings.Count(string(converted), "unix:/run/warp-lb/https.sock") != 3 {
		t.Error("a socket listen or upstream was rewritten")
	}

	// without 443 among the host ports the split cannot listen, and the conversion refuses
	delete(hostNetwork.HostPorts, 443)
	if err := convertNginxConfigToHostNetwork(path, outPath, hostNetwork); err == nil || !strings.Contains(err.Error(), "443") {
		t.Fatalf("no host port for 443: %v", err)
	}
}

// A config a real nginx runs on loopback: one http server on port, which
// includes includePath, so rewriting that file changes what a reload loads,
// and no daemon directive, which the lb passes with -g.
func writeNginxControlTestConfig(t *testing.T, dir string, port int) (confPath string, includePath string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Join(dir, "logs"), 0755); err != nil {
		t.Fatal(err)
	}
	includePath = filepath.Join(dir, "include.conf")
	if err := os.WriteFile(includePath, []byte("location /ok { return 200 \"ok\\n\"; }\n"), 0644); err != nil {
		t.Fatal(err)
	}
	confPath = filepath.Join(dir, "nginx.conf")
	conf := fmt.Sprintf(`
pid %s;
error_log stderr;
worker_processes 1;
events { worker_connections 16; }
http {
    access_log off;
    server {
        listen 127.0.0.1:%d;
        include %s;
    }
}
`, filepath.Join(dir, "nginx.pid"), port, includePath)
	if err := os.WriteFile(confPath, []byte(conf), 0644); err != nil {
		t.Fatal(err)
	}
	return confPath, includePath
}

// The control over a master this test starts itself, its stderr read line by
// line: the master's pid and start time once it runs a worker; `nginx -t`
// passing, then refusing a broken include with nginx's text; a reload
// confirmed by a new worker; and a reload of a config the master refuses,
// which logs its [emerg] and runs no new worker, failing when its context
// ends rather than claiming the load.
func TestNginxControlTestsAndReloadsARealMaster(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("nginx not found in PATH")
	}
	dir := t.TempDir()
	port := freePort(t)
	confPath, includePath := writeNginxControlTestConfig(t, dir, port)
	args := []string{"-p", dir + string(os.PathSeparator), "-g", "daemon off;", "-c", confPath}
	cmd := exec.Command("nginx", args...)
	stderr, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	startTime := time.Now()
	exited := make(chan struct{})
	lines := make(chan string, 256)
	go func() {
		defer close(exited)
		reader := bufio.NewReader(stderr)
		for {
			line, err := reader.ReadString('\n')
			if line != "" {
				lines <- line
			}
			if err != nil {
				break
			}
		}
		cmd.Wait()
	}()
	defer func() {
		cmd.Process.Signal(syscall.SIGQUIT)
		select {
		case <-exited:
		case <-time.After(10 * time.Second):
			cmd.Process.Kill()
		}
	}()
	settings := DefaultNginxSettings()
	settings.WorkerCheckInterval = 10 * time.Millisecond
	control := NewNginxControl("nginx", args, NginxMaster{Pid: cmd.Process.Pid, StartTime: startTime}, exited, settings)
	bounded := func() (context.Context, context.CancelFunc) {
		return context.WithTimeout(context.Background(), 10*time.Second)
	}

	ctx, cancel := bounded()
	master, err := control.Master(ctx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	if master.Pid != cmd.Process.Pid || !master.StartTime.Equal(startTime) {
		t.Errorf("master %+v", master)
	}
	ctx, cancel = bounded()
	err = control.Test(ctx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	workersBefore, err := nginxChildren(master.Pid)
	if err != nil || len(workersBefore) == 0 {
		t.Fatalf("workers %v %v", workersBefore, err)
	}
	ctx, cancel = bounded()
	err = control.Reload(ctx)
	cancel()
	if err != nil {
		t.Fatal(err)
	}
	workersAfter, err := nginxChildren(master.Pid)
	if err != nil {
		t.Fatal(err)
	}
	// a new worker serves, and every one from before has stopped taking
	// connections
	newWorker := false
	for pid, title := range workersAfter {
		if _, before := workersBefore[pid]; !before {
			newWorker = true
		} else if !strings.Contains(title, "is shutting down") {
			t.Errorf("worker %d from before the reload still serves: %q", pid, title)
		}
	}
	if !newWorker {
		t.Errorf("no new worker after the reload: %v then %v", workersBefore, workersAfter)
	}
	if !waitForHttp(fmt.Sprintf("http://127.0.0.1:%d/ok", port)) {
		t.Fatal("nginx does not serve after the reload")
	}

	// a broken include: nginx -t says so, and a reload of it is refused
	if err := os.WriteFile(includePath, []byte("location /ok { return 200 \"ok\\n\"; }\nnot_a_directive;\n"), 0644); err != nil {
		t.Fatal(err)
	}
	ctx, cancel = bounded()
	err = control.Test(ctx)
	cancel()
	if err == nil || !strings.Contains(err.Error(), "not_a_directive") {
		t.Fatalf("nginx -t passed a broken include: %v", err)
	}
	// drain what nginx wrote so far, so the next [emerg] is the reload's
	for drained := false; !drained; {
		select {
		case <-lines:
		default:
			drained = true
		}
	}
	workersBefore, err = nginxChildren(master.Pid)
	if err != nil {
		t.Fatal(err)
	}
	reloadCtx, reloadCancel := context.WithCancel(context.Background())
	reloadDone := make(chan error, 1)
	go func() {
		reloadDone <- control.Reload(reloadCtx)
	}()
	// the master's own word that it refused the config: after it, no reload
	// of this signal can start a worker
	refused := false
	timeout := time.After(10 * time.Second)
	for !refused {
		select {
		case line := <-lines:
			refused = strings.Contains(line, "[emerg]") && strings.Contains(line, "not_a_directive")
		case <-timeout:
			t.Fatal("the master logged no refusal of the broken config")
		}
	}
	reloadCancel()
	select {
	case err := <-reloadDone:
		if err == nil {
			t.Error("a refused reload counted as loaded")
		}
	case <-time.After(10 * time.Second):
		t.Fatal("the refused reload did not end with its context")
	}
	workersAfter, err = nginxChildren(master.Pid)
	if err != nil {
		t.Fatal(err)
	}
	for pid := range workersAfter {
		if _, before := workersBefore[pid]; !before {
			t.Errorf("a new worker %d after a refused reload", pid)
		}
	}
}

// nginx as the lb runs it: started as this process's child, its master
// answered once it runs a worker, `nginx -t` with its own arguments, a reload
// confirmed, and a drain on the stop context that Wait sees end cleanly.
func TestNginxProcessStartsReloadsAndDrains(t *testing.T) {
	if _, err := exec.LookPath("nginx"); err != nil {
		t.Skip("nginx not found in PATH")
	}
	dir := t.TempDir()
	port := freePort(t)
	confPath, _ := writeNginxControlTestConfig(t, dir, port)
	settings := DefaultNginxSettings()
	settings.WorkerCheckInterval = 10 * time.Millisecond
	settings.DrainTimeout = 10 * time.Second
	process := newNginxProcess("nginx", []string{"-p", dir + string(os.PathSeparator), "-g", "daemon off;", "-c", confPath}, newTestingLogIdScrubber, settings)

	// nginx -t needs no master
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := process.Test(ctx); err != nil {
		t.Fatal(err)
	}
	if err := process.Reload(ctx); err == nil {
		t.Error("a reload before the start passed")
	}

	stopCtx, stop := context.WithCancel(context.Background())
	defer stop()
	beforeStart := time.Now()
	if err := process.Start(stopCtx); err != nil {
		t.Fatal(err)
	}
	master, err := process.Master(ctx)
	if err != nil {
		t.Fatal(err)
	}
	if master.Pid <= 0 || master.StartTime.Before(beforeStart) {
		t.Errorf("master %+v", master)
	}
	if !waitForHttp(fmt.Sprintf("http://127.0.0.1:%d/ok", port)) {
		t.Fatal("nginx does not serve")
	}
	if err := process.Reload(ctx); err != nil {
		t.Fatal(err)
	}

	stop()
	waited := make(chan struct{})
	var waitErr error
	exitCode := -1
	go func() {
		defer close(waited)
		waitErr, exitCode = process.Wait()
	}()
	select {
	case <-waited:
	case <-time.After(20 * time.Second):
		t.Fatal("nginx did not drain on the stop")
	}
	if waitErr != nil || exitCode != 0 {
		t.Errorf("wait %v, exit %d", waitErr, exitCode)
	}
	if _, err := process.Master(ctx); err == nil {
		t.Error("a master after the exit")
	}
	if err := process.Reload(ctx); err == nil {
		t.Error("a reload after the exit passed")
	}
}

// The master's children as the lb on linux reads them from /proc: by the
// parent in stat, after a comm that may hold spaces and parentheses, less a
// zombie, titled from cmdline with nginx's zero padding gone.
func TestNginxChildrenFromProc(t *testing.T) {
	procDir := t.TempDir()
	for _, process := range []struct {
		pid     string
		stat    string
		cmdline string
	}{
		{pid: "1", stat: "1 (init) S 0 1 1", cmdline: "/sbin/init\x00"},
		{pid: "100", stat: "100 (nginx) S 1 100 100", cmdline: "nginx: master process nginx -g daemon off; -c /srv/warp/nginx.conf/b_host.conf\x00\x00"},
		{pid: "101", stat: "101 (nginx) S 100 100 100", cmdline: "nginx: worker process\x00\x00\x00\x00"},
		{pid: "102", stat: "102 (nginx) S 100 100 100", cmdline: "nginx: worker process is shutting down\x00\x00"},
		{pid: "103", stat: "103 (nginx) Z 100 100 100", cmdline: ""},
		{pid: "104", stat: "104 (a (strange) name) S 100 100 100", cmdline: "helper\x00arg\x00"},
		{pid: "105", stat: "105 (nginx) S 1000 100 100", cmdline: "nginx: worker process\x00"},
		{pid: "self", stat: "100 (nginx) S 1 100 100", cmdline: "not a pid\x00"},
	} {
		dir := filepath.Join(procDir, process.pid)
		if err := os.MkdirAll(dir, 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "stat"), []byte(process.stat+"\n"), 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, "cmdline"), []byte(process.cmdline), 0644); err != nil {
			t.Fatal(err)
		}
	}
	// a process that exits between the listing and the read
	if err := os.MkdirAll(filepath.Join(procDir, "106"), 0755); err != nil {
		t.Fatal(err)
	}
	children, err := nginxChildrenFromProc(procDir, 100)
	if err != nil {
		t.Fatal(err)
	}
	want := map[int]string{
		101: "nginx: worker process",
		102: "nginx: worker process is shutting down",
		104: "helper arg",
	}
	if len(children) != len(want) {
		t.Errorf("children %v, want %v", children, want)
	}
	for pid, title := range want {
		if children[pid] != title {
			t.Errorf("child %d: %q, want %q", pid, children[pid], title)
		}
	}
}

// The same from ps on a desktop: a zombie left out, the title whole.
func TestNginxChildrenFromPs(t *testing.T) {
	output := "    1     0 Ss   /sbin/launchd\n" +
		"  100     1 S    nginx: master process nginx -g daemon off;\n" +
		"  101   100 S    nginx: worker process\n" +
		"  102   100 S    nginx: worker process is shutting down\n" +
		"  103   100 Z    <defunct>\n" +
		"  105  1000 S    nginx: worker process\n"
	children := nginxChildrenFromPs([]byte(output), 100)
	if len(children) != 2 || children[101] != "nginx: worker process" || children[102] != "nginx: worker process is shutting down" {
		t.Errorf("children %v", children)
	}
}

// Under host networking the path nginx runs, and so the one `nginx -t` and a
// reload read, is the conversion to the host's addresses, never the original;
// without it, the original.
func TestNginxRunConfigPathIsTheConvertedConfig(t *testing.T) {
	dir := t.TempDir()
	configPath := filepath.Join(dir, "b.conf")
	convertedConfigPath := filepath.Join(dir, "b_host.conf")
	if err := os.WriteFile(configPath, []byte("http {\n    server {\n        listen 80;\n    }\n}\n"), 0644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("WARP_HOST_IPV4", "")
	t.Setenv("WARP_HOST_IPV6", "")
	path, err := NginxRunConfigPath(configPath, convertedConfigPath)
	if err != nil || path != configPath {
		t.Errorf("without host networking: %s %v", path, err)
	}

	t.Setenv("WARP_HOST_IPV4", "192.0.2.10")
	t.Setenv("WARP_PORTS", "80:7080")
	path, err = NginxRunConfigPath(configPath, convertedConfigPath)
	if err != nil || path != convertedConfigPath {
		t.Fatalf("with host networking: %s %v", path, err)
	}
	converted, err := os.ReadFile(path)
	if err != nil || !strings.Contains(string(converted), "listen 192.0.2.10:7080;") {
		t.Errorf("converted %q %v", converted, err)
	}
	process := NewNginxProcess(path, newTestingLogIdScrubber, DefaultNginxSettings())
	if !slices.Equal(process.args, []string{"-g", "daemon off;", "-c", convertedConfigPath}) {
		t.Errorf("nginx runs %v", process.args)
	}
}
