package warp

import (
	"bytes"
	"fmt"
	"io"
	"math/rand/v2"
	"net"
	"net/http"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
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
			`[error] *1 open() failed, request: "GET /probe?peer=203.0.113.9 HTTP/1.1"`,
			`[error] *1 open() failed, request: "GET /probe?peer=[scrubbed] HTTP/1.1"`,
		},
		{
			`[error] *1 open() failed, request: "GET /probe?peer=2001:db8::1 HTTP/1.1"`,
			`[error] *1 open() failed, request: "GET /probe?peer=[scrubbed] HTTP/1.1"`,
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
