package warp

import (
	"bytes"
	"io"
	"time"
)

// Both of nginx's streams carry what clients sent, and so can carry an
// identifier: the access log on stdout, whose format (warpctl NginxConfig)
// writes the request's path without its query and no client address, and the
// error log on stderr, which nginx writes in its own fixed form with the
// client's address, the raw request line, the upstream's URI, and the Host
// and Referer headers as sent. The lb passes each stream through a scrubber
// that rewrites it entry by entry (an entry is a line) before it reaches the
// lb's own stdout and stderr:
//
//   - every identifier connect recognizes becomes its token under the
//     services' key (log_id_key.go), and a device share or adopt code, which
//     connect has no shape for, becomes a token of kind "code";
//   - identifiers are matched in the client's text as written and, where it is
//     percent-encoded, as decoded, so /user/name%40example.com is an email;
//   - every ipv4 and ipv6 literal in the client's text becomes `[scrubbed]`.
//
// The error log also loses the `, client: <addr>` field, the Host and Referer
// headers, an absolute-form request's host, and every query. The access log
// keeps its upstream's address, which says which upstream answered, and the
// rest of its line is never client text, so only the request's path is
// examined in full: an access line costs one pass over its path rather than a
// regex over the line (BenchmarkNginxAccessLogScrubber), because nginx's
// workers block once the lb falls behind the stream.

// what an address is replaced with. The client field is removed outright;
// this marks the addresses found loose in an entry, where dropping the text
// would leave the entry misleading rather than redacted.
const scrubbedAddr = "[scrubbed]"

// what an absolute-form request's host, and an authority-form or unparsable
// target, are replaced with
const (
	scrubbedHost   = "[host]"
	scrubbedTarget = "[target]"
)

// what a dropped query is replaced with
const scrubbedQuery = "?[query]"

// The longest text an address is written with: an ipv6 address that ends in a
// dotted quad, "ffff:ffff:ffff:ffff:ffff:ffff:255.255.255.255" (45 bytes). An
// ipv4 address with its port is at most 21. A fact of the formats.
const maxAddrTextLength = 45

// A device share or adopt code is six bip39 words (server model newCode), and
// every word of the bip39 english list has 3 to 8 letters. Facts of the format.
const (
	wordCodeMinWords      = 6
	wordCodeMinWordLength = 3
	wordCodeMaxWordLength = 8
	// the kind a code's token is made under
	wordCodeKind = "code"
)

type NginxLogScrubberSettings struct {
	// Bytes. An entry with no newline is flushed at this size, so a writer that
	// never sends one cannot grow the buffer without bound. nginx caps an error
	// entry at 2048 bytes (NGX_MAX_ERROR_STR) and a request line at
	// large_client_header_buffers (8k in warpctl NginxConfig), so every real
	// entry is far below this and is matched whole.
	MaxEntrySize int
	// How many times percent-encoding is decoded, identifiers matched after
	// each pass, so a value encoded twice is still found. Each pass is linear
	// in the entry. Non-positive matches only the text as written.
	PercentDecodePasses int
}

func DefaultNginxLogScrubberSettings() *NginxLogScrubberSettings {
	return &NginxLogScrubberSettings{
		MaxEntrySize:        64 * 1024,
		PercentDecodePasses: 3,
	}
}

// Rewrites one of nginx's streams as it passes through. Entries are held
// until their newline arrives, so an identifier or an address split across
// two writes is still matched whole, and the entries of one write go out in
// one write. Not safe for concurrent use: exec copies each stream into its
// own scrubber on its own goroutine, and Flush runs once that goroutine is
// done (Cmd.Wait).
type NginxLogScrubber struct {
	out io.Writer
	// nil for a scrubber of addresses alone
	ids LogIdScrubber
	// appends what an entry, without its newline, becomes to dst
	scrubEntry func(dst []byte, entry []byte, ids LogIdScrubber, now time.Time) []byte
	settings   *NginxLogScrubberSettings

	// the unfinished entry
	buf []byte
	// what a write becomes, kept for the next
	scrubbed []byte
}

// Removes addresses alone: the `, client: <addr>` field nginx writes, and
// every ipv4 and ipv6 literal left anywhere in the entry -- in a request line,
// a Host header, an `upstream:` or `server:` context, or a field a later
// nginx version may add. Nothing is exempt, so no rule about which ranges
// belong to users can be wrong; the port survives, which is what still says
// which service block an entry is about.
func NewClientAddrScrubber(out io.Writer) *NginxLogScrubber {
	return &NginxLogScrubber{
		out: out,
		scrubEntry: func(dst []byte, entry []byte, ids LogIdScrubber, now time.Time) []byte {
			return append(dst, scrubAddrs(removeClientField(entry))...)
		},
		settings: DefaultNginxLogScrubberSettings(),
	}
}

// The scrubber of nginx's error log (see this file's header).
func newNginxErrorLogScrubber(out io.Writer, ids LogIdScrubber, settings *NginxLogScrubberSettings) *NginxLogScrubber {
	return &NginxLogScrubber{
		out: out,
		ids: ids,
		scrubEntry: func(dst []byte, entry []byte, ids LogIdScrubber, now time.Time) []byte {
			return append(dst, scrubNginxErrorEntry(entry, ids, now, settings)...)
		},
		settings: settings,
	}
}

// The lb process's error log scrubber, for a harness that runs nginx as the
// lb does (lb/splittest).
func NewNginxErrorLogScrubber(out io.Writer, ids LogIdScrubber, settings *NginxLogScrubberSettings) *NginxLogScrubber {
	return newNginxErrorLogScrubber(out, ids, settings)
}

// The scrubber of nginx's access log (see this file's header).
func newNginxAccessLogScrubber(out io.Writer, ids LogIdScrubber, settings *NginxLogScrubberSettings) *NginxLogScrubber {
	return &NginxLogScrubber{
		out: out,
		ids: ids,
		scrubEntry: func(dst []byte, entry []byte, ids LogIdScrubber, now time.Time) []byte {
			return appendNginxAccessEntry(dst, entry, ids, now, settings)
		},
		settings: settings,
	}
}

func (self *NginxLogScrubber) Write(b []byte) (int, error) {
	self.buf = append(self.buf, b...)

	// an entry ends at its newline, so everything up to the last one can be
	// scrubbed now
	end := bytes.LastIndexByte(self.buf, '\n') + 1
	if end == 0 {
		if len(self.buf) < self.settings.MaxEntrySize {
			return len(b), nil
		}
		end = len(self.buf)
	}

	self.scrubbed = self.scrub(self.scrubbed[:0], self.buf[:end])
	self.buf = self.buf[:copy(self.buf, self.buf[end:])]

	if _, err := self.out.Write(self.scrubbed); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (self *NginxLogScrubber) Flush() error {
	if len(self.buf) == 0 {
		return nil
	}
	scrubbed := self.scrub(nil, self.buf)
	self.buf = self.buf[:0]
	_, err := self.out.Write(scrubbed)
	return err
}

// Appends what each entry in entries becomes, with its newline, to dst.
func (self *NginxLogScrubber) scrub(dst []byte, entries []byte) []byte {
	now := time.Now()
	for 0 < len(entries) {
		end := bytes.IndexByte(entries, '\n')
		if end < 0 {
			return self.scrubEntry(dst, entries, self.ids, now)
		}
		dst = self.scrubEntry(dst, entries[:end], self.ids, now)
		dst = append(dst, '\n')
		entries = entries[end+1:]
	}
	return dst
}

// An error entry, without its newline: the client field, the Host and
// Referer headers, the request's host and the queries go, and then every
// identifier and address in what is left (scrubClientText). nginx writes a
// request's entry as the message, ` while <action>`, `, client: <addr>`,
// `, server: <name>`, `, request: "<request line>"`, `, subrequest: "<uri>"`,
// `, upstream: "<url>"`, `, host: "<header>"` and `, referrer: "<header>"`
// (ngx_http_log_error and its handler), and a stream session's with
// `, client:`, `, server:`, `, upstream: "<addr>"` and its byte counts.
func scrubNginxErrorEntry(entry []byte, ids LogIdScrubber, now time.Time, settings *NginxLogScrubberSettings) []byte {
	entry = removeClientField(entry)
	entry = cutClientHeaderFields(entry)
	entry = scrubErrorRequestLine(entry)
	entry = dropUpstreamQuery(entry)
	return scrubClientText(entry, ids, now, settings)
}

// nginx appends the client address to request scoped error entries itself --
// `, client: <addr>` written by the http and stream error handlers -- and
// unlike the access log there is no error log format to override. Removing
// the whole field takes the address whatever family it is written in, and
// whatever nginx writes there in a future version (a unix socket peer is
// `client: unix:`). The field runs to the next comma.
func removeClientField(entry []byte) []byte {
	field := []byte(", client: ")
	i := bytes.Index(entry, field)
	if i < 0 {
		return entry
	}
	removed := make([]byte, 0, len(entry))
	for 0 <= i {
		removed = append(removed, entry[:i]...)
		entry = entry[i+len(field):]
		if end := bytes.IndexByte(entry, ','); 0 <= end {
			entry = entry[end:]
		} else {
			entry = entry[len(entry):]
		}
		i = bytes.Index(entry, field)
	}
	return append(removed, entry...)
}

// nginx ends a request's error entry with its Host and Referer headers as the
// client sent them. Either can name anything -- a site, a page, an address, a
// query -- and neither says anything about the lb that the entry's server
// field does not, so the entry ends where the first of them starts. A header
// can hold quotes and commas, so the entry is cut rather than the field
// parsed.
func cutClientHeaderFields(entry []byte) []byte {
	cut := len(entry)
	for _, field := range []string{`, host: "`, `, referrer: "`} {
		if i := bytes.Index(entry, []byte(field)); 0 <= i && i < cut {
			cut = i
		}
	}
	return entry[:cut]
}

// The request line nginx quotes in an error entry is the client's, as sent:
// its target passes through scrubRequestTarget. The target runs from the
// method's space, and any more spaces nginx accepts there, to the next space;
// a line without one (an http/0.9 request) runs to the end of the entry, so
// whatever follows it loses its query too.
func scrubErrorRequestLine(entry []byte) []byte {
	field := []byte(`, request: "`)
	i := bytes.Index(entry, field)
	if i < 0 {
		return entry
	}
	methodStart := i + len(field)
	methodLength := bytes.IndexByte(entry[methodStart:], ' ')
	if methodLength < 0 {
		return entry
	}
	targetStart := methodStart + methodLength + 1
	for targetStart < len(entry) && entry[targetStart] == ' ' {
		targetStart++
	}
	targetEnd := len(entry)
	if targetLength := bytes.IndexByte(entry[targetStart:], ' '); 0 <= targetLength {
		targetEnd = targetStart + targetLength
	}
	target := entry[targetStart:targetEnd]
	scrubbedTarget := scrubRequestTarget(target)
	if bytes.Equal(scrubbedTarget, target) {
		return entry
	}
	rewritten := make([]byte, 0, len(entry)-len(target)+len(scrubbedTarget))
	rewritten = append(rewritten, entry[:targetStart]...)
	rewritten = append(rewritten, scrubbedTarget...)
	return append(rewritten, entry[targetEnd:]...)
}

// An http upstream's URL is the request's path and query sent on (`upstream:
// "http://<addr>/<path>?<query>"`), and the field is the last one left once
// the headers are cut, so its query runs to the field's closing quote. The
// field is found by its name alone: an http/0.9 request line, which has no
// protocol to end it, takes the comma before it with its query. The request
// line's target, the one thing before it a client wrote, holds no space.
func dropUpstreamQuery(entry []byte) []byte {
	field := []byte(` upstream: "`)
	i := bytes.Index(entry, field)
	if i < 0 {
		return entry
	}
	valueStart := i + len(field)
	query := bytes.IndexByte(entry[valueStart:], '?')
	if query < 0 {
		return entry
	}
	queryStart := valueStart + query
	queryEnd := len(entry)
	if closing := bytes.LastIndexByte(entry, '"'); queryStart < closing {
		queryEnd = closing
	}
	dropped := make([]byte, 0, len(entry))
	dropped = append(dropped, entry[:queryStart]...)
	dropped = append(dropped, scrubbedQuery...)
	return append(dropped, entry[queryEnd:]...)
}

// An access log line, without its newline, appended to dst. The lb's format
// (warpctl NginxConfig log_format noclientaddr) quotes the request as
// "<method> <path> <protocol>", where the path is $request_uri without its
// query; nothing else in the line is the client's. The path is scrubbed in
// full (scrubRequestTarget, then scrubClientText), and the rest of the line
// only of identifiers, so the upstream's address stays. A line without that
// shape is not the lb's format, and all of it is scrubbed in full.
func appendNginxAccessEntry(dst []byte, entry []byte, ids LogIdScrubber, now time.Time, settings *NginxLogScrubberSettings) []byte {
	targetStart, targetEnd, ok := func() (int, int, bool) {
		quote := bytes.IndexByte(entry, '"')
		if quote < 0 {
			return 0, 0, false
		}
		methodLength := bytes.IndexByte(entry[quote+1:], ' ')
		if methodLength < 0 {
			return 0, 0, false
		}
		targetStart := quote + 1 + methodLength + 1
		targetLength := bytes.IndexByte(entry[targetStart:], ' ')
		if targetLength < 0 {
			return 0, 0, false
		}
		return targetStart, targetStart + targetLength, true
	}()
	if !ok {
		return append(dst, scrubClientText(entry, ids, now, settings)...)
	}
	dst = append(dst, ids.Scrub(entry[:targetStart], now)...)
	dst = append(dst, scrubClientText(scrubRequestTarget(entry[targetStart:targetEnd]), ids, now, settings)...)
	return append(dst, ids.Scrub(entry[targetEnd:], now)...)
}

// A request target reduced to the route it asks for. An origin-form target
// (/path) and "*" keep their path. An absolute-form target
// (http://host/path, which a client may send to any server) keeps its scheme
// and path and loses its host, which the client chose. Anything else -- an
// authority-form target (host:port, for CONNECT) or text nginx could not
// parse -- is replaced whole. A query is dropped in every form: it can carry
// anything a client sent, an oauth code or an email among them. The result can
// share target's storage.
func scrubRequestTarget(target []byte) []byte {
	if len(target) == 0 || target[0] == '/' || bytes.Equal(target, []byte("*")) {
		return dropQuery(target)
	}
	schemeEnd := bytes.Index(target, []byte("://"))
	if schemeEnd <= 0 || !isScheme(target[:schemeEnd]) {
		return []byte(scrubbedTarget)
	}
	authority := target[schemeEnd+len("://"):]
	pathStart := len(authority)
	if i := bytes.IndexAny(authority, "/?#"); 0 <= i {
		pathStart = i
	}
	scrubbed := make([]byte, 0, len(target))
	scrubbed = append(scrubbed, target[:schemeEnd+len("://")]...)
	scrubbed = append(scrubbed, scrubbedHost...)
	return append(scrubbed, dropQuery(authority[pathStart:])...)
}

// A scheme is a letter, then letters, digits, "+", "-" and "." (rfc 3986).
func isScheme(scheme []byte) bool {
	for i, b := range scheme {
		switch {
		case 'a' <= b && b <= 'z', 'A' <= b && b <= 'Z':
		case 0 < i && ('0' <= b && b <= '9' || b == '+' || b == '-' || b == '.'):
		default:
			return false
		}
	}
	return true
}

// target with its query replaced by scrubbedQuery. The result can share
// target's storage.
func dropQuery(target []byte) []byte {
	query := bytes.IndexByte(target, '?')
	if query < 0 {
		return target
	}
	dropped := make([]byte, 0, query+len(scrubbedQuery))
	dropped = append(dropped, target[:query]...)
	return append(dropped, scrubbedQuery...)
}

// Text a client wrote, or an entry that quotes it, with every identifier
// hashed and every address scrubbed. Identifiers are matched in the text as
// written and, while it is percent-encoded, after each decoding pass. Each
// pass decodes the text the pass before scrubbed, so decoding never gives back
// an identifier the text as written hashed: a uuid followed by an encoded hex
// letter is a uuid only as written. What is written is the last pass that
// found something, scrubbed, or the text as written, scrubbed. Decoding only
// ever yields visible characters other than quotes and backslashes
// (decodeVisiblePercents), so the decoded text keeps the line's quoting and
// fields as nginx wrote them. Identifiers are hashed again once addresses are
// scrubbed, as an address glued to one hides it. The result can share text's
// storage.
func scrubClientText(text []byte, ids LogIdScrubber, now time.Time, settings *NginxLogScrubberSettings) []byte {
	scrub := func(text []byte) []byte {
		hashed := ids.Scrub(scrubWordCodes(text, ids, now), now)
		scrubbed := scrubAddrs(hashed)
		// an identifier glued to an address (`<uuid>192.0.2.1`) is one only
		// once the address is gone
		if !bytes.Equal(scrubbed, hashed) {
			scrubbed = ids.Scrub(scrubbed, now)
		}
		return scrubbed
	}
	scrubbed := scrub(text)
	pass := scrubbed
	for i := 0; i < settings.PercentDecodePasses; i += 1 {
		decoded, ok := decodeVisiblePercents(pass)
		if !ok {
			break
		}
		pass = scrub(decoded)
		if !bytes.Equal(pass, decoded) {
			scrubbed = pass
		}
	}
	return scrubbed
}

// text with each %HH decoded once, and whether any was. An escape of a visible
// ascii character other than '"' and '\' decodes to it: identifiers are
// written in these characters, and none of them can end a quoted field or a
// line, or start an escape, where nginx wrote its encoding. Any other escape
// (a space, a quote, a backslash, a control or a non-ascii byte) decodes to
// '~', a separator: left encoded, its last hex digit would glue to what
// follows, and an id or an address after `%20` would not be one. Never changes
// text.
func decodeVisiblePercents(text []byte) ([]byte, bool) {
	var decoded []byte
	copied := 0
	for i := bytes.IndexByte(text, '%'); 0 <= i && i+2 < len(text); {
		high, highOk := hexValue(text[i+1])
		low, lowOk := hexValue(text[i+2])
		if !highOk || !lowOk {
			next := bytes.IndexByte(text[i+1:], '%')
			if next < 0 {
				break
			}
			i += 1 + next
			continue
		}
		b := high<<4 | low
		if b <= ' ' || '~' < b || b == '"' || b == '\\' {
			b = '~'
		}
		if decoded == nil {
			decoded = make([]byte, 0, len(text))
		}
		decoded = append(decoded, text[copied:i]...)
		decoded = append(decoded, b)
		copied = i + 3
		next := bytes.IndexByte(text[copied:], '%')
		if next < 0 {
			break
		}
		i = copied + next
	}
	if decoded == nil {
		return text, false
	}
	return append(decoded, text[copied:]...), true
}

func hexValue(b byte) (byte, bool) {
	switch {
	case '0' <= b && b <= '9':
		return b - '0', true
	case 'a' <= b && b <= 'f':
		return b - 'a' + 10, true
	case 'A' <= b && b <= 'F':
		return b - 'A' + 10, true
	}
	return 0, false
}

// text with every run of at least wordCodeMinWords words of
// wordCodeMinWordLength to wordCodeMaxWordLength ascii letters, joined by a
// space as a url writes one ("%20", or "+") or as decoding does ("~",
// decodeVisiblePercents), replaced by its token of kind
// wordCodeKind: a device share or adopt code
// (/device/share-code/<code>/qr.png), or a longer phrase of such words, such
// as a wallet's recovery phrase. The value hashed is the words in lower case
// joined by single spaces, as the server stores a code. connect has no such
// shape, so the lb finds these itself. A plain space never joins words here:
// nginx's own messages are written with them. The result can share text's
// storage.
func scrubWordCodes(text []byte, ids LogIdScrubber, now time.Time) []byte {
	isLetter := func(b byte) bool {
		return 'a' <= b && b <= 'z' || 'A' <= b && b <= 'Z'
	}
	// the length of the separator at text[i], or 0
	separatorAt := func(i int) int {
		switch {
		case i < len(text) && (text[i] == '+' || text[i] == '~'):
			return 1
		case i+2 < len(text) && text[i] == '%' && text[i+1] == '2' && text[i+2] == '0':
			return 3
		}
		return 0
	}
	var scrubbed []byte
	copied := 0
	i := 0
	for i < len(text) {
		// a word starts after anything but a letter, a separator's digits
		// included
		if !isLetter(text[i]) || 0 < i && isLetter(text[i-1]) {
			i += 1
			continue
		}
		start := i
		end := i
		words := 0
		for {
			wordStart := i
			for i < len(text) && isLetter(text[i]) {
				i += 1
			}
			if i-wordStart < wordCodeMinWordLength || wordCodeMaxWordLength < i-wordStart {
				break
			}
			words += 1
			end = i
			separator := separatorAt(i)
			if separator == 0 || i+separator == len(text) || !isLetter(text[i+separator]) {
				break
			}
			i += separator
		}
		// the words of a run too short to be a code are no code's either, so
		// the scan goes on past them: each byte is examined once
		if words < wordCodeMinWords {
			continue
		}
		value := make([]byte, 0, end-start)
		for _, word := range bytes.FieldsFunc(text[start:end], func(r rune) bool { return !isLetter(byte(r)) }) {
			if 0 < len(value) {
				value = append(value, ' ')
			}
			value = append(value, bytes.ToLower(word)...)
		}
		if scrubbed == nil {
			scrubbed = make([]byte, 0, len(text))
		}
		scrubbed = append(scrubbed, text[copied:start]...)
		scrubbed = append(scrubbed, ids.Token(wordCodeKind, value, now)...)
		copied = end
		i = end
	}
	if scrubbed == nil {
		return text
	}
	return append(scrubbed, text[copied:]...)
}

// an address is written with these and nothing else, so a maximal run of them
// is the only place one can be hiding. Scanning for the runs and parsing each
// one is what makes both families work: an ipv4 literal and every ipv6 form
// (full, compressed, ipv4 mapped) fall out of the same scan, and text that
// merely looks address shaped -- the `15:42:35` of nginx's own timestamp, the
// `0/0` of a stream byte count -- fails to parse and is left alone.
func isAddrByte(b byte) bool {
	switch {
	case '0' <= b && b <= '9':
		return true
	case 'a' <= b && b <= 'f', 'A' <= b && b <= 'F':
		return true
	case b == ':', b == '.', b == '%':
		return true
	}
	return false
}

// ScrubAddrs replaces every IPv4 and IPv6 literal in b with `[scrubbed]`. The
// services carry a copy of this scrubber with the same address corpus (server
// scrub_addrs.go), so a change here is made there too.
//
// The input is arbitrary text: the scan finds maximal runs of address bytes and
// looks for addresses inside each, so surrounding words, timestamps, byte
// counts and ports survive. An address goes wherever it starts in its run:
// after a colon or a dot (`host:192.0.2.1`, the `{IP:192.0.2.1}` of a `%+v`),
// after hex letters (`ab192.0.2.1`, and `cafe2001:db8::1`, whose address
// starts at the last four hex digits before its first colon), right after
// another address or an identifier's token (`h:2030f77faf03192.0.2.1`), or
// inside one (`1.25.3.192.0.2.1` holds `192.0.2.1`, and goes whole). An ipv4 literal glued after a digit reads as part of a longer
// number and stays. The result can share b's storage.
func ScrubAddrs(b []byte) []byte {
	return scrubAddrs(b)
}

func scrubAddrs(b []byte) []byte {
	var scrubbed []byte
	copied := 0
	i := 0
	for i < len(b) {
		if !isAddrByte(b[i]) {
			i += 1
			continue
		}
		j := i
		for j < len(b) && isAddrByte(b[j]) {
			j += 1
		}
		run := b[i:j]
		// a run that cannot hold an address is passed without a scan: words
		// with hex letters in them, a timestamp, a byte count
		if !couldHoldAddr(run) {
			i = j
			continue
		}

		textStart := idTokenLength(b, i)
		start, end := nextAddr(run, 0, textStart)
		for 0 <= start {
			// addresses that touch are one marker
			nextStart, nextEnd := nextAddr(run, end, textStart)
			for nextStart == end {
				end = nextEnd
				nextStart, nextEnd = nextAddr(run, end, textStart)
			}
			lo, hi := i+start, i+end
			// ipv6 with a port is written `[addr]:port`, and the brackets
			// belong to the address that is going away
			if start == 0 && end == len(run) && copied < lo && b[lo-1] == '[' && hi < len(b) && b[hi] == ']' {
				lo -= 1
				hi += 1
			}
			if scrubbed == nil {
				scrubbed = make([]byte, 0, len(b))
			}
			scrubbed = append(scrubbed, b[copied:lo]...)
			scrubbed = append(scrubbed, scrubbedAddr...)
			copied = hi
			start, end = nextStart, nextEnd
		}
		i = j
	}
	if scrubbed == nil {
		return b
	}
	return append(scrubbed, b[copied:]...)
}

// The length of the id token a run of address bytes starts with, or 0: the
// token connect's LogIdHasher writes for an identifier, "h:" and 12 lowercase
// hex digits (log_id_scrub.go), whose 'h' is the byte before the run. An
// identifier glued to an address is hashed before the address goes, so the
// address follows its token directly, and after a token that ends in a
// decimal digit an ipv4 address would read as part of a longer number: the
// scan starts one right after a token too (nextAddr).
func idTokenLength(text []byte, runStart int) int {
	// the colon and the hex digits; the 'h' is not an address byte
	const length = 1 + 12
	if runStart < 1 || text[runStart-1] != 'h' || len(text) < runStart+length || text[runStart] != ':' {
		return 0
	}
	for _, b := range text[runStart+1 : runStart+length] {
		if !('0' <= b && b <= '9' || 'a' <= b && b <= 'f') {
			return 0
		}
	}
	return length
}

// an ipv4 address has three dots, and an ipv6 one "::" or at least six colons,
// so text with neither cannot hold an address
func couldHoldAddr(text []byte) bool {
	return 3 <= bytes.Count(text, []byte(".")) ||
		6 <= bytes.Count(text, []byte(":")) ||
		bytes.Contains(text, []byte("::"))
}

// nextAddr finds the first address in run that starts at or after from, the
// longest that starts there, and grows it while another address starts inside
// it and ends past it, so no octet is left behind: `1.25.3.192.0.2.1` holds
// `1.25.3.192` and `192.0.2.1`, and goes whole. It returns [start, end), or
// -1, -1 when there is none. Only where an address can start is matched, each
// place once, and a match reads at most maxAddrTextLength bytes, so the scan
// is linear in the run:
//   - an ipv4 address starts at a digit that does not follow a digit (from
//     counts as a start of text, so an address can follow another directly,
//     and so does textStart, where an id token the run starts with ends, so an
//     address can follow an identifier's token directly: idTokenLength)
//   - an ipv6 address starts at a run of hex digits, at its last four when it
//     is longer (a group has at most four, and starting later in the run gives
//     the same groups after it). When a match fails, every start before where
//     it stopped fails too, as it reads fewer of the same groups, so those are
//     skipped. A run of more than four is not: its last four are a group the
//     failed match did not read.
//   - or with its "::", the last two of a run of colons, as ":::" is in no
//     address. The first colon of a longer run is the text's (`IP:::1` is
//     `IP:` and `::1`), and any between go with the address, as two of them
//     would read as "::" themselves.
func nextAddr(run []byte, from int, textStart int) (int, int) {
	start, end := -1, -1
	hexStart, hexEnd := from, from
	ipv6FailsUntil := from
	for p := from; p < len(run) && (start < 0 || p < end); p += 1 {
		c := run[p]
		if !isHexDigit(c) {
			if c == ':' && (p == from || run[p-1] != ':') {
				colonsEnd := p + 1
				for colonsEnd < len(run) && run[colonsEnd] == ':' {
					colonsEnd += 1
				}
				if 2 <= colonsEnd-p {
					ellipsis := colonsEnd - 2
					if n, _ := matchIPv6(run[ellipsis:min(len(run), ellipsis+maxAddrTextLength)]); 0 < n {
						if start < 0 {
							start = min(p+1, ellipsis)
						}
						end = max(end, ellipsis+n)
					}
				}
			}
			continue
		}
		if p == from || !isHexDigit(run[p-1]) {
			hexStart, hexEnd = p, p+1
			for hexEnd < len(run) && isHexDigit(run[hexEnd]) {
				hexEnd += 1
			}
		}
		window := run[p:min(len(run), p+maxAddrTextLength)]
		n := 0
		// an ipv4 address's first field is at most three digits and a dot
		if isDigit(c) && (p == from || p == textStart || !isDigit(run[p-1])) {
			fieldEnd := p + 1
			for fieldEnd < len(run) && fieldEnd-p < 4 && isDigit(run[fieldEnd]) {
				fieldEnd += 1
			}
			if fieldEnd < len(run) && run[fieldEnd] == '.' {
				n = matchIPv4(window)
			}
		}
		// and an ipv6 address's first group is followed by a colon
		if n == 0 && p == max(hexStart, hexEnd-4) && hexEnd < len(run) && run[hexEnd] == ':' && (ipv6FailsUntil <= p || 4 < hexEnd-hexStart) {
			var read int
			n, read = matchIPv6(window)
			if n == 0 {
				ipv6FailsUntil = p + read
			}
		}
		if 0 < n {
			if start < 0 {
				start = p
			}
			end = max(end, p+n)
		}
	}
	return start, end
}

// matchIPv4 is the length of the longest prefix of text that netip.ParseAddr
// reads as an ipv4 address, or 0: four fields of digits split by dots, each
// under 256 and without a leading zero
func matchIPv4(text []byte) int {
	i := 0
	for field := 0; ; field += 1 {
		fieldStart := i
		value := 0
		for i < len(text) && isDigit(text[i]) {
			// "0" is a field and "01" is not
			if fieldStart < i && value == 0 {
				break
			}
			value = value*10 + int(text[i]-'0')
			if 255 < value {
				break
			}
			i += 1
		}
		if i == fieldStart {
			return 0
		}
		if field == 3 {
			// the last field ends where it stops being one: `1.2.3.45` of
			// `1.2.3.456`
			return i
		}
		if len(text) <= i || text[i] != '.' {
			return 0
		}
		i += 1
	}
}

// matchIPv6 is the length of the longest prefix of text that netip.ParseAddr
// reads as an ipv6 address without a zone, or 0, and how far it read. Its
// rules, as netip has them: groups of one to four hex digits split by colons,
// eight of them, or fewer with the one "::" standing for at least one zero
// group; an embedded ipv4 address may replace the last two groups and ends the
// address.
func matchIPv6(text []byte) (int, int) {
	best := 0
	groups := 0
	ellipsis := false
	i := 0
	if 2 <= len(text) && text[0] == ':' && text[1] == ':' {
		ellipsis = true
		i = 2
		best = 2
	}
	for groups < 8 {
		groupStart := i
		for i < len(text) && i-groupStart < 4 && isHexDigit(text[i]) {
			i += 1
		}
		if i == groupStart {
			break
		}
		if i < len(text) && text[i] == '.' && (ellipsis && groups <= 5 || !ellipsis && groups == 6) {
			if n := matchIPv4(text[groupStart:]); 0 < n {
				return groupStart + n, groupStart + n
			}
		}
		groups += 1
		if ellipsis && groups < 8 || !ellipsis && groups == 8 {
			best = i
		}
		if len(text) <= i || text[i] != ':' {
			break
		}
		if i+1 < len(text) && text[i+1] == ':' {
			if ellipsis {
				break
			}
			ellipsis = true
			i += 2
			if groups < 8 {
				best = i
			}
			continue
		}
		i += 1
	}
	return best, i
}

func isDigit(b byte) bool {
	return '0' <= b && b <= '9'
}

func isHexDigit(b byte) bool {
	return '0' <= b && b <= '9' || 'a' <= b && b <= 'f' || 'A' <= b && b <= 'F'
}
