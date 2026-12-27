package switches

import (
	"strings"
	"testing"
	"time"
)

func testSetting(state string, when int64) Setting {
	return Setting{State: state, Who: "ops@builder", When: time.Unix(when, 0).UTC(), Why: "a test"}
}

func requireSet(t *testing.T, set *Set, err error) *Set {
	t.Helper()
	if err != nil {
		t.Fatal(err)
	}
	return set
}

func requireData(t *testing.T, set *Set) []byte {
	t.Helper()
	data, err := set.Encode()
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// What is sent is read back whole, and a switch keeps its state while another
// is sent.
func TestSwitchesKeepWhatWasSentBefore(t *testing.T) {
	percent := 10
	opened := testSetting(Open, 100)
	opened.Percent = &percent
	first, err := (*Set)(nil).With("main", []string{"evs", "gkm"}, opened)
	requireSet(t, first, err)
	second, err := first.With("main", []string{"evs"}, testSetting(Closed, 200))
	requireSet(t, second, err)

	set, err := Parse("main", requireData(t, second))
	requireSet(t, set, err)
	if set.Revision != 200 || set.Switches["evs"].State != Closed || set.Switches["gkm"].State != Open || *set.Switches["gkm"].Percent != 10 {
		t.Fatalf("read back %+v", set)
	}
	if first.Switches["evs"].State != Open {
		t.Fatal("a send changed the set before it")
	}
}

// The revision grows when the sender's clock went back or two sends share a second.
func TestSwitchesRevisionAlwaysGrows(t *testing.T) {
	set, err := (*Set)(nil).With("main", []string{"evs"}, testSetting(Closed, 200))
	requireSet(t, set, err)
	for _, when := range []int64{200, 150} {
		next, err := set.With("main", []string{"evs"}, testSetting(Closed, when))
		requireSet(t, next, err)
		if next.Revision != set.Revision+1 {
			t.Fatalf("revision %d after %d", next.Revision, set.Revision)
		}
		set = next
	}
}

// Only the listed switches can be sent. The ones that can't be taken back, are
// read at a start alone, or check are not among them.
func TestSwitchesRefuseWhatCannotBeSwitchedLive(t *testing.T) {
	for _, name := range []string{
		"", "evz", "evs.enabled", "own_storage", "dnsedge", "format2", "format2.purge", "reseed", "acl_contract_gate",
		"full_sign_ins_since", "auth_features", "gkm.writes",
	} {
		if _, err := (*Set)(nil).With("main", []string{"evs", name}, testSetting(Closed, 100)); err == nil {
			t.Errorf("%q was taken", name)
		}
	}
	tooMuch, some := 101, 5
	for name, percent := range map[string]*int{"evs": &tooMuch, "push": &some, "evs.writes": &some} {
		setting := testSetting(Open, 100)
		setting.Percent = percent
		if _, err := (*Set)(nil).With("main", []string{name}, setting); err == nil {
			t.Errorf("%s took %d percent", name, *percent)
		}
	}
	closed := testSetting(Closed, 100)
	closed.Percent = &some
	if _, err := (*Set)(nil).With("main", []string{"evs"}, closed); err == nil {
		t.Error("a closed switch took a percent")
	}
	if _, err := (*Set)(nil).With("main", nil, testSetting(Closed, 100)); err == nil {
		t.Error("nothing was sent")
	}
}

// A file cut off at any byte, changed at any byte or of another env is refused,
// though a shorter YAML would parse.
func TestSwitchesRefuseADamagedFile(t *testing.T) {
	set, err := (*Set)(nil).With("main", []string{"evs", "gkm"}, testSetting(Closed, 100))
	requireSet(t, set, err)
	data := requireData(t, set)
	for n := range data {
		if _, err := Parse("main", data[:n]); err == nil {
			t.Fatalf("a file of %d of %d bytes was read", n, len(data))
		}
		changed := []byte(string(data))
		changed[n] ^= 1
		if _, err := Parse("main", changed); err == nil {
			t.Fatalf("a file changed at byte %d was read", n)
		}
	}
	if _, err := Parse("canary", data); err == nil || !strings.Contains(err.Error(), "canary") {
		t.Fatalf("another env's file: %v", err)
	}
}

// Every switch that differs from the config repo is named, one the file leaves
// out by the state it reads as.
func TestSwitchesDifferences(t *testing.T) {
	percent := 10
	opened := testSetting(Open, 100)
	opened.Percent = &percent
	set, err := (*Set)(nil).With("main", []string{"evs", "gkm"}, opened)
	requireSet(t, set, err)
	set, err = set.With("main", []string{"mxedge", "evs.writes", "dns.writes", "restore_hold", "push", "tlsedge", "format2.deletes", "downgrade_grace"}, testSetting(Closed, 200))
	requireSet(t, set, err)
	differences, err := set.Differences([]byte(`
sidecar:
  evs: {enabled: true, percent: 25}
  gkm: {enabled: true, percent: 10}
  mxedge: {enabled: true}
  dns: {enabled: true, writes: false}
  tlsedge: {enabled: false}
  format2: {purge: on, drop: observe}
  downgrade_grace: {mode: on}
`))
	if err != nil {
		t.Fatal(err)
	}
	got := []string{}
	for _, d := range differences {
		got = append(got, d.Name+": "+d.Live+", "+d.File)
	}
	want := "evs: open at 10%, open at 25%|evs.writes: closed, open|format2.deletes: closed, open|downgrade_grace: closed, open|mxedge: closed, open|restore_hold: closed, open"
	if strings.Join(got, "|") != want {
		t.Fatalf("differences %q, want %q", strings.Join(got, "|"), want)
	}
	if differences, err := (*Set)(nil).Differences(nil); err != nil || 0 < len(differences) {
		t.Fatalf("nothing sent differs: %v, %v", differences, err)
	}
	if _, err := set.Differences([]byte("sidecar: [")); err == nil {
		t.Fatal("a broken sidecar.yml was compared")
	}
}
