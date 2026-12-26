//go:build !windows

package switches

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// A table that answers as a test says.
type testTable struct {
	get  func(ctx context.Context) ([]byte, error)
	gets atomic.Int64
}

func (self *testTable) GetSwitches(ctx context.Context, env string) ([]byte, error) {
	self.gets.Add(1)
	return self.get(ctx)
}

func newTestHost(dir string, table Table) (*Host, *[]string) {
	lines := &[]string{}
	return &Host{
		Env:      "main",
		Dir:      dir,
		Table:    table,
		Settings: &HostSettings{LookInterval: 40 * time.Millisecond, LookTimeout: 20 * time.Millisecond},
		Log:      func(format string, args ...any) { *lines = append(*lines, fmt.Sprintf(format, args...)) },
	}, lines
}

func testData(t *testing.T, state string, when int64) []byte {
	t.Helper()
	set, err := (*Set)(nil).With("main", []string{"evs"}, testSetting(state, when))
	requireSet(t, set, err)
	return requireData(t, set)
}

// Whatever goes wrong with the table, the last file that was sent stands, and
// the same trouble is logged once.
func TestHostKeepsTheLastFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	closed := testData(t, Closed, 200)
	table := &testTable{get: func(context.Context) ([]byte, error) { return closed, nil }}
	host, lines := newTestHost(dir, table)
	host.LookOnce(t.Context())

	older, half := testData(t, Open, 100), testData(t, Open, 300)[:120]
	for name, get := range map[string]func(ctx context.Context) ([]byte, error){
		"no item":            func(context.Context) ([]byte, error) { return nil, nil },
		"no table":           func(context.Context) ([]byte, error) { return nil, errors.New("ResourceNotFoundException") },
		"a table that hangs": func(ctx context.Context) ([]byte, error) { <-ctx.Done(); return nil, ctx.Err() },
		"a cut off file":     func(context.Context) ([]byte, error) { return half, nil },
		"an older file":      func(context.Context) ([]byte, error) { return older, nil },
	} {
		table.get = get
		*lines, host.lastLog = nil, ""
		startTime := time.Now()
		host.LookOnce(t.Context())
		host.LookOnce(t.Context())
		if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, closed) {
			t.Fatalf("%s: the host holds %q, %v", name, data, err)
		}
		if name != "no item" && len(*lines) != 1 {
			t.Fatalf("%s: logged %q", name, *lines)
		}
		if time.Second < time.Since(startTime) {
			t.Fatalf("%s: held the worker for %s", name, time.Since(startTime))
		}
	}
}

// A file that was damaged on the host is put right, and what a killed run left
// goes with it.
func TestHostRepairsItsFile(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	closed := testData(t, Closed, 200)
	host, _ := newTestHost(dir, &testTable{get: func(context.Context) ([]byte, error) { return closed, nil }})
	for name, damage := range map[string][]byte{"empty": {}, "half": closed[:len(closed)/2], "edited": bytes.Replace(closed, []byte("closed"), []byte("open"), 1)} {
		if err := os.WriteFile(path, damage, 0644); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, ".new-left"), closed[:10], 0600); err != nil {
			t.Fatal(err)
		}
		host.LookOnce(t.Context())
		if data, err := os.ReadFile(path); err != nil || !bytes.Equal(data, closed) {
			t.Fatalf("%s: the host holds %q, %v", name, data, err)
		}
		if left, _ := filepath.Glob(filepath.Join(dir, ".new-*")); 0 < len(left) {
			t.Fatalf("%s: %v are left", name, left)
		}
	}
	info, err := os.Stat(path)
	if err != nil || info.Mode().Perm() != 0644 {
		t.Fatalf("a service of another user can't read the file: %v, %v", info.Mode(), err)
	}
}

// Many workers on one host look at the table about once an interval between
// them, a change arrives, and no reader ever sees a part of a file.
func TestHostWorkersShareTheLooks(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, FileName)
	var data atomic.Pointer[[]byte]
	send := func(state string, when int64) { next := testData(t, state, when); data.Store(&next) }
	send(Open, 100)
	table := &testTable{get: func(context.Context) ([]byte, error) { return *data.Load(), nil }}

	ctx, cancel := context.WithCancel(t.Context())
	var wait sync.WaitGroup
	for range 20 {
		host, _ := newTestHost(dir, table)
		wait.Add(1)
		go func() {
			defer wait.Done()
			host.Run(ctx)
		}()
	}
	startTime := time.Now()
	sent := int64(100)
	for time.Since(startTime) < time.Second {
		content, err := os.ReadFile(path)
		if errors.Is(err, os.ErrNotExist) {
			continue
		}
		set, err := Parse("main", content)
		if err != nil {
			t.Fatalf("a reader saw a part: %v", err)
		}
		if set.Revision == sent {
			sent += 1
			send(Closed, sent)
		}
	}
	cancel()
	wait.Wait()
	if sent < 105 {
		t.Fatalf("only %d changes arrived", sent-100)
	}
	// 25 intervals in the second
	if gets := table.gets.Load(); 60 < gets {
		t.Fatalf("20 workers looked %d times", gets)
	}
}

// A worker whose look hangs doesn't stop the others.
func TestHostGoesOnBesideAWorkerThatHangs(t *testing.T) {
	dir := t.TempDir()
	hangs, _ := newTestHost(dir, &testTable{get: func(ctx context.Context) ([]byte, error) { select {} }})
	if !hangs.takeTurn(time.Now()) {
		t.Fatal("the first worker had no turn")
	}
	go hangs.look(t.Context())
	closed := testData(t, Closed, 200)
	ctx, cancel := context.WithTimeout(t.Context(), 5*time.Second)
	defer cancel()
	other, _ := newTestHost(dir, &testTable{get: func(context.Context) ([]byte, error) { return closed, nil }})
	go other.Run(ctx)
	for ctx.Err() == nil {
		if data, _ := os.ReadFile(filepath.Join(dir, FileName)); bytes.Equal(data, closed) {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("the change never arrived")
}

// A directory that can't be written is said, and stops nobody.
func TestHostSaysThatItCannotWrite(t *testing.T) {
	closed := testData(t, Closed, 200)
	host, lines := newTestHost(filepath.Join(t.TempDir(), "gone"), &testTable{get: func(context.Context) ([]byte, error) { return closed, nil }})
	host.LookOnce(t.Context())
	if len(*lines) != 1 || !strings.Contains((*lines)[0], "no such file") {
		t.Fatalf("logged %q", *lines)
	}
}
