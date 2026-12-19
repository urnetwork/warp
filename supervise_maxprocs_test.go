package warp

import (
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"testing"
	"time"
)

// the bound DefaultChildSettings gives a child (DefaultChildMaxProcs); a
// literal here so that the test reads the same on the code before the bound
const testDefaultChildMaxProcs = 24

// childGOMAXPROCS starts one child with settings and returns the GOMAXPROCS
// value it started with ("" when unset). The child writes its value and a
// newline, and the test waits for that newline before stopping it.
func childGOMAXPROCS(t *testing.T, settings *ChildSettings) string {
	t.Helper()
	valuePath := filepath.Join(t.TempDir(), "gomaxprocs")

	event := NewEvent()
	childWaitGroup := &sync.WaitGroup{}
	childWaitGroup.Add(1)
	go func() {
		defer childWaitGroup.Done()
		Child(
			event,
			"test",
			settings,
			"/bin/sh",
			"-c",
			fmt.Sprintf(`printf '%%s\n' "${GOMAXPROCS-}" > %s.tmp && mv %s.tmp %s; exec sleep 60`, valuePath, valuePath, valuePath),
		)
	}()
	defer func() {
		event.Set()
		childWaitGroup.Wait()
	}()

	deadline := time.Now().Add(10 * time.Second)
	for {
		data, err := os.ReadFile(valuePath)
		if err == nil && strings.HasSuffix(string(data), "\n") {
			return strings.TrimSuffix(string(data), "\n")
		}
		if time.Now().After(deadline) {
			t.Fatalf("child did not report its GOMAXPROCS")
		}
		time.Sleep(10 * time.Millisecond)
	}
}

// unsetGOMAXPROCS removes GOMAXPROCS from the test process for the test, as a
// block without a core limit runs: warp sets it only from the block's cores.
func unsetGOMAXPROCS(t *testing.T) {
	t.Helper()
	// Setenv registers the restore of any previous value
	t.Setenv("GOMAXPROCS", "1")
	if err := os.Unsetenv("GOMAXPROCS"); err != nil {
		t.Fatalf("unset GOMAXPROCS: %s", err)
	}
}

// The grafana bundle's children (mimir, loki, grafana) are Go programs. warp
// sets GOMAXPROCS only from a block's core limit, and the grafana block has
// none, so each child started with no GOMAXPROCS and scheduled on every CPU of
// the host: 72-96 processors on an edge, where mimir used 4-5 times the CPU of
// a 24-CPU host's mimir for the same work. A child started with the default
// settings must start with GOMAXPROCS bounded when the block has no limit.
func TestChildStartsWithGOMAXPROCSUnderTheBoundWithoutACoreLimit(t *testing.T) {
	unsetGOMAXPROCS(t)

	value := childGOMAXPROCS(t, testChildSettings())

	want := strconv.Itoa(min(testDefaultChildMaxProcs, runtime.NumCPU()))
	if value != want {
		t.Fatalf("child started with GOMAXPROCS=%q without a core limit (want %q)", value, want)
	}
}

// A block's core limit is the operator's choice: the child keeps it as it is,
// above the default bound as well as below it.
func TestChildKeepsTheBlockCoreLimit(t *testing.T) {
	for _, limit := range []string{"3", "40"} {
		t.Setenv("GOMAXPROCS", limit)
		value := childGOMAXPROCS(t, testChildSettings())
		if value != limit {
			t.Fatalf("child started with GOMAXPROCS=%q under a core limit of %s (want the limit)", value, limit)
		}
	}
}
