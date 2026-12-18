package warp

import (
	"slices"
	"testing"
)

// The bound is the smaller of the settings' MaxProcs and the host's CPUs. A
// positive GOMAXPROCS (a core limit) passes through unchanged; an empty or
// non-positive one is no limit to the Go runtime and is replaced. Every other
// entry is kept, and the child ends with exactly one GOMAXPROCS.
func TestChildEnvironBoundsGOMAXPROCSOnlyWithoutACoreLimit(t *testing.T) {
	type environCase struct {
		environ  []string
		numCPU   int
		maxProcs int
		// nil: the child inherits environ unchanged
		want []string
	}
	cases := []environCase{
		{environ: []string{"A=1", "B=2"}, numCPU: 96, maxProcs: 24, want: []string{"A=1", "B=2", "GOMAXPROCS=24"}},
		{environ: []string{"A=1"}, numCPU: 72, maxProcs: 24, want: []string{"A=1", "GOMAXPROCS=24"}},
		{environ: []string{"A=1"}, numCPU: 8, maxProcs: 24, want: []string{"A=1", "GOMAXPROCS=8"}},
		{environ: []string{"A=1"}, numCPU: 0, maxProcs: 24, want: []string{"A=1", "GOMAXPROCS=1"}},
		{environ: []string{"A=1", "GOMAXPROCS=4"}, numCPU: 96, maxProcs: 24, want: nil},
		{environ: []string{"GOMAXPROCS=40", "A=1"}, numCPU: 96, maxProcs: 24, want: nil},
		{environ: []string{"GOMAXPROCS=", "A=1"}, numCPU: 96, maxProcs: 24, want: []string{"A=1", "GOMAXPROCS=24"}},
		{environ: []string{"GOMAXPROCS=0", "A=1"}, numCPU: 96, maxProcs: 24, want: []string{"A=1", "GOMAXPROCS=24"}},
		{environ: []string{"GOMAXPROCS=all", "A=1"}, numCPU: 96, maxProcs: 24, want: []string{"A=1", "GOMAXPROCS=24"}},
		{environ: []string{"A=1"}, numCPU: 96, maxProcs: 0, want: nil},
		{environ: []string{"NOT_GOMAXPROCS=2"}, numCPU: 96, maxProcs: 24, want: []string{"NOT_GOMAXPROCS=2", "GOMAXPROCS=24"}},
	}
	for i, c := range cases {
		got := childEnviron(c.environ, c.numCPU, c.maxProcs)
		if c.want == nil {
			if got != nil {
				t.Errorf("case %d: childEnviron(%v, %d, %d) = %v (want nil: inherit)", i, c.environ, c.numCPU, c.maxProcs, got)
			}
			continue
		}
		if !slices.Equal(got, c.want) {
			t.Errorf("case %d: childEnviron(%v, %d, %d) = %v (want %v)", i, c.environ, c.numCPU, c.maxProcs, got, c.want)
		}
	}

	if DefaultChildSettings().MaxProcs != testDefaultChildMaxProcs {
		t.Fatalf("DefaultChildSettings().MaxProcs = %d (want %d)", DefaultChildSettings().MaxProcs, testDefaultChildMaxProcs)
	}
}
