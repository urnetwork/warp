package main

import (
	"testing"

	"github.com/urnetwork/warp"
)

// Mimir, loki and grafana are Go programs that size their schedulers and
// their garbage collectors' idle workers to GOMAXPROCS. The grafana block runs
// without a core limit, so warp gives the bundle no GOMAXPROCS, and each child
// scheduled on every CPU of its host (72-96 on an edge). Each child's settings
// must bound its processors, so it starts with GOMAXPROCS under the bound when
// the block has no core limit (warp.Child keeps a block's limit as it is).
func TestBundleChildrenStartWithGOMAXPROCSUnderACoreLimit(t *testing.T) {
	readyChecks := childReadyChecks(3101, 3201, 3000, "synthetic-admin-password")
	children := map[string]*warp.ChildSettings{
		"loki":    lokiChildSettings(readyChecks, 3101),
		"mimir":   mimirChildSettings(readyChecks),
		"grafana": grafanaChildSettings(),
	}
	for name, settings := range children {
		if settings.MaxProcs <= 0 || warp.DefaultChildMaxProcs < settings.MaxProcs {
			t.Errorf("%s child starts with MaxProcs %d (want 1-%d, so it starts with GOMAXPROCS bounded)", name, settings.MaxProcs, warp.DefaultChildMaxProcs)
		}
	}
	if mimir := children["mimir"]; mimir.StopTimeout <= warp.DefaultChildSettings().StopTimeout || mimir.HealthCheck == nil {
		t.Errorf("mimir child settings lost its flush stop timeout or health check: stop %s, health check %t", mimir.StopTimeout, mimir.HealthCheck != nil)
	}
}
