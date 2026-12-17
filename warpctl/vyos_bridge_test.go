package main

import (
	"strings"
	"testing"

	"github.com/go-playground/assert/v2"

	"github.com/urnetwork/warp/vyos"
)

// No rendered bridge is promiscuous, for every router class the fixtures
// render: lan, edge, gateway and gateway edge. A promiscuous Linux bridge also
// hands every frame it forwards up its own receive path; on by-us-fmt-5-1,
// whose bridge carries the whole LAN, that dropped 10-30% of LAN packets
// (2026-11-30). Its hand config had promiscuous disabled.
func TestVyosBridgesNotPromiscuous(t *testing.T) {
	roots := map[string]*vyos.Node{}
	configs, err := newVyosTestGenerator(t).GenerateAll()
	assert.Equal(t, err, nil)
	for router, config := range configs {
		roots[router] = config.Root
	}
	gatewayEdge, err := newVyosTestGeneratorWith(t, vyosGatewayEdgeFixture).Generate("r-us-tst-5-a")
	assert.Equal(t, err, nil)
	roots["r-us-tst-5-a"] = gatewayEdge.Root

	bridges := 0
	for router, root := range roots {
		interfaces := root.Lookup("interfaces")
		if interfaces == nil {
			continue
		}
		for _, key := range interfaces.ContainerKeys() {
			if key.Name != "bridge" {
				continue
			}
			bridges += 1
			promiscuous := strings.Join(interfaces.Container(key).LeafValues("promiscuous"), " ")
			// the router and bridge in the value name the one that fails
			assert.Equal(t, router+" "+key.Tag+" promiscuous "+promiscuous, router+" "+key.Tag+" promiscuous disable")
		}
	}
	// every class renders at least one bridge; 5-a renders two
	assert.Equal(t, bridges >= len(roots), true)
}
