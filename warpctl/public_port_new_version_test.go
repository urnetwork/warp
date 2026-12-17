package main

import (
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"

	"github.com/urnetwork/warp/services"
)

// A public port added to a host-pinned service goes in a new services
// version: a copy of the head with the port added. The proxy's OpenVPN port
// is one (server proxy/OPENVPN.md, Ops: 8085 joins the proxy's ports, and
// public_ports names it ovpn). The versions allocate oldest first, and a port
// block keeps the external port it was first given, so no port block moves:
// the WireGuard configs and proxy urls that clients hold name those ports.
// Each proxy block's new port takes a free external port of the range. The
// block's unit carries it in --portblocks, and the block's chain forwards it
// on tcp and udp, as it does every port of the pool. The router opens it on
// tcp and udp on both families, as it does wg's, and its other rules are the
// ones a new version without the port opens: any new version can open a port
// the version before it kept private while it rolled, as the fixture's lb
// 8053 shows (v1 forwarded udp 53 to it).
func TestPublicPortAddedInANewVersionMovesNoPort(t *testing.T) {
	fixture, err := os.ReadFile(filepath.Join("testdata", "services-vyos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	var config services.ServicesConfig
	if err := yaml.Unmarshal(fixture, &config); err != nil {
		t.Fatal(err)
	}
	// both sides take the same round trip, so the new version is the only
	// difference between them
	beforeYaml, err := yaml.Marshal(&config)
	if err != nil {
		t.Fatal(err)
	}
	headYaml, err := yaml.Marshal(config.Versions[0])
	if err != nil {
		t.Fatal(err)
	}
	// the config with a new version, a copy of the head changed by change
	withNewVersion := func(change func(head *services.ServicesConfigVersion)) []byte {
		head := &services.ServicesConfigVersion{}
		if err := yaml.Unmarshal(headYaml, head); err != nil {
			t.Fatal(err)
		}
		change(head)
		next := config
		next.Versions = append([]*services.ServicesConfigVersion{head}, config.Versions...)
		nextYaml, err := yaml.Marshal(&next)
		if err != nil {
			t.Fatal(err)
		}
		return nextYaml
	}
	sameYaml := withNewVersion(func(head *services.ServicesConfigVersion) {})
	afterYaml := withNewVersion(func(head *services.ServicesConfigVersion) {
		proxy := head.Services["proxy"]
		proxy.PortSpecs = append(proxy.PortSpecs, "8085")
		proxy.PublicPorts[8085] = "ovpn"
	})

	type rendered struct {
		portBlocks map[string]map[string]map[string]map[int]*PortBlock
		units      map[string]map[string]map[string]*Units
		// the router in front of fern, by family
		rules map[string][]string
	}
	render := func(servicesYaml []byte) rendered {
		generator := newVyosTestGeneratorWith(t, func(string) string { return string(servicesYaml) })
		routerConfig, err := generator.Generate("r-us-tst-5-9")
		if err != nil {
			t.Fatal(err)
		}
		rules := map[string][]string{}
		for family, path := range map[string][]string{
			"ipv4": {"firewall", "name", "WAN_IN"},
			"ipv6": {"firewall", "ipv6-name", "WANv6_IN"},
		} {
			rules[family] = vyosRuleSummary(routerConfig.Root.Lookup(path...))
		}
		return rendered{
			portBlocks: generator.portBlocks,
			units:      NewSystemdUnits(generator.env, "/srv/warp/test", "/usr/local/sbin/warpctl", true).Generate(),
			rules:      rules,
		}
	}
	before := render(beforeYaml)
	same := render(sameYaml)
	after := render(afterYaml)

	// every port block keeps its external port, internal ports and routing
	// table, and the ports already in use stay with their blocks
	used := map[int]bool{}
	for host, hostBlocks := range before.portBlocks {
		for service, serviceBlocks := range hostBlocks {
			for block, blockPorts := range serviceBlocks {
				for port, portBlock := range blockPorts {
					used[portBlock.externalPort] = true
					for _, internalPort := range portBlock.internalPorts {
						used[internalPort] = true
					}
					kept, ok := after.portBlocks[host][service][block][port]
					if !ok {
						t.Errorf("%q %s %s %d: the port block is gone", host, service, block, port)
						continue
					}
					if kept.externalPort != portBlock.externalPort ||
						!slices.Equal(kept.internalPorts, portBlock.internalPorts) ||
						kept.routingTable != portBlock.routingTable {
						t.Errorf(
							"%q %s %s %d moved: external %d -> %d, internal %s -> %s",
							host, service, block, port,
							portBlock.externalPort, kept.externalPort,
							collapsePorts(portBlock.internalPorts), collapsePorts(kept.internalPorts),
						)
					}
				}
			}
		}
	}

	ovpnRules := map[string]bool{}
	for _, block := range []string{"g1", "g2"} {
		ovpn := after.portBlocks[""]["proxy"][block][8085]
		wg := after.portBlocks[""]["proxy"][block][8084]
		if ovpn == nil || ovpn.externalPort == 0 || wg == nil {
			t.Fatalf("proxy %s: 8085 has no external port", block)
		}
		if used[ovpn.externalPort] {
			t.Errorf("proxy %s: 8085 took external port %d, which was in use", block, ovpn.externalPort)
		}
		for _, internalPort := range ovpn.internalPorts {
			if used[internalPort] {
				t.Errorf("proxy %s: 8085 took internal port %d, which was in use", block, internalPort)
			}
		}
		used[ovpn.externalPort] = true
		for _, internalPort := range ovpn.internalPorts {
			used[internalPort] = true
		}
		if len(ovpn.internalPorts) != len(wg.internalPorts) || ovpn.lbTypes["tcp"] != wg.lbTypes["tcp"] {
			t.Errorf("proxy %s: 8085 is not allocated as 8084 is (%d internal ports, lb type %q; 8084: %d, %q)",
				block, len(ovpn.internalPorts), ovpn.lbTypes["tcp"], len(wg.internalPorts), wg.lbTypes["tcp"])
		}

		// the block's unit is the one it had, with the port block added
		portBlockPart := fmt.Sprintf("8085:%d:%s", ovpn.externalPort, collapsePorts(ovpn.internalPorts))
		unit := after.units["fern.example.com"]["proxy-ens1np0"][block]
		previousUnit := before.units["fern.example.com"]["proxy-ens1np0"][block]
		if unit == nil || previousUnit == nil {
			t.Fatalf("proxy %s: no unit on fern", block)
		}
		if !strings.Contains(unit.serviceUnit, ";"+portBlockPart) {
			t.Errorf("proxy %s: the unit does not carry %s:\n%s", block, portBlockPart, unit.serviceUnit)
		}
		if strings.Replace(unit.serviceUnit, ";"+portBlockPart, "", 1) != previousUnit.serviceUnit {
			t.Errorf("proxy %s: the unit changed beyond its new port block:\n%s\nwas\n%s", block, unit.serviceUnit, previousUnit.serviceUnit)
		}

		for family, address := range map[string]string{"ipv4": "203.0.113.92", "ipv6": "2001:db8:a0:5960:200:5eff:fe00:5311"} {
			want := fmt.Sprintf("tcp_udp %s:%d warp fern ens1np0 proxy %s ovpn", address, ovpn.externalPort, block)
			found := false
			for _, rule := range after.rules[family] {
				if _, summary, _ := strings.Cut(rule, " "); summary == want {
					found = true
					ovpnRules[family+" "+summary] = true
				}
			}
			if !found {
				t.Errorf("proxy %s: the router does not open %s:\n%s", block, want, strings.Join(after.rules[family], "\n"))
			}
		}
	}

	// the router's other rules are the ones a new version without the port
	// opens, renumbered at most
	for family := range same.rules {
		withoutNumbers := func(rules []string, skip map[string]bool) []string {
			summaries := []string{}
			for _, rule := range rules {
				_, summary, _ := strings.Cut(rule, " ")
				if !skip[family+" "+summary] {
					summaries = append(summaries, summary)
				}
			}
			return summaries
		}
		previous := withoutNumbers(same.rules[family], nil)
		kept := withoutNumbers(after.rules[family], ovpnRules)
		if !slices.Equal(previous, kept) {
			t.Errorf("%s: the router's other rules changed:\n%s\nwas\n%s", family, strings.Join(kept, "\n"), strings.Join(previous, "\n"))
		}
	}
}
