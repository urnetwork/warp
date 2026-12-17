package main

import (
	"fmt"
	"os"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// A host-pinned service placed beside one front of an edge with a host
// override (server proxy/UNIFYPROXY.md), next to a transparent host where it
// sits behind the interface as before. edge-0 runs two fronts; the proxy sits
// beside eth1 there with more memory and cores, and the api stays behind the
// fronts.
const hostOverridesServicesYaml = `
domain: example.com
domains:
    example.com: route53

versions:
-   external_ports: 7000-7200,7443-7449
    internal_ports: 7201-7442,7450-10000
    routing_tables: 100-120
    parallel_block_count: 4
    services_docker_network: testservices
    lb:
        ports:
            - 80
            - 443
        interfaces:
            edge-0.example.com:
                eth0:
                    docker_network: warpeth0
                    concurrent_clients: 1000
                    cores: 4
                    ipv4: 10.0.0.1
                    ipv6: "fd00::1"
                eth1:
                    docker_network: warpeth1
                    concurrent_clients: 1000
                    cores: 4
                    ipv4: 10.0.0.2
                    ipv6: "fd00::2"
            direct-0.example.com:
                eth0:
                    transparent: true
                    docker_network: warpeth0
                    ipv4: 10.0.1.1
    host_services:
        direct-0.example.com:
            - proxy
    services:
        api:
            ports:
                - 80
            blocks:
                - g1: 1
        proxy:
            hosts:
                - direct-0.example.com
                - edge-0.example.com
            ports:
                - 80
                - 8080
            public_ports:
                8080: socks
            memory_limit: 10GiB
            cores: 4
            host_overrides:
                edge-0.example.com:
                    interface: eth1
                    memory_limit: 28GiB
                    cores: 8
            blocks:
                - g1: 1
                - g2: 1
`

var hostOverridesRtTablePattern = regexp.MustCompile(`--rttable="eth1:([0-9]+)"`)

// On edge-0 the proxy gets the units of eth1, with eth1's routing table,
// docker network and fwmark and its host's memory and cores, and no plain
// units; the api keeps its plain units. The transparent host is unchanged.
func TestHostOverrideUnitsSitBesideTheFront(t *testing.T) {
	env := setupTestVault(t, []byte(hostOverridesServicesYaml))
	outDir := t.TempDir()
	if _, failure := runWarpctlCommand(t,
		"service", "create-units", env,
		"--out="+outDir,
		"--target_warp_home=/srv/warp/test",
		"--target_warpctl=/usr/local/sbin/warpctl",
	); failure != nil {
		t.Fatalf("service create-units: %v", failure)
	}

	for host, want := range map[string][]string{
		"direct-0.example.com": {"warp-test-config-updater-main.service", "warp-test-lb-eth0.service", "warp-test-proxy-eth0-g1.service", "warp-test-proxy-eth0-g2.service"},
		"edge-0.example.com":   {"warp-test-api-g1.service", "warp-test-config-updater-main.service", "warp-test-lb-eth0.service", "warp-test-lb-eth1.service", "warp-test-proxy-eth1-g1.service", "warp-test-proxy-eth1-g2.service"},
	} {
		if got := readDirNames(t, filepath.Join(outDir, host)); !slices.Equal(got, want) {
			t.Fatalf("%s units = %v, want %v", host, got, want)
		}
	}

	lbUnit, err := os.ReadFile(filepath.Join(outDir, "edge-0.example.com", "warp-test-lb-eth1.service"))
	if err != nil {
		t.Fatal(err)
	}
	groups := hostOverridesRtTablePattern.FindStringSubmatch(string(lbUnit))
	if groups == nil {
		t.Fatalf("edge-0 eth1 lb unit has no routing table:\n%s", lbUnit)
	}
	table := groups[1]
	if strings.Contains(string(lbUnit), "--transparent=true") {
		t.Fatalf("edge-0 eth1 lb unit became transparent:\n%s", lbUnit)
	}

	for _, block := range []string{"g1", "g2"} {
		proxyUnit, err := os.ReadFile(filepath.Join(outDir, "edge-0.example.com", fmt.Sprintf("warp-test-proxy-eth1-%s.service", block)))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			fmt.Sprintf(`--rttable="eth1:%s" --dockernet=warpeth1 --transparent=false --fwmark=%s `, table, table),
			fmt.Sprintf("--memory-limit=%s ", ByteCountHumanReadable(28*1024*1024*1024)),
			"--core-limit=8\n",
		} {
			if !strings.Contains(string(proxyUnit), want) {
				t.Fatalf("edge-0 proxy %s unit lacks %q:\n%s", block, want, proxyUnit)
			}
		}

		directUnit, err := os.ReadFile(filepath.Join(outDir, "direct-0.example.com", fmt.Sprintf("warp-test-proxy-eth0-%s.service", block)))
		if err != nil {
			t.Fatal(err)
		}
		for _, want := range []string{
			`--dockernet=warpeth0 --transparent=true `,
			fmt.Sprintf("--memory-limit=%s ", ByteCountHumanReadable(10*1024*1024*1024)),
			"--core-limit=4\n",
		} {
			if !strings.Contains(string(directUnit), want) {
				t.Fatalf("direct-0 proxy %s unit lacks %q:\n%s", block, want, directUnit)
			}
		}
	}

	apiUnit, err := os.ReadFile(filepath.Join(outDir, "edge-0.example.com", "warp-test-api-g1.service"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(apiUnit), "--rttable=") {
		t.Fatalf("the api left the fronts:\n%s", apiUnit)
	}
}

// No front of edge-0 proxies the service placed beside it, and since no lb
// reaches its status, deploy takes the no-poll path for it.
func TestHostOverrideServiceIsNotFronted(t *testing.T) {
	env, _ := setupTestVaultWithTLS(t, []byte(hostOverridesServicesYaml))

	blocks, transparent := getBlocksSummary(env, "proxy")
	if !slices.Equal(blocks, []string{"g1", "g2"}) || !transparent {
		t.Fatalf("proxy blocks summary = %v transparent=%t, want [g1 g2] transparent=true", blocks, transparent)
	}
	blocks, transparent = getBlocksSummary(env, "api")
	if !slices.Equal(blocks, []string{"g1"}) || transparent {
		t.Fatalf("api blocks summary = %v transparent=%t, want [g1] transparent=false", blocks, transparent)
	}

	outDir := t.TempDir()
	if _, failure := runWarpctlCommand(t, "lb", "create-config", env, "--out="+outDir); failure != nil {
		t.Fatalf("lb create-config: %v", failure)
	}
	for _, name := range []string{"edge-0.example.com-eth0.conf", "edge-0.example.com-eth1.conf"} {
		config, err := os.ReadFile(filepath.Join(outDir, name))
		if err != nil {
			t.Fatal(err)
		}
		if !strings.Contains(string(config), env+"-api.example.com") {
			t.Fatalf("%s no longer fronts the api", name)
		}
		if strings.Contains(string(config), env+"-proxy.example.com") {
			t.Fatalf("%s fronts the proxy placed beside it", name)
		}
	}
}

// the vyos fixture with the proxy also placed beside edge-3's ens2np1
func vyosFixtureWithProxyBesideEdge3(servicesYaml string) string {
	return strings.Replace(servicesYaml,
		"        proxy:\n            cap_net_admin: true\n            hosts:\n                - fern.example.com\n",
		"        proxy:\n            cap_net_admin: true\n            hosts:\n                - fern.example.com\n                - edge-3.example.com\n            host_overrides:\n                edge-3.example.com:\n                    interface: ens2np1\n                    memory_limit: 28GiB\n",
		1)
}

// The router in front opens the proxy's public ports on the interface it sits
// beside, and only there: edge-3's other front keeps its rules.
func TestVyosRulesForAServiceBesideAFront(t *testing.T) {
	generator := newVyosTestGeneratorWith(t, vyosFixtureWithProxyBesideEdge3)
	config, err := generator.Generate("r-us-tst-5-8")
	if err != nil {
		t.Fatal(err)
	}
	proxyPorts := map[int]string{}
	for _, block := range []string{"g1", "g2"} {
		for servicePort, name := range map[int]string{8080: "socks", 8081: "http", 8082: "https", 8083: "api", 8084: "wg"} {
			portBlock := generator.portBlocks[""]["proxy"][block][servicePort]
			if portBlock == nil || portBlock.externalPort == 0 {
				t.Fatalf("proxy %s port %d has no external port", block, servicePort)
			}
			proxyPorts[portBlock.externalPort] = block + " " + name
		}
	}
	statusPort := generator.portBlocks[""]["proxy"]["g1"][80].externalPort

	got := vyosRuleSummary(config.Root.Lookup("firewall", "name", "WAN_IN"))
	seen := map[string]bool{}
	for _, rule := range got {
		fields := strings.Fields(rule)
		if len(fields) < 3 {
			continue
		}
		address, portText, _ := strings.Cut(fields[2], ":")
		port := 0
		fmt.Sscanf(portText, "%d", &port)
		label, isProxy := proxyPorts[port]
		if !isProxy {
			if port == statusPort {
				t.Fatalf("the proxy status port %d is open: %s", statusPort, rule)
			}
			continue
		}
		if address != "203.0.113.85" {
			t.Fatalf("proxy port open on %s, not on edge-3's ens2np1: %s", address, rule)
		}
		if fields[1] != "tcp_udp" || !strings.Contains(rule, " warp edge-3 ens2np1 proxy "+label) {
			t.Fatalf("proxy rule = %s, want tcp_udp on edge-3 ens2np1 for %s", rule, label)
		}
		seen[label] = true
	}
	if len(seen) != len(proxyPorts) {
		t.Fatalf("proxy rules cover %d of %d block ports:\n%s", len(seen), len(proxyPorts), strings.Join(got, "\n"))
	}
}

// edge-3's expose aliases resolve to the interface the proxy sits beside, and
// `--host` publishes the wildcard alias with the host's other records.
func TestDnsExposeAliasesResolveToTheInterfaceBesideAFront(t *testing.T) {
	input := newDnsTestInput(t, func(servicesYaml string) string {
		servicesYaml = vyosFixtureWithProxyBesideEdge3(servicesYaml)
		return strings.Replace(servicesYaml, "domain: example.com\ndomains:\n    example.com: route53\n",
			"domain: example.com\ndomains:\n    example.com: route53\nexpose_aliases:\n    - edge-3.example.com\n    - \"*.edge-3.example.com\"\n", 1)
	})
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	com := domains[0]
	edge3 := findDnsName(t, com, "edge-3.example.com")
	if edge3.Kind != dnsAddresses || !reflect.DeepEqual(edge3.Ipv4, []string{"203.0.113.85"}) || !reflect.DeepEqual(edge3.Ipv6, []string{"2001:db8:a0:5860:200:5eff:fe00:5321"}) {
		t.Fatalf("edge-3.example.com = %+v, want ens2np1's addresses only", edge3)
	}
	wildcard := findDnsName(t, com, "*.edge-3.example.com")
	if wildcard.Kind != dnsAliasTo || wildcard.Target != "edge-3.example.com" {
		t.Fatalf("*.edge-3.example.com = %+v", wildcard)
	}
	// the host's interface records keep both interfaces
	if both := findDnsName(t, com, "edge-3-ens1np0.example.com"); !reflect.DeepEqual(both.Ipv4, []string{"203.0.113.84"}) {
		t.Fatalf("edge-3 ens1np0 = %+v", both)
	}

	only := dnsPlanInput{OnlyHost: "edge-3"}
	for name, want := range map[string]bool{
		"edge-3.example.com":         true,
		"*.edge-3.example.com":       true,
		"edge-3-ens2np1.example.com": true,
		"*.edge-30.example.com":      false,
		"*.fern.example.com":         false,
	} {
		if got := only.selectsRoute53(&route53Rrset{Name: name}); got != want {
			t.Errorf("--host=edge-3 selects %s: %t, want %t", name, got, want)
		}
	}
}
