package main

// W9 (sidecar DESIGN §19.5; owner decision 808): lb.lb_alt_dns_tcp has each
// connect generation's route file name listen.dns_port, the generation bind
// its dns socket and its block chain DNAT tcp 53 there, each lb_alt lb unit's
// split take tcp 53 beside udp 53, and the routers open it in udp 53's rule.
// Off, the default, every file, unit, chain and rule is what it was.

import (
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/docopt/docopt-go"
)

// The route file names listen.dns_port, whodis's internal port, only while
// lb.lb_alt_dns_tcp is on, and in the schema's order after whodis_port; off,
// the field is not in the file at all.
func TestLbAltRouteRendersTheDnsPortOnlyWhileOn(t *testing.T) {
	servicesYaml := lbAltRouteServicesYaml(t, "        udp_forward_ports:\n            53: 4053\n", "        udp_forward_ports:\n            53: 4053\n        lb_alt_dns_tcp: true\n")
	table, _, err := renderLbAltRouteFixture(t, servicesYaml, nil)
	if err != nil {
		t.Fatal(err)
	}
	if err := validateLbAltRouteTable(table); err != nil {
		t.Fatalf("the rendered table is refused: %v", err)
	}
	want := LbAltRouteListen{HttpPort: 7080, HttpsPort: 7443, QuicPort: 7443, WhodisPort: 7453, DnsPort: 7453}
	if table.Listen != want {
		t.Fatalf("listen = %+v, want %+v", table.Listen, want)
	}
	encoded, err := encodeLbAltRouteTable(table)
	if err != nil {
		t.Fatal(err)
	}
	whodisIndex := strings.Index(string(encoded), `"whodis_port": 7453`)
	dnsIndex := strings.Index(string(encoded), `"dns_port": 7453`)
	if whodisIndex < 0 || dnsIndex <= whodisIndex {
		t.Fatalf("dns_port is out of order or missing:\n%s", encoded)
	}

	offTable, _, err := renderLbAltRouteFixture(t, lbAltRouteServicesYaml(t), nil)
	if err != nil {
		t.Fatal(err)
	}
	offEncoded, err := encodeLbAltRouteTable(offTable)
	if err != nil {
		t.Fatal(err)
	}
	if offTable.Listen.DnsPort != 0 || strings.Contains(string(offEncoded), "dns_port") {
		t.Fatalf("off, the route file names a dns port:\n%s", offEncoded)
	}
}

// The renderer refuses the dns ports connect's parse refuses: outside
// 1-65535, or another tcp listen port's.
func TestValidateLbAltRouteTableRefusesADnsPortConnectRefuses(t *testing.T) {
	for _, c := range []struct {
		dnsPort int
		want    string
	}{
		{dnsPort: -1, want: "listen.dns_port"},
		{dnsPort: 65536, want: "listen.dns_port"},
		{dnsPort: 7080, want: "must differ from listen.http_port"},
		{dnsPort: 7443, want: "must differ from listen.https_port"},
	} {
		table, _, err := renderLbAltRouteFixture(t, lbAltRouteServicesYaml(t), nil)
		if err != nil {
			t.Fatal(err)
		}
		table.Listen.DnsPort = c.dnsPort
		if err := validateLbAltRouteTable(table); err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("dns_port %d: %v, want %q", c.dnsPort, err, c.want)
		}
	}
}

// A connect block whose generation renders with lb.lb_alt_dns_tcp on waits for
// its dns socket on every bridge address, at whodis's internal port over tcp,
// and its chains DNAT tcp 53 there, on every interface it binds; the refresh
// between deploys keeps tcp 53, since the chains are the committed
// generation's.
func TestLbAltWorkerServesTcp53OnlyWithItsRouteFilesDnsPort(t *testing.T) {
	f := newLbAltWorkerFixture(t)
	f.worker.lbAltOps.renderRouteTable = func(inputs *lbAltRouteInputs) (*LbAltRouteTable, error) {
		f.record("render")
		inputs.servicesConfig.Versions[0].Lb.LbAltDnsTcp = true
		return renderLbAltRouteTable(inputs)
	}
	deployed := time.Now()
	if err := f.worker.deployContainerOverlap(true, nil); err != nil {
		t.Fatal(err)
	}
	wantSockets := []lbAltExpectedSocket{}
	for _, address := range []string{"192.0.2.1", "2001:db8:f1::1", "192.0.2.65", "2001:db8:f2::1"} {
		wantSockets = append(wantSockets,
			lbAltExpectedSocket{protocol: "tcp", address: address, port: f.statusPort},
			lbAltExpectedSocket{protocol: "tcp", address: address, port: 7301},
			lbAltExpectedSocket{protocol: "udp", address: address, port: 7301},
			lbAltExpectedSocket{protocol: "udp", address: address, port: 7302},
			lbAltExpectedSocket{protocol: "tcp", address: address, port: 7302},
		)
	}
	if len(f.readinessCalls) != 1 || !reflect.DeepEqual(f.readinessCalls[0].expected, wantSockets) {
		t.Fatalf("readiness expected\n%v\nwant\n%v", f.readinessCalls, wantSockets)
	}
	containerName := lbAltDockerRunValues(f.dockerRunArgs[0], "--name")[0]
	written := &LbAltRouteTable{}
	data := lbAltFixtureRouteFile(t, f.home, containerName)
	if err := json.Unmarshal(data, written); err != nil {
		t.Fatal(err)
	}
	if written.Listen.DnsPort != 7302 {
		t.Fatalf("the route file names dns_port %d, want whodis's 7302", written.Listen.DnsPort)
	}

	publicPorts := map[string][]int{"tcp": {53, 80, 443}, "udp": {53, 443, 4053}}
	wantSplitInterfaces := []lbAltSplitInterface{
		{name: "eth1", bridgeIpv4: "192.0.2.1", bridgeIpv6: "2001:db8:f1::1", publicPorts: publicPorts},
		{name: "eth2", bridgeIpv4: "192.0.2.65", bridgeIpv6: "2001:db8:f2::1", publicPorts: publicPorts},
	}
	wantTargets := []lbAltBlockTarget{
		{protocol: "tcp", publicPort: 53, internalPort: 7302},
		{protocol: "tcp", publicPort: 80, internalPort: f.statusPort},
		{protocol: "tcp", publicPort: 443, internalPort: 7301},
		{protocol: "udp", publicPort: 53, internalPort: 7302},
		{protocol: "udp", publicPort: 443, internalPort: 7301},
		{protocol: "udp", publicPort: 4053, internalPort: 7302},
	}
	if len(f.chainsCalls) != 1 ||
		!reflect.DeepEqual(f.chainsCalls[0].splitInterfaces, wantSplitInterfaces) || !reflect.DeepEqual(f.chainsCalls[0].targets, wantTargets) {
		t.Fatalf("chains %+v, want on\n%v\nwith\n%v", f.chainsCalls, wantSplitInterfaces, wantTargets)
	}

	f.worker.refreshLbAltWorkerChainsIfDue(deployed.Add(time.Hour))
	if len(f.chainsCalls) != 2 || !reflect.DeepEqual(f.chainsCalls[1], f.chainsCalls[0]) {
		t.Fatalf("the refresh wrote %+v, want the deployed generation's chains with tcp 53", f.chainsCalls[1:])
	}
}

// The bytes of a generation's route file as the worker wrote it.
func lbAltFixtureRouteFile(t *testing.T, warpHome string, generation string) []byte {
	t.Helper()
	dir, err := lbAltRouteDirPath(warpHome, generation)
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, lbAltRouteFileName))
	if err != nil {
		t.Fatal(err)
	}
	return data
}

// lb.lb_alt_dns_tcp changes the lb units of the interfaces lb_alt is in effect
// on, each gaining --lbaltdnstcp=true, which parses back to on, and no other
// unit: connect's blocks take the setting from their route files, rendered at
// each generation's start.
func TestLbAltDnsTcpChangesOnlyTheLbAltLbUnits(t *testing.T) {
	for _, c := range []struct {
		name        string
		settings    lbAltUnitsSettings
		lbAltBlocks []string
	}{
		{
			name:        "every interface lb_alt",
			settings:    lbAltUnitsSettings{connect: "true"},
			lbAltBlocks: []string{"edge-a.example-eth1", "edge-a.example-eth2", "edge-b.example-eth1"},
		},
		{
			name:        "one interface lb_alt",
			settings:    lbAltUnitsSettings{edgeAEth1: "true", connect: "false"},
			lbAltBlocks: []string{"edge-a.example-eth1"},
		},
		{
			name:        "no interface lb_alt",
			settings:    lbAltUnitsSettings{connect: "false"},
			lbAltBlocks: []string{},
		},
	} {
		with := c.settings
		with.dnsTcp = true
		changed, afterUnits := lbAltChangedUnits(t, c.settings, with)
		want := []string{}
		for _, block := range c.lbAltBlocks {
			host, _, _ := strings.Cut(block, "-eth")
			want = append(want, fmt.Sprintf("%s lb %s", host, block))
		}
		slices.Sort(want)
		if !slices.Equal(changed, want) {
			t.Fatalf("%s: lb.lb_alt_dns_tcp changed the units %v, want only %v", c.name, changed, want)
		}
		for _, block := range c.lbAltBlocks {
			host, _, _ := strings.Cut(block, "-eth")
			unit := afterUnits[host]["lb"][block].serviceUnit
			if got := lbAltUnitArgsWithPrefix(t, unit, "--lbalt"); !slices.Equal(got, []string{"--lbalt=true", lbAltUnitsBlocksArg, "--lbaltdnstcp=true"}) {
				t.Fatalf("%s: %s lb unit carries %v:\n%s", c.name, block, got, unit)
			}
			opts := lbAltParseUnitOpts(t, unit)
			if !parseLbAltWorkerDnsTcpFlag(opts, true) {
				t.Fatalf("%s: %s lb unit parsed to dns tcp off", c.name, block)
			}
		}
	}
}

// --lbaltdnstcp parses to its value, absent is off, and a malformed or
// misplaced flag stops the worker at start, as the other flags do.
func TestLbAltWorkerParsesTheDnsTcpFlag(t *testing.T) {
	if parseLbAltWorkerDnsTcpFlag(docopt.Opts{"--lbalt": "true"}, true) {
		t.Fatal("no flag parsed to on")
	}
	if !parseLbAltWorkerDnsTcpFlag(docopt.Opts{"--lbaltdnstcp": "true"}, true) || parseLbAltWorkerDnsTcpFlag(docopt.Opts{"--lbaltdnstcp": "false"}, true) {
		t.Fatal("the flag did not parse to its value")
	}
	for _, c := range []struct {
		opts  docopt.Opts
		lbAlt bool
		want  string
	}{
		{opts: docopt.Opts{"--lbaltdnstcp": "true"}, lbAlt: false, want: "--lbaltdnstcp needs --lbalt=true"},
		{opts: docopt.Opts{"--lbaltdnstcp": "on"}, lbAlt: true, want: "--lbaltdnstcp must be true or false"},
	} {
		recovered := lbAltRecoverPanic(func() {
			parseLbAltWorkerDnsTcpFlag(c.opts, c.lbAlt)
		})
		if recovered == nil || !strings.Contains(fmt.Sprint(recovered), c.want) {
			t.Errorf("%v: recovered %v, want %q", c.opts, recovered, c.want)
		}
	}
}

// The lb unit's split takes tcp 53 by its own --lbaltdnstcp, as it takes its
// port-hash sources by --lbaltporthash, so the unit that restarted with the
// setting decides, whatever the vault says meanwhile.
func TestLbAltWorkerReconcilesTheSplitWithTcp53ByItsFlag(t *testing.T) {
	setupTestVault(t, lbAltUnitsYaml(lbAltUnitsSettings{connect: "true"}))
	for _, dnsTcp := range []bool{false, true} {
		splitConfigs := []*lbAltSplitConfig{}
		ops := defaultLbAltWorkerOps()
		ops.reconcileSplit = func(ctx context.Context, config *lbAltSplitConfig) error {
			splitConfigs = append(splitConfigs, config)
			return nil
		}
		ops.listContainers = func(ctx context.Context, containerNamePrefix string, format string) ([]string, error) {
			return nil, nil
		}
		worker := newLbAltSplitWorker(ops)
		worker.lbAltDnsTcp = dnsTcp
		worker.reconcileLbAltWorkerInterface()
		if len(splitConfigs) != 1 {
			t.Fatalf("dns tcp %t: %d split reconciles, want 1", dnsTcp, len(splitConfigs))
		}
		want := map[string][]int{"tcp": {80, 443}, "udp": {53, 443, 4053}}
		if dnsTcp {
			want["tcp"] = []int{53, 80, 443}
		}
		if got := splitConfigs[0].splitInterface.publicPorts; !reflect.DeepEqual(got, want) {
			t.Fatalf("dns tcp %t: the split takes %v, want %v", dnsTcp, got, want)
		}
	}
}

// tcp 53 counts toward a block's readiness only where its chain DNATs it: with
// the setting just turned on, blocks whose generations predate it, with no tcp
// 53 in their chains, keep their buckets; a block whose chain DNATs tcp 53 to
// a target nothing listens on loses its range, as for any other port, and gets
// it back once its dns socket listens.
func TestLbAltSplitCountsTcp53OnlyWhereTheChainDnatsIt(t *testing.T) {
	splitInterface := lbAltTestDualStackInterface()
	names := lbAltTestNames(t, splitInterface)
	host := newLbAltTestHost(t, splitInterface)
	writer := newLbAltTestWriter(t, host, t.TempDir())
	generations := lbAltTestGenerations()
	// every block's chain as a generation rendered before the setting writes it
	writeLbAltTestBlockChains(t, writer, generations, splitInterface)
	host.setListenRows(lbAltTestListenRows(generations, splitInterface))

	dnsTcpInterface := splitInterface
	dnsTcpInterface.publicPorts = map[string][]int{"tcp": {53, 80, 443}, "udp": {53, 443, 4053}}
	reconcile := func() string {
		t.Helper()
		if err := writer.reconcile(context.Background(), lbAltTestConfig(dnsTcpInterface)); err != nil {
			t.Fatal(err)
		}
		runs := lbAltTestSplitRuns(t, names, host.chainRules("ipv4", "nat", names.splitChain))
		if ipv6Runs := lbAltTestSplitRuns(t, names, host.chainRules("ipv6", "nat", names.splitChain)); ipv6Runs != runs {
			t.Fatalf("ipv4 runs %s, ipv6 runs %s", runs, ipv6Runs)
		}
		return runs
	}
	if runs := reconcile(); runs != lbAltTestBaseRuns {
		t.Fatalf("blocks without tcp 53 in their chains: runs %s, want %s", runs, lbAltTestBaseRuns)
	}
	// the split marks tcp 53 beside tcp 80 and 443, in PREROUTING and OUTPUT
	for _, family := range []string{"ipv4", "ipv6"} {
		if rules := host.rulesMentioning(family, "mangle", "-p tcp -m multiport --dports 53,80,443 "); len(rules) != 2 {
			t.Fatalf("%s: the split's tcp HMARK rules %v, want two taking 53,80,443:\n%s", family, rules, lbAltTestListings(host))
		}
	}

	// g2's next generation names a dns port: its chain DNATs tcp 53 to its
	// whodis port over tcp, which nothing listens on yet
	g2 := generations[2]
	if g2.block != "g2" {
		t.Fatalf("generation 2 is %s", g2.block)
	}
	g2Targets := append([]lbAltBlockTarget{{protocol: "tcp", publicPort: 53, internalPort: g2.whodisPort}}, g2.targets()...)
	if err := writer.writeBlockChains(context.Background(), lbAltTestEnv, "g2", []lbAltSplitInterface{dnsTcpInterface}, g2Targets); err != nil {
		t.Fatal(err)
	}
	movedRuns := "beta 0-0, g1 1-24, beta 25-25, g1 26-33, g3 34-41, g4 42-49, g3 50-74, g4 75-99"
	if runs := reconcile(); runs != movedRuns {
		t.Fatalf("g2's tcp 53 without a listener: runs %s, want %s", runs, movedRuns)
	}

	// its dns socket listens: g2's range comes back
	dnsRows := ""
	for _, bridgeAddress := range []string{splitInterface.bridgeIpv4, "[" + splitInterface.bridgeIpv6 + "]"} {
		dnsRows += fmt.Sprintf("tcp   LISTEN 0      4096   %s:%d   *:*\n", bridgeAddress, g2.whodisPort)
	}
	host.setListenRows(lbAltTestListenRows(generations, splitInterface) + dnsRows)
	if runs := reconcile(); runs != lbAltTestBaseRuns {
		t.Fatalf("g2's tcp 53 listening: runs %s, want %s", runs, lbAltTestBaseRuns)
	}
}

// With lb.lb_alt_dns_tcp on, an lb_alt interface's tcp 53 joins its udp 53
// rule, one tcp_udp rule in udp 53's place, on both families, so no rule moves;
// the plain lb interface beside it keeps udp 53 alone.
func TestVyosLbAltTcp53JoinsUdp53sRule(t *testing.T) {
	generator := newVyosTestGeneratorWith(t, func(servicesYaml string) string {
		servicesYaml = lbAltVyosServicesYaml(t, servicesYaml, lbAltVyosInterfaces{ens1np0: true})
		return lbAltEdgeReplace(t, servicesYaml,
			"        udp_stream_port_services:\n            443: connect\n            4053: connect\n",
			"        lb_alt_dns_tcp: true\n        udp_stream_port_services:\n            443: connect\n            4053: connect\n",
		)
	})
	ipv4Rules, ipv6Rules := lbAltVyosHostRules(t, generator, "r-us-tst-5-8")
	wantIpv4 := []string{
		"100 tcp_udp 203.0.113.84:53 warp edge-3 ens1np0 lb 53",
		"110 tcp 203.0.113.84:80 warp edge-3 ens1np0 lb 80 tcp",
		"120 tcp_udp 203.0.113.84:443 warp edge-3 ens1np0 lb 443",
		"130 udp 203.0.113.85:53 warp edge-3 ens2np1 lb 53 udp",
		"140 tcp 203.0.113.85:80 warp edge-3 ens2np1 lb 80 tcp",
		"150 tcp_udp 203.0.113.85:443 warp edge-3 ens2np1 lb 443",
		"160 udp 203.0.113.84:4053 warp edge-3 ens1np0 lb 4053 udp",
	}
	if !reflect.DeepEqual(ipv4Rules, wantIpv4) {
		t.Fatalf("WAN_IN rules =\n%s\nwant\n%s", strings.Join(ipv4Rules, "\n"), strings.Join(wantIpv4, "\n"))
	}
	ens1np0Ipv6 := lbAltEdgeInterfaceIpv6(t, generator.servicesConfig, "edge-3.example.com", "ens1np0")
	if want := "100 tcp_udp " + ens1np0Ipv6 + ":53 warp edge-3 ens1np0 lb 53"; len(ipv6Rules) == 0 || ipv6Rules[0] != want {
		t.Fatalf("WANv6_IN rules =\n%s\nwant first %s", strings.Join(ipv6Rules, "\n"), want)
	}
}

// A restarted worker that finds its pool split restores the chains to the pool
// owner by that owner's own route file: an owner rendered with
// lb.lb_alt_dns_tcp on is polled for its dns sockets too, and its chains
// DNAT tcp 53, as TestLbAltWorkerRecoversASplitTwoSlotPool restores an owner
// rendered without it.
func TestLbAltWorkerRestoresAPoolOwnersDnsSocketByItsRouteFile(t *testing.T) {
	f := newLbAltWorkerFixture(t)
	f.worker.lbAltOps.renderRouteTable = func(inputs *lbAltRouteInputs) (*LbAltRouteTable, error) {
		inputs.servicesConfig.Versions[0].Lb.LbAltDnsTcp = true
		return renderLbAltRouteTable(inputs)
	}
	const predecessor = "c0ffee222222"
	const generation = "test-connect-g1-previous"
	previousPorts := map[int]int{80: 17011, 443: 17301, 4053: 17401}
	f.worker.portBlocks = parsePortBlocks("80:7000:17011-17012;443:7001:17301-17302;4053:7002:17401-17402")
	if _, _, err := f.worker.prepareLbAltWorkerGeneration(generation, previousPorts); err != nil {
		t.Fatal(err)
	}
	expectedSockets := slices.Clone(f.worker.lbAltState.candidateSockets)
	if !slices.Contains(expectedSockets, lbAltExpectedSocket{protocol: "tcp", address: "192.0.2.1", port: 17401}) {
		t.Fatalf("the owner's sockets %v have no dns socket", expectedSockets)
	}
	f.setRunningContainers(predecessor, lbAltFixtureContainerId)
	outAndLogFunc = func(cmd *exec.Cmd) ([]byte, error) {
		if !slices.Contains(cmd.Args, "inspect") {
			return nil, fmt.Errorf("unexpected Docker output command %v", cmd.Args)
		}
		containers := []string{`{"Id":"c0ffee222222","Config":{"Env":["WARP_GENERATION=test-connect-g1-previous","WARP_PORTS=80:17011,443:17301,4053:17401"]}}`}
		if slices.Contains(cmd.Args, lbAltFixtureContainerId) {
			containers = append(containers, `{"Id":"c0ffee000001","Config":{"Env":["WARP_PORTS=80:17012,443:17302,4053:17402"]}}`)
		}
		return []byte("[" + strings.Join(containers, ",") + "]"), nil
	}
	sudo2Func = func(name []string, args ...string) *exec.Cmd {
		if slices.Equal(args, []string{"-t", "nat", "-L", f.worker.iptablesChainName(), "-n"}) {
			return exec.Command("/bin/echo", "DNAT tcp -- to:192.0.2.1:17011")
		}
		if slices.Equal(args, []string{"-w", "-t", "nat", "-L", "-n"}) {
			return exec.Command("/bin/echo", "Chain WARP-TEST-LBA-ETH1-G1 (1 references)\nDNAT tcp -- to:[2001:db8::1]:17012")
		}
		return exec.Command("sudo", append(slices.Clone(name), args...)...)
	}
	recoveryTargets := [][]lbAltBlockTarget{}
	f.worker.lbAltOps.writeBlockChains = func(ctx context.Context, env, block string, ifaces []lbAltSplitInterface, targets []lbAltBlockTarget) error {
		recoveryTargets = append(recoveryTargets, slices.Clone(targets))
		for _, iface := range ifaces {
			if !slices.Contains(iface.publicPorts["tcp"], 53) {
				return fmt.Errorf("interface %s takes %v, with no tcp 53", iface.name, iface.publicPorts)
			}
		}
		return nil
	}
	// what the deploy then does with the candidate is
	// TestLbAltWorkerRecoversASplitTwoSlotPool's to check; this checks what it
	// restored first
	f.worker.deployContainerOverlap(true, nil)
	want, err := lbAltBlockTargets(lbAltTablePublicPorts(true), previousPorts)
	if err != nil {
		t.Fatal(err)
	}
	if len(recoveryTargets) == 0 || !reflect.DeepEqual(recoveryTargets[0], want) {
		t.Fatalf("recovery targets %v, want the owner's with tcp 53 %v", recoveryTargets, want)
	}
	poll := f.readinessCalls[0]
	if poll.generation != generation || len(poll.expected) != len(expectedSockets) {
		t.Fatalf("unexpected owner probe %+v", poll)
	}
	for _, socket := range expectedSockets {
		if !slices.Contains(poll.expected, socket) {
			t.Errorf("the owner probe missed %+v", socket)
		}
	}
}
