package main

import (
	"errors"
	"os/exec"
	"slices"
	"strings"
	"testing"
)

// An lb unit with a dual-stack interface eth1 and its routing table 100, whose
// table listings and main-table defaults are the given ones. Each routing
// command is recorded instead of run; a listing whose output is missing fails.
type policyRoutesFixture struct {
	worker   *RunWorker
	listings map[string]string
	commands []string
	reads    []string
}

func newPolicyRoutesFixture(t *testing.T, listings map[string]string) *policyRoutesFixture {
	t.Helper()
	f := &policyRoutesFixture{listings: listings}
	previousRun, previousSudo2 := runAndLogFunc, sudo2Func
	t.Cleanup(func() {
		runAndLogFunc, sudo2Func = previousRun, previousSudo2
	})
	runAndLogFunc = func(cmd *exec.Cmd) error {
		f.commands = append(f.commands, strings.Join(cmd.Args, " "))
		return nil
	}
	sudo2Func = func(name []string, args ...string) *exec.Cmd {
		commandArgs := append(slices.Clone(name), args...)
		command := strings.Join(commandArgs, " ")
		if strings.Contains(command, " show ") || strings.Contains(command, " list") {
			f.reads = append(f.reads, command)
			if output, ok := f.listings[command]; ok {
				return exec.Command("/bin/sh", "-c", `printf '%s' "$1"`, "sh", output)
			}
			// fails without starting a process
			return &exec.Cmd{Args: commandArgs, Err: errors.New("fixture listing failed")}
		}
		return &exec.Cmd{Args: commandArgs}
	}
	f.worker = &RunWorker{
		service: "lb",
		block:   "edge-a.example-eth1",
		servicesDockerNetwork: &DockerNetwork{
			networkName: "warpservices",
			ipv4: &NetworkInterface{
				interfaceName:   "warpservices",
				interfaceIp:     "192.0.2.1",
				interfaceSubnet: "192.0.2.0/26",
			},
		},
		dockerNetwork: &DockerNetwork{
			networkName: "warpeth1",
			ipv4: &NetworkInterface{
				interfaceName:   "warpeth1",
				interfaceIp:     "192.0.2.65",
				interfaceSubnet: "192.0.2.64/26",
			},
			ipv6: &NetworkInterface{
				interfaceName:   "warpeth1",
				interfaceIp:     "2001:db8:2::1",
				interfaceSubnet: "2001:db8:2::/64",
			},
		},
		routingTable: &RoutingTable{
			interfaceName: "eth1",
			tableNumber:   100,
			tableName:     "warp100",
			ipv4: &NetworkInterface{
				interfaceName:    "eth1",
				interfaceIp:      "198.51.100.10",
				interfaceSubnet:  "198.51.100.0/24",
				interfaceGateway: "198.51.100.1",
			},
			ipv6: &NetworkInterface{
				interfaceName:    "eth1",
				interfaceIp:      "2001:db8:1::10",
				interfaceSubnet:  "2001:db8:1::/64",
				interfaceGateway: "2001:db8:1::1",
			},
		},
		fwMark: 100,
	}
	return f
}

// The commands that wrote a route.
func (self *policyRoutesFixture) routeWrites() []string {
	writes := []string{}
	for _, command := range self.commands {
		if strings.Contains(command, " route ") {
			writes = append(writes, command)
		}
	}
	return writes
}

// The main-table defaults and policy rules of a converged host.
func convergedPolicyListings() map[string]string {
	return map[string]string{
		"ip route show table main default":    "default via 198.51.100.254 dev eth1 proto static metric 100\n",
		"ip -6 route show table main default": "default via fe80::1 dev eth1 proto ra metric 1024 expires 1700sec pref medium\n",
		"ip rule list table 100":              "32764:\tfrom 192.0.2.64/26 lookup warp100\n32765:\tfrom 198.51.100.10 lookup warp100\n",
		"ip rule list":                        "0:\tfrom all lookup local\n32763:\tfrom all fwmark 0x64 lookup warp100\n32766:\tfrom all lookup main\n",
		"ip -6 rule list table 100":           "32764:\tfrom 2001:db8:2::/64 lookup warp100\n32765:\tfrom 2001:db8:1::10 lookup warp100\n",
		"ip -6 rule list":                     "0:\tfrom all lookup local\n32763:\tfrom all fwmark 0x64 lookup warp100\n32766:\tfrom all lookup main\n",
		// table 100 as the kernel lists it after the reconcile wrote it
		"ip route show table 100": "default via 198.51.100.254 dev eth1 \n" +
			"192.0.2.0/26 dev warpservices scope link src 192.0.2.1 \n" +
			"192.0.2.64/26 dev warpeth1 scope link src 192.0.2.65 \n" +
			"198.51.100.0/24 dev eth1 scope link src 198.51.100.10 \n",
		"ip -6 route show table 100": "2001:db8:1::/64 dev eth1 src 2001:db8:1::10 metric 1024 pref medium\n" +
			"2001:db8:2::/64 dev warpeth1 src 2001:db8:2::1 metric 1024 pref medium\n" +
			"default via fe80::1 dev eth1 metric 1024 pref medium\n",
	}
}

// Every 30 s an lb unit's routing reconcile wrote all seven routes of its
// table with `ip route replace`, each under sudo, whether or not they were in
// place. On a converged host it now lists the table once per family and
// writes no route.
func TestLbRoutingReconcileWritesNoRouteAlreadyInPlace(t *testing.T) {
	f := newPolicyRoutesFixture(t, convergedPolicyListings())

	f.worker.initRoutingTable()

	if writes := f.routeWrites(); len(writes) != 0 {
		t.Fatalf("a converged table had %d routes written:\n%s", len(writes), strings.Join(writes, "\n"))
	}
	// what is left are the masquerade checks
	for _, command := range f.commands {
		if !strings.Contains(command, " -C POSTROUTING ") {
			t.Errorf("a converged host had %q written", command)
		}
	}
	for _, listing := range []string{"ip route show table 100", "ip -6 route show table 100"} {
		if i := slices.Index(f.reads, listing); i < 0 || slices.Contains(f.reads[i+1:], listing) {
			t.Errorf("table listing %q not read once: %v", listing, f.reads)
		}
	}
}

// Only the routes the table lacks, or has otherwise, are written, as replace
// writes them.
func TestLbRoutingReconcileWritesOnlyTheRoutesNotInPlace(t *testing.T) {
	listings := convergedPolicyListings()
	// the docker network's route is gone, and the default has another gateway
	listings["ip route show table 100"] = "default via 198.51.100.1 dev eth1 \n" +
		"192.0.2.0/26 dev warpservices scope link src 192.0.2.1 \n" +
		"198.51.100.0/24 dev eth1 scope link src 198.51.100.10 \n"
	// the interface's route is down, and the docker route has another metric
	listings["ip -6 route show table 100"] = "2001:db8:1::/64 dev eth1 src 2001:db8:1::10 metric 1024 linkdown pref medium\n" +
		"2001:db8:2::/64 dev warpeth1 src 2001:db8:2::1 metric 256 pref medium\n" +
		"default via fe80::1 dev eth1 metric 1024 pref medium\n"
	f := newPolicyRoutesFixture(t, listings)

	f.worker.initRoutingTable()

	want := []string{
		"ip route replace 192.0.2.64/26 dev warpeth1 src 192.0.2.65 table 100",
		"ip route replace default via 198.51.100.254 dev eth1 table 100",
		"ip -6 route replace 2001:db8:1::/64 dev eth1 src 2001:db8:1::10 table 100",
		"ip -6 route replace 2001:db8:2::/64 dev warpeth1 src 2001:db8:2::1 table 100",
	}
	if writes := f.routeWrites(); !slices.Equal(writes, want) {
		t.Fatalf("routes written:\n%s\nwant:\n%s", strings.Join(writes, "\n"), strings.Join(want, "\n"))
	}
}

// When a table cannot be listed, every route of its family is written, as
// the reconcile always did.
func TestLbRoutingReconcileWritesEveryRouteWhenTheTableIsNotListed(t *testing.T) {
	listings := convergedPolicyListings()
	delete(listings, "ip route show table 100")
	f := newPolicyRoutesFixture(t, listings)

	f.worker.initRoutingTable()

	want := []string{
		"ip route replace 192.0.2.0/26 dev warpservices src 192.0.2.1 table 100",
		"ip route replace 198.51.100.0/24 dev eth1 src 198.51.100.10 table 100",
		"ip route replace 192.0.2.64/26 dev warpeth1 src 192.0.2.65 table 100",
		"ip route replace default via 198.51.100.254 dev eth1 table 100",
	}
	if writes := f.routeWrites(); !slices.Equal(writes, want) {
		t.Fatalf("routes written:\n%s\nwant:\n%s", strings.Join(writes, "\n"), strings.Join(want, "\n"))
	}
}

// A listed route is in place only when every attribute it prints is what
// replace writes.
func TestPolicyRouteListedReadsStrictly(t *testing.T) {
	subnet := policyRoute{destination: "198.51.100.0/24", device: "eth1", source: "198.51.100.10"}
	gatewayDefault := policyRoute{destination: "default", gateway: "198.51.100.1", device: "eth1"}
	deviceDefault := policyRoute{destination: "default", device: "eth1"}
	subnet6 := policyRoute{destination: "2001:db8:1::/64", device: "eth1", source: "2001:db8:1::10"}
	gatewayDefault6 := policyRoute{destination: "default", gateway: "fe80::1", device: "eth1"}
	for _, c := range []struct {
		line  string
		route policyRoute
		ipv6  bool
		want  bool
	}{
		{"198.51.100.0/24 dev eth1 scope link src 198.51.100.10 ", subnet, false, true},
		{"198.51.100.0/24 dev eth1 proto kernel scope link src 198.51.100.10", subnet, false, false},
		{"198.51.100.0/24 dev eth1 scope link src 198.51.100.10 metric 100", subnet, false, false},
		{"198.51.100.0/24 dev eth1 src 198.51.100.10", subnet, false, false},
		{"198.51.100.0/24 dev eth1 scope link src 198.51.100.11", subnet, false, false},
		{"198.51.100.0/24 dev eth1 scope link", subnet, false, false},
		{"198.51.100.0/24 dev eth2 scope link src 198.51.100.10", subnet, false, false},
		{"198.51.100.0/25 dev eth1 scope link src 198.51.100.10", subnet, false, false},
		{"198.51.100.0/24 dev eth1 scope link src 198.51.100.10 linkdown", subnet, false, false},
		{"unreachable 198.51.100.0/24 dev eth1 scope link src 198.51.100.10", subnet, false, false},
		{"default via 198.51.100.1 dev eth1 ", gatewayDefault, false, true},
		{"default via 198.51.100.1 dev eth1 onlink", gatewayDefault, false, false},
		{"default via 198.51.100.2 dev eth1", gatewayDefault, false, false},
		{"default dev eth1 scope link", gatewayDefault, false, false},
		{"default via 198.51.100.1 dev eth1 scope link", gatewayDefault, false, false},
		{"default dev eth1 scope link ", deviceDefault, false, true},
		{"default via 198.51.100.1 dev eth1", deviceDefault, false, false},
		{"2001:db8:1::/64 dev eth1 src 2001:db8:1::10 metric 1024 pref medium", subnet6, true, true},
		{"2001:db8:1:0::/64 dev eth1 src 2001:db8:1:0::10 metric 1024 pref medium", subnet6, true, true},
		{"2001:db8:1::/64 dev eth1 src 2001:db8:1::10 metric 1024 pref high", subnet6, true, false},
		{"2001:db8:1::/64 dev eth1 src 2001:db8:1::10 metric 256 pref medium", subnet6, true, false},
		{"2001:db8:1::/64 dev eth1 proto kernel metric 256 pref medium", subnet6, true, false},
		{"2001:db8:1::/64 dev eth1 src 2001:db8:1::10 pref medium", subnet6, true, false},
		{"default via fe80::1 dev eth1 metric 1024 pref medium", gatewayDefault6, true, true},
		{"default via fe80::1 dev eth1 proto ra metric 1024 expires 1799sec pref medium", gatewayDefault6, true, false},
		{"default via fe80::1 dev eth1 metric 1024 pref medium extra", gatewayDefault6, true, false},
		{"", subnet, false, false},
	} {
		if got := policyRouteListed(c.line, c.route, c.ipv6); got != c.want {
			t.Errorf("%q for %+v: listed %t, want %t", c.line, c.route, got, c.want)
		}
	}
}
