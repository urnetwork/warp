package main

import (
	"context"
	"slices"
	"testing"

	"github.com/go-playground/assert/v2"
)

// The public DNATs nginx left in an interface's lb chain for an address the
// interface no longer has are deleted by the next reconcile, while nginx's
// DNAT for the current address stays behind the entry jumps, an unscoped
// deployment-pool redirect stays, and the other family's chain is untouched.
// Without this, an lb_alt interface's unit, which never deploys, kept them
// after its address moved.
func TestLbAltSplitReconcileDeletesThePublicDnatsOfAnEarlierAddress(t *testing.T) {
	splitInterface := lbAltTestDualStackInterface()
	names := lbAltTestNames(t, splitInterface)
	host := newLbAltTestHost(t, splitInterface)
	// two more of nginx's public DNATs for the address, as the lb worker's
	// redirect writes them, and an unscoped deployment-pool redirect
	nginxUdp53 := "-d 203.0.113.4/32 -p udp -m udp --dport 53 -j DNAT --to-destination 198.51.100.4:7303"
	nginxTcp80 := "-d 203.0.113.4/32 -p tcp -m tcp --dport 80 -j DNAT --to-destination 198.51.100.4:7302"
	poolRedirect := "-p tcp -m tcp --dport 7302 -j DNAT --to-destination 198.51.100.4:7302"
	host.addRule(t, "ipv4", "nat", names.lbChain, nginxUdp53)
	host.addRule(t, "ipv4", "nat", names.lbChain, nginxTcp80)
	host.addRule(t, "ipv4", "nat", names.lbChain, poolRedirect)
	nginxTls := lbAltTestNginxDnat(splitInterface.publicIpv4, splitInterface.bridgeIpv4)
	nginxTlsIpv6 := lbAltTestNginxDnat(splitInterface.publicIpv6, splitInterface.bridgeIpv6)

	writer := newLbAltTestWriter(t, host, t.TempDir())
	generations := lbAltTestGenerations()
	writeLbAltTestBlockChains(t, writer, generations, splitInterface)
	// nginx is retired: nothing listens behind its DNATs
	host.setListenRows(lbAltTestListenRows(generations, splitInterface))
	err := writer.reconcile(context.Background(), lbAltTestConfig(splitInterface))
	assert.Equal(t, err, nil)
	// nginx's DNATs for the current address stay behind the entry jumps
	lbRules := host.chainRules("ipv4", "nat", names.lbChain)
	assert.Equal(t, slices.Contains(lbRules, nginxTls), true)
	assert.Equal(t, slices.Contains(lbRules, nginxUdp53), true)
	assert.Equal(t, slices.Contains(lbRules, nginxTcp80), true)

	// the public IPv4 address moves
	moved := splitInterface
	moved.publicIpv4 = "203.0.113.14"
	err = writer.reconcile(context.Background(), lbAltTestConfig(moved))
	assert.Equal(t, err, nil)

	assert.Equal(t, host.rulesMentioning("ipv4", "nat", "-d 203.0.113.4/32"), []string{})
	lbRules = host.chainRules("ipv4", "nat", names.lbChain)
	assert.Equal(t, slices.Contains(lbRules, poolRedirect), true)
	// the entry jumps for the new address lead the chain
	assert.Equal(t, lbRules[:2], []string{
		"-d 203.0.113.14/32 -p tcp -m multiport --dports 80,443 -m comment --comment warp-main-lba-ens4np3 -j WARP-MAIN-LBA-ENS4NP3",
		"-d 203.0.113.14/32 -p udp -m multiport --dports 53,443,4053 -m comment --comment warp-main-lba-ens4np3 -j WARP-MAIN-LBA-ENS4NP3",
	})
	// the IPv6 address did not move: nginx's DNAT for it stays
	assert.Equal(t, slices.Contains(host.chainRules("ipv6", "nat", names.lbChain), nginxTlsIpv6), true)

	// converged: the next reconcile writes nothing
	host.clearCommands()
	err = writer.reconcile(context.Background(), lbAltTestConfig(moved))
	assert.Equal(t, err, nil)
	assert.Equal(t, len(host.commandsNamed("iptables-restore", "ip6tables-restore")), 0)
}

// A family without a public address keeps its lb chain as it is: nothing tells
// an earlier address from a current one there.
func TestLbAltSplitReconcileKeepsTheDnatsOfAFamilyWithoutAPublicAddress(t *testing.T) {
	splitInterface := lbAltTestDualStackInterface()
	names := lbAltTestNames(t, splitInterface)
	host := newLbAltTestHost(t, splitInterface)
	nginxTlsIpv6 := lbAltTestNginxDnat(splitInterface.publicIpv6, splitInterface.bridgeIpv6)

	writer := newLbAltTestWriter(t, host, t.TempDir())
	generations := lbAltTestGenerations()
	writeLbAltTestBlockChains(t, writer, generations, splitInterface)
	host.setListenRows(lbAltTestListenRows(generations, splitInterface))

	// the interface loses its public IPv6 address
	lost := splitInterface
	lost.publicIpv6 = ""
	err := writer.reconcile(context.Background(), lbAltTestConfig(lost))
	assert.Equal(t, err, nil)
	assert.Equal(t, slices.Contains(host.chainRules("ipv6", "nat", names.lbChain), nginxTlsIpv6), true)
}
