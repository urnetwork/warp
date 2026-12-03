package services

// The lb_alt mode (server/LBALT.md): the lb_alt service, which only connect
// may be, fronts an lb interface itself in place of an nginx lb. Its blocks
// bind the interface's bridge addresses and own its public ports, and warpctl
// splits the interface's new flows across the blocks by a hash of the client
// source address (server/LBALT-IMPL.md §2.2-§2.5), or, for new tcp flows
// from the sources lb.lb_alt_port_hash_sources lists, of the source address
// and port (LbAltPortHashSources; server LBALTOPT2 R16). The setting is a
// service default (ServiceConfig.LbAlt) with a per-interface override
// (LbBlock.LbAlt), whose false is the single-interface rollback switch.
// Declaring the default, even false, has connect's blocks bind every lb
// interface of their hosts (IsLbAltHost), so every later switch changes only
// lb units.
//
// An lb_alt interface is routing-only like a transparent one, but it stays an
// lb interface: in DNS, in the edge inventory and in the lb set. Nothing here
// treats it as transparent.
//
// Every consumer reads the setting through these functions, so the effective
// value has one definition. They are pure and safe for concurrent use. A nil
// version, lb, service or interface reads as no lb_alt, a nil interface entry
// (`eth1:` with no settings) is an interface with every setting unset, and
// maps are walked in sorted order, so results and the first validation error
// are deterministic.

import (
	"errors"
	"fmt"
	"math"
	"net/netip"
	"slices"
	"sort"

	"golang.org/x/exp/maps"
)

// The only service that may declare lb_alt: the lb_alt front is connect's
// (server/LBALT.md D2).
const lbAltConnectService = "connect"

// The buckets the lb_alt split hashes client source addresses into, one per
// percent of addresses: the HMARK modulus of server/LBALT-IMPL.md §2.5. This
// is a protocol value, since changing it moves most addresses to another
// bucket and so to another block.
const LbAltBucketCount = 100

// The lb_alt service's service ports behind the public ports of an lb_alt
// interface (server/LBALT-IMPL.md §2.1 listen, §2.3): the front's port-80
// handler on 80, tls on tcp and quic on udp of 443, whodis on 4053, and the
// dns socket on tcp of 4053 (W9), beside whodis on udp as tls sits beside
// quic. connect binds each public socket at the generation's internal port
// for its service port (WARP_PORTS). These are values of the route file
// contract.
const (
	LbAltHttpServicePort   = 80
	LbAltHttpsServicePort  = 443
	LbAltWhodisServicePort = 4053
	LbAltDnsServicePort    = LbAltWhodisServicePort
)

// DNS's public port: udp 53 reaches whodis, and with lb.lb_alt_dns_tcp tcp 53
// reaches the front's dns socket, which serves the zone's edge role alone
// (sidecar DESIGN §19.5's W9; owner decision 808).
const lbAltDnsPublicPort = 53

// The tokens the lb_alt split's chains carry after the env, in warpctl's
// WARP-<ENV>-LBA-<IFACE>, the replacement WARP-<ENV>-LBT-<IFACE> and the
// block chains WARP-<ENV>-LBA-<IFACE>-<BLOCK>. A chain of a service named
// like one, or starting with one and a '-', WARP-<ENV>-<SERVICE>-<BLOCK>,
// would be taken for a split chain or for the split's block chain, so no
// service has such a name.
const (
	lbAltSplitChainToken            = "lba"
	lbAltReplacementSplitChainToken = "lbt"
)

// iptables target names, so chain names, are at most 28 characters
// (xtables' 29-byte name with its terminating NUL), as warpctl checks them.
const lbAltChainNameLimit = 28

// One row of the public port table of an lb_alt interface
// (LbAltPublicPortTable).
type LbAltPublicPort struct {
	// tcp or udp
	Protocol   string
	PublicPort int
	// the lb_alt service's service port whose internal port connect's socket
	// for the public port listens on
	ServicePort int
	// whether a connect generation has the row's socket only when its route
	// file names it, as tcp 53's dns socket, listen.dns_port, which warpctl
	// renders only while lb.lb_alt_dns_tcp is on (W9)
	DnsTcp bool
}

// The public port table of an lb_alt interface (server/LBALT-IMPL.md §2.3), in
// its order: everything an lb_alt interface may publish, and the connect
// socket each public (protocol, port) reaches. It is the one source of that
// map: load refuses an lb_alt interface whose public ports (LbAltPublicPorts)
// are not rows of it, warpctl's block chains DNAT each row a generation
// serves (LbAltServedPublicPortTable) to the generation's internal port, and
// the router opens only rows. Public udp 53 reaches whodis on its own service
// port, so it shares 4053's socket. Public tcp 53 reaches the dns socket, the
// zone's edge role's alone, on service port 4053's internal port over tcp, and
// only while lb.lb_alt_dns_tcp is on (sidecar DESIGN §19.5's W9; owner
// decision 808).
func LbAltPublicPortTable() []LbAltPublicPort {
	return []LbAltPublicPort{
		{Protocol: "tcp", PublicPort: 80, ServicePort: LbAltHttpServicePort},
		{Protocol: "tcp", PublicPort: 443, ServicePort: LbAltHttpsServicePort},
		{Protocol: "udp", PublicPort: 443, ServicePort: LbAltHttpsServicePort},
		{Protocol: "udp", PublicPort: 4053, ServicePort: LbAltWhodisServicePort},
		{Protocol: "udp", PublicPort: lbAltDnsPublicPort, ServicePort: LbAltWhodisServicePort},
		{Protocol: "tcp", PublicPort: lbAltDnsPublicPort, ServicePort: LbAltDnsServicePort, DnsTcp: true},
	}
}

// The rows of LbAltPublicPortTable a connect generation serves, in its order:
// every row, tcp 53's only with dnsTcp, whether the generation's route file
// names listen.dns_port. A connect block's chain DNATs these on every
// interface it binds, and its candidate's readiness expects their sockets.
func LbAltServedPublicPortTable(dnsTcp bool) []LbAltPublicPort {
	servedRows := []LbAltPublicPort{}
	for _, publicPortRow := range LbAltPublicPortTable() {
		if publicPortRow.DnsTcp && !dnsTcp {
			continue
		}
		servedRows = append(servedRows, publicPortRow)
	}
	return servedRows
}

// Whether a public (protocol, port) is tcp 53's row, which a generation serves
// only on its route file's say (LbAltPublicPort.DnsTcp): the split counts a
// block ready for it only where the block's chain DNATs it, so turning
// lb.lb_alt_dns_tcp on never takes a block rendered before the switch down.
func IsLbAltDnsTcpPublicPort(protocol string, publicPort int) bool {
	for _, publicPortRow := range LbAltPublicPortTable() {
		if publicPortRow.Protocol == protocol && publicPortRow.PublicPort == publicPort {
			return publicPortRow.DnsTcp
		}
	}
	return false
}

// Whether TCP 53 joins UDP 53 on the version's lb_alt interfaces
// (lb.lb_alt_dns_tcp; W9). False for a nil version or lb.
func LbAltDnsTcp(version *ServicesConfigVersion) bool {
	return version != nil && version.Lb != nil && version.Lb.LbAltDnsTcp
}

// The service port behind a public (protocol, port) of an lb_alt interface, by
// LbAltPublicPortTable. False for every other (protocol, port): no connect
// socket answers there.
func LbAltPublicPortServicePort(protocol string, publicPort int) (int, bool) {
	for _, publicPortRow := range LbAltPublicPortTable() {
		if publicPortRow.Protocol == protocol && publicPortRow.PublicPort == publicPort {
			return publicPortRow.ServicePort, true
		}
	}
	return 0, false
}

// The service's own lb_alt default, before any interface override: false
// when it is unset or declared false.
func (self *ServiceConfig) IsLbAlt() bool {
	return self != nil && self.LbAlt != nil && *self.LbAlt
}

// The services that declare lb_alt, true or false, sorted.
func lbAltDeclaringServices(version *ServicesConfigVersion) []string {
	declaringServices := []string{}
	if version == nil {
		return declaringServices
	}
	for service, serviceConfig := range version.Services {
		if serviceConfig != nil && serviceConfig.LbAlt != nil {
			declaringServices = append(declaringServices, service)
		}
	}
	sort.Strings(declaringServices)
	return declaringServices
}

// The single service that declares lb_alt. Its default may be true or false:
// a declared false still names the service, so an interface override can
// turn single interfaces on under it (D2). False when no service declares
// lb_alt, or more than one does, which validation refuses.
func LbAltService(version *ServicesConfigVersion) (string, bool) {
	declaringServices := lbAltDeclaringServices(version)
	if len(declaringServices) != 1 {
		return "", false
	}
	return declaringServices[0], true
}

// The interface's effective lb_alt setting (D2): its own override when it
// sets one, else the lb_alt service's default, which reaches only the
// non-transparent interfaces of the hosts the service is placed on
// (HostsForService). An unknown host or interface, or a version with no lb,
// is not lb_alt.
func IsLbAltInterface(version *ServicesConfigVersion, host string, interfaceName string) bool {
	if version == nil || version.Lb == nil {
		return false
	}
	lbBlock, ok := version.Lb.Interfaces[host][interfaceName]
	if !ok {
		return false
	}
	if lbBlock != nil && lbBlock.LbAlt != nil {
		return *lbBlock.LbAlt
	}
	if lbBlock != nil && lbBlock.Transparent {
		return false
	}
	service, ok := LbAltService(version)
	if !ok || !version.Services[service].IsLbAlt() {
		return false
	}
	return slices.Contains(HostsForService(version, service), host)
}

// Whether connect on the host binds the host's lb interfaces for lb_alt
// (server/LBALT-IMPL.md §2.2): connect declares lb_alt, true or false, it is
// placed on the host, and the host has a non-transparent lb interface
// (LbInterfaceNames) for it to bind. Neither the default's value nor any
// interface override counts, so no switch of an interface, nor of the
// default, changes connect's units: connect's blocks are already bound to
// every interface, with their chains written, while nginx still owns ingress
// (server/LBALT.md §4.6), and a switch changes only lb units. Declaring
// lb_alt, false first, is the step that redeploys connect.
func IsLbAltHost(version *ServicesConfigVersion, host string) bool {
	service, ok := LbAltService(version)
	if !ok || service != lbAltConnectService {
		return false
	}
	if !slices.Contains(HostsForService(version, service), host) {
		return false
	}
	return 0 < len(LbInterfaceNames(version, host))
}

// The host's non-transparent lb interfaces, sorted: the interfaces connect
// binds on an lb_alt host (warpctl's --lbaltnets), whether lb_alt is on for
// each or not, so flipping one interface's override never changes connect's
// units.
func LbInterfaceNames(version *ServicesConfigVersion, host string) []string {
	interfaceNames := []string{}
	if version == nil || version.Lb == nil {
		return interfaceNames
	}
	for interfaceName, lbBlock := range version.Lb.Interfaces[host] {
		if lbBlock != nil && lbBlock.Transparent {
			continue
		}
		interfaceNames = append(interfaceNames, interfaceName)
	}
	sort.Strings(interfaceNames)
	return interfaceNames
}

// The interfaces lb_alt is in effect on (IsLbAltInterface), sorted, by host.
// A host with none is left out.
func LbAltInterfaces(version *ServicesConfigVersion) map[string][]string {
	hostInterfaceNames := map[string][]string{}
	if version == nil || version.Lb == nil {
		return hostInterfaceNames
	}
	hosts := maps.Keys(version.Lb.Interfaces)
	sort.Strings(hosts)
	for _, host := range hosts {
		interfaceNames := maps.Keys(version.Lb.Interfaces[host])
		sort.Strings(interfaceNames)
		for _, interfaceName := range interfaceNames {
			if IsLbAltInterface(version, host, interfaceName) {
				hostInterfaceNames[host] = append(hostInterfaceNames[host], interfaceName)
			}
		}
	}
	return hostInterfaceNames
}

// The lb interfaces an nginx lb still fronts, sorted, by host: every
// non-transparent lb interface lb_alt is not in effect on
// (IsLbAltInterface). A host with none is left out. Only these answer the lb
// status route with an lb's version: connect's front answers it on an lb_alt
// interface with its own (server/LBALT-IMPL.md §2.6).
func NginxLbInterfaces(version *ServicesConfigVersion) map[string][]string {
	hostInterfaceNames := map[string][]string{}
	if version == nil || version.Lb == nil {
		return hostInterfaceNames
	}
	hosts := maps.Keys(version.Lb.Interfaces)
	sort.Strings(hosts)
	for _, host := range hosts {
		for _, interfaceName := range LbInterfaceNames(version, host) {
			if !IsLbAltInterface(version, host, interfaceName) {
				hostInterfaceNames[host] = append(hostInterfaceNames[host], interfaceName)
			}
		}
	}
	return hostInterfaceNames
}

// The stream port services in effect on an interface, by protocol: the
// interface's own entry for a port wins and the lb's entries fill the rest,
// as SetDefaultStreamPortServices merges them, but into new maps, so the
// answer is the same whether or not warpctl has already merged in place.
// Both protocols are always present. A nil lb or interface contributes
// nothing.
func EffectivePortServices(lb *LbConfig, lbBlock *LbBlock) map[string]map[int]string {
	effectivePortServices := map[string]map[int]string{
		"tcp": {},
		"udp": {},
	}
	merge := func(allPortServices map[string]map[int]string) {
		for protocol, portServices := range allPortServices {
			for port, service := range portServices {
				effectivePortServices[protocol][port] = service
			}
		}
	}
	if lb != nil {
		merge(lb.AllPortServices())
	}
	if lbBlock != nil {
		merge(lbBlock.AllPortServices())
	}
	return effectivePortServices
}

// The public ports of an lb_alt interface by protocol, each sorted
// (server/LBALT-IMPL.md §2.3), the one list the host rules and the VyOS
// generator both open there:
//   - tcp: the lb's http ports (lb.ports), and tcp 53 while lb.lb_alt_dns_tcp
//     is on and udp 53 is one of the interface's (W9), so TCP 53 joins UDP 53;
//   - udp: the stream ports in effect on the interface that map to the lb_alt
//     service, and the udp forward ports whose target maps to it.
//
// On main's shape that is tcp 80 and 443, and udp 443, 4053 and 53 (to 4053),
// and with lb.lb_alt_dns_tcp tcp 53 too. Unlike on an nginx interface, the
// forward target 4053 is public too. The map is empty when the interface is
// not lb_alt. Each port of a loaded config's lb_alt interface is a row of
// LbAltPublicPortTable, which load checks, so none is a port no connect socket
// serves.
func LbAltPublicPorts(version *ServicesConfigVersion, host string, interfaceName string) map[string][]int {
	return LbAltPublicPortsWithDnsTcp(version, host, interfaceName, LbAltDnsTcp(version))
}

// LbAltPublicPorts with tcp 53 as dnsTcp says in place of the version's
// lb.lb_alt_dns_tcp: an lb_alt lb unit's split takes its own --lbaltdnstcp,
// which a change of the setting restarts it with, as it takes
// --lbaltporthash.
func LbAltPublicPortsWithDnsTcp(version *ServicesConfigVersion, host string, interfaceName string, dnsTcp bool) map[string][]int {
	if !IsLbAltInterface(version, host, interfaceName) {
		return map[string][]int{}
	}
	lb := version.Lb
	tcpPorts := lb.HttpTcpPorts()
	udpPorts := []int{}
	if service, ok := LbAltService(version); ok {
		udpPortServices := EffectivePortServices(lb, lb.Interfaces[host][interfaceName])["udp"]
		for port, portService := range udpPortServices {
			if portService == service {
				udpPorts = append(udpPorts, port)
			}
		}
		for publicPort, targetPort := range lb.UdpForwardPorts {
			if udpPortServices[targetPort] == service {
				udpPorts = append(udpPorts, publicPort)
			}
		}
	}
	if dnsTcp && slices.Contains(udpPorts, lbAltDnsPublicPort) {
		tcpPorts = append(tcpPorts, lbAltDnsPublicPort)
	}
	slices.Sort(tcpPorts)
	slices.Sort(udpPorts)
	return map[string][]int{
		"tcp": slices.Compact(tcpPorts),
		"udp": slices.Compact(udpPorts),
	}
}

// The port-hash source list's key in services.yml, for messages.
const lbAltPortHashSourcesKey = "lb.lb_alt_port_hash_sources"

// Parses lb.lb_alt_port_hash_sources (LbConfig.LbAltPortHashSources) and
// checks it (CheckLbAltPortHashSources). Each entry is an IPv4 or IPv6
// prefix with its length, such as 203.0.113.0/27; a single address is
// written as a /32 or /128. Nil or empty is an empty list.
func ParseLbAltPortHashSources(sources []string) ([]netip.Prefix, error) {
	prefixes := []netip.Prefix{}
	for _, source := range sources {
		prefix, err := netip.ParsePrefix(source)
		if err != nil {
			return nil, fmt.Errorf("%s: %q is not an IPv4 or IPv6 prefix with its length, such as 203.0.113.0/27", lbAltPortHashSourcesKey, source)
		}
		prefixes = append(prefixes, prefix)
	}
	return CheckLbAltPortHashSources(prefixes)
}

// Checks the source prefixes whose new tcp flows the lb_alt split hashes by
// source address and source port (LbConfig.LbAltPortHashSources), and
// returns them sorted by netip.Prefix.Compare, IPv4 first: the order of
// warpctl's --lbaltporthash and of the split's rules. The split matches each
// prefix as `-s <prefix>` in the tcp rules of its family, and finds its
// rules again by the form iptables lists them in, so each prefix must be:
//   - of one family: an IPv4-mapped IPv6 prefix would go to ip6tables, where
//     no IPv4 flow's source is found;
//   - free of host bits, which iptables clears, so a rule added with them
//     would never list as the wanted one, and every reconcile would rewrite
//     it;
//   - longer than /0, which is every source of its family: iptables lists no
//     -s for it, and port-hashing every source is not what the list is for;
//   - apart from every other prefix: one inside another adds nothing.
func CheckLbAltPortHashSources(prefixes []netip.Prefix) ([]netip.Prefix, error) {
	checkedPrefixes := []netip.Prefix{}
	for _, prefix := range prefixes {
		switch {
		case !prefix.IsValid():
			return nil, fmt.Errorf("%s: %s is not a prefix", lbAltPortHashSourcesKey, prefix)
		case prefix.Addr().Is4In6():
			return nil, fmt.Errorf("%s: %s is an IPv4-mapped IPv6 prefix, which no IPv4 flow's source matches; list the IPv4 prefix", lbAltPortHashSourcesKey, prefix)
		case prefix != prefix.Masked():
			return nil, fmt.Errorf("%s: %s has host bits set; the prefix is %s", lbAltPortHashSourcesKey, prefix, prefix.Masked())
		case prefix.Bits() == 0:
			return nil, fmt.Errorf("%s: %s is every source of its family; list only our own prefixes", lbAltPortHashSourcesKey, prefix)
		}
		for _, checkedPrefix := range checkedPrefixes {
			if prefix.Overlaps(checkedPrefix) {
				return nil, fmt.Errorf("%s: %s overlaps %s; list each source once", lbAltPortHashSourcesKey, prefix, checkedPrefix)
			}
		}
		checkedPrefixes = append(checkedPrefixes, prefix)
	}
	slices.SortFunc(checkedPrefixes, netip.Prefix.Compare)
	return checkedPrefixes, nil
}

// The version's port-hash sources, checked and sorted
// (ParseLbAltPortHashSources); empty for a nil version or lb. Load refuses a
// list that does not check, so only an unvalidated version gets an error.
func LbAltPortHashSources(version *ServicesConfigVersion) ([]netip.Prefix, error) {
	if version == nil || version.Lb == nil {
		return []netip.Prefix{}, nil
	}
	return ParseLbAltPortHashSources(version.Lb.LbAltPortHashSources)
}

// One block of a service and its weight, as the service's `blocks` list
// declares them.
type BlockWeight struct {
	Block  string
	Weight int
}

// The service's blocks in a stable order: the order of the `blocks` list,
// with the blocks of one list entry sorted by name, which is how warpctl
// orders blocks when it allocates their ports. The lb_alt split hands out
// buckets in this order (LbAltBucketBlocks). A block listed twice is kept
// twice.
func ServiceBlockWeights(serviceConfig *ServiceConfig) []BlockWeight {
	blockWeights := []BlockWeight{}
	if serviceConfig == nil {
		return blockWeights
	}
	for _, entryBlockWeights := range serviceConfig.Blocks {
		blocks := maps.Keys(entryBlockWeights)
		sort.Strings(blocks)
		for _, block := range blocks {
			blockWeights = append(blockWeights, BlockWeight{
				Block:  block,
				Weight: entryBlockWeights[block],
			})
		}
	}
	return blockWeights
}

// The block of each bucket of the lb_alt split, indexed by bucket. Each block
// takes one contiguous range of buckets, in the order of blockWeights
// (ServiceBlockWeights), and a block of weight 0 takes none.
//
// The counts are the largest-remainder rounding of weight × buckets / total.
// Each block first gets the floor of its share, and the buckets left over go
// one each to the largest remainders, ties to the earlier block. Then each
// positive-weight block left with no bucket takes one from the block furthest
// over its share among those holding at least two, ties to the later block,
// so every positive weight gets a bucket. When every share is at least one
// bucket, no block moves, and each count is its share rounded down or up.
// Main's connect weights (beta 1, g1 24, g2-g4 25) over 100 buckets are
// exact.
//
// An error when no block has a positive weight, when more blocks have one
// than there are buckets, or when a weight is negative, a block is listed
// twice, or the weights are too large to split.
func LbAltBucketBlocks(blockWeights []BlockWeight, buckets int) ([]string, error) {
	positiveCount := 0
	total := 0
	listedBlocks := map[string]bool{}
	for _, blockWeight := range blockWeights {
		if listedBlocks[blockWeight.Block] {
			return nil, fmt.Errorf("block %q is listed more than once", blockWeight.Block)
		}
		listedBlocks[blockWeight.Block] = true
		if blockWeight.Weight < 0 {
			return nil, fmt.Errorf("block %q has the negative weight %d", blockWeight.Block, blockWeight.Weight)
		}
		if blockWeight.Weight == 0 {
			continue
		}
		if math.MaxInt-total < blockWeight.Weight {
			return nil, fmt.Errorf("the block weights overflow at block %q", blockWeight.Block)
		}
		total += blockWeight.Weight
		positiveCount += 1
	}
	if positiveCount == 0 {
		return nil, errors.New("no block has a positive weight")
	}
	if buckets < positiveCount {
		return nil, fmt.Errorf("more blocks have a positive weight (%d) than there are buckets (%d)", positiveCount, buckets)
	}
	if math.MaxInt/buckets < total {
		return nil, fmt.Errorf("the block weights total %d, too large to split into %d buckets", total, buckets)
	}

	// each block's share is weight × buckets / total; remainders are scaled
	// by total, so the comparisons stay exact
	bucketCounts := make([]int, len(blockWeights))
	remainders := make([]int, len(blockWeights))
	positiveIndexes := []int{}
	assignedCount := 0
	for i, blockWeight := range blockWeights {
		bucketCounts[i] = blockWeight.Weight * buckets / total
		remainders[i] = blockWeight.Weight * buckets % total
		assignedCount += bucketCounts[i]
		if 0 < blockWeight.Weight {
			positiveIndexes = append(positiveIndexes, i)
		}
	}
	// fewer buckets are left over than there are positive blocks, since the
	// remainders are each under one bucket
	sort.SliceStable(positiveIndexes, func(a int, b int) bool {
		return remainders[positiveIndexes[b]] < remainders[positiveIndexes[a]]
	})
	for _, i := range positiveIndexes[:buckets-assignedCount] {
		bucketCounts[i] += 1
	}

	// how far a block is over its share, scaled by total
	overShare := func(i int) int {
		return bucketCounts[i]*total - blockWeights[i].Weight*buckets
	}
	for i, blockWeight := range blockWeights {
		if blockWeight.Weight == 0 || 0 < bucketCounts[i] {
			continue
		}
		// a donor holding two exists: the other positive blocks hold all the
		// buckets, and there are at least as many buckets as positive blocks
		donor := -1
		for j := range blockWeights {
			if 2 <= bucketCounts[j] && (donor < 0 || overShare(donor) <= overShare(j)) {
				donor = j
			}
		}
		bucketCounts[donor] -= 1
		bucketCounts[i] = 1
	}

	bucketBlocks := make([]string, 0, buckets)
	for i, blockWeight := range blockWeights {
		for range bucketCounts[i] {
			bucketBlocks = append(bucketBlocks, blockWeight.Block)
		}
	}
	return bucketBlocks, nil
}
