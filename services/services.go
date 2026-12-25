// Package services holds the parseable warp services/grafana configuration types,
// their loaders, and pure discovery helpers.
//
// This package is intentionally free of any warpctl runtime state
// (getWarpState/RequireVaultHome). It may use the common utilities in the
// parent `warp` package (which must never import this package), and it must
// not import `warpctl`, so it can be imported by warpctl and other consumers
// without cycles.
package services

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"math"
	"net/netip"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/exp/maps"

	"github.com/urnetwork/warp"
)

type ServicesConfig struct {
	Domain string `yaml:"domain,omitempty"`
	// domain to registrar map
	Domains          map[string]string `yaml:"domains,omitempty"`
	ExposeAliases    []string          `yaml:"expose_aliases,omitempty"`
	HiddenPrefixes   []string          `yaml:"hidden_prefixes,omitempty"`
	LbHiddenPrefixes []string          `yaml:"lb_hidden_prefixes,omitempty"`
	// Secret: the operator status tokens of the lb's hidden `/by/` routes.
	// With any set, the lb fronts answer those routes only to a request that
	// carries one over TLS, so the hidden prefix alone opens nothing. The
	// fronts take every listed token; warpctl and the monitor send the first.
	// To replace one, put the new token first and keep the old one listed
	// until every front has started with both.
	LbStatusTokens []string `yaml:"lb_status_tokens,omitempty"`
	// The document-level limits the lb blocks alias. Parsed so a service that
	// runs without an lb in front of it can apply the same limits itself.
	DefaultRateLimit *RateLimit `yaml:"default_rate_limit,omitempty"`
	// TlsWildcard      *bool                    `yaml:"tls_wildcard,omitempty"`
	Versions []*ServicesConfigVersion `yaml:"versions,omitempty"`
	Cores    map[string]int           `yaml:"cores,omitempty"`
	// The gateways of the site, keyed by hostname: the WAN blocks every
	// router derives its addressing from. A gateway with a router of class
	// gateway of the same name is ours; the others are the isp's.
	Gateways map[string]*GatewayConfig `yaml:"gateways,omitempty"`
	// The EdgeOS routers in front of the lb interfaces, keyed by router
	// hostname. Unversioned like cores: the router config is regenerated from
	// the latest version and the migration is applied to the live router.
	Routers map[string]*RouterConfig `yaml:"routers,omitempty"`
	// What `warpctl dns` publishes for the domains, beyond what the latest
	// version derives on its own.
	Dns *DnsConfig `yaml:"dns,omitempty"`
	// Hosts whose requests the lb writes no access log line for, so their
	// paths and queries, user agents and times are not kept. Each is an exact
	// host the lb serves. An error nginx reports for such a request still
	// reaches the error log, with the client address scrubbed
	// (warp.ClientAddrScrubber). The drift test site keeps no request logs
	// (mmm/lag.dev/PLAN.md W1).
	NoAccessLog []string `yaml:"no_access_log,omitempty"`
	// Hosts to whose responses the lb adds no X-Frame-Options, which it adds as
	// SAMEORIGIN to every other service host's. Each is an exact host the lb
	// serves, as no_access_log's are, and keeps the lb's other security
	// headers. For a host that names who may frame it in its own
	// Content-Security-Policy frame-ancestors, which SAMEORIGIN would
	// contradict: the sidecar's key origin, which mmm serves with
	// frame-ancestors https://ur.io (sidecar DESIGN §18.8; QD-678).
	NoFrameOptions []string `yaml:"no_frame_options,omitempty"`
}

// NoAccessLogHosts returns the no_access_log hosts the way nginx spells a
// request's $host (lowercase, with no port or trailing dot), sorted and
// without repeats.
func (self *ServicesConfig) NoAccessLogHosts() []string {
	hosts := []string{}
	for _, host := range self.NoAccessLog {
		hosts = append(hosts, strings.TrimSuffix(strings.ToLower(host), "."))
	}
	sort.Strings(hosts)
	return slices.Compact(hosts)
}

// an exact host: no wildcard, scheme, port or path
var noAccessLogHostRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// A wildcard, url or host:port in no_access_log never equals a request's
// $host, so the host it was meant to cover would be logged after all.
func validateNoAccessLog(servicesConfig *ServicesConfig) error {
	for _, host := range servicesConfig.NoAccessLogHosts() {
		if !noAccessLogHostRegex.MatchString(host) {
			return fmt.Errorf("no_access_log entry %q is not an exact hostname", host)
		}
	}
	return nil
}

// The no_frame_options hosts, spelled as NoAccessLogHosts spells its hosts:
// lowercase, with no trailing dot, sorted and without repeats.
func (self *ServicesConfig) NoFrameOptionsHosts() []string {
	hosts := []string{}
	for _, host := range self.NoFrameOptions {
		hosts = append(hosts, strings.TrimSuffix(strings.ToLower(host), "."))
	}
	sort.Strings(hosts)
	return slices.Compact(hosts)
}

// A wildcard, url or host:port in no_frame_options names no server block, so
// the host that was meant would keep X-Frame-Options unnoticed.
func validateNoFrameOptions(servicesConfig *ServicesConfig) error {
	for _, host := range servicesConfig.NoFrameOptionsHosts() {
		if !noAccessLogHostRegex.MatchString(host) {
			return fmt.Errorf("no_frame_options entry %q is not an exact hostname", host)
		}
	}
	return nil
}

// DnsConfig tunes `warpctl dns plan|sync`, which derives the public records
// of every domain in `domains` from the latest version.
type DnsConfig struct {
	// the ttl of the address records, ServicesSettings.DnsTtlSeconds when
	// unset
	Ttl int `yaml:"ttl,omitempty"`
	// names the sync never creates, changes or deletes even though the
	// latest version derives them, e.g. an apex that fronts a cdn
	Unmanaged []string `yaml:"unmanaged,omitempty"`
	// the exposed services whose expose aliases under a domain other than
	// the primary one are published there as aliases of `<env>-lb.<domain>`
	// (the web service); every other domain carries nothing else but the
	// lb set
	OtherDomainServices []string `yaml:"other_domain_services,omitempty"`
	// names published as declared, beyond what the version derives (W11):
	// each holds A and AAAA from the lb interfaces it names, so its addresses
	// stay derived, and MX and TXT as written, e.g. the report host and its
	// DMARC authorization, and the sending hosts' HELO names
	Records []*DnsRecord `yaml:"records,omitempty"`
	// exact names a registrar that proxies must never proxy, since the proxy
	// would terminate their tls and could serve them other code: the sidecar's
	// key origin (sidecar DESIGN §18.8; QD-012). On cloudflare the sync refuses
	// a domain while one of these is proxied there, whether or not it derives
	// the name; a name it creates starts unproxied in any case. route53 proxies
	// nothing
	Unproxied []string `yaml:"unproxied,omitempty"`
	// registrar domains whose nameservers are the self-hosted dns edges (sidecar
	// DESIGN §12.4 step 3, §12.6): once the NS switch is done the edges answer
	// for the domain from their own signed zone, so the sync derives, plans and
	// changes nothing in it and reaches no registrar for it. The registrar's
	// old zone is left as it is, for its deletion by hand. Each is a domain of
	// `domains` other than the primary one; a domain not listed keeps being
	// reconciled
	SelfHosted []string `yaml:"self_hosted,omitempty"`
	// the names whose HTTPS record publishes the edge's encrypted client
	// hello configs (server nginx/ech.go, connect/ECH.md §4), such as the
	// api and connect names: each a name the derivation produces on a
	// route53 or cloudflare domain that resolves to the lb set. The configs
	// are the advertised keys of the vault's ech/ech.yml. While it
	// advertises none, or an lb set member is not lb_alt (nginx serves no
	// ECH), no name carries a record, and a sync removes the ones there. On
	// cloudflare a name that is proxied carries none either: cloudflare
	// answers its own HTTPS record for a proxied name.
	EchNames []string `yaml:"ech_names,omitempty"`
	// dns-only names, under any registrar domain, that carry the IPv4
	// addresses of the env's lb set: A records only, never proxied, with no
	// certificate or server name, such as the H3DnsPump hosts (connect
	// transport.go), whose pump is IPv4 only. On route53 each is an A alias
	// of `<env>-lb.<domain>`; on cloudflare, the lb set's IPv4 addresses.
	LbIpv4Names []string `yaml:"lb_ipv4_names,omitempty"`
}

// The self-hosted domains, spelled as NoAccessLogHosts spells its hosts:
// lowercase, with no trailing dot, sorted and without repeats.
func (self *ServicesConfig) DnsSelfHostedDomains() []string {
	domains := []string{}
	if self.Dns == nil {
		return domains
	}
	for _, domain := range self.Dns.SelfHosted {
		domains = append(domains, strings.TrimSuffix(strings.ToLower(domain), "."))
	}
	sort.Strings(domains)
	return slices.Compact(domains)
}

// Whether the dns edges, not a registrar, serve a domain.
func (self *ServicesConfig) IsDnsSelfHosted(domain string) bool {
	return slices.Contains(self.DnsSelfHostedDomains(), strings.TrimSuffix(strings.ToLower(domain), "."))
}

// DnsUnproxiedHosts returns the unproxied names the way NoAccessLogHosts
// spells its hosts: lowercase, with no trailing dot, sorted and without
// repeats.
func (self *ServicesConfig) DnsUnproxiedHosts() []string {
	hosts := []string{}
	if self.Dns == nil {
		return hosts
	}
	for _, host := range self.Dns.Unproxied {
		hosts = append(hosts, strings.TrimSuffix(strings.ToLower(host), "."))
	}
	sort.Strings(hosts)
	return slices.Compact(hosts)
}

// A wildcard, url or host:port in dns.unproxied names no record, so the name
// that was meant could stay proxied unnoticed.
func validateDnsUnproxied(servicesConfig *ServicesConfig) error {
	for _, host := range servicesConfig.DnsUnproxiedHosts() {
		if !noAccessLogHostRegex.MatchString(host) {
			return fmt.Errorf("dns unproxied entry %q is not an exact hostname", host)
		}
	}
	return nil
}

// DnsRecord is one name `warpctl dns` publishes as declared (W11). The sync
// owns its A and AAAA, and its MX and TXT only where it declares them, so a
// record that declares no MX leaves the name's MX as they are.
type DnsRecord struct {
	// a lowercase name under a registrar domain; a label may begin with _
	// (_dmarc), and *. leads a wildcard
	Name string `yaml:"name"`
	// the lb interfaces whose ipv4 and ipv6 addresses the name holds, each
	// of the latest version
	Interfaces []*DnsRecordInterface `yaml:"interfaces,omitempty"`
	// each "<preference> <exchange>", e.g. "10 rpt.example.com"
	Mx []string `yaml:"mx,omitempty"`
	// each one character-string as published, without quotes: printable
	// ascii, at most 255 bytes, no quote or backslash
	Txt []string `yaml:"txt,omitempty"`
}

// DnsRecordInterface names one lb interface: its host and interface name, as
// lb.interfaces keys them.
type DnsRecordInterface struct {
	Host      string `yaml:"host"`
	Interface string `yaml:"interface"`
}

// DnsRecords returns the declared records.
func (self *ServicesConfig) DnsRecords() []*DnsRecord {
	if self.Dns == nil {
		return nil
	}
	return self.Dns.Records
}

// DnsLbIpv4Names returns the dns-only names of the lb set's IPv4
// addresses, lowercase without a trailing dot, sorted and without repeats.
func (self *ServicesConfig) DnsLbIpv4Names() []string {
	if self.Dns == nil {
		return nil
	}
	names := []string{}
	for _, name := range self.Dns.LbIpv4Names {
		names = append(names, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."))
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// DnsEchNames returns the names whose HTTPS record publishes the edge's ECH
// configs, lowercase without a trailing dot, sorted and without repeats.
func (self *ServicesConfig) DnsEchNames() []string {
	if self.Dns == nil {
		return nil
	}
	names := []string{}
	for _, name := range self.Dns.EchNames {
		names = append(names, strings.TrimSuffix(strings.ToLower(strings.TrimSpace(name)), "."))
	}
	sort.Strings(names)
	return slices.Compact(names)
}

// DnsOtherDomainServices returns the services whose aliases the other
// domains carry.
func (self *ServicesConfig) DnsOtherDomainServices() []string {
	if self.Dns == nil {
		return nil
	}
	return append([]string{}, self.Dns.OtherDomainServices...)
}

// What a services.yml reads as where it leaves a value unset: each field is
// the default its getter falls back to, which only DefaultServicesSettings
// sets (owner, QD-702). A getter returns the default as it is, so a field set
// to zero here would publish or apply zero.
type ServicesSettings struct {
	// The address record ttl, in seconds, of a dns block that sets no ttl
	// (GetDnsTtl): a minute, so a change to the lb set reaches resolvers
	// within one.
	DnsTtlSeconds int
	// The `<env>-lb` record weight of an interface that sets no dns_weight
	// (GetDnsWeight), so interfaces that set none share the set evenly and a
	// slower link sets a smaller weight beside them.
	DnsWeight int
	// The most seconds a ClientHello may take to reach the split, when its
	// block sets no client_hello timeout_s (GetClientHelloTimeoutSeconds):
	// §13.5's, the tls edge's own, so the lb never passes a hello the edge
	// would refuse.
	TlsSplitClientHelloTimeoutSeconds int
	// The most bytes a ClientHello may take, record headers included, when
	// the split's block sets no client_hello max_bytes
	// (GetClientHelloMaxBytes): §13.5's 16 KiB, the tls edge's own.
	TlsSplitClientHelloMaxByteCount int
}

// The values warp gives what a services.yml leaves unset.
func DefaultServicesSettings() *ServicesSettings {
	return &ServicesSettings{
		DnsTtlSeconds:                     60,
		DnsWeight:                         100,
		TlsSplitClientHelloTimeoutSeconds: 10,
		TlsSplitClientHelloMaxByteCount:   16 * 1024,
	}
}

// GetDnsTtl returns the address record ttl.
func (self *ServicesConfig) GetDnsTtl() int {
	if self.Dns != nil && 0 < self.Dns.Ttl {
		return self.Dns.Ttl
	}
	return DefaultServicesSettings().DnsTtlSeconds
}

// IsDnsUnmanaged reports whether `warpctl dns` must leave a name alone.
func (self *ServicesConfig) IsDnsUnmanaged(name string) bool {
	if self.Dns == nil {
		return false
	}
	name = strings.TrimSuffix(strings.ToLower(name), ".")
	for _, unmanaged := range self.Dns.Unmanaged {
		if strings.TrimSuffix(strings.ToLower(unmanaged), ".") == name {
			return true
		}
	}
	return false
}

// The router classes.
const (
	// an edge router fronts lb interfaces: each LAN port routes one host's
	// public addresses, the bridge is the management lan
	RouterClassEdge = "edge"
	// a lan router is the site's regional lan: every port but the WAN is
	// bridged, the hosts get private addresses from its dhcp (the lan_hosts
	// of config/<env>/settings.yml) and leave through its masquerade, and
	// the public ports it declares are forwarded to lan hosts
	RouterClassLan = "lan"
	// a gateway router is the site's upstream that we manage: the isp link
	// carrying the ipv4 block on-link and the /48 over a point to point
	// tunnel, the routers behind it on its bridged downstream ports (their
	// ipv4 proxy-arped, their /56s routed), bogons dropped, nothing else
	// filtered
	RouterClassGateway = "gateway"
	// a gateway edge router is both for one gateway's blocks: the upstream we
	// manage, on the isp link that carries the ipv4 block on-link and the
	// /48 over a point to point tunnel, and the edge router of the hosts on
	// those blocks, each host NIC on a routed port of its own. No router sits
	// behind it. Bogons are dropped on the isp link, as on a gateway, and
	// what reaches the hosts is filtered as on an edge router.
	RouterClassGatewayEdge = "gateway_edge"
)

// RouterConfig is what `warpctl vyos` cannot derive from the router hostname
// convention. A router named <site>-<n>-<m>, n a digit and m a hex digit,
// owns the site's WAN block; its router id is "nm": the WAN IPv6 address is
// <prefix>::nm, each LAN port ethP advertises <prefix>:nmP0::/64 (a lan
// router's bridge <prefix>:nm00::/64), and the management or regional lan
// bridge is 192.168.nm.0/24, which a router whose m is a letter (5-a, the
// tenth router of site 5) cannot derive and declares as lan_ipv4. Each lb
// interface attached to an edge or gateway edge router names its port with
// `router` and `router_interface`.
type RouterConfig struct {
	// edge (the default), lan, gateway or gateway_edge
	Class string `yaml:"class,omitempty"`
	// a router that is rendered but not rolled out yet: not on the vpn, so
	// warpctl vyos hosts leaves it out and management_ipv4 may be empty
	Planned bool `yaml:"planned,omitempty"`
	// the management vpn address that run-routers.sh and planetoid use
	ManagementIpv4 string `yaml:"management_ipv4,omitempty"`
	// edge, lan and gateway_edge: the gateway (a gateways entry) whose
	// blocks the router sits on; its WAN block, the site's /48 and both
	// gateway addresses come from there. A gateway edge router is the only
	// router on its gateway.
	Gateway string `yaml:"gateway,omitempty"`
	// the WAN port; a gateway edge router's is the isp link
	WanInterface string `yaml:"wan_interface,omitempty"`
	// the router's own address on its block, e.g. 203.0.113.81/27 (a
	// gateway router: its address on the isp link)
	WanIpv4 string `yaml:"wan_ipv4,omitempty"`
	// derived from the gateway at load; never set by hand. A gateway edge
	// router's IPv6 default gateway is the isp's end of isp_ipv6.
	WanGatewayIpv4 string `yaml:"wan_gateway_ipv4,omitempty"`
	WanIpv6Prefix  string `yaml:"wan_ipv6_prefix,omitempty"`
	WanGatewayIpv6 string `yaml:"wan_gateway_ipv6,omitempty"`
	// gateway class: the isp link. The ipv4 block is on-link there at the
	// isp's gateway address, so the gateway router holds wan_ipv4 (an
	// address of the block) on isp_interface and proxy-arps for the
	// routers behind it; the /48 arrives through the point to point
	// isp_ipv6 (a /126, the isp at ::1 and this router at 2001:db8:2::2). The
	// routers behind it plug into the block_interfaces, bridged. A gateway
	// edge router takes isp_ipv6 the same way, on its wan_interface.
	IspInterface    string   `yaml:"isp_interface,omitempty"`
	IspIpv6         string   `yaml:"isp_ipv6,omitempty"`
	BlockInterfaces []string `yaml:"block_interfaces,omitempty"`
	// the ports hosts attach to (ethP, single digit P) on an edge or gateway
	// edge router; every listed port is fully configured whether or not an
	// interface is attached to it
	LanInterfaces []string `yaml:"lan_interfaces"`
	// the ports bridged into the management bridge (a lan router's lan; on
	// a gateway the management port, eth2 by convention)
	BridgeInterfaces []string `yaml:"bridge_interfaces,omitempty"`
	// lan class only: the single port that carries the router's lan when it
	// is not bridged, i.e. the hosts are on a hardware switch behind it and
	// the router bridges no host-to-host traffic. It wins over
	// bridge_interfaces, which stays listed: it names the router's other
	// ports, which stay in the configuration unused (EdgeOS does not delete a
	// physical port), and a warpctl that predates lan_port renders the bridge
	// from it.
	LanPort string `yaml:"lan_port,omitempty"`
	// overrides the 192.168.nm.1/24 management bridge address. A gateway has
	// no router id and a router whose m is a letter has no decimal one, so
	// their management bridges need it: by convention gateway k uses
	// 192.168.(200+k).1/24
	LanIpv4 string `yaml:"lan_ipv4,omitempty"`
	// overrides the default resolvers; the IPv6 entries are also advertised
	// to the LAN ports
	NameServers []string `yaml:"name_servers,omitempty"`
	// the openvpn profile on the router for the management vpn (vtun1)
	ManagementVpnConfigFile string `yaml:"management_vpn_config_file,omitempty"`
	// the uisp connection string, `service unms connection`; every router
	// is attached to uisp. The value `pending` renders the empty stanza
	// of a router that is not in uisp yet.
	Unms string `yaml:"unms"`
	// lan class only: the public ports the router forwards to lan hosts,
	// by public port, e.g. 8022 to the ssh of the database host for the
	// planetoid backup pull
	PublicPorts map[int]*RouterPublicPort `yaml:"public_ports,omitempty"`
	// the firmware markers written into the config.boot footer
	EdgeosRelease       string `yaml:"edgeos_release"`
	EdgeosConfigVersion string `yaml:"edgeos_config_version"`
	// login users by name. ssh password authentication is disabled on every
	// router, so an admin login must carry a public key.
	Login map[string]*RouterLogin `yaml:"login"`
	// true translates the attached hosts' public addresses to the router's
	// WAN address on egress as well. The default (false) excludes the WAN
	// block from the masquerade, so only the management bridge is translated
	// and a host egresses with its own address.
	MasqueradeWanBlock bool `yaml:"masquerade_wan_block,omitempty"`
	// `system conntrack table-size` and `hash-size`. Unset keeps the
	// platform defaults (262144 and 32768 on EdgeOS 3), which fit a 1 GB
	// EdgeRouter 4; an EdgeRouter Infinity carrying the lb interfaces runs
	// 1048576 and 131072.
	ConntrackTableSize int `yaml:"conntrack_table_size,omitempty"`
	ConntrackHashSize  int `yaml:"conntrack_hash_size,omitempty"`
	// `system offload ipv4|ipv6 forwarding`. IPv4 forwarding offload
	// defaults to enabled and IPv6 to disabled, which is what every router
	// runs; IPv6 offload needs IPv4 offload and is an explicit, measured
	// toggle since it changes which packets the firewall counters see.
	OffloadIpv4Forwarding *bool `yaml:"offload_ipv4_forwarding,omitempty"`
	OffloadIpv6Forwarding *bool `yaml:"offload_ipv6_forwarding,omitempty"`
}

// UnmsPending is the unms value of a router not attached to uisp yet.
const UnmsPending = "pending"

// GetClass returns the router class, edge by default.
func (self *RouterConfig) GetClass() string {
	if self.Class == "" {
		return RouterClassEdge
	}
	return self.Class
}

// RouterPublicPort is one public port a lan router forwards to a lan host:
// the router opens the public port on its WAN address and rewrites it to
// the host's port.
type RouterPublicPort struct {
	// a host of config/<env>/settings.yml lan_hosts
	Host string `yaml:"host"`
	Port int    `yaml:"port"`
	// tcp (the default), udp or tcp_udp
	Protocol    string `yaml:"protocol,omitempty"`
	Description string `yaml:"description,omitempty"`
}

// GetProtocol returns the forwarded protocol, tcp by default.
func (self *RouterPublicPort) GetProtocol() string {
	if self.Protocol == "" {
		return "tcp"
	}
	return self.Protocol
}

// OffloadsIpv4Forwarding reports the effective `system offload ipv4 forwarding`.
func (self *RouterConfig) OffloadsIpv4Forwarding() bool {
	if self.OffloadIpv4Forwarding != nil {
		return *self.OffloadIpv4Forwarding
	}
	return true
}

// OffloadsIpv6Forwarding reports the effective `system offload ipv6 forwarding`.
func (self *RouterConfig) OffloadsIpv6Forwarding() bool {
	if self.OffloadIpv6Forwarding != nil {
		return *self.OffloadIpv6Forwarding
	}
	return false
}

// HasAdminPublicKey reports whether an admin login carries a public key,
// which is what keeps ssh reachable once password authentication is off.
func (self *RouterConfig) HasAdminPublicKey() bool {
	for _, login := range self.Login {
		if login != nil && login.GetLevel() == "admin" && 0 < len(login.PublicKeys) {
			return true
		}
	}
	return false
}

// RouterLogin is one `system login user`.
type RouterLogin struct {
	EncryptedPassword string `yaml:"encrypted_password"`
	// admin (the default) or operator
	Level string `yaml:"level,omitempty"`
	// authorized ssh public keys by key name
	PublicKeys map[string]*RouterPublicKey `yaml:"public_keys,omitempty"`
}

// GetLevel returns the login level, admin by default.
func (self *RouterLogin) GetLevel() string {
	if self.Level == "" {
		return "admin"
	}
	return self.Level
}

// RouterPublicKey is one authorized key: the ssh key type and the base64 body.
type RouterPublicKey struct {
	Type string `yaml:"type"`
	Key  string `yaml:"key"`
	// Options are authorized_keys options the router writes before the key,
	// comma separated, e.g. restrict for a key that only reads the
	// configuration. EdgeOS refuses a double quote, a single quote or a
	// newline in any value, so only bare options can be set; options with a
	// quoted value (command="...", from="...") cannot.
	Options string `yaml:"options,omitempty"`
}

// DefaultRouterNameServers are the resolvers a router uses when the config
// names none.
var DefaultRouterNameServers = []string{"1.1.1.1", "9.9.9.9", "2606:4700:4700::1111"}

// GetNameServers returns the configured resolvers or the defaults.
func (self *RouterConfig) GetNameServers() []string {
	if 0 < len(self.NameServers) {
		return append([]string{}, self.NameServers...)
	}
	return append([]string{}, DefaultRouterNameServers...)
}

// DefaultRouterManagementVpnConfigFile is the openvpn profile path on the
// router when the config names none.
const DefaultRouterManagementVpnConfigFile = "/config/by-pre.ovpn"

// GetManagementVpnConfigFile returns the configured profile path or the default.
func (self *RouterConfig) GetManagementVpnConfigFile() string {
	if self.ManagementVpnConfigFile != "" {
		return self.ManagementVpnConfigFile
	}
	return DefaultRouterManagementVpnConfigFile
}

// RouterNames returns the configured routers in sorted order.
func (self *ServicesConfig) RouterNames() []string {
	names := maps.Keys(self.Routers)
	sort.Strings(names)
	return names
}

// GetDefaultRateLimit returns the document-level block, or the same defaults
// an lb block with no rate limit of its own gets.
func (self *ServicesConfig) GetDefaultRateLimit() *RateLimit {
	if self.DefaultRateLimit != nil {
		return self.DefaultRateLimit
	}
	return DefaultRateLimit()
}

// Latest returns the current (index 0) services config version.
func (self *ServicesConfig) Latest() *ServicesConfigVersion {
	return self.Versions[0]
}

// DomainNames returns the ordered list of domains.
// DomainNames[0] will be used as the primary domain.
func (self *ServicesConfig) DomainNames() []string {
	domains := map[string]bool{}
	if self.Domain != "" {
		domains[self.Domain] = true
	}
	for domain, _ := range self.Domains {
		domains[domain] = true
	}
	orderedDomains := maps.Keys(domains)
	slices.SortFunc(orderedDomains, func(a string, b string) int {
		if a == b {
			return 0
		}
		if a == self.Domain {
			return -1
		}
		if b == self.Domain {
			return 1
		}
		return strings.Compare(a, b)
	})
	return orderedDomains
}

// GetDomain returns the primary domain.
func (self *ServicesConfig) GetDomain() string {
	return self.DomainNames()[0]
}

func (self *ServicesConfig) DomainRegistrars() map[string]string {
	return maps.Clone(self.Domains)
}

func (self *ServicesConfig) Hostnames(env string, envAliases []string) []string {
	serviceConfigs := self.Versions[0].Services
	services := maps.Keys(serviceConfigs)
	sort.Strings(services)

	hosts := []string{}
	hosts = append(hosts, self.DomainNames()...)
	hosts = append(hosts, self.ExposeAliases...)

	for _, domain := range self.DomainNames() {
		lbHost := fmt.Sprintf("%s-lb.%s", env, domain)
		hosts = append(hosts, lbHost)

		for _, envAlias := range envAliases {
			lbHostAlias := fmt.Sprintf("%s-lb.%s", envAlias, domain)
			hosts = append(hosts, lbHostAlias)
		}

		for _, service := range services {
			serviceConfig := serviceConfigs[service]
			if !serviceConfig.IsExposed() {
				continue
			}

			serviceHost := fmt.Sprintf("%s-%s.%s", env, service, domain)
			hosts = append(hosts, serviceHost)

			for _, envAlias := range envAliases {
				serviceHostAlias := fmt.Sprintf("%s-%s.%s", envAlias, service, domain)
				hosts = append(hosts, serviceHostAlias)
			}
		}
	}
	for _, service := range services {
		serviceConfig := serviceConfigs[service]
		if !serviceConfig.IsExposed() {
			continue
		}

		hosts = append(hosts, serviceConfig.ExposeAliases...)
		hosts = append(hosts, serviceConfig.ExposeDomains...)
	}

	return hosts
}

func (self *ServicesConfig) GetHiddenPrefix() string {
	prefixes := self.GetHiddenPrefixes()
	if 0 < len(prefixes) {
		return prefixes[0]
	}
	return ""
}

func (self *ServicesConfig) GetHiddenPrefixes() []string {
	return self.HiddenPrefixes
}

func (self *ServicesConfig) GetLbHiddenPrefix() string {
	prefixes := self.GetLbHiddenPrefixes()
	if 0 < len(prefixes) {
		return prefixes[0]
	}
	return ""
}

// The operator status token warpctl's status polls send, or "" for none.
func (self *ServicesConfig) GetLbStatusToken() string {
	if len(self.LbStatusTokens) == 0 {
		return ""
	}
	return self.LbStatusTokens[0]
}

// The lowercase hex sha256 of each operator status token, sorted: what a
// front is given in place of the tokens. Empty without tokens.
func (self *ServicesConfig) LbStatusTokenSha256s() []string {
	tokenSha256s := []string{}
	for _, token := range self.LbStatusTokens {
		tokenHash := sha256.Sum256([]byte(token))
		tokenSha256s = append(tokenSha256s, hex.EncodeToString(tokenHash[:]))
	}
	slices.Sort(tokenSha256s)
	return tokenSha256s
}

func (self *ServicesConfig) GetLbHiddenPrefixes() []string {
	if 0 < len(self.LbHiddenPrefixes) {
		return self.LbHiddenPrefixes
	}
	return self.HiddenPrefixes
}

// IsExposed reports whether the named service is externally exposed.
// The lb service is always exposed. Unknown services are not exposed.
func (self *ServicesConfig) IsExposed(service string) bool {
	if service == "lb" {
		return true
	}
	serviceConfig, ok := self.Versions[0].Services[service]
	if !ok {
		// doesn't exist
		return false
	}
	return serviceConfig.IsExposed()
}

// IsLbExposed reports whether the named service is exposed through the lb.
func (self *ServicesConfig) IsLbExposed(service string) bool {
	if service == "lb" {
		return false
	}
	serviceConfig, ok := self.Versions[0].Services[service]
	if !ok {
		// doesn't exist
		return false
	}
	return serviceConfig.IsLbExposed()
}

// IsStandardStatus reports whether the named service uses the standard status mode.
func (self *ServicesConfig) IsStandardStatus(service string) bool {
	if service == "lb" {
		return true
	}
	serviceConfig, ok := self.Versions[0].Services[service]
	if !ok {
		// doesn't exist
		return false
	}
	return serviceConfig.IsStandardStatus()
}

type ServicesConfigVersion struct {
	ExternalPorts         any       `yaml:"external_ports,omitempty"`
	InternalPorts         any       `yaml:"internal_ports,omitempty"`
	RoutingTables         any       `yaml:"routing_tables,omitempty"`
	ParallelBlockCount    int       `yaml:"parallel_block_count,omitempty"`
	ServicesDockerNetwork string    `yaml:"services_docker_network,omitempty"`
	Lb                    *LbConfig `yaml:"lb,omitempty"`
	// LbStream              *LbConfig  `yaml:"lb_stream,omitempty"`
	HostServices map[string][]string       `yaml:"host_services,omitempty"`
	Services     map[string]*ServiceConfig `yaml:"services,omitempty"`
}

// HostsForService returns the sorted set of hosts the given service is placed on.
//
// The placement rule (reproduced exactly from the block allocation):
//   - seed with every host that has an lb interface (v.Lb.Interfaces)
//   - drop any host whose host_services list does not include the service
//   - drop any host the service's own `hosts` restriction excludes
func HostsForService(v *ServicesConfigVersion, service string) []string {
	// an unknown service is placed nowhere. callers of this discovery api may pass
	// any name, so return empty instead of nil-dereferencing the absent ServiceConfig
	serviceConfig, ok := v.Services[service]
	if !ok {
		return nil
	}
	serviceHosts := map[string]bool{}
	// a version with no lb places nothing; config load validates every version,
	// including historical ones that may predate the lb block
	if v.Lb != nil {
		for host, _ := range v.Lb.Interfaces {
			serviceHosts[host] = true
		}
	}
	for host, services := range v.HostServices {
		if !slices.Contains(services, service) {
			delete(serviceHosts, host)
		}
	}
	for host, _ := range serviceHosts {
		if !serviceConfig.IncludesHost(host) {
			delete(serviceHosts, host)
		}
	}
	hosts := maps.Keys(serviceHosts)
	sort.Strings(hosts)
	return hosts
}

type StreamPortServiceConfig struct {
	TcpStreamPortServices map[int]string `yaml:"tcp_stream_port_services,omitempty"`
	UdpStreamPortServices map[int]string `yaml:"udp_stream_port_services,omitempty"`
}

func (self *StreamPortServiceConfig) AllPortServices() map[string]map[int]string {
	return map[string]map[int]string{
		"tcp": self.TcpStreamPortServices,
		"udp": self.UdpStreamPortServices,
	}
}

func (self *StreamPortServiceConfig) SetDefaultStreamPortServices(defaults *StreamPortServiceConfig) {
	for port, service := range defaults.TcpStreamPortServices {
		if _, ok := self.TcpStreamPortServices[port]; !ok {
			if self.TcpStreamPortServices == nil {
				self.TcpStreamPortServices = map[int]string{}
			}
			self.TcpStreamPortServices[port] = service
		}
	}
	for port, service := range defaults.UdpStreamPortServices {
		if _, ok := self.UdpStreamPortServices[port]; !ok {
			if self.UdpStreamPortServices == nil {
				self.UdpStreamPortServices = map[int]string{}
			}
			self.UdpStreamPortServices[port] = service
		}
	}
}

// ForwardPortConfig declares public aliases for load-balancer service ports.
// The map key is the port received on the interface and the value is the
// logical lb service port. warpctl resolves that service port to the active
// internal binding for a host-networked lb (or the container service port for
// an isolated lb). Targets remain ordinary stream service ports so NGINX owns
// PPv2 emission and backend selection; warpctl owns only the scoped DNAT.
// Forward aliases are published on both address families.
type ForwardPortConfig struct {
	TcpForwardPorts map[int]int `yaml:"tcp_forward_ports,omitempty"`
	UdpForwardPorts map[int]int `yaml:"udp_forward_ports,omitempty"`
}

func (self *ForwardPortConfig) AllForwardPorts() map[string]map[int]int {
	return map[string]map[int]int{
		"tcp": self.TcpForwardPorts,
		"udp": self.UdpForwardPorts,
	}
}

// a port can be either:
//   - <int port>
//   - <int port>+<int n>, where n is the number of additional consecutive ports starting at the int value
//     note that <i>+0 is the same as <i>
//   - <int port>-<int port> an inclusive range
type PortConfig struct {
	PortSpecs []string `yaml:"ports,omitempty"`
	// FIXME this is not used
	// UdpPortSpecs []string `yaml:"udp_ports,omitempty"`
	TcpStreamPortSpecs []string `yaml:"tcp_stream_ports,omitempty"`
	UdpStreamPortSpecs []string `yaml:"udp_stream_ports,omitempty"`
}

func (self *PortConfig) AllPorts() map[string][]int {
	return map[string][]int{
		"tcp": self.TcpPorts(),
		"udp": self.UdpPorts(),
	}
}

func (self *PortConfig) Ports() []int {
	return self.TcpPorts()
}

func (self *PortConfig) TcpPorts() []int {
	return append(
		self.HttpTcpPorts(),
		self.StreamTcpPorts()...,
	)
}

func (self *PortConfig) UdpPorts() []int {
	return self.StreamUdpPorts()
}

func (self *PortConfig) AllHttpPorts() map[string][]int {
	return map[string][]int{
		"tcp": self.HttpTcpPorts(),
	}
}

func (self *PortConfig) AllStreamPorts() map[string][]int {
	return map[string][]int{
		"tcp": self.StreamTcpPorts(),
		"udp": self.StreamUdpPorts(),
	}
}

func (self *PortConfig) HttpTcpPorts() []int {
	return warp.ExpandPortConfigPorts(self.PortSpecs...)
}

func (self *PortConfig) StreamTcpPorts() []int {
	return warp.ExpandPortConfigPorts(self.TcpStreamPortSpecs...)
}

func (self *PortConfig) StreamUdpPorts() []int {
	return warp.ExpandPortConfigPorts(self.UdpStreamPortSpecs...)
}

type LbConfig struct {
	Interfaces map[string]map[string]*LbBlock `yaml:"interfaces,omitempty"`
	// §13.4's SNI split on every interface of the version (W1). Absent, the
	// lb renders as it did before the split existed.
	TlsSplit *TlsSplitConfig `yaml:"tls_split,omitempty"`
	// see https://github.com/go-yaml/yaml/issues/63
	PortConfig              `yaml:",inline"`
	StreamPortServiceConfig `yaml:",inline"`
	ForwardPortConfig       `yaml:",inline"`
	// Source prefixes, IPv4 or IPv6, whose new tcp flows the lb_alt split
	// hashes by source address and source port (server LBALTOPT2 R16). Their
	// udp flows, and every other source's flows, hash by source address
	// alone, which keeps a client on one block for TLS resumption and
	// resident locality. Meant for our own public block: the proxy's hosted
	// DeviceLocals reach the lb_alt fronts through our routers' NAT from one
	// or two of its addresses, so address hashing puts all of them in one or
	// two buckets, and they are pinned to H1, so their flows are all tcp.
	// Udp stays on the address hash: a QUIC flow from the block whose NAT
	// port changes, or whose conntrack entry expires, would otherwise reach
	// another block, which does not know its connection. Empty, the default,
	// hashes every flow by its source address alone. Each lb_alt interface's
	// lb unit carries the list (warpctl's --lbaltporthash), so a change
	// restarts only those units. See ParseLbAltPortHashSources.
	LbAltPortHashSources []string `yaml:"lb_alt_port_hash_sources,omitempty"`
	// Whether TCP 53 joins UDP 53 on every lb_alt interface that publishes
	// UDP 53, served by connect's dns sockets to the zone's edge role alone
	// (sidecar DESIGN §19.5's W9; owner decision 808). Off, the default,
	// renders and publishes exactly what it did before W9. On, each connect
	// generation's route file names listen.dns_port, each lb_alt lb unit
	// carries --lbaltdnstcp=true, and the routers open TCP 53 beside UDP 53.
	// Turn it on only once every connect block runs a release whose front
	// reads listen.dns_port: an older connect refuses a route file naming it,
	// so its next generation fails to start and its deploy reverts. See
	// LbAltDnsTcp.
	LbAltDnsTcp bool `yaml:"lb_alt_dns_tcp,omitempty"`
}

// The tls edge's service name (§13.5, §19 W7), whose stream ports are only
// these, and which takes the split's names when no other service is named.
const TlsEdgeService = "tlsedge"

// The outbound mail edge's service name (sidecar DESIGN §14.9, §19.4): the
// one sidecar service that sends from its hosts' lb addresses by fwmark.
const SmtpEdgeService = "smtpedge"

// The services that may ask for CAP_NET_ADMIN, which SO_MARK needs: proxy,
// for its egress, and the outbound mail edge, which source-routes each dial
// by its sending address's mark (sidecar DESIGN §19.4,
// plan-OPS-small-readings #14). Every other service is refused it, by the
// loader and again by `warpctl service run`.
var capNetAdminServices = []string{"proxy", SmtpEdgeService}

// Whether a service is one of the few that may hold CAP_NET_ADMIN.
func MayRequestCapNetAdmin(service string) bool {
	return slices.Contains(capNetAdminServices, service)
}

// The connect service's name: the lb_alt front, whose blocks run the zone's edge
// role, dnsedge, and sign through their host's dns signer (sidecar DESIGN §12.6,
// owner decisions 808 and 809).
const ConnectService = lbAltConnectService

// The prefix of each edge host's dns signer service, dnssigner-<host> (sidecar
// DESIGN §19.4's dns row, §19.11; owner decision 809): one host-pinned service a
// host, so a release deploys the signers one host at a time.
const DnsSignerServicePrefix = "dnssigner-"

// The prefix of the zone's signing key files, the current ZSK (dns-zsk.private)
// and any other of its kin, which a dns signer alone mounts (sidecar DESIGN
// §12.6's keys; owner decision 809).
const DnsZskSecretFilePrefix = "dns-zsk"

// The mount key of the run directory (sidecar DESIGN §19.5's W12): one host
// directory beside vault, config, site, docker and data, which holds the dns
// signer's socket.
const RunMount = "run"

// Whether a service is an edge host's dns signer: dnssigner-<host>, with a host.
func IsDnsSignerService(service string) bool {
	host, ok := strings.CutPrefix(service, DnsSignerServicePrefix)
	return ok && host != ""
}

// Whether a service may mount the run directory: the dns signers, which bind their
// socket there, and connect, whose blocks sign through it. Every other service is
// refused it, by the loader and again by `warpctl service run`.
func MayMountRun(service string) bool {
	return service == ConnectService || IsDnsSignerService(service)
}

// Whether a service may mount a secret file: a ZSK file reaches a dns signer alone,
// whose scoped secrets resolve from the signer-only home outside the vault tree.
// Every other file any service may name. The loader refuses the rest, and
// `warpctl service run` refuses it again.
func MayMountSecretFile(service string, secretFile string) bool {
	if strings.HasPrefix(secretFile, DnsZskSecretFilePrefix) {
		return IsDnsSignerService(service)
	}
	return true
}

// The ports the tls edge takes (owner decisions 34, 121; R-TLS-9): 443
// through the split, the rest unsplit as tcp_stream_port_services.
var TlsEdgePorts = []int{443, 5671, 8443, 8883}

// §13.4's SNI split (W1, owner decision 34; D-TLS-2): a stream server takes
// TCP 443 on every interface ahead of the http servers and reads the
// ClientHello's SNI without terminating it. A name under a root goes, with
// PROXY v1, to the tls edge's 443 stream, unless it is the root itself or a
// platform name the http servers serve there; every other name, and a hello
// with none, goes with PROXY v1 to the http servers, which now listen on a
// unix socket and restore the visitor's address from PROXY (realip). Port 80
// gains a redirect for the roots' names. H3 keeps UDP 443 (D-TLS-10).
type TlsSplitConfig struct {
	// The zones whose names go to the tls edge, `*.<root>`: lowercase DNS
	// names, none under another.
	Roots []string `yaml:"roots,omitempty"`
	// The service whose tcp stream port 443 takes those names. It declares
	// 443 in tcp_stream_ports and no tcp_stream_port_services entry claims
	// 443, since the split's stream server listens there. Unset: tlsedge.
	Service string `yaml:"service,omitempty"`
	// The split stream server's proxy_buffer_size, which §13.4's gate sizes,
	// written as memory_limit is (16kib). Unset: nginx's own, 16k.
	ProxyBufferSize string `yaml:"proxy_buffer_size,omitempty"`
	// The tls edge's ClientHello bounds, which the split applies first. Set
	// them to config/<env>/tlsedge.yml's client_hello, so the lb never passes
	// a hello the edge would refuse. Unset: §13.5's 10 s and 16,384 bytes.
	ClientHello *TlsSplitClientHello `yaml:"client_hello,omitempty"`
}

// The ClientHello bounds of the split, in tlsedge.yml's client_hello shape.
type TlsSplitClientHello struct {
	// preread_timeout: the most a hello may take to arrive.
	TimeoutSeconds int `yaml:"timeout_s,omitempty"`
	// preread_buffer_size: the most a hello may take, record headers
	// included, as tlsedge counts max_bytes.
	MaxBytes int `yaml:"max_bytes,omitempty"`
}

// The service that takes the split's names.
func (self *TlsSplitConfig) GetService() string {
	if self.Service != "" {
		return self.Service
	}
	return TlsEdgeService
}

// The roots, lowercase and without a trailing dot, in the order written.
func (self *TlsSplitConfig) GetRoots() []string {
	roots := []string{}
	for _, root := range self.Roots {
		roots = append(roots, strings.TrimSuffix(strings.ToLower(root), "."))
	}
	return roots
}

// proxy_buffer_size in bytes, 0 when unset.
func (self *TlsSplitConfig) GetProxyBufferByteCount() (int64, error) {
	if self.ProxyBufferSize == "" {
		return 0, nil
	}
	return warp.ParseByteCount(self.ProxyBufferSize)
}

// preread_timeout in seconds.
func (self *TlsSplitConfig) GetClientHelloTimeoutSeconds() int {
	if self.ClientHello != nil && self.ClientHello.TimeoutSeconds != 0 {
		return self.ClientHello.TimeoutSeconds
	}
	return DefaultServicesSettings().TlsSplitClientHelloTimeoutSeconds
}

// preread_buffer_size in bytes.
func (self *TlsSplitConfig) GetClientHelloMaxBytes() int {
	if self.ClientHello != nil && self.ClientHello.MaxBytes != 0 {
		return self.ClientHello.MaxBytes
	}
	return DefaultServicesSettings().TlsSplitClientHelloMaxByteCount
}

type ServiceConfig struct {
	CorsOrigins     []string          `yaml:"cors_origins,omitempty"`
	CorsOriginsFrom string            `yaml:"cors_origins_from,omitempty"`
	Status          string            `yaml:"status,omitempty"`
	HiddenPrefixes  []string          `yaml:"hidden_prefixes,omitempty"`
	ExposeAliases   []string          `yaml:"expose_aliases,omitempty"`
	RedirectAliases map[string]string `yaml:"redirect_aliases,omitempty"`
	ExposeDomains   []string          `yaml:"expose_domains,omitempty"`
	// dns-only public names: `warpctl dns` publishes them, and no lb serves
	// them, so they have no certificate or server name. A host-pinned,
	// unexposed service (the alt service) resolves them straight to the
	// interface addresses of its hosts. The lb_alt service resolves them to
	// the lb interfaces lb_alt is in effect on (server/LBALT.md D14): an alias
	// of <env>-lb when every member of the lb set is lb_alt, otherwise a
	// weighted set over the lb_alt members with their dns weights and health
	// checks, and nothing while no member is lb_alt; each of its -v4 or -v6
	// names must come with the name it narrows, which it aliases in one
	// family. A name ending in -v4 or -v6 before the domain carries one
	// address family. No other service may declare these; an lb service names
	// its aliases in expose_aliases. Each name has one owner: no two services
	// list it, and no service also serves it as an expose alias, expose
	// domain or redirect alias.
	DnsAliases []string `yaml:"dns_aliases,omitempty"`
	Exposed    *bool    `yaml:"exposed,omitempty"`
	LbExposed  *bool    `yaml:"lb_exposed,omitempty"`
	Websocket  *bool    `yaml:"websocket,omitempty"`
	Streamable *bool    `yaml:"streamable,omitempty"`
	// service-relative path patterns whose request body the lb streams
	// through to the service as it arrives, while every other path of the
	// service keeps the buffered default, which the lb can retry on a
	// sibling block. The syntax is the api router's route pattern: a regex
	// matched against the whole service-relative path (implicitly anchored
	// at both ends), beginning with /. The lb marks a streamed request with
	// `X-UR-Request-Buffering: off`. Redundant with `streamable`, which
	// streams every path.
	StreamablePaths []string `yaml:"streamable_paths,omitempty"`
	Stateful        *bool    `yaml:"stateful,omitempty"`
	Hosts           []string `yaml:"hosts,omitempty"`
	// the service's lb_alt default (server/LBALT.md D2): true fronts every
	// non-transparent lb interface of the hosts the service is placed on
	// with the service's own blocks in place of an nginx lb, unless the
	// interface overrides it (LbBlock.LbAlt). A declared false still names
	// the service as the lb_alt service with the default off, so an
	// interface override can turn single interfaces on under it; nil means
	// absent. Only connect may declare it, and once any version of the file
	// declares it, the service lists 443 as no http or tcp stream port in any
	// version, since its front's tls socket takes that port. See lbalt.go.
	LbAlt *bool `yaml:"lb_alt,omitempty"`
	// public udp ports the service owns directly on each host it is pinned to.
	// warp allocates a host port per entry exactly as it does for `ports`, so the
	// container reads the mapping from WARP_PORTS and binds only the allocated
	// port, while the public port reaches it through the same interface dnat warp
	// applies to the lb. Only a host-pinned service (`hosts`) may declare these.
	ExternalUdpPorts []int `yaml:"external_udp_ports,omitempty"`
	// public udp ports aliased to one of the service's external_udp_ports on
	// the same interface dnat, e.g. 53: 4053 so whodis answers on the
	// standard dns port. This is the block's own rewrite, the same mechanism
	// as the lb's udp_forward_ports, on both address families. The router in
	// front only admits the public port. Only a host-pinned service may
	// declare these.
	ExternalUdpForwardPorts map[int]int `yaml:"external_udp_forward_ports,omitempty"`
	// public tcp ports the service owns directly on each host it is pinned to,
	// the tcp twin of external_udp_ports (W9): the same allocation, the same
	// interface dnat and the same router rule, e.g. tcp 53 on a dns edge, whose
	// udp 53 is an external_udp_ports entry of the same service port. Only a
	// host-pinned service on a transparent interface may declare these. There
	// are no tcp aliases.
	ExternalTcpPorts []int `yaml:"external_tcp_ports,omitempty"`
	// service ports whose allocated external port the router in front of a
	// transparent lb interface opens to the public, named for the firewall
	// rule descriptions (e.g. 8080: socks). Every allocated external port is
	// dnated on the interface whether or not it is listed here; the list is
	// what the router lets through. Only a host-pinned service (`hosts`) may
	// declare these, and each port must be one of its `ports`.
	PublicPorts map[int]string    `yaml:"public_ports,omitempty"`
	EnvVars     map[string]string `yaml:"env_vars,omitempty"`
	Mount       map[string]string `yaml:"mount,omitempty"`
	CapNetAdmin bool              `yaml:"cap_net_admin,omitempty"`
	User        string            `yaml:"user,omitempty"`
	SecretFiles []string          `yaml:"secret_files,omitempty"`
	Blocks      []map[string]int  `yaml:"blocks,omitempty"`
	Keepalive   *Keepalive        `yaml:"keepalive,omitempty"`
	MemoryLimit string            `yaml:"memory_limit,omitempty"`
	Cores       int               `yaml:"cores,omitempty"`
	// settings of single blocks that replace the service's own, keyed by
	// block, e.g. a GOMAXPROCS a/b on one block (`g4: {cores: 10}`). A block
	// without an entry keeps every service setting. See BlockOverride.
	BlockOverrides map[string]*BlockOverride `yaml:"block_overrides,omitempty"`
	// settings of single hosts that replace the service's own, keyed by the
	// host as `hosts` lists it, e.g. a host-pinned service placed beside one
	// lb interface of an edge with more memory there
	// (`edge-7.example.com: {interface: eno2np1, memory_limit: 28GiB}`). A host
	// without an entry keeps every service setting. See HostOverride.
	HostOverrides map[string]*HostOverride `yaml:"host_overrides,omitempty"`
	RateLimit     *RateLimit               `yaml:"rate_limit,omitempty"`
	// exact routes of the service that the lb limits with a per-address
	// zone of their own instead of its interface's shared `rate_limit`.
	// See RouteRateLimit.
	RouteRateLimits []*RouteRateLimit `yaml:"route_rate_limits,omitempty"`
	// the per-address limit of the service as a whole, which the lb counts in
	// a zone of its own instead of its interface's shared `rate_limit`. See
	// ServiceRateLimit.
	ServiceRateLimit *ServiceRateLimit `yaml:"service_rate_limit,omitempty"`
	// no log may hold the query string of a request to this service. The lb
	// logs every request, on every host, by its method, path and protocol
	// alone, so this changes nothing in its config.
	LogUri bool `yaml:"log_uri,omitempty"`
	// path prefixes of the service the lb serves only to the sources it
	// lists, answering every other source 403. See InternalRoutes.
	InternalRoutes *InternalRoutes `yaml:"internal_routes,omitempty"`
	// exact routes of the service whose request bodies the lb reads with a
	// body buffer or stall timeout of their own instead of the server-wide
	// ones. See RouteRequestBody.
	RouteRequestBodies []*RouteRequestBody `yaml:"route_request_bodies,omitempty"`
	// exact service-relative paths, each beginning with /, whose successful
	// (2xx) answers on the service's hosts the lb writes no access log line
	// for. Every other answer on them, an lb refusal or an upstream error
	// included, and every answer on the service's other routes is still
	// logged. This is for routes so busy that their successes are most of the
	// access log, such as the api's /connect/control and /hello. The path is
	// matched exactly against the request's normalized uri, so a route behind
	// a hidden route prefix keeps its lines.
	NoSuccessAccessLog []string `yaml:"no_success_access_log,omitempty"`
	// see https://github.com/go-yaml/yaml/issues/63
	PortConfig `yaml:",inline"`
}

// One block's replacements for its service's settings. A setting the entry
// leaves unset keeps the service's value. warpctl applies them when it
// generates the block's unit (`service create-units`), so they reach the hosts
// with the unit, and every later deploy of the block keeps them until the unit
// is regenerated without them. An entry must set at least one setting: the
// services config is parsed leniently, so a misspelled key would otherwise
// leave an override that silently changes nothing.
type BlockOverride struct {
	// the block's core limit, the container's GOMAXPROCS (`--core-limit`),
	// in place of the service's `cores`. Unset (0) keeps the service's cores.
	Cores int `yaml:"cores,omitempty"`
}

// The core limit the block's unit carries: the block's override when it sets
// one, else the service's cores. 0 means no limit.
func (self *ServiceConfig) GetBlockCores(block string) int {
	if blockOverride := self.BlockOverrides[block]; blockOverride != nil && 0 < blockOverride.Cores {
		return blockOverride.Cores
	}
	return self.Cores
}

// One host's replacements for its service's settings (server
// proxy/UNIFYPROXY.md). A setting the entry leaves unset keeps the service's
// value. As with block overrides, warpctl applies them when it generates the
// host's units, and an entry must set at least one setting.
type HostOverride struct {
	// the lb interface of the host the service's units sit behind, beside
	// the interface's front rather than behind it. On that host the service
	// gets the units of the interface (`<service>-<interface>`), with its
	// routing table, docker network and fwmark, exactly as on a transparent
	// interface, and no plain units. The host's lb fronts (nginx and lb_alt)
	// leave the service out, the router in front opens its public_ports on
	// the interface, and the host's top level expose aliases resolve to the
	// interface's addresses only. It must be a non-transparent lb interface
	// of a host with no transparent interface.
	Interface string `yaml:"interface,omitempty"`
	// the container memory limit on this host (`--memory-limit`), in place
	// of the service's `memory_limit`
	MemoryLimit string `yaml:"memory_limit,omitempty"`
	// the core limit on this host (`--core-limit`), in place of the
	// service's `cores`. A block's override of cores still wins for that
	// block.
	Cores int `yaml:"cores,omitempty"`
}

// The host's override of the service's settings, or nil.
func (self *ServiceConfig) GetHostOverride(host string) *HostOverride {
	if self == nil {
		return nil
	}
	return self.HostOverrides[host]
}

// The lb interface of the host the service's units sit beside
// (HostOverride.Interface), or "" when the host has none for the service.
func (self *ServiceConfig) HostInterface(host string) string {
	if hostOverride := self.GetHostOverride(host); hostOverride != nil {
		return hostOverride.Interface
	}
	return ""
}

// The memory limit of the service's containers on the host: the host's
// override when it sets one, else the service's. 0 means no limit.
func (self *ServiceConfig) HostMemoryLimitBytes(host string) int64 {
	if hostOverride := self.GetHostOverride(host); hostOverride != nil && hostOverride.MemoryLimit != "" {
		memoryLimit, err := warp.ParseByteCount(hostOverride.MemoryLimit)
		if err != nil {
			panic(err)
		}
		return memoryLimit
	}
	return self.MemoryLimitBytes()
}

// The core limit the block's unit carries on the host: the block's override
// when it sets one, else the host's, else the service's cores. 0 means no
// limit.
func (self *ServiceConfig) GetHostBlockCores(host string, block string) int {
	if blockOverride := self.BlockOverrides[block]; blockOverride != nil && 0 < blockOverride.Cores {
		return blockOverride.Cores
	}
	if hostOverride := self.GetHostOverride(host); hostOverride != nil && 0 < hostOverride.Cores {
		return hostOverride.Cores
	}
	return self.Cores
}

// The lb interface of the host that a service's host override places the
// service beside, or "" when no service has one there. Validation keeps every
// such override on one host to the same interface (validateHostOverrides).
func HostBesideInterface(version *ServicesConfigVersion, host string) string {
	if version == nil {
		return ""
	}
	orderedServices := maps.Keys(version.Services)
	sort.Strings(orderedServices)
	for _, service := range orderedServices {
		if interfaceName := version.Services[service].HostInterface(host); interfaceName != "" {
			return interfaceName
		}
	}
	return ""
}

// Checks a service's `block_overrides`: each names one of the service's
// blocks and sets at least one setting, with no negative value. A cores
// override is refused while the service's env_vars set GOMAXPROCS, since the
// container takes the env var over the unit's core limit and the override
// would silently change nothing.
func validateBlockOverrides(serviceConfig *ServiceConfig) error {
	blocks := []string{}
	for _, blockWeights := range serviceConfig.Blocks {
		blocks = append(blocks, maps.Keys(blockWeights)...)
	}
	sort.Strings(blocks)
	blocks = slices.Compact(blocks)
	overrideBlocks := maps.Keys(serviceConfig.BlockOverrides)
	sort.Strings(overrideBlocks)
	for _, block := range overrideBlocks {
		blockOverride := serviceConfig.BlockOverrides[block]
		if !slices.Contains(blocks, block) {
			return fmt.Errorf("block override %q names none of the service's blocks %v", block, blocks)
		}
		if blockOverride == nil {
			return fmt.Errorf("block override %q sets nothing", block)
		}
		if blockOverride.Cores < 0 {
			return fmt.Errorf("block override %q has negative cores %d", block, blockOverride.Cores)
		}
		if blockOverride.Cores == 0 {
			return fmt.Errorf("block override %q sets nothing (cores is the only block setting)", block)
		}
		if _, ok := serviceConfig.EnvVars["GOMAXPROCS"]; ok {
			return fmt.Errorf("block override %q sets cores, but the service's env_vars set GOMAXPROCS, which the container takes over the core limit", block)
		}
	}
	return nil
}

// One exact route of an lb service whose requests the lb counts in a
// per-address zone of their own, at their own rate and burst, instead of in
// the interface's shared per-address `rate_limit` zone. The route's zone is
// keyed like the shared one, so the `exclude_subnets` stay exempt. The
// route's requests no longer spend the shared budget of their address, and
// the rest of the service no longer spends the route's. The lb answers a
// refused request 429, as it does for the shared zone, and the interface's
// `net_connections` cap still applies.
//
// This is for a route whose legitimate per-address rate is far above every
// other route's, such as the api's `/connect/control`, which carries one
// request per contract: the service applies the authoritative per-client
// limit, and the route's lb limit is the per-address backstop against a
// flood.
type RouteRateLimit struct {
	// the exact service-relative path, beginning with /. The lb matches it
	// exactly behind each of the service's route prefixes.
	Path string `yaml:"path,omitempty"`
	// as in RateLimit, requests_per_minute wins over requests_per_second
	RequestsPerSecond int `yaml:"requests_per_second,omitempty"`
	RequestsPerMinute int `yaml:"requests_per_minute,omitempty"`
	// the requests over the rate the zone admits at once; unset (0) admits
	// none
	Burst int `yaml:"burst,omitempty"`
}

// The nginx `rate` of the route's zone, e.g. 12000r/m.
func (self *RouteRateLimit) NginxRate() string {
	if 0 < self.RequestsPerMinute {
		return fmt.Sprintf("%dr/m", self.RequestsPerMinute)
	}
	return fmt.Sprintf("%dr/s", self.RequestsPerSecond)
}

// The name of the route's nginx zone: the service, then the path with every
// character other than a letter or digit as _, e.g.
// route_api_connect_control for /connect/control of the api.
func RouteRateLimitZoneName(service string, path string) string {
	name := strings.Map(func(r rune) rune {
		if ('a' <= r && r <= 'z') || ('A' <= r && r <= 'Z') || ('0' <= r && r <= '9') {
			return r
		}
		return '_'
	}, strings.TrimPrefix(path, "/"))
	return fmt.Sprintf("route_%s_%s", service, name)
}

// an exact path of unreserved url path characters, so it needs no quoting or
// escaping in an nginx location or proxy_pass, with no empty segment
var routeRateLimitPathRegex = regexp.MustCompile(`^(/[A-Za-z0-9._~-]+)+$`)

// ValidateRouteRateLimits checks a service's `route_rate_limits`: exact
// paths, each listed once and with a zone name of its own, none a dot
// segment or the generated status route, a positive rate and a nonnegative
// burst.
func ValidateRouteRateLimits(service string, serviceConfig *ServiceConfig) error {
	paths := map[string]bool{}
	zoneNames := map[string]string{}
	for _, routeRateLimit := range serviceConfig.RouteRateLimits {
		if routeRateLimit == nil {
			return fmt.Errorf("route_rate_limits has an empty entry")
		}
		path := routeRateLimit.Path
		if !routeRateLimitPathRegex.MatchString(path) {
			return fmt.Errorf("route rate limit path %q is not an exact path of unreserved characters beginning with /", path)
		}
		for _, segment := range strings.Split(path[1:], "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("route rate limit path %q has a dot segment", path)
			}
		}
		if path == "/status" && serviceConfig.IsStandardStatus() {
			return fmt.Errorf("route rate limit path %q is the service's generated status route", path)
		}
		if paths[path] {
			return fmt.Errorf("route rate limit path %q is listed more than once", path)
		}
		paths[path] = true
		zoneName := RouteRateLimitZoneName(service, path)
		if otherPath, ok := zoneNames[zoneName]; ok {
			return fmt.Errorf("route rate limit paths %q and %q share the zone name %s", otherPath, path, zoneName)
		}
		zoneNames[zoneName] = path
		if routeRateLimit.RequestsPerMinute < 0 || routeRateLimit.RequestsPerSecond < 0 {
			return fmt.Errorf("route rate limit %q has a negative rate", path)
		}
		if routeRateLimit.RequestsPerMinute == 0 && routeRateLimit.RequestsPerSecond == 0 {
			return fmt.Errorf("route rate limit %q has no rate (requests_per_minute or requests_per_second)", path)
		}
		if routeRateLimit.Burst < 0 {
			return fmt.Errorf("route rate limit %q has a negative burst", path)
		}
	}
	return nil
}

// The limit of a whole lb service, whose requests the lb counts in one
// per-address zone of their own, at their own rate and burst, instead of in
// the interface's shared per-address `rate_limit` zone. The zone is keyed like
// the shared one, so the `exclude_subnets` and the lb's status paths stay
// exempt. The lb answers a refused request 429, as it does for the shared
// zone, and the interface's `net_connections` cap still applies.
//
// A route is counted once: one listed in the service's `route_rate_limits`
// spends its own zone and not this one. The zone covers what the service's
// own hosts serve; a request through the lb hosts' /by/ routes stays in the
// shared zone.
//
// This is for a service whose every route legitimately runs above the shared
// limit, such as evs, where one client's push is many requests. The service
// applies the authoritative limits, and this is the per-address backstop
// against a flood.
type ServiceRateLimit struct {
	RequestsPerMinute int `yaml:"requests_per_minute,omitempty"`
	// zero or unset allows no burst, so a request sooner than the rate's
	// interval after the last one is refused
	Burst int `yaml:"burst,omitempty"`
}

// The nginx `rate` of the service's zone, e.g. 3000r/m.
func (self *ServiceRateLimit) NginxRate() string {
	return fmt.Sprintf("%dr/m", self.RequestsPerMinute)
}

// The name of the service's nginx zone, e.g. service_evs. The prefix keeps it
// apart from each route_<service>_<path> zone and from the interface's zones.
func ServiceRateLimitZoneName(service string) string {
	return fmt.Sprintf("service_%s", service)
}

// ValidateServiceRateLimit checks a service's `service_rate_limit`: a positive
// rate, a nonnegative burst, and a service the lb has http server blocks for,
// since a limit on any other would quietly limit nothing.
func ValidateServiceRateLimit(serviceConfig *ServiceConfig) error {
	serviceRateLimit := serviceConfig.ServiceRateLimit
	if serviceRateLimit == nil {
		return nil
	}
	if serviceRateLimit.RequestsPerMinute < 0 {
		return fmt.Errorf("service rate limit has a negative rate")
	}
	if serviceRateLimit.RequestsPerMinute == 0 {
		return fmt.Errorf("service rate limit has no rate (requests_per_minute)")
	}
	if serviceRateLimit.Burst < 0 {
		return fmt.Errorf("service rate limit has a negative burst")
	}
	if !serviceConfig.IsExposed() || !slices.Contains(serviceConfig.HttpTcpPorts(), 80) {
		return fmt.Errorf("service rate limit is on a service the lb serves no http server block for (exposed, with port 80)")
	}
	return nil
}

// ValidateNoSuccessAccessLog checks a service's `no_success_access_log`:
// exact paths of unreserved characters, as route_rate_limits takes them, none
// a dot segment, each listed once. A pattern or a dot segment never equals a
// request's normalized uri, so the route it was meant to quiet would stay in
// the log.
func ValidateNoSuccessAccessLog(serviceConfig *ServiceConfig) error {
	paths := map[string]bool{}
	for _, path := range serviceConfig.NoSuccessAccessLog {
		if !routeRateLimitPathRegex.MatchString(path) {
			return fmt.Errorf("no_success_access_log path %q is not an exact path of unreserved characters beginning with /", path)
		}
		for _, segment := range strings.Split(path[1:], "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("no_success_access_log path %q has a dot segment", path)
			}
		}
		if paths[path] {
			return fmt.Errorf("no_success_access_log path %q is listed more than once", path)
		}
		paths[path] = true
	}
	return nil
}

// One exact route of an lb service whose request body the lb reads with a
// body buffer or stall timeout of its own instead of the server-wide ones
// (RequestBodySettings). The lb renders the route as an exact location in
// every server and behind every route prefix that proxies the service, which
// nginx selects over each prefix and regex location, so the values apply to
// this route alone. A value the entry leaves unset keeps the server-wide one.
//
// client_body_timeout bounds the wait between two reads of the body, not the
// whole body: an upload that keeps sending, however slowly, is never cut by
// it, and one that stalls for longer is dropped (408). client_body_buffer_size
// is the memory the lb reads a body into before it spills to a temp file.
// nginx allocates it per in-flight request before the service authenticates
// anything: http/1.1 and http/2 up to it (http/1.1 a quarter more), less for
// a smaller declared body, and http/3 all of it. It is also the http/2
// receive window of the route's uploads, but only when the route streams its
// body (`streamable`, `streamable_paths`): for a buffered body nginx lifts
// the stream's flow control once it starts reading, so a larger buffer does
// not speed up a buffered route's uploads.
type RouteRequestBody struct {
	// the exact service-relative path, beginning with /, as route_rate_limits
	// takes it. The lb matches it exactly behind each of the service's route
	// prefixes.
	Path string `yaml:"path,omitempty"`
	// the route's nginx client_body_buffer_size, a byte count as memory_limit
	// takes it, e.g. 1mib
	ClientBodyBufferSize string `yaml:"client_body_buffer_size,omitempty"`
	// the route's nginx client_body_timeout, a duration of whole seconds, e.g.
	// 60s
	ClientBodyTimeout string `yaml:"client_body_timeout,omitempty"`
}

// The route's body buffer in bytes, 0 when the entry leaves it unset.
func (self *RouteRequestBody) ClientBodyBufferSizeBytes() (int64, error) {
	if self.ClientBodyBufferSize == "" {
		return 0, nil
	}
	clientBodyBufferSize, err := warp.ParseByteCount(self.ClientBodyBufferSize)
	if err != nil {
		return 0, fmt.Errorf("client_body_buffer_size %q is not a byte count such as 1mib", self.ClientBodyBufferSize)
	}
	return clientBodyBufferSize, nil
}

// The route's stall timeout, 0 when the entry leaves it unset. nginx is
// given whole seconds, so a fraction of a second is refused rather than
// rounded.
func (self *RouteRequestBody) ClientBodyTimeoutDuration() (time.Duration, error) {
	if self.ClientBodyTimeout == "" {
		return 0, nil
	}
	clientBodyTimeout, err := time.ParseDuration(self.ClientBodyTimeout)
	if err != nil {
		return 0, fmt.Errorf("client_body_timeout %q is not a duration such as 60s", self.ClientBodyTimeout)
	}
	if clientBodyTimeout%time.Second != 0 {
		return 0, fmt.Errorf("client_body_timeout %q is not a whole number of seconds", self.ClientBodyTimeout)
	}
	return clientBodyTimeout, nil
}

// How the lb reads request bodies: the body buffer and stall timeout of its
// http block, which every location inherits, and the most a route may raise
// them to (RouteRequestBody). A route value below the server-wide one is
// refused, since it could only make the route's uploads fail sooner or, when
// streamed over http/2, slower than every other route's.
type RequestBodySettings struct {
	// The server-wide client_body_buffer_size, in bytes; must be positive.
	// 64 KiB bounds what one in-flight body holds before the service has
	// authenticated it. A larger buffered body spills to a temp file at no
	// cost to its upload speed.
	ClientBodyBufferSize int64
	// The server-wide client_body_timeout, the longest the lb waits between
	// two reads of a body before it drops the request (408); must be a
	// positive whole number of seconds. 15 s frees a stalled client's buffer
	// and connection quickly.
	ClientBodyTimeout time.Duration
	// The largest client_body_buffer_size a route may set, in bytes. 1 MiB
	// lets a streamed http/2 upload carry about 11 MB/s at a 90 ms round
	// trip, while an address's in-flight requests, which its interface's
	// net_connections caps (each http/2 and http/3 request counts as one),
	// then hold at most that many MiB of lb memory.
	MaxRouteClientBodyBufferSize int64
	// The longest client_body_timeout a route may set. 2 minutes is twice
	// the 60 s the validator's upload route needs (the validator gives up on
	// a 30 s stall itself); a stalled body holds its buffer, connection and
	// net_connections slot this long between reads.
	MaxRouteClientBodyTimeout time.Duration
}

// The lb's request body settings, a new instance on every call.
func DefaultRequestBodySettings() *RequestBodySettings {
	return &RequestBodySettings{
		ClientBodyBufferSize:         64 * 1024,
		ClientBodyTimeout:            15 * time.Second,
		MaxRouteClientBodyBufferSize: 1024 * 1024,
		MaxRouteClientBodyTimeout:    2 * time.Minute,
	}
}

// ValidateRouteRequestBodies checks a service's `route_request_bodies`: a
// service the lb proxies over http (exposed, with service port 80), exact
// paths as route_rate_limits takes them, each listed once and none the
// generated status route, and each entry setting at least one value, which
// must parse and lie between the server-wide value and the route maximum of
// settings. The document is parsed leniently, so an entry that set nothing,
// or a service the lb never proxies, would otherwise leave a route the
// setting silently does not reach.
func ValidateRouteRequestBodies(serviceConfig *ServiceConfig, settings *RequestBodySettings) error {
	if len(serviceConfig.RouteRequestBodies) == 0 {
		return nil
	}
	if !serviceConfig.IsExposed() {
		return fmt.Errorf("route_request_bodies is set, but the lb does not proxy the service (exposed: false)")
	}
	if !slices.Contains(serviceConfig.HttpTcpPorts(), 80) {
		return fmt.Errorf("route_request_bodies is set, but the service has no http port 80, the only service port the lb proxies")
	}
	paths := map[string]bool{}
	for _, routeRequestBody := range serviceConfig.RouteRequestBodies {
		if routeRequestBody == nil {
			return fmt.Errorf("route_request_bodies has an empty entry")
		}
		path := routeRequestBody.Path
		if !routeRateLimitPathRegex.MatchString(path) {
			return fmt.Errorf("route request body path %q is not an exact path of unreserved characters beginning with /", path)
		}
		for _, segment := range strings.Split(path[1:], "/") {
			if segment == "." || segment == ".." {
				return fmt.Errorf("route request body path %q has a dot segment", path)
			}
		}
		if path == "/status" && serviceConfig.IsStandardStatus() {
			return fmt.Errorf("route request body path %q is the service's generated status route", path)
		}
		if paths[path] {
			return fmt.Errorf("route request body path %q is listed more than once", path)
		}
		paths[path] = true

		if routeRequestBody.ClientBodyBufferSize == "" && routeRequestBody.ClientBodyTimeout == "" {
			return fmt.Errorf("route request body %q sets nothing (client_body_buffer_size or client_body_timeout)", path)
		}
		clientBodyBufferSize, err := routeRequestBody.ClientBodyBufferSizeBytes()
		if err != nil {
			return fmt.Errorf("route request body %q: %w", path, err)
		}
		if routeRequestBody.ClientBodyBufferSize != "" && (clientBodyBufferSize < settings.ClientBodyBufferSize || settings.MaxRouteClientBodyBufferSize < clientBodyBufferSize) {
			return fmt.Errorf(
				"route request body %q client_body_buffer_size %q is outside %s..%s (the server-wide size up to the route maximum)",
				path,
				routeRequestBody.ClientBodyBufferSize,
				warp.ByteCountHumanReadable(settings.ClientBodyBufferSize),
				warp.ByteCountHumanReadable(settings.MaxRouteClientBodyBufferSize),
			)
		}
		clientBodyTimeout, err := routeRequestBody.ClientBodyTimeoutDuration()
		if err != nil {
			return fmt.Errorf("route request body %q: %w", path, err)
		}
		if routeRequestBody.ClientBodyTimeout != "" && (clientBodyTimeout < settings.ClientBodyTimeout || settings.MaxRouteClientBodyTimeout < clientBodyTimeout) {
			return fmt.Errorf(
				"route request body %q client_body_timeout %q is outside %s..%s (the server-wide timeout up to the route maximum)",
				path,
				routeRequestBody.ClientBodyTimeout,
				settings.ClientBodyTimeout,
				settings.MaxRouteClientBodyTimeout,
			)
		}
	}
	return nil
}

// ResolveCorsOrigins returns the effective allowlist for service. A service can
// inherit another service's list so related browser surfaces cannot drift.
func (self *ServicesConfigVersion) ResolveCorsOrigins(service string) ([]string, error) {
	visited := map[string]bool{}
	currentService := service
	for {
		if visited[currentService] {
			return nil, fmt.Errorf("cors_origins_from cycle at service %q", currentService)
		}
		visited[currentService] = true

		serviceConfig, ok := self.Services[currentService]
		if !ok || serviceConfig == nil {
			return nil, fmt.Errorf("cors origin source service %q does not exist", currentService)
		}
		if serviceConfig.CorsOriginsFrom != "" && 0 < len(serviceConfig.CorsOrigins) {
			return nil, fmt.Errorf("service %q sets both cors_origins and cors_origins_from", currentService)
		}
		if serviceConfig.CorsOriginsFrom == "" {
			return slices.Clone(serviceConfig.CorsOrigins), nil
		}
		currentService = serviceConfig.CorsOriginsFrom
	}
}

func (self *ServiceConfig) GetStatusMode() string {
	if self.Status != "" {
		return self.Status
	}
	return "standard"
}

func (self *ServiceConfig) IsStandardStatus() bool {
	return self.GetStatusMode() == "standard"
}

func (self *ServiceConfig) IsExposed() bool {
	// default true
	return self.Exposed == nil || *self.Exposed
}

func (self *ServiceConfig) IsLbExposed() bool {
	return self.LbExposed == nil || *self.LbExposed
}

func (self *ServiceConfig) IncludesHost(host string) bool {
	return len(self.Hosts) == 0 || slices.Contains(self.Hosts, host)
}

// The block's own public port aliases by protocol, in the shape
// formatForwardPorts and the run worker use. Only udp has them.
func (self *ServiceConfig) AllExternalForwardPorts() map[string]map[int]int {
	forwardPorts := map[string]map[int]int{}
	if 0 < len(self.ExternalUdpForwardPorts) {
		forwardPorts["udp"] = self.ExternalUdpForwardPorts
	}
	return forwardPorts
}

// The public ports the service publishes itself, keyed by port type, tcp and
// udp each present even when empty. These are not lb ports: the lb never
// fronts them and no lb stream mapping refers to them. The returned slices are
// copies so a caller may sort them in place, as the port allocator does.
func (self *ServiceConfig) AllExternalPorts() map[string][]int {
	return map[string][]int{
		"tcp": slices.Clone(self.ExternalTcpPorts),
		"udp": slices.Clone(self.ExternalUdpPorts),
	}
}

func (self *ServiceConfig) GetHiddenPrefix() string {
	prefixes := self.GetHiddenPrefixes()
	if 0 < len(prefixes) {
		return prefixes[0]
	}
	return ""
}

func (self *ServiceConfig) GetHiddenPrefixes() []string {
	return self.HiddenPrefixes
}

func (self *ServiceConfig) IsWebsocket() bool {
	// default false
	return self.Websocket != nil && *self.Websocket
}

func (self *ServiceConfig) IsStreamable() bool {
	// default false
	return self.Streamable != nil && *self.Streamable
}

// GetStreamablePaths returns the service-relative patterns whose request
// body the lb streams; empty when the service buffers every path or, as a
// `streamable` service, streams every path.
func (self *ServiceConfig) GetStreamablePaths() []string {
	return self.StreamablePaths
}

// ValidateStreamablePath checks one `streamable_paths` pattern. It is the
// api router's route pattern syntax, matched against the whole
// service-relative path with the anchors implied, so it begins with /
// rather than ^. It is compiled here as a Go (RE2) regex, which the PCRE
// nginx runs accepts as well; nginx checks the composed location itself
// when the lb loads its config.
func ValidateStreamablePath(streamablePath string) error {
	if !strings.HasPrefix(streamablePath, "/") {
		return fmt.Errorf("streamable path %q must begin with /", streamablePath)
	}
	for _, r := range streamablePath {
		if r < 0x20 || r == 0x7f {
			return fmt.Errorf("streamable path %q contains a control character", streamablePath)
		}
	}
	if _, err := regexp.Compile("^(?:" + streamablePath + ")$"); err != nil {
		return fmt.Errorf("streamable path %q: %w", streamablePath, err)
	}
	return nil
}

func (self *ServiceConfig) IsStateful() bool {
	// default false
	return self.Stateful != nil && *self.Stateful
}

// MemoryLimitBytes parses the MemoryLimit string into a byte count.
// Returns 0 when no limit is set. Panics on an unparseable value.
func (self *ServiceConfig) MemoryLimitBytes() (memoryLimit int64) {
	if self.MemoryLimit == "" {
		return
	}
	var err error
	memoryLimit, err = warp.ParseByteCount(self.MemoryLimit)
	if err != nil {
		panic(err)
	}
	return
}

type LbBlock struct {
	// A transparent ("direct lb") interface runs no lb front: the host's
	// services bind its addresses themselves (their public_ports and
	// external_udp_ports). It is not an lb block, so warpctl gives it no lb
	// deploy target, version record or nginx config. It keeps its routing
	// table, docker network, DNS names and router config, and its unit
	// warp-<env>-lb-<interface> keeps only the interface's policy routing
	// and masquerade in place. The lb front settings (cores,
	// concurrent_clients, expected_connections_per_client, rate_limit,
	// keepalive, dns_weight, external_ports and the stream port services)
	// would apply to nothing there, so they are refused.
	Transparent bool `yaml:"transparent,omitempty"`
	// the interface's lb_alt override (server/LBALT.md D2): nil inherits the
	// lb_alt service's default (ServiceConfig.LbAlt), true turns lb_alt on
	// for the interface, and false keeps it on nginx, which is the
	// single-interface rollback switch. On an lb_alt interface the lb_alt
	// service's blocks own the public ports and no nginx runs, so its lb unit
	// is routing-only like a transparent one. Unlike a transparent interface
	// it stays in DNS, in the edge inventory and in the lb set, and it keeps
	// its lb front settings, which a rollback puts back in use: it is never
	// modeled as transparent. A transparent interface may not set it. See
	// IsLbAltInterface.
	LbAlt *bool `yaml:"lb_alt,omitempty"`
	// the router in front of this interface and the router port the
	// interface is plugged into (ethP). Both or neither: an interface behind
	// a legacy router leaves them unset and gets no generated router config.
	Router          string `yaml:"router,omitempty"`
	RouterInterface string `yaml:"router_interface,omitempty"`
	// the interface's public addresses, as the router in front routes them
	Ipv4 string `yaml:"ipv4,omitempty"`
	Ipv6 string `yaml:"ipv6,omitempty"`
	// custom rewrites the router performs for this host address: public
	// port to a port on the host, IPv4 only since EdgeOS nat is. The router
	// also opens the target port, so a forward exposes the target as much
	// as the public port. Needs `router`.
	RouterTcpForwardPorts map[int]int `yaml:"router_tcp_forward_ports,omitempty"`
	RouterUdpForwardPorts map[int]int `yaml:"router_udp_forward_ports,omitempty"`
	// the weight of this interface's addresses in the `<env>-lb` weighted
	// record sets that `warpctl dns` publishes, 100 when unset; a 1G link
	// behind an EdgeRouter 4 carries 10
	DnsWeight                    int         `yaml:"dns_weight,omitempty"`
	DockerNetwork                string      `yaml:"docker_network,omitempty"`
	ConcurrentClients            int         `yaml:"concurrent_clients,omitempty"`
	ExpectedConnectionsPerClient int         `yaml:"expected_connections_per_client,omitempty"`
	Cores                        int         `yaml:"cores,omitempty"`
	ExternalPorts                map[int]int `yaml:"external_ports,omitempty"`
	RateLimit                    *RateLimit  `yaml:"rate_limit,omitempty"`
	Keepalive                    *Keepalive  `yaml:"keepalive,omitempty"`
	StreamPortServiceConfig      `yaml:",inline"`
}

// GetDnsWeight returns the interface's `<env>-lb` record weight.
func (self *LbBlock) GetDnsWeight() int {
	if self.DnsWeight != 0 {
		return self.DnsWeight
	}
	return DefaultServicesSettings().DnsWeight
}

func (self *LbBlock) GetRateLimit() *RateLimit {
	if self.RateLimit != nil {
		return self.RateLimit
	}
	// rate defaults
	return DefaultRateLimit()
}

type RateLimit struct {
	RequestsPerSecond int      `yaml:"requests_per_second,omitempty"`
	RequestsPerMinute int      `yaml:"requests_per_minute,omitempty"`
	Burst             int      `yaml:"burst,omitempty"`
	Delay             int      `yaml:"delay,omitempty"`
	NetConnections    int      `yaml:"net_connections,omitempty"`
	ExcludeSubnets    []string `yaml:"exclude_subnets,omitempty"`
	// The lb_alt front's limit per verified client or network (server
	// LBALTOPT2 R15): a request carrying a token that verifies is charged
	// identity_requests_per_minute and identity_burst to its identity, and the
	// address limit above, multiplied by identity_address_factor, to its
	// address. Zero identity_requests_per_minute leaves it off. nginx has no
	// such limit, so only the lb_alt route file renders these.
	IdentityRequestsPerMinute int `yaml:"identity_requests_per_minute,omitempty"`
	IdentityBurst             int `yaml:"identity_burst,omitempty"`
	IdentityAddressFactor     int `yaml:"identity_address_factor,omitempty"`
}

func (self *RateLimit) ExcludePrefixes() []netip.Prefix {
	prefixes := []netip.Prefix{}
	for _, subnet := range self.ExcludeSubnets {
		prefix := netip.MustParsePrefix(subnet)
		prefixes = append(prefixes, prefix)
	}
	return prefixes
}

func DefaultRateLimit() *RateLimit {
	return &RateLimit{
		RequestsPerMinute: 120,
		Burst:             120,
		Delay:             30,
	}
}

// see https://nginx.org/en/docs/http/ngx_http_upstream_module.html
type Keepalive struct {
	Keepalive         int    `yaml:"keepalive,omitempty"`
	KeepaliveRequests int    `yaml:"keepalive_requests,omitempty"`
	KeepaliveTime     string `yaml:"keepalive_time,omitempty"`
	KeepaliveTimeout  string `yaml:"keepalive_timeout,omitempty"`
}

func DefaultKeepalive() *Keepalive {
	return &Keepalive{
		Keepalive:         1024,
		KeepaliveRequests: 8192,
		KeepaliveTime:     "15m",
		KeepaliveTimeout:  "1m",
	}
}

// A keepalive as nginx applies it to an upstream: its connections and
// requests, and its times in whole seconds. All of it is 0 when the keepalive
// keeps no connections, since nginx then writes none (warpctl's
// addUpstreamBlocks). Times nginx reads alike, such as 2m and 120s, resolve
// alike, so two of these are equal exactly when nginx would apply the same
// keepalive.
type ResolvedKeepalive struct {
	Connections    int
	Requests       int
	TimeSeconds    int
	TimeoutSeconds int
}

// The keepalive as nginx applies it: the form load's lb_alt check compares,
// and warpctl's lb_alt route render compares and holds. With connections,
// keepalive_time and keepalive_timeout must be nginx times of whole seconds
// (parseNginxTimeSeconds); without, nginx reads neither.
func (self *Keepalive) Resolve() (ResolvedKeepalive, error) {
	none := ResolvedKeepalive{
		Connections:    0,
		Requests:       0,
		TimeSeconds:    0,
		TimeoutSeconds: 0,
	}
	if self.Keepalive <= 0 {
		return none, nil
	}
	timeSeconds, err := parseNginxTimeSeconds(self.KeepaliveTime)
	if err != nil {
		return none, fmt.Errorf("keepalive_time: %w", err)
	}
	timeoutSeconds, err := parseNginxTimeSeconds(self.KeepaliveTimeout)
	if err != nil {
		return none, fmt.Errorf("keepalive_timeout: %w", err)
	}
	return ResolvedKeepalive{
		Connections:    self.Keepalive,
		Requests:       self.KeepaliveRequests,
		TimeSeconds:    timeSeconds,
		TimeoutSeconds: timeoutSeconds,
	}, nil
}

// The whole seconds of an nginx time as a millisecond directive such as
// keepalive_time reads it (nginx's ngx_parse_time): numbers with the units w,
// d, h, m, s and ms, largest first and each at most once, spaces allowed after
// a unit, and a trailing number with no unit counting seconds, as in 15m,
// 1h 30m or 60. Months and years are refused there, as nginx refuses them for
// these directives. A time that is not whole seconds is refused, since the
// lb_alt route file holds seconds.
func parseNginxTimeSeconds(value string) (int, error) {
	total := time.Duration(0)
	add := func(count int64, unit time.Duration) bool {
		if count != 0 && int64(math.MaxInt64-total)/int64(unit) < count {
			return false
		}
		total += time.Duration(count) * unit
		return true
	}
	number := int64(0)
	hasDigit := false
	// the rank of the last unit, so the units come largest first
	lastUnitRank := 0
	for i := 0; i < len(value); {
		c := value[i]
		if '0' <= c && c <= '9' {
			digit := int64(c - '0')
			if (math.MaxInt64-digit)/10 < number {
				return 0, fmt.Errorf("nginx time %q is too large", value)
			}
			number = number*10 + digit
			hasDigit = true
			i += 1
			continue
		}
		var unit time.Duration
		var unitRank int
		switch {
		case c == 'w':
			unit, unitRank = 7*24*time.Hour, 1
		case c == 'd':
			unit, unitRank = 24*time.Hour, 2
		case c == 'h':
			unit, unitRank = time.Hour, 3
		case c == 'm' && i+1 < len(value) && value[i+1] == 's':
			unit, unitRank = time.Millisecond, 6
			i += 1
		case c == 'm':
			unit, unitRank = time.Minute, 4
		case c == 's':
			unit, unitRank = time.Second, 5
		default:
			return 0, fmt.Errorf("%q is not an nginx time", value)
		}
		i += 1
		if unitRank <= lastUnitRank {
			return 0, fmt.Errorf("nginx time %q repeats a unit or puts a smaller one first", value)
		}
		lastUnitRank = unitRank
		if !add(number, unit) {
			return 0, fmt.Errorf("nginx time %q is too large", value)
		}
		number = 0
		for i < len(value) && value[i] == ' ' {
			i += 1
		}
	}
	if !hasDigit {
		return 0, fmt.Errorf("%q is not an nginx time", value)
	}
	if !add(number, time.Second) {
		return 0, fmt.Errorf("nginx time %q is too large", value)
	}
	if total%time.Second != 0 {
		return 0, fmt.Errorf("nginx time %q is not a whole number of seconds", value)
	}
	return int(total / time.Second), nil
}

// Service identities/roles come from config; passwords come from vault.
type GrafanaConfig struct {
	Users []*GrafanaServiceUser `yaml:"users,omitempty"`
}

// One service identity whose authorization and password have separate sources.
type GrafanaServiceUser struct {
	Name     string   `yaml:"name,omitempty"`
	Password string   `yaml:"password,omitempty"`
	Roles    []string `yaml:"roles,omitempty"`
}

// Reports whether ordinary config grants the requested authorization role.
func (self *GrafanaServiceUser) hasRole(role string) bool {
	return slices.Contains(self.Roles, role)
}

// Selects the configured query identity, preferring the warpctl-specific user.
func (self *GrafanaConfig) QueryUser() (*GrafanaServiceUser, error) {
	var queryUser *GrafanaServiceUser
	for _, user := range self.Users {
		if !user.hasRole("query") || user.Password == "" {
			continue
		}
		if user.Name == "warpctl" {
			return user, nil
		}
		if queryUser == nil {
			queryUser = user
		}
	}
	if queryUser == nil {
		return nil, errors.New("No user with the query role in grafana.yml")
	}
	return queryUser, nil
}
