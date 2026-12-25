package main

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/pem"
	"errors"
	"fmt"
	"log"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strings"
	"time"

	"golang.org/x/exp/maps"

	"github.com/coreos/go-semver/semver"

	"github.com/urnetwork/warp"
	"github.com/urnetwork/warp/services"
)

func getServicesConfig(env string) *services.ServicesConfig {
	// the config parsing + default injection lives in package config;
	// this wrapper preserves warpctl's --vault_home flag and panic-on-error behavior
	servicesConfig, err := services.LoadServicesConfigFrom(
		getWarpState().warpSettings.RequireVaultHome(),
		env,
	)
	if err != nil {
		panic(err)
	}
	return servicesConfig
}

// log sources for `warpctl logs`.
// grafana is the log destination (see the grafana service).
// cloudwatch remains readable for historical logs
const (
	LOG_SOURCE_GRAFANA    = "grafana"
	LOG_SOURCE_CLOUDWATCH = "cloudwatch"
)

func getGrafanaConfig(env string) *services.GrafanaConfig {
	grafanaConfig, err := services.LoadGrafanaConfigFrom(
		getWarpState().warpSettings.RequireConfigHome(),
		getWarpState().warpSettings.RequireVaultHome(),
		env,
	)
	if err != nil {
		panic(err)
	}
	return grafanaConfig
}

// union lb and service blocks
type BlockInfo struct {
	service string
	block   string
	weight  int

	host          string
	interfaceName string
	// for an lb block or an lb interface, the interface
	lbBlock *services.LbBlock
	// for non lb blocks, the lb interfaces (transparent ones included) of the
	// hosts the block is placed on
	lbBlocks []*services.LbBlock
}

// <host>-<interface> -> info, for every lb interface of the latest version:
// the fronts, where an lb runs, and the transparent interfaces, where none
// does. Only the fronts are lb blocks (getBlockInfos). A transparent interface
// still has its routing table (getPortBlocks), the unit that keeps its
// routing, and the units of the services placed behind it (SystemdUnits).
func getInterfaceInfos(env string) map[string]*BlockInfo {
	return interfaceInfosOf(getServicesConfig(env).Versions[0])
}

func interfaceInfosOf(servicesConfig *services.ServicesConfigVersion) map[string]*BlockInfo {
	interfaceInfos := map[string]*BlockInfo{}
	lbConfig := servicesConfig.Lb
	for host, lbBlocks := range lbConfig.Interfaces {
		for interfaceName, lbBlock := range lbBlocks {
			// merge the port services from the lb config to the lb block
			lbBlock.SetDefaultStreamPortServices(&lbConfig.StreamPortServiceConfig)

			block := fmt.Sprintf("%s-%s", host, interfaceName)
			interfaceInfos[block] = &BlockInfo{
				service:       "lb",
				block:         block,
				host:          host,
				interfaceName: interfaceName,
				lbBlock:       lbBlock,
			}
		}
	}
	return interfaceInfos
}

// service -> block -> blockinfo
//
// The lb blocks are the lb fronts only. A transparent ("direct lb") interface
// runs no lb, so it is not an lb block: deploy, `ls versions`, `lb blocks` and
// `lb create-config` leave it out. An lb_alt interface runs no nginx either,
// but it stays an lb block: its version record and the nginx config baked into
// the lb image are what a rollback to nginx deploys (server/LBALT.md D18).
func getBlockInfos(env string) map[string]map[string]*BlockInfo {
	servicesConfig := getServicesConfig(env).Versions[0]
	interfaceInfos := interfaceInfosOf(servicesConfig)

	blockInfos := map[string]map[string]*BlockInfo{}

	lbBlockInfos := map[string]*BlockInfo{}
	for block, interfaceInfo := range interfaceInfos {
		if interfaceInfo.lbBlock.Transparent {
			continue
		}
		lbBlockInfos[block] = interfaceInfo
	}
	blockInfos["lb"] = lbBlockInfos

	for service, serviceConfig := range servicesConfig.Services {
		serviceBlockInfos := map[string]*BlockInfo{}
		for _, blockWeights := range serviceConfig.Blocks {
			blocks := maps.Keys(blockWeights)
			sort.Strings(blocks)
			for _, block := range blocks {
				var lbBlocks []*services.LbBlock

				// host placement rule lives in services.HostsForService.
				// Every interface of the host counts, transparent ones too:
				// getBlocksSummary reads them to tell whether an lb can reach
				// the block's status.
				for _, host := range services.HostsForService(servicesConfig, service) {
					// a service placed beside the host's fronts
					// (host_overrides) is not behind them, so no lb there
					// can reach its status
					if serviceConfig.HostInterface(host) != "" {
						continue
					}
					for _, interfaceInfo := range interfaceInfos {
						if interfaceInfo.host == host {
							lbBlocks = append(lbBlocks, interfaceInfo.lbBlock)
						}
					}
				}

				weight := blockWeights[block]
				blockInfo := &BlockInfo{
					service:  service,
					block:    block,
					weight:   weight,
					lbBlocks: lbBlocks,
				}
				serviceBlockInfos[block] = blockInfo
			}
		}
		blockInfos[service] = serviceBlockInfos
	}

	return blockInfos
}

func getBlocks(env string, service string) []string {
	blocks, _ := getBlocksSummary(env, service)
	return blocks
}

// transparent when the service has no non-transparent lb,
// so that no part of the service can be polled via the lb status routes
func getBlocksSummary(env string, service string) (blocks []string, transparent bool) {
	blockInfos := getBlockInfos(env)
	transparent = true
	for block, blockInfo := range blockInfos[service] {
		blocks = append(blocks, block)
		lbBlocks := blockInfo.lbBlocks
		if blockInfo.lbBlock != nil {
			// for the lb service, the block is itself an lb block
			lbBlocks = []*services.LbBlock{blockInfo.lbBlock}
		}
		for _, lbBlock := range lbBlocks {
			if !lbBlock.Transparent {
				transparent = false
			}
		}
	}
	slices.Sort(blocks)
	return
}

type PortBlock struct {
	service           string
	block             string
	port              int
	externalPort      int
	externalPortTypes map[string]bool
	// port type -> lb type
	lbTypes       map[string]string
	internalPorts []int
	routingTable  int
	version       int
}

// host -> service -> block -> port -> block, for the env's services config in
// the vault, each assignment logged (portBlocksOf).
func getPortBlocks(env string) map[string]map[string]map[string]map[int]*PortBlock {
	return portBlocksOf(getServicesConfig(env), Err)
}

// host -> service -> block -> port -> block
// port block is external port:service port:internal port range
//
// services.AllocatePortBlocks applies warp's RULES (README.md's services.yml) to
// the services config; a config they cannot place panics, as it always has.
// assignLog gets a line for each assignment, as the cli and the units log
// them; nil logs nothing, for a caller such as the lb_alt route render that
// runs on every connect generation start. The config is only read: an lb
// interface's stream port services are merged with the lb's in a copy
// (services.EffectivePortServices), so a caller may share it.
func portBlocksOf(servicesConfig *services.ServicesConfig, assignLog *log.Logger) map[string]map[string]map[string]map[int]*PortBlock {
	logf := func(format string, args ...any) {
		if assignLog != nil {
			assignLog.Printf(format, args...)
		}
	}
	allocatedHostPortBlocks, err := services.AllocatePortBlocks(servicesConfig, logf)
	if err != nil {
		panic(err)
	}
	hostPortBlocks := map[string]map[string]map[string]map[int]*PortBlock{}
	for host, servicePortBlocks := range allocatedHostPortBlocks {
		hostPortBlocks[host] = map[string]map[string]map[int]*PortBlock{}
		for service, blockPortBlocks := range servicePortBlocks {
			hostPortBlocks[host][service] = map[string]map[int]*PortBlock{}
			for block, portBlocks := range blockPortBlocks {
				hostPortBlocks[host][service][block] = map[int]*PortBlock{}
				for port, portBlock := range portBlocks {
					hostPortBlocks[host][service][block][port] = &PortBlock{
						service:           portBlock.Service,
						block:             portBlock.Block,
						port:              portBlock.Port,
						externalPort:      portBlock.ExternalPort,
						externalPortTypes: portBlock.ExternalPortTypes,
						lbTypes:           portBlock.LbTypes,
						internalPorts:     portBlock.InternalPorts,
						routingTable:      portBlock.RoutingTable,
						version:           portBlock.Version,
					}
				}
			}
		}
	}
	return hostPortBlocks
}

// important note about `proxy_set_header`/`add_header`:
// if a level defines a `proxy_set_header`/`add_header`, no parent `proxy_set_header`/`add_header` will be inherited/merged at that level
// an `if` block is considered a level
// see https://nginx.org/en/docs/http/ngx_http_proxy_module.html#proxy_set_header
type NginxConfig struct {
	env            string
	envAliases     []string
	servicesConfig *services.ServicesConfig
	// host -> service -> block -> port -> block
	portBlocks map[string]map[string]map[string]map[int]*PortBlock
	blockInfos map[string]map[string]*BlockInfo

	// tlsKey *TlsKey
	domainTlsKeys map[string]*TlsKey

	// the http block's body buffer and stall timeout, which a route's
	// route_request_bodies entry raises in its own location
	requestBodySettings *services.RequestBodySettings

	indent int

	lbBlockInfo *BlockInfo
	configParts []string
}

type TlsKey struct {
	relativeTlsPemPath string
	relativeTlsKeyPath string
}

// tls/current/<name> is the pair the lb serves for a name, which sidecarctl's
// certs swap points at a version (server/sidecarctl/cmd_certs_swap.go). Readers
// that walk tls/ for versions pass over this directory because it does not parse
// as a semver, and it must stay that way: server's jwt keyring treats every key
// those readers find as a signing key version.
const tlsCurrentDirName = "current"

func NewNginxConfig(env string, envAliases []string) (*NginxConfig, error) {
	servicesConfig := getServicesConfig(env)
	hosts := servicesConfig.Hostnames(env, envAliases)

	// a no_access_log host the lb does not serve is most likely a misspelling,
	// which would leave the host that was meant logged
	servedHosts := map[string]bool{}
	for _, host := range hosts {
		servedHosts[strings.TrimSuffix(strings.ToLower(host), ".")] = true
	}
	for _, host := range servicesConfig.NoAccessLogHosts() {
		if !servedHosts[host] {
			return nil, fmt.Errorf("no_access_log names %s, which the lb does not serve", host)
		}
	}
	// and a no_frame_options host the lb does not serve would leave the host
	// that was meant with an X-Frame-Options its own frame-ancestors contradicts
	for _, host := range servicesConfig.NoFrameOptionsHosts() {
		if !servedHosts[host] {
			return nil, fmt.Errorf("no_frame_options names %s, which the lb does not serve", host)
		}
	}

	vaultHome := getWarpState().warpSettings.RequireVaultHome()
	for _, home := range []string{filepath.Join(vaultHome, env), filepath.Join(vaultHome, "all")} {
		if err := checkTlsCurrent(home); err != nil {
			return nil, err
		}
	}

	// find keys for the service expose domains
	domainTlsKeys := map[string]*TlsKey{}
	for _, host := range hosts {
		var tlsKey *TlsKey
		var err error

		// fmt.Printf("PROCESS HOST %s\n", host)

		if strings.HasPrefix(host, "*.") {
			tlsKey, err = findLatestTls(
				env,
				host[len("*."):],
				true,
			)
			if err != nil {
				return nil, err
			}
		} else {
			// key resolution order, each name from tls/current if it is there,
			// else from its newest version:
			// 1. exact host
			// 2. wildcard top host
			// 3. top host assuming exact host is a SAN of the top host
			tlsKey, err = findLatestTls(
				env,
				host,
				false,
			)
			if err != nil {
				hostParts := strings.Split(host, ".")
				if 2 < len(hostParts) {
					topHost := strings.Join(hostParts[1:], ".")
					tlsKey, err = findLatestTls(
						env,
						topHost,
						true,
					)
					if err != nil {
						// assume there are SANs for all needed domains on the top domain cert
						// TODO we currently do not verify the SANs on the cert
						tlsKey, err = findLatestTls(
							env,
							topHost,
							false,
						)
						if err != nil {
							return nil, err
						}
					}
				} else {
					return nil, err
				}
			}
		}
		domainTlsKeys[host] = tlsKey
	}

	// Generate reads the config of every service a front host's host_services
	// names, so a name the services config does not define, which a service
	// removed from services but not from host_services leaves, is refused here
	// instead of dereferenced there; the lb_alt route render refuses it too
	blockInfos := getBlockInfos(env)
	latest := servicesConfig.Latest()
	frontHosts := map[string]bool{}
	for _, lbBlockInfo := range blockInfos["lb"] {
		frontHosts[lbBlockInfo.host] = true
	}
	orderedFrontHosts := maps.Keys(frontHosts)
	sort.Strings(orderedFrontHosts)
	for _, host := range orderedFrontHosts {
		for _, service := range latest.HostServices[host] {
			if latest.Services[service] == nil {
				return nil, fmt.Errorf("%s fronts service %q, which the services config does not define", host, service)
			}
		}
	}

	nginxConfig := &NginxConfig{
		env:            env,
		envAliases:     envAliases,
		servicesConfig: servicesConfig,
		portBlocks:     getPortBlocks(env),
		blockInfos:     blockInfos,
		// tlsKey:             tlsKey,
		domainTlsKeys:       domainTlsKeys,
		requestBodySettings: services.DefaultRequestBodySettings(),
	}
	if err := nginxConfig.checkTlsSplit(); err != nil {
		return nil, err
	}
	return nginxConfig, nil
}

// Refuses a tls/current holding an entry that cannot supply its pair, as
// server's resource resolver refuses a dangling entry. findLatestTls cannot tell
// the two apart: it would read a broken entry as an absent one, and bake the
// name's version into the lb image, so the next swap would miss that name until
// its certificate expired. A genuine absence is the state of every vault
// deployed before W5, and is no error. Hidden entries are not names.
func checkTlsCurrent(home string) error {
	currentDirPath := filepath.Join(home, "tls", tlsCurrentDirName)
	// read before the directory, since a dangling link lists as not existing
	if _, err := os.Lstat(currentDirPath); errors.Is(err, os.ErrNotExist) {
		return nil
	}
	entries, err := os.ReadDir(currentDirPath)
	if err != nil {
		return fmt.Errorf("read %s: %w", currentDirPath, err)
	}
	for _, entry := range entries {
		name := entry.Name()
		if strings.HasPrefix(name, ".") {
			continue
		}
		for _, fileName := range []string{fmt.Sprintf("%s.pem", name), fmt.Sprintf("%s.key", name)} {
			if _, err := os.Stat(filepath.Join(currentDirPath, name, fileName)); err != nil {
				return fmt.Errorf("%s cannot supply %s: %w", filepath.Join(currentDirPath, name), fileName, err)
			}
		}
	}
	return nil
}

// Set only by tests whose shared vault fixture (config_test.go's
// generateTestTLSFiles) still writes P-256 certificates; those tests run
// `lb create-config` for its render, and the chain check has tests of its own.
var lbCreateConfigSkipsTlsChainCheck = false

// CheckTlsChains refuses a certificate the lb would serve unless its chain is
// RSA or P-384 to its root: every certificate in the pem is RSA of 2,048 bits
// or more, or ECDSA P-384 or P-521, and each is signed by RSA or by ECDSA over
// SHA-384 or SHA-512, which is how a P-384 or P-521 issuer signs, so the root
// the last certificate names is held as well. A sidecar's own client accepts
// no other chain (sidecar DESIGN §6.9, §19; D-PROTO-29; owner decision 821's
// answer 3), and `lb create-config`, which each lb image build runs before its
// deploy, calls this first.
func (self *NginxConfig) CheckTlsChains() error {
	vaultHome := getWarpState().warpSettings.RequireVaultHome()
	hosts := maps.Keys(self.domainTlsKeys)
	sort.Strings(hosts)
	checked := map[string]bool{}
	for _, host := range hosts {
		relativePemPath := self.domainTlsKeys[host].relativeTlsPemPath
		if checked[relativePemPath] {
			continue
		}
		checked[relativePemPath] = true
		var pemBytes []byte
		var err error
		for _, home := range []string{filepath.Join(vaultHome, self.env), filepath.Join(vaultHome, "all")} {
			pemBytes, err = os.ReadFile(filepath.Join(home, relativePemPath))
			if err == nil {
				break
			}
		}
		if err != nil {
			return fmt.Errorf("%s: cannot read %s: %w", host, relativePemPath, err)
		}
		if err := checkTlsChain(pemBytes); err != nil {
			return fmt.Errorf("%s: %s: %w", host, relativePemPath, err)
		}
	}
	return nil
}

func checkTlsChain(pemBytes []byte) error {
	certCount := 0
	for {
		var block *pem.Block
		block, pemBytes = pem.Decode(pemBytes)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return err
		}
		certCount += 1
		switch publicKey := cert.PublicKey.(type) {
		case *rsa.PublicKey:
			if publicKey.N.BitLen() < 2048 {
				return fmt.Errorf("%q has an RSA key of %d bits, under 2048", cert.Subject.CommonName, publicKey.N.BitLen())
			}
		case *ecdsa.PublicKey:
			if publicKey.Curve != elliptic.P384() && publicKey.Curve != elliptic.P521() {
				return fmt.Errorf("%q has an ECDSA %s key, not P-384 or P-521", cert.Subject.CommonName, publicKey.Curve.Params().Name)
			}
		default:
			return fmt.Errorf("%q has a %T key, not RSA or ECDSA P-384", cert.Subject.CommonName, cert.PublicKey)
		}
		switch cert.SignatureAlgorithm {
		case x509.SHA256WithRSA, x509.SHA384WithRSA, x509.SHA512WithRSA,
			x509.SHA256WithRSAPSS, x509.SHA384WithRSAPSS, x509.SHA512WithRSAPSS,
			x509.ECDSAWithSHA384, x509.ECDSAWithSHA512:
		default:
			return fmt.Errorf("%q is signed with %s, which is not an RSA or P-384 issuer's", cert.Subject.CommonName, cert.SignatureAlgorithm)
		}
	}
	if certCount == 0 {
		return errors.New("no certificate")
	}
	return nil
}

func findLatestTls(env string, domain string, wildcard bool) (tlsKey *TlsKey, err error) {
	state := getWarpState()

	find := func(home string) error {
		var keyDirName string
		var pemFileName string
		var keyFileName string
		if wildcard {
			keyDirName = fmt.Sprintf("star.%s", domain)
			pemFileName = fmt.Sprintf("star.%s.pem", domain)
			keyFileName = fmt.Sprintf("star.%s.key", domain)
		} else {
			keyDirName = domain
			pemFileName = fmt.Sprintf("%s.pem", domain)
			keyFileName = fmt.Sprintf("%s.key", domain)
		}

		hasTlsFiles := func(dirPath string) bool {
			Err.Printf("Tls searching dir %s\n", dirPath)
			for _, fileName := range []string{pemFileName, keyFileName} {
				if _, err := os.Stat(filepath.Join(dirPath, keyDirName, fileName)); err != nil {
					return false
				}
			}
			return true
		}

		// tls/current outranks every version. Its paths name no version, so the
		// lb image built from them follows a swap with no rebuild. A vault
		// without an entry for the name, which is every vault deployed before
		// W5, keeps the versioned paths below.
		if hasTlsFiles(filepath.Join(home, "tls", tlsCurrentDirName)) {
			tlsKey = &TlsKey{
				relativeTlsPemPath: filepath.Join("tls", tlsCurrentDirName, keyDirName, pemFileName),
				relativeTlsKeyPath: filepath.Join("tls", tlsCurrentDirName, keyDirName, keyFileName),
			}
			return nil
		}

		if entries, err := os.ReadDir(filepath.Join(home, "tls")); err == nil {
			versionDirNames := map[semver.Version]string{}
			for _, entry := range entries {
				if entry.IsDir() {
					if version, err := semver.NewVersion(entry.Name()); err == nil {
						if hasTlsFiles(filepath.Join(home, "tls", entry.Name())) {
							versionDirNames[*version] = entry.Name()
						}
					}
				}
			}

			versions := maps.Keys(versionDirNames)
			semverSortWithBuild(versions)
			if 0 < len(versions) {
				version := versions[len(versions)-1]
				versionDirName := versionDirNames[version]
				tlsKey = &TlsKey{
					relativeTlsPemPath: filepath.Join("tls", versionDirName, keyDirName, pemFileName),
					relativeTlsKeyPath: filepath.Join("tls", versionDirName, keyDirName, keyFileName),
				}
				return nil
			}

			// no version
			if hasTlsFiles(home) {
				tlsKey = &TlsKey{
					relativeTlsPemPath: pemFileName,
					relativeTlsKeyPath: keyFileName,
				}
				return nil
			}
		}

		return errors.New(fmt.Sprintf("TLS files %s and %s not found.", pemFileName, keyFileName))
	}

	// resolve relative to
	// - vault/<env>
	// - vault/all
	vaultHome := state.warpSettings.RequireVaultHome()
	err = find(filepath.Join(vaultHome, env))
	if err == nil {
		return
	}
	err = find(filepath.Join(vaultHome, "all"))
	if err == nil {
		return
	}

	return
}

func (self *NginxConfig) hasUdp443Stream() bool {
	allPortServices := self.lbBlockInfo.lbBlock.AllPortServices()

	for portType, portServices := range allPortServices {
		for port, _ := range portServices {
			if portType == "udp" && port == 443 {
				return true
			}
		}
	}

	for _, service := range self.services() {
		serviceConfig := self.servicesConfig.Versions[0].Services[service]
		if !serviceConfig.IsExposed() {
			continue
		}

		for portType, ports := range serviceConfig.AllStreamPorts() {
			for _, port := range ports {
				if allPortServices[portType][port] == service {
					if portType == "udp" && port == 443 {
						return true
					}
				}
			}
		}
	}
	return false
}

// service -> block -> port -> port block
func (self *NginxConfig) httpPortBlocks() map[string]map[string]map[int]*PortBlock {
	httpPortBlocks := map[string]map[string]map[int]*PortBlock{}

	addForHost := func(h string) {
		for service, blockPortBlocks := range self.portBlocks[h] {
			for block, portBlocks := range blockPortBlocks {
				for port, portBlock := range portBlocks {
					if portBlock.lbTypes["tcp"] == "http" {
						blockPortBlocks, ok := httpPortBlocks[service]
						if !ok {
							blockPortBlocks = map[string]map[int]*PortBlock{}
							httpPortBlocks[service] = blockPortBlocks
						}
						portBlocks, ok := blockPortBlocks[block]
						if !ok {
							portBlocks = map[int]*PortBlock{}
							blockPortBlocks[block] = portBlocks

						}
						portBlocks[port] = portBlock
					}
				}
			}
		}
	}

	addForHost(self.lbBlockInfo.host)
	if 0 < len(httpPortBlocks) {
		addForHost("")
	}

	return httpPortBlocks
}

// service -> block -> port -> port block
func (self *NginxConfig) streamPortBlocks() map[string]map[string]map[int]*PortBlock {
	streamPortBlocks := map[string]map[string]map[int]*PortBlock{}

	addForHost := func(h string) {

		Err.Printf("[DEBUG]port blocks[%s] = %v", h, self.portBlocks[h])

		// allPortsExposed := func(service string)(bool) {
		//  for block, portBlocks := range self.portBlocks[h][service] {
		//      for port, portBlock := range portBlocks {
		//          if portBlock.lbType == "stream" {
		//              exposedPortTypes := map[string]bool{}
		//              for portType, _ := range portBlock.externalPortTypes {
		//                  var s string
		//                  var ok bool
		//                  switch portType {
		//                  case "udp":
		//                      s, ok = self.lbBlockInfo.lbBlock.UdpStreamPortServices[port]
		//                  default:
		//                      s, ok = self.lbBlockInfo.lbBlock.TcpStreamPortServices[port]
		//                  }
		//                  if (s == service || ok && service == "lb") {
		//                      exposedPortTypes[portType] = true
		//                  }
		//              }

		//              if !maps.Equal(exposedPortTypes, portBlock.externalPortTypes) {
		//                  fmt.Printf("Warning: %s-%s %s:%d expected port types %s but found %s\n", service, block, self.lbBlockInfo.block, port, maps.Keys(portBlock.externalPortTypes), maps.Keys(exposedPortTypes))
		//                  return false
		//              }
		//              // for udp, the http lb automatically turns off udp support if it detects a conflict

		//              return true
		//          }
		//      }
		//  }
		//  return true
		// }

		for service, blockPortBlocks := range self.portBlocks[h] {
			// if !allPortsExposed(service) {
			//  continue
			// }

			for block, portBlocks := range blockPortBlocks {
				for port, portBlock := range portBlocks {
					if portBlock.lbTypes["tcp"] == "stream" || portBlock.lbTypes["udp"] == "stream" {
						blockPortBlocks, ok := streamPortBlocks[service]
						if !ok {
							blockPortBlocks = map[string]map[int]*PortBlock{}
							streamPortBlocks[service] = blockPortBlocks
						}
						portBlocks, ok := blockPortBlocks[block]
						if !ok {
							portBlocks = map[int]*PortBlock{}
							blockPortBlocks[block] = portBlocks
						}
						portBlocks[port] = portBlock
					}
				}
			}
		}
	}

	addForHost(self.lbBlockInfo.host)
	if 0 < len(streamPortBlocks) || self.tlsSplit() != nil {
		// add stream services if there are stream lb ports, or the split's
		// upstream to render
		addForHost("")
	}

	// fmt.Printf("FOUND STREAM PORT BLOCKS %v\n", streamPortBlocks)

	return streamPortBlocks
}

func (self *NginxConfig) services() []string {
	// filter services based on which ones are exposed to the lbBlockInfo.host

	servicesConfig := self.servicesConfig.Versions[0]

	services, ok := servicesConfig.HostServices[self.lbBlockInfo.host]
	// sorted in a copy, so the config's list stays as written: the lb_alt
	// route render shares its caller's config
	services = slices.Clone(services)
	if !ok {
		for service, serviceConfig := range servicesConfig.Services {
			if serviceConfig.IncludesHost(self.lbBlockInfo.host) {
				services = append(services, service)
			}
		}
	}
	// a service placed beside the host's fronts (host_overrides) binds its
	// interface itself: no front of the host, nginx or lb_alt, proxies it
	services = slices.DeleteFunc(services, func(service string) bool {
		return servicesConfig.Services[service].HostInterface(self.lbBlockInfo.host) != ""
	})
	sort.Strings(services)
	return services
}

func (self *NginxConfig) raw(text string, data ...map[string]any) {
	configPart := indentAndTrimString(templateString(text, data...), self.indent)
	self.configParts = append(self.configParts, configPart)
}

func (self *NginxConfig) block(tag string, body func()) {
	open := indentAndTrimString(fmt.Sprintf("%s {", tag), self.indent)
	close := indentAndTrimString("}", self.indent)
	self.configParts = append(self.configParts, open)
	self.indent += 4
	body()
	self.indent -= 4
	self.configParts = append(self.configParts, close)
}

// lb block -> config, for the lb fronts. A transparent interface runs no lb,
// so it gets no config.
func (self *NginxConfig) Generate() map[string]string {
	blockConfigParts := map[string][]string{}

	for block, blockInfo := range self.blockInfos["lb"] {
		Err.Printf("Generating for block %s\n", block)
		self.indent = 0
		self.configParts = []string{}
		self.lbBlockInfo = blockInfo

		if len(blockConfigParts[block]) == 0 {
			self.raw(`
            user www-data;
            pid /run/nginx.pid;
            include /etc/nginx/modules-enabled/*.conf;
            # without this the main level keeps the package default
            # (/var/log/nginx/error.log), which the stream block inherits -- so
            # stream errors, which carry the client address, would be written to
            # a file inside the container instead of passing through the lb
            # process where the address is scrubbed
            error_log stderr;
            `)
		}
		self.addNginxConfig()
		blockConfigParts[block] = append(blockConfigParts[block], self.configParts...)

		self.configParts = nil
		self.lbBlockInfo = nil
	}

	blockConfigs := map[string]string{}
	for block, configParts := range blockConfigParts {
		blockConfigs[block] = strings.Join(configParts, "\n")
	}
	return blockConfigs
}

func (self *NginxConfig) addNginxConfig() {

	concurrentClients := self.lbBlockInfo.lbBlock.ConcurrentClients
	connectionsPerClient := self.lbBlockInfo.lbBlock.ExpectedConnectionsPerClient
	if connectionsPerClient == 0 {
		connectionsPerClient = 32
	}
	cores := self.lbBlockInfo.lbBlock.Cores
	if self.tlsSplit() != nil {
		// each visitor connection on 443 now holds this many worker connections
		connectionsPerClient *= tlsSplitWorkerConnectionsPerVisitor
	}
	if 0 < concurrentClients && 0 < cores {
		maxFd := 1048576
		// round up
		workersPerCore := min(
			connectionsPerClient*(concurrentClients+cores-1)/cores,
			maxFd/2,
		)

		self.raw(`
        # target concurrent users (from services.yml): {{.concurrentClients}}
        # https://www.nginx.com/blog/tuning-nginx/
        worker_processes {{.cores}};
        worker_shutdown_timeout {{.drainMinutes}}m;
        worker_rlimit_nofile {{.maxFd}};
        events {
            worker_connections {{.workersPerCore}};
            multi_accept on;
            accept_mutex on;
            use epoll;
        }
        `, map[string]any{
			"concurrentClients": concurrentClients,
			"cores":             cores,
			"drainMinutes":      int((warp.DefaultDrainTimeout + time.Minute - 1) / time.Minute),
			"maxFd":             maxFd,
			"workersPerCore":    workersPerCore,
		})
	} else {
		self.raw(`
        # Legacy blocks may omit capacity sizing. NGINX still requires an
        # events section; preserve its default connection capacity.
        events {
            worker_connections 512;
        }
        `)
	}

	Err.Printf("[config]http port blocks: %v\n", self.httpPortBlocks())
	Err.Printf("[config]stream port blocks: %v\n", self.streamPortBlocks())

	hasHttp := 0 < len(self.httpPortBlocks())
	// greater than 1 because there is always an lb, but an lb without services isn't needed.
	// The split's stream server is always needed.
	hasStream := 1 < len(self.streamPortBlocks()) || self.tlsSplit() != nil

	if !hasHttp && !hasStream {
		panic(fmt.Sprintf("Lb has neither http or stream: %s", self.lbBlockInfo.block))
	}

	// with no_access_log and no_success_access_log empty the access_log stays
	// unconditional, and the generated config is what it was before either
	// existed
	accessLogCondition := ""
	if 0 < len(self.servicesConfig.NoAccessLogHosts()) || 0 < len(self.noSuccessAccessLogs()) {
		accessLogCondition = " if=$warp_loggable"
	}

	if hasHttp {
		self.block("http", func() {
			self.raw(`
            ##
            # Basic Settings
            ##

            sendfile on;
            # minimize latency
            tcp_nodelay on;
            tcp_nopush off;
            types_hash_max_size 2048;
            server_tokens off;

            include /etc/nginx/mime.types;
            default_type application/octet-stream;

            ##
            # SSL Settings
            ##
            # see https://syslink.pl/cipherlist/

            # TLS 1.3 only, as on the Go front. The TLS 1.2 lines below apply only
            # where a server block sets its own ssl_protocols TLSv1.2 TLSv1.3:
            # the api's names, for clients without TLS 1.3
            ssl_protocols TLSv1.3;
            ssl_prefer_server_ciphers on;
            ssl_dhparam /etc/nginx/dhparam.pem; # openssl dhparam -out /etc/nginx/dhparam.pem 4096
            ssl_ciphers EECDH+AESGCM:EDH+AESGCM;
            # hybrid post-quantum first, as on the Go front; X25519MLKEM768 needs OpenSSL >= 3.5 (lb/Dockerfile)
            ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1:secp384r1; # Requires nginx >= 1.11.0 for a list
            ssl_session_timeout  10m;
            ssl_session_cache shared:SSL:10m;
            ssl_session_tickets off; # Requires nginx >= 1.5.9
            resolver 1.1.1.1 1.0.0.1 valid=300s;
            resolver_timeout 5s;

            ##
            # Logging Settings
            ##

            # the client ip is deliberately absent. nginx's built-in "combined"
            # format leads with $remote_addr, so the default access_log wrote the
            # address of every user through the lb. $connection and
            # $connection_requests keep requests that shared a connection
            # correlatable without identifying who made them.
            # note $http_x_forwarded_for and $http_referer are also omitted --
            # both can carry a client address forwarded from elsewhere -- and so
            # is $http_user_agent: the lb writes no client details (owner
            # 2026-12-01: no logs, full stop).
            # the request line is written without its query ($request carries
            # it): a query can hold anything a client sent, an OAuth code or an
            # email among them. $warp_request_path is the path alone (its map
            # follows map_hash_bucket_size below), and the lb process, which reads
            # this stream, hashes the path's identifiers and scrubs its addresses
            # (warp nginx_log_scrub.go; owner 2026-12-08: "logs should not
            # include unhashed ids").
            log_format noclientaddr '$time_iso8601 $connection $connection_requests '
                                    '$server_name "$request_method $warp_request_path $server_protocol" $status $body_bytes_sent $request_time '
                                    '$upstream_addr $upstream_status $upstream_response_time';
            access_log /dev/stdout noclientaddr{{.accessLogCondition}};
            # nginx appends ", client: <addr>" to request-scoped error entries
            # itself and there is no log_format for the error log, so the
            # address here can only be removed downstream of nginx.
            error_log stderr;

            ##
            # Gzip Settings
            ##

            gzip on;

            ##
            # Http Settings
            ##

            http2 on;
            http3 on;
            quic_retry on;
            quic_gso on;
            # see https://blog.trailofbits.com/2019/03/25/what-application-developers-need-to-know-about-tls-early-data-0rtt/
            ssl_early_data off;

            keepalive_timeout 1m;
            client_header_buffer_size 4k;
            # owner decision 821 (§19): a token carries RSA-3072 and ML-DSA-65
            # signatures, about 6 KB, so a request line or header field may
            # reach 16 KiB on every host a sidecar calls
            large_client_header_buffers 8 16k;
            client_body_buffer_size {{.clientBodyBufferSize}};
            client_max_body_size 16m;
            proxy_buffering off;
            proxy_request_buffering on;
            client_header_timeout 15s;
            client_body_timeout {{.clientBodyTimeout}};
            proxy_http_version 1.1;
            proxy_socket_keepalive on;
            # retry classes are deliberately narrow (APIDRAIN1.md server repo §2.4):
            # error and timeout ride over a draining or flipping upstream: its
            # closed listener, or a keepalive connection cut at shutdown, is
            # error (a draining api answers neither 502 nor 503). An upstream's
            # own 500, 502 or 504 is an application answer, and with
            # non_idempotent a retry would re-execute the POST on a sibling: the
            # api answers 502 when a dependency refused the work, and on
            # 2026-10-19 one password reset made two codes and two SMS sends.
            # http_503 is kept as §2.4 left it
            proxy_next_upstream error timeout http_503 non_idempotent;
            proxy_next_upstream_tries 2;
            proxy_connect_timeout 30s;
            proxy_read_timeout 30s;
            proxy_send_timeout 30s;
			send_timeout 30s;

            # Exact status-map keys include the private route prefix, service,
            # and block names. Production's longest current key does not fit
            # nginx's platform-selected default bucket, which makes
            # nginx reject the entire generated configuration before binding
            # any listener. Keep one explicit cache-line-aligned bucket large
            # enough for those generated keys.
            map_hash_bucket_size 128;

            # the access log's request path, without the query (log_format
            # noclientaddr). A map must follow map_hash_bucket_size, which
            # nginx refuses after the first map.
            map $request_uri $warp_request_path {
                "~^(?<warp_request_path_match>[^?]*)" $warp_request_path_match;
            }

            `, map[string]any{
				"accessLogCondition": accessLogCondition,
				// every location inherits these but a route_request_bodies
				// route's, which sets its own (addRouteRequestBody)
				"clientBodyBufferSize": nginxSize(self.requestBodySettings.ClientBodyBufferSize),
				"clientBodyTimeout":    nginxSeconds(self.requestBodySettings.ClientBodyTimeout),
			})

			self.addTlsSplitRealIp()
			self.addAccessLogCondition()

			// nginx renders an ipv6 $remote_addr WITHOUT brackets, so
			// "$remote_addr:$remote_port" is ambiguous for a compressed ipv6 --
			// the port reads as one more hex group absorbed by "::" (e.g.
			// "2001:db8::7:443" is itself a valid address). Bracket any address
			// containing a colon so X-UR-Forwarded-For always splits
			// unambiguously; every reader (server session, SplitClientAddress)
			// accepts the bracketed form.
			self.raw(`
            map $remote_addr $warp_client_addr {
                default $remote_addr;
                "~:" "[$remote_addr]";
            }
            `)

			self.addFrameOptions()

			self.addRateLimits()

			self.addUpstreamBlocks()

			self.block("server", func() {
				self.raw(`
                listen 80 default_server reuseport backlog=65535;
                listen [::]:80 default_server reuseport backlog=65535;
                server_name _;
                `)

				self.block("location /", func() {
					self.raw(`
                    deny all;
                    `)
				})
			})

			self.addLbStatusOperator()

			self.addLbBlock()

			self.addServiceBlocks()

			self.addTlsSplitHttp80()
		})
	}

	if hasStream {
		self.block("stream", func() {
			self.raw(`
            ##
            # Basic Settings
            ##

            proxy_timeout 15m;
            proxy_connect_timeout 15s;


            `)

			self.addStreamUpstreamBlocks()
			self.addTlsSplitStream()
			self.addStreamServiceBlocks()
		})
	}
}

// Returns every hostname served by the load-balancer control plane. Keeping
// this in one helper prevents the status exemption and the actual server_name
// list from drifting apart when domains or environment aliases change.
func (self *NginxConfig) lbHosts() []string {
	lbHosts := []string{}
	for _, domain := range self.servicesConfig.DomainNames() {
		lbHosts = append(lbHosts, fmt.Sprintf("%s-lb.%s", self.env, domain))
		for _, env := range self.envAliases {
			lbHosts = append(lbHosts, fmt.Sprintf("%s-lb.%s", env, domain))
		}
	}
	return lbHosts
}

// Returns every hostname a service's own server blocks serve, in server_name
// order: the service's env host in every domain, each followed by its env
// aliases' hosts, then the service's expose aliases and expose domains as
// listed. Keeping this in one helper keeps the server_name lists and the
// no_success_access_log map from drifting apart, which would log the successes
// of a name only one of them knew.
func (self *NginxConfig) serviceHosts(service string) []string {
	serviceConfig := self.servicesConfig.Versions[0].Services[service]
	serviceHosts := []string{}
	for _, domain := range self.servicesConfig.DomainNames() {
		serviceHost := fmt.Sprintf("%s-%s.%s", self.env, service, domain)
		serviceHosts = append(serviceHosts, serviceHost)

		for _, env := range self.envAliases {
			serviceHostAlias := fmt.Sprintf("%s-%s.%s", env, service, domain)
			serviceHosts = append(serviceHosts, serviceHostAlias)
		}
	}
	serviceHosts = append(serviceHosts, serviceConfig.ExposeAliases...)
	serviceHosts = append(serviceHosts, serviceConfig.ExposeDomains...)
	return serviceHosts
}

// Returns only the exact control-plane paths Warpctl polls through an LB host.
// A suffix, sibling application route, or status path on a service hostname
// must retain the ordinary public rate limit.
func (self *NginxConfig) rateLimitStatusPaths() []string {
	statusPaths := map[string]bool{}
	httpPortBlocks := self.httpPortBlocks()
	for _, routePrefix := range self.getLbRoutePrefixes() {
		statusPaths[fmt.Sprintf("%s/status", routePrefix)] = true
		for _, service := range self.services() {
			serviceConfig := self.servicesConfig.Versions[0].Services[service]
			if !serviceConfig.IsLbExposed() || !serviceConfig.IsStandardStatus() {
				continue
			}

			statusPaths[fmt.Sprintf("%s/by/service/%s/status", routePrefix, service)] = true
			for block := range httpPortBlocks[service] {
				statusPaths[fmt.Sprintf("%s/by/b/%s/%s/status", routePrefix, service, block)] = true
			}
		}
	}

	paths := maps.Keys(statusPaths)
	sort.Strings(paths)
	return paths
}

// One service's services.yml `no_success_access_log` paths, with the exact
// hosts the lb serves the service on.
type serviceNoSuccessAccessLog struct {
	service string
	hosts   []string
	paths   []string
}

// The `no_success_access_log` paths of the services whose server blocks the
// lb block renders (addServiceBlocks), in service order. A wildcard host is
// left out: a wildcard can also match a host another service serves by its
// exact name, whose successes must stay logged.
func (self *NginxConfig) noSuccessAccessLogs() []serviceNoSuccessAccessLog {
	noSuccessAccessLogs := []serviceNoSuccessAccessLog{}
	for _, service := range self.services() {
		serviceConfig := self.servicesConfig.Versions[0].Services[service]
		if !serviceConfig.IsExposed() || !slices.Contains(serviceConfig.HttpTcpPorts(), 80) {
			continue
		}
		if len(serviceConfig.NoSuccessAccessLog) == 0 {
			continue
		}
		hosts := []string{}
		for _, host := range self.serviceHosts(service) {
			host = strings.TrimSuffix(strings.ToLower(host), ".")
			if strings.Contains(host, "*") || slices.Contains(hosts, host) {
				continue
			}
			hosts = append(hosts, host)
		}
		if len(hosts) == 0 {
			continue
		}
		noSuccessAccessLogs = append(noSuccessAccessLogs, serviceNoSuccessAccessLog{
			service: service,
			hosts:   hosts,
			paths:   serviceConfig.NoSuccessAccessLog,
		})
	}
	return noSuccessAccessLogs
}

// Defines $warp_loggable, the access_log condition. It is 0 for a request to a
// host in services.yml no_access_log, so the access log gets no line for it at
// all, and 0 for a 2xx answer on a services.yml no_success_access_log path of
// the service's hosts. The access log is written once the answer is final, so
// $status there is what the client got: an lb refusal (429) or an upstream
// error on a quiet path is logged like any other answer. The key compares
// "$status $host$uri": nginx normalizes $host (lowercase, no port, no
// trailing dot) and $uri (decoded, no query, no dot segments or repeated
// slashes) first, and the path must be the whole uri, so a path behind a
// hidden route prefix stays logged. With no no_success_access_log path the
// config is what it was before the setting existed.
func (self *NginxConfig) addAccessLogCondition() {
	noSuccessAccessLogs := self.noSuccessAccessLogs()
	if len(noSuccessAccessLogs) == 0 {
		self.addNoAccessLogHosts("$warp_loggable")
		return
	}

	defaultLoggable := "1"
	if 0 < len(self.servicesConfig.NoAccessLogHosts()) {
		self.addNoAccessLogHosts("$warp_loggable_host")
		defaultLoggable = "$warp_loggable_host"
	}

	self.raw(`
    # services.yml no_success_access_log: no access log line for a 2xx answer
    # on these paths of the service's hosts; every other answer is logged
    `)
	self.block(`map "$status $host$uri" $warp_loggable`, func() {
		self.raw(`
        default {{.defaultLoggable}};
        `, map[string]any{
			"defaultLoggable": defaultLoggable,
		})
		for _, noSuccessAccessLog := range noSuccessAccessLogs {
			// hosts and paths are exact, so quoting their dots is all the
			// regex needs
			quotedHosts := []string{}
			for _, host := range noSuccessAccessLog.hosts {
				quotedHosts = append(quotedHosts, regexp.QuoteMeta(host))
			}
			quotedPaths := []string{}
			for _, path := range noSuccessAccessLog.paths {
				quotedPaths = append(quotedPaths, regexp.QuoteMeta(path))
			}
			self.raw(`
            "~^2[0-9][0-9] (?:{{.hosts}})(?:{{.paths}})$" 0;
            `, map[string]any{
				"hosts": strings.Join(quotedHosts, "|"),
				"paths": strings.Join(quotedPaths, "|"),
			})
		}
	})
}

// Defines the no_access_log variable: 0 for a request to a host in
// services.yml no_access_log, else 1. Keying on $host rather than on a server
// block covers every server a request to the host can reach, the port 80
// redirect that shares one server with the service's other hosts included,
// and nginx normalizes $host (lowercase, no port, no trailing dot) before the
// map compares it.
func (self *NginxConfig) addNoAccessLogHosts(variable string) {
	hosts := self.servicesConfig.NoAccessLogHosts()
	if len(hosts) == 0 {
		return
	}

	self.raw(`
    # services.yml no_access_log: no access log line for these hosts
    `)
	self.block(fmt.Sprintf("map $host %s", variable), func() {
		self.raw(`
        default 1;
        `)
		for _, host := range hosts {
			self.raw(`
            {{.host}} 0;
            `, map[string]any{
				"host": host,
			})
		}
	})
}

// The services whose server blocks the lb block renders (addServiceBlocks).
func (self *NginxConfig) serverBlockServices() []string {
	serverBlockServices := []string{}
	for _, service := range self.services() {
		serviceConfig := self.servicesConfig.Versions[0].Services[service]
		if serviceConfig.IsExposed() && slices.Contains(serviceConfig.HttpTcpPorts(), 80) {
			serverBlockServices = append(serverBlockServices, service)
		}
	}
	return serverBlockServices
}

// Defines $warp_x_frame_options, the X-Frame-Options of a service response
// (addServiceBlocks). It is SAMEORIGIN unless the upstream's own
// Content-Security-Policy lets other origins frame the response. In that case
// it is empty, and nginx sends no header for an add_header with an empty
// value. A browser with CSP Level 2 ignores X-Frame-Options whenever the CSP
// has frame-ancestors, so only a browser without it reads this header, and
// SAMEORIGIN would make it refuse framing the service chose to allow. That is
// the drift test site's widget, https://drift.example/?t=<token>, which mmm sends with
// frame-ancestors https: so customers can embed it.
//
// nginx joins repeated CSP headers into the variable with ", ", the separator
// between policies in one header. A browser enforces every policy, so a
// frame-ancestors with only quoted keywords anywhere in the value keeps
// SAMEORIGIN. That is the first regex, and nginx tries regexes in order.
// frame-ancestors accepts no quoted keyword but 'none' and 'self', so the
// others grant nothing. Otherwise, a frame-ancestors with an unquoted source,
// a scheme or a host, empties the value. No CSP, a CSP without
// frame-ancestors, and a response from the lb itself (a preflight's 204, an
// error) all keep the default, SAMEORIGIN.
func (self *NginxConfig) addFrameOptions() {
	self.raw(`
    # X-Frame-Options of a service response: SAMEORIGIN, unless the upstream's
    # own Content-Security-Policy frame-ancestors names a source beyond 'none'
    # and 'self'. Then it is empty and add_header sends none, so a browser
    # without CSP frame-ancestors does not refuse what the service allowed.
    map $upstream_http_content_security_policy $warp_x_frame_options {
        default SAMEORIGIN;
        "~*(?:^|[;,])\s*frame-ancestors(?:\s+'[^'\s;,]*')*\s*(?:[;,]|$)" SAMEORIGIN;
        "~*(?:^|[;,])\s*frame-ancestors(?:\s+[^\s;,]+)*?\s+[^'\s;,]" "";
    }
    `)
}

// One `route_rate_limits` entry of a service the lb block serves.
type serviceRouteRateLimit struct {
	service        string
	routeRateLimit *services.RouteRateLimit
}

// The `route_rate_limits` of the services whose server blocks the lb block
// renders, in service then listed order.
func (self *NginxConfig) routeRateLimits() []serviceRouteRateLimit {
	routeRateLimits := []serviceRouteRateLimit{}
	for _, service := range self.serverBlockServices() {
		serviceConfig := self.servicesConfig.Versions[0].Services[service]
		for _, routeRateLimit := range serviceConfig.RouteRateLimits {
			routeRateLimits = append(routeRateLimits, serviceRouteRateLimit{
				service:        service,
				routeRateLimit: routeRateLimit,
			})
		}
	}
	return routeRateLimits
}

// The services the lb block renders that set a `service_rate_limit`.
func (self *NginxConfig) serviceRateLimitServices() []string {
	serviceRateLimitServices := []string{}
	for _, service := range self.serverBlockServices() {
		if self.servicesConfig.Versions[0].Services[service].ServiceRateLimit != nil {
			serviceRateLimitServices = append(serviceRateLimitServices, service)
		}
	}
	return serviceRateLimitServices
}

// The limit_req directive of a zone. nginx refuses `burst=0` and takes a
// missing burst as zero, so a burst that is not positive is left out
// (nginxBurst).
func nginxLimitReq(zone string, burst int) string {
	return fmt.Sprintf("limit_req zone=%s%s nodelay;", zone, nginxBurst(burst))
}

func (self *NginxConfig) addRateLimits() {
	// rate limiters
	rateLimit := self.lbBlockInfo.lbBlock.GetRateLimit()

	// define the $limit_key
	// excluded prefixes are mapped to "" which nginx interprets to apply no limits
	self.raw(`
    geo $limit_key_exclude {
    `)
	for _, excludePrefix := range rateLimit.ExcludePrefixes() {
		self.raw(`
            {{.prefix}} 1;
	    `, map[string]any{
			"prefix": excludePrefix,
		})
	}
	self.raw(`
        default 0;
    }
    `)
	// Status is a generated control-plane surface: Warpctl deliberately samples
	// each block repeatedly to observe mixed generations. Match both its exact
	// LB hostname and exact URI so an application /status or a near miss keeps
	// the ordinary public limit. Nginx disables both request and connection
	// limits for an empty key.
	self.raw(`
    map $host $limit_status_host {
		default 0;
    `)
	for _, host := range self.lbHosts() {
		self.raw(`
		{{.host}} 1;
        `, map[string]any{
			"host": host,
		})
	}
	self.raw(`
    }

    map $uri $limit_status_path {
		default 0;
    `)
	for _, path := range self.rateLimitStatusPaths() {
		self.raw(`
		{{.path}} 1;
        `, map[string]any{
			"path": path,
		})
	}
	self.raw(`
    }

    map "$limit_key_exclude:$limit_status_host:$limit_status_path" $limit_key {
		~^1: "";
		0:1:1 "";
        default $binary_remote_addr;
    }
    `)

	var requests string
	if 0 < rateLimit.RequestsPerMinute {
		requests = fmt.Sprintf("%dr/m", rateLimit.RequestsPerMinute)
	} else if 0 < rateLimit.RequestsPerSecond {
		requests = fmt.Sprintf("%dr/s", rateLimit.RequestsPerSecond)
	}

	if requests != "" {
		self.raw(`
	    # see https://www.nginx.com/blog/rate-limiting-nginx/
	    limit_req_status 429;
	    # a rejected request is client-driven: at the default "error" level a
	    # handful of clients hammering one route write tens of lines per
	    # second to the error log (observed: 858 lines in 17s from 5 clients).
	    # "info" falls below the error_log threshold, so the lines stop while
	    # the rate limiting itself stays observable — the access log still
	    # records every 429 with its route (not its client, which is
	    # deliberately unlogged).
	    limit_req_log_level info;
	    limit_req_zone $limit_key zone=standardlimit:256m rate={{.requests}};
	    {{.limitReq}}
	    `, map[string]any{
			"requests": requests,
			"limitReq": nginxLimitReq("standardlimit", rateLimit.Burst),
		})
	}

	// services.yml route_rate_limits: one zone per route, keyed like the
	// shared zone so the excluded subnets stay exempt. The route's exact
	// location (addServiceBlocks) applies it in place of standardlimit.
	routeRateLimits := self.routeRateLimits()
	serviceRateLimitServices := self.serviceRateLimitServices()
	if requests == "" && (0 < len(routeRateLimits) || 0 < len(serviceRateLimitServices)) {
		self.raw(`
	    limit_req_status 429;
	    limit_req_log_level info;
	    `)
	}
	for _, serviceRouteRateLimit := range routeRateLimits {
		self.raw(`
	    limit_req_zone $limit_key zone={{.zone}}:64m rate={{.rate}};
	    `, map[string]any{
			"zone": services.RouteRateLimitZoneName(serviceRouteRateLimit.service, serviceRouteRateLimit.routeRateLimit.Path),
			"rate": serviceRouteRateLimit.routeRateLimit.NginxRate(),
		})
	}

	// services.yml service_rate_limit: one zone per service, keyed like the
	// shared zone so the excluded subnets and the status paths stay exempt.
	// The service's prefix location (addServiceBlocks) applies it in place of
	// standardlimit.
	for _, service := range serviceRateLimitServices {
		self.raw(`
	    limit_req_zone $limit_key zone={{.zone}}:64m rate={{.rate}};
	    `, map[string]any{
			"zone": services.ServiceRateLimitZoneName(service),
			"rate": self.servicesConfig.Versions[0].Services[service].ServiceRateLimit.NginxRate(),
		})
	}

	if 0 < rateLimit.NetConnections {
		self.raw(`
	    # connection limiting
	    limit_conn_status 429;
	    limit_conn_zone $limit_key zone=standardconnlimit:256m;
	    limit_conn standardconnlimit {{.connections}};
	    `, map[string]any{
			"connections": rateLimit.NetConnections,
		})
	}
}

func (self *NginxConfig) addUpstreamBlocks() {
	httpPortBlocks := self.httpPortBlocks()

	// Out.Printf("PORT BLOCKS %s\n", httpPortBlocks)
	// service-block-<service>
	// service-block-<service>-<block>
	for _, service := range self.services() {
		servicesConfig := self.servicesConfig.Versions[0]
		serviceConfig := servicesConfig.Services[service]

		// only service port 80 is exposed via the html block
		if !slices.Contains(serviceConfig.TcpPorts(), 80) {
			continue
		}

		blocks := maps.Keys(httpPortBlocks[service])
		sort.Strings(blocks)

		if len(blocks) == 0 {
			continue
		}

		keepalive := serviceConfig.Keepalive
		if keepalive == nil {
			keepalive = self.lbBlockInfo.lbBlock.Keepalive
			if keepalive == nil {
				keepalive = services.DefaultKeepalive()
			}
		}

		upstream := templateString(
			`upstream service-block-{{.service}}`,
			map[string]any{
				"service": service,
			},
		)

		self.block(upstream, func() {
			if serviceConfig.IsStateful() {
				self.raw(`
	            hash $remote_addr consistent;
	            `)
			} else {
				self.raw(`
	            least_conn;
	            `)
			}

			for _, block := range blocks {
				portBlock, ok := httpPortBlocks[service][block][80]
				if !ok {
					panic("Port block for service port 80 should have been defined.")
				}
				blockInfo := self.blockInfos[service][block]

				upstreamServer := templateString("server {{.dockerNetwork}}:{{.externalPort}} weight={{.weight}} max_fails=0 max_conns=32768;",
					map[string]any{
						"dockerNetwork": servicesConfig.ServicesDockerNetwork,
						"externalPort":  portBlock.externalPort,
						"weight":        blockInfo.weight,
					},
				)
				self.raw(upstreamServer)
			}

			if 0 < keepalive.Keepalive {
				self.raw(`
                keepalive {{.keepalive}};
                keepalive_requests {{.keepalive_requests}};
                keepalive_time {{.keepalive_time}};
                keepalive_timeout {{.keepalive_timeout}};
                `, map[string]any{
					"keepalive":          keepalive.Keepalive,
					"keepalive_requests": keepalive.KeepaliveRequests,
					"keepalive_time":     keepalive.KeepaliveTime,
					"keepalive_timeout":  keepalive.KeepaliveTimeout,
				})
			}
		})

		for _, block := range blocks {
			portBlock, ok := httpPortBlocks[service][block][80]
			if !ok {
				panic("Port block for service port 80 should have been defined.")
			}

			blockUpstream := templateString(
				`upstream service-block-{{.service}}-{{.block}}`,
				map[string]any{
					"service": service,
					"block":   block,
				},
			)

			self.block(blockUpstream, func() {
				if serviceConfig.IsStateful() {
					self.raw(`
		            hash $remote_addr consistent;
		            `)
				} else {
					self.raw(`
	                least_conn;
	                `)
				}

				self.raw(`
                    server {{.dockerNetwork}}:{{.externalPort}};
                `, map[string]any{
					"dockerNetwork": servicesConfig.ServicesDockerNetwork,
					"externalPort":  portBlock.externalPort,
				})

				if 0 < keepalive.Keepalive {
					self.raw(`
                        keepalive {{.keepalive}};
                        keepalive_requests {{.keepalive_requests}};
                        keepalive_time {{.keepalive_time}};
                        keepalive_timeout {{.keepalive_timeout}};
                    `, map[string]any{
						"keepalive":          keepalive.Keepalive,
						"keepalive_requests": keepalive.KeepaliveRequests,
						"keepalive_time":     keepalive.KeepaliveTime,
						"keepalive_timeout":  keepalive.KeepaliveTimeout,
					})
				}
			})
		}
	}
}

// func (self *NginxConfig) TlsCertDomains() []string {
//  domains := []string{}

//  // lb
//  domains = append(
//      domains,
//      fmt.Sprintf("%s-lb.%s", self.env, self.servicesConfig.Domain),
//  )

//  for _, env := range self.envAliases {
//      domains = append(
//          domains,
//          fmt.Sprintf("%s-lb.%s", env, self.servicesConfig.Domain),
//      )
//  }

//  for _, service := range self.services() {
//      serviceConfig := self.servicesConfig.Versions[0].Services[service]
//      if !serviceConfig.IsExposed() {
//          continue
//      }

//      // service
//      domains = append(
//          domains,
//          fmt.Sprintf("%s-%s.%s", self.env, service, self.servicesConfig.Domain),
//      )

//      for _, env := range self.envAliases {
//          domains = append(
//              domains,
//              fmt.Sprintf("%s-%s.%s", env, service, self.servicesConfig.Domain),
//          )
//      }

//      domains = append(domains, serviceConfig.ExposeAliases...)
//      domains = append(domains, serviceConfig.ExposeDomains...)
//  }

//  return domains
// }

// Where an lb container writes the operator status tokens at its start, from
// the vault it mounts (lb/status_tokens.go), as the entries of the
// $lb_status_operator map. A pattern, since nginx starts without a file that
// only a pattern names; the map then has no token, and the routes stay shut.
const lbStatusTokenMapPattern = "/srv/warp/nginx.conf/lb-status-tokens*.map"

// Whether the lb's hidden `/by/` routes are for operators only: whether
// services.yml lists operator status tokens. connect's front applies the same
// rule from the route file (server nginx/route_http_operator.go).
func (self *NginxConfig) lbRoutesNeedOperator() bool {
	return self.servicesConfig.GetLbStatusToken() != ""
}

// Declares $lb_status_operator, 1 for a request that carries a listed token
// and 0 for any other. The config itself holds no token: it is built into the
// lb image and kept beside it for reference, which the vault never is.
func (self *NginxConfig) addLbStatusOperator() {
	if !self.lbRoutesNeedOperator() {
		return
	}
	self.raw(`
    map $http_x_ur_status_token $lb_status_operator {
        default 0;
        include {{.pattern}};
    }
    `, map[string]any{
		"pattern": lbStatusTokenMapPattern,
	})
}

// Opens a hidden `/by/` location on 443: without a listed token it is the 404
// of a path that doesn't exist. A nested location inherits neither this nor
// any other rewrite directive, so it needs its own.
func (self *NginxConfig) addLbOperatorGuard() {
	if !self.lbRoutesNeedOperator() {
		return
	}
	self.raw(`
    if ($lb_status_operator = 0) {
        return 404;
    }
    `)
}

// Hides connect's private /status headers in a location that proxies a
// block's status through the lb: its sockets' addresses, its container, route
// file, certificates' expiry and listeners. The worker reads them on the
// services network (lbalt_worker.go). lbAltFrontReadyHeader passes, for the
// monitor. connect's front hides the same ones (server nginx/forward.go).
func (self *NginxConfig) addLbHiddenResponseHeaders() {
	for _, header := range []string{
		lbAltFrontSocketsHeader,
		lbAltFrontGenerationHeader,
		lbAltFrontRouteRevisionHeader,
		lbAltFrontCertExpiryHeader,
		connectListenersReadyHeader,
		connectUdpListenersHeader,
	} {
		self.raw(`
        proxy_hide_header {{.header}};
        `, map[string]any{
			"header": header,
		})
	}
}

func (self *NginxConfig) addLbBlock() {
	httpPortBlocks := self.httpPortBlocks()
	lbHosts := self.lbHosts()

	self.block("server", func() {
		self.raw(`
        listen 80;
        listen [::]:80;
        server_name {{.lbHostList}};
        `, map[string]any{
			"lbHostList": strings.Join(lbHosts, " "),
		})

		// the run controller expects services to expose /status on http
		for _, routePrefix := range self.getLbRoutePrefixes() {
			statusLocation := templateString(
				"location ={{.routePrefix}}/status",
				map[string]any{
					"routePrefix": routePrefix,
				},
			)

			self.block(statusLocation, func() {
				if self.lbRoutesNeedOperator() {
					// plain http carries no token, so everyone gets the status
					// without the version: Route53's health check and the
					// worker's poll need no more
					self.raw(`
                    default_type application/json;
                    return 200 '{"status":"ok"}';
                    `)
					return
				}
				self.raw(`
                alias /srv/warp/status/status.json;
                add_header 'Content-Type' 'application/json';
                `)
			})

			// a hidden route for operators only is on 443 only, where a token
			// can be sent; here its path is any other
			if self.lbRoutesNeedOperator() {
				continue
			}

			// expose each block status via http so that an exact ip-service-block can be monitored
			for _, service := range self.services() {
				serviceConfig := self.servicesConfig.Versions[0].Services[service]

				blocks := maps.Keys(httpPortBlocks[service])
				sort.Strings(blocks)

				serviceHost := fmt.Sprintf("%s-%s.%s", self.env, service, self.servicesConfig.DomainNames()[0])

				for _, block := range blocks {
					blockLocation := templateString(
						`location ={{.routePrefix}}/by/b/{{.service}}/{{.block}}/status`,
						map[string]any{
							"routePrefix": routePrefix,
							"service":     service,
							"block":       block,
						},
					)

					self.block(blockLocation, func() {
						self.raw(`
                        proxy_pass http://service-block-{{.service}}-{{.block}}/status;
                        `, map[string]any{
							"service":     service,
							"block":       block,
							"serviceHost": serviceHost,
						})
						self.addProxyRequestHeaders(serviceConfig.IsStreamable())
						self.addLbHiddenResponseHeaders()
						self.raw(`
                        add_header 'Content-Type' 'application/json';
                        `)
						self.addProxyMode(serviceConfig)
					})
				}
			}
		}

		self.block("location /", func() {
			self.raw(`
            return 301 https://$host$request_uri;
            `)
		})
	})

	for lbHostIndex, lbHost := range lbHosts {
		self.block("server", func() {
			// important: `443 ssl reuseport` can only be declared once in the nginx config.
			//            Use it in the first lb config only.
			self.addHttpsListens(0 == lbHostIndex)

			if !self.hasUdp443Stream() {
				self.raw(`
                listen 443 quic;
                listen [::]:443 quic;
                `)
			}

			self.raw(`
            server_name {{.lbHostList}};
            `, map[string]any{
				"lbHostList": lbHost,
			})

			lbTlsKey, ok := self.domainTlsKeys[lbHost]
			if !ok {
				panic(fmt.Errorf("Missing TLS key for %s", lbHost))
			}

			// important: nginx can handle only one ssl_certificate/ssl_certificate_key pair per server block
			self.raw(`
                ssl_certificate     /srv/warp/vault/{{.relativeTlsPemPath}};
                ssl_certificate_key /srv/warp/vault/{{.relativeTlsKeyPath}};
            `, map[string]any{
				"relativeTlsPemPath": lbTlsKey.relativeTlsPemPath,
				"relativeTlsKeyPath": lbTlsKey.relativeTlsKeyPath,
			})

			for _, routePrefix := range self.getLbRoutePrefixes() {
				location := templateString(
					"location {{.routePrefix}}/",
					map[string]any{
						"routePrefix": routePrefix,
					},
				)

				if !self.hasUdp443Stream() {
					self.block(location, func() {
						self.raw(`
                        # required for browsers to direct them to quic port
                        add_header 'Alt-Svc' 'h3=":443"; ma=86400';
                        `)
					})
				}
			}

			for _, routePrefix := range self.getLbRoutePrefixes() {
				statusLocation := templateString(
					"location ={{.routePrefix}}/status",
					map[string]any{
						"routePrefix": routePrefix,
					},
				)

				self.block(statusLocation, func() {
					if self.lbRoutesNeedOperator() {
						self.raw(`
                        default_type application/json;
                        if ($lb_status_operator = 0) {
                            return 200 '{"status":"ok"}';
                        }
                        `)
					}
					self.raw(`
                    alias /srv/warp/status/status.json;
                    add_header 'Content-Type' 'application/json';
                    `)

					if !self.hasUdp443Stream() {
						self.raw(`
                        # required for browsers to direct them to quic port
                        add_header 'Alt-Svc' 'h3=":443"; ma=86400';
                        `)
					}
				})
			}

			// /by/service/{service}/
			// /by/b/{service}/{name}/

			for _, service := range self.services() {
				serviceConfig := self.servicesConfig.Versions[0].Services[service]
				if !serviceConfig.IsLbExposed() {
					continue
				}

				blocks := maps.Keys(httpPortBlocks[service])
				sort.Strings(blocks)

				// an internal route's `^~` location stands beside the hidden
				// prefix location, so it opens to operators only as that does
				addLbInternalRoute := func() {
					self.addLbOperatorGuard()
					self.addLbHiddenResponseHeaders()
				}

				for _, routePrefix := range self.getLbRoutePrefixes() {
					locationPrefix := templateString(
						`{{.routePrefix}}/by/service/{{.service}}`,
						map[string]any{
							"routePrefix": routePrefix,
							"service":     service,
						},
					)
					upstream := fmt.Sprintf("service-block-%s", service)

					self.addRouteRequestBodyLocations(locationPrefix, upstream, serviceConfig)
					self.block("location "+locationPrefix+"/", func() {
						self.addLbOperatorGuard()
						self.raw(`
                        proxy_pass http://{{.upstream}}/;
                        `, map[string]any{
							"upstream": upstream,
						})
						self.addProxyRequestHeaders(serviceConfig.IsStreamable())
						self.addLbHiddenResponseHeaders()
						self.addProxyMode(serviceConfig)
						self.addStreamablePathsLocation(locationPrefix, upstream, serviceConfig, self.addLbOperatorGuard)
					})
					// the service's internal routes stay the site's here too, as on its own hosts
					self.addInternalRouteLocations(locationPrefix, upstream, serviceConfig, addLbInternalRoute)

					for _, block := range blocks {
						blockLocationPrefix := templateString(
							`{{.routePrefix}}/by/b/{{.service}}/{{.block}}`,
							map[string]any{
								"routePrefix": routePrefix,
								"service":     service,
								"block":       block,
							},
						)
						blockUpstream := fmt.Sprintf("service-block-%s-%s", service, block)

						self.addRouteRequestBodyLocations(blockLocationPrefix, blockUpstream, serviceConfig)
						self.block("location "+blockLocationPrefix+"/", func() {
							self.addLbOperatorGuard()
							self.raw(`
                            proxy_pass http://{{.upstream}}/;
                            `, map[string]any{
								"upstream": blockUpstream,
							})
							self.addProxyRequestHeaders(serviceConfig.IsStreamable())
							self.addLbHiddenResponseHeaders()
							self.addProxyMode(serviceConfig)
							self.addStreamablePathsLocation(blockLocationPrefix, blockUpstream, serviceConfig, self.addLbOperatorGuard)
						})
						self.addInternalRouteLocations(blockLocationPrefix, blockUpstream, serviceConfig, addLbInternalRoute)
					}
				}
			}
		})
	}
}

// Whether the lb keeps TLS 1.2 on every host of the api service: true for
// now (owner, 2026-12-07: "1.3 where nothing breaks; keep 1.2 on api for
// now"), while the api's TLS 1.2 clients are found and told. The Go front
// follows the same switch (server nginx TlsSettings.ApiTakesTls12, set by
// connect's DefaultFrontServerSettings); turn both off together.
const lbApiTakesTls12 = true

// Whether the lb still takes TLS 1.2 on a service host, besides TLS 1.3 (see
// lbServiceHostTakesTls12).
func (self *NginxConfig) serviceHostTakesTls12(service string, serviceHost string) bool {
	return lbServiceHostTakesTls12(self.env, self.servicesConfig.DomainNames(), service, serviceHost, lbApiTakesTls12)
}

// Whether the lb takes TLS 1.2 on serviceHost of service in env, besides TLS
// 1.3. While apiTakesTls12, on every host of the api service, its redirect
// aliases included. Otherwise only on the api service's env host in each
// domain, <env>-api.<domain>: the carve-out, the name a sender without TLS
// 1.3 is given, such as the App Store's notifications. The Go front keeps
// TLS 1.2 on the same names (server nginx/tls.go, tls12NamesOf), and under
// the carve-out answers only the partner notification paths over it; nginx,
// the way back, keeps it for the whole name. Every other host takes TLS 1.3
// only.
func lbServiceHostTakesTls12(env string, domains []string, service string, serviceHost string, apiTakesTls12 bool) bool {
	if service != lbAltApiService {
		return false
	}
	if apiTakesTls12 {
		return true
	}
	for _, domain := range domains {
		if serviceHost == fmt.Sprintf("%s-%s.%s", env, service, domain) {
			return true
		}
	}
	return false
}

func (self *NginxConfig) addServiceBlocks() {
	noFrameOptionsHosts := self.servicesConfig.NoFrameOptionsHosts()
	// One exact route of a service: its route_rate_limits entry, its
	// route_request_bodies entry, or both. nginx allows one exact location
	// per uri, so a path named by both carries both settings in one.
	type exactRoute struct {
		path             string
		routeRateLimit   *services.RouteRateLimit
		routeRequestBody *services.RouteRequestBody
	}

	for _, service := range self.services() {
		serviceConfig := self.servicesConfig.Versions[0].Services[service]
		corsOrigins, err := self.servicesConfig.Versions[0].ResolveCorsOrigins(service)
		if err != nil {
			panic(err)
		}
		// an allowlist echoes the request's own origin, so a cache must key
		// the response by it; the wildcard is one answer for every origin
		corsEchoesOrigin := !slices.Contains(corsOrigins, "*")
		if !serviceConfig.IsExposed() {
			continue
		}

		if !slices.Contains(serviceConfig.HttpTcpPorts(), 80) {
			continue
		}

		// the route_rate_limits in their order, then the route_request_bodies
		// of other paths in theirs, so a service without route_request_bodies
		// renders as it did before the setting existed
		exactRoutes := []*exactRoute{}
		pathExactRoutes := map[string]*exactRoute{}
		for _, routeRateLimit := range serviceConfig.RouteRateLimits {
			route := &exactRoute{
				path:           routeRateLimit.Path,
				routeRateLimit: routeRateLimit,
			}
			exactRoutes = append(exactRoutes, route)
			pathExactRoutes[route.path] = route
		}
		for _, routeRequestBody := range serviceConfig.RouteRequestBodies {
			if route, ok := pathExactRoutes[routeRequestBody.Path]; ok {
				route.routeRequestBody = routeRequestBody
				continue
			}
			route := &exactRoute{
				path:             routeRequestBody.Path,
				routeRequestBody: routeRequestBody,
			}
			exactRoutes = append(exactRoutes, route)
			pathExactRoutes[route.path] = route
		}

		// add the main service block
		serviceHosts := self.serviceHosts(service)

		if slices.Contains(self.servicesConfig.Versions[0].Lb.HttpTcpPorts(), 80) {
			self.block("server", func() {
				self.raw(`
                listen 80;
                listen [::]:80;
                server_name {{.serviceHostList}};
                return 301 https://$host$request_uri;
                `, map[string]any{
					"serviceHostList": strings.Join(serviceHosts, " "),
				})
			})
		}

		if slices.Contains(self.servicesConfig.Versions[0].Lb.HttpTcpPorts(), 443) {
			for _, serviceHost := range serviceHosts {
				self.block("server", func() {
					self.addHttpsListens(false)

					if !self.hasUdp443Stream() {
						self.raw(`
                        listen 443 quic;
                        listen [::]:443 quic;
                        `)
					}

					self.raw(`
                    server_name {{.serviceHostList}};
                    `, map[string]any{
						"serviceHostList": serviceHost,
					})

					serviceTlsKey, ok := self.domainTlsKeys[serviceHost]
					if !ok {
						panic(fmt.Errorf("Missing TLS key for %s", serviceHost))
					}

					// important: nginx can handle only one ssl_certificate/ssl_certificate_key pair per server block
					self.raw(`
                        ssl_certificate     /srv/warp/vault/{{.relativeTlsPemPath}};
                        ssl_certificate_key /srv/warp/vault/{{.relativeTlsKeyPath}};
                    `, map[string]any{
						"relativeTlsPemPath": serviceTlsKey.relativeTlsPemPath,
						"relativeTlsKeyPath": serviceTlsKey.relativeTlsKeyPath,
					})

					if self.serviceHostTakesTls12(service, serviceHost) {
						self.raw(`
                        # TLS 1.2 as well: the api's names alone (lbApiTakesTls12)
                        ssl_protocols TLSv1.2 TLSv1.3;
                        `)
					}

					if redirectHost, ok := serviceConfig.RedirectAliases[serviceHost]; ok {
						self.raw(`
						return 301 $scheme://{{.redirectHost}}$request_uri;
						`, map[string]any{
							"redirectHost": redirectHost,
						})
					} else {
						addAltSvc := func() {
							if !self.hasUdp443Stream() {
								self.raw(`
	                            # required for browsers to direct them to quic port
	                            add_header 'Alt-Svc' 'h3=":443"; ma=86400';
	                            `)
							}
						}

						// a host in services.yml no_frame_options gets no
						// X-Frame-Options, and keeps the other headers: its own
						// CSP frame-ancestors says who may frame it, as the
						// sidecar's key origin's says ur.io may, and SAMEORIGIN
						// would say the opposite (QD-678). Each server block has
						// one name, so the omission reaches no other host. The
						// parts join line by line, so a host not listed renders
						// as it did before the list existed: X-Frame-Options is
						// SAMEORIGIN unless the response's own CSP lets other
						// origins frame it (addFrameOptions).
						sendFrameOptions := !slices.Contains(noFrameOptionsHosts, strings.TrimSuffix(strings.ToLower(serviceHost), "."))
						addSecurityHeaders := func() {
							self.raw(`
	                        # see https://syslink.pl/cipherlist/
	                        add_header Strict-Transport-Security 'max-age=63072000; includeSubDomains; preload' always;
	                        `)
							if sendFrameOptions {
								self.raw(`
		                        add_header X-Frame-Options $warp_x_frame_options always;
		                        `)
							}
							self.raw(`
	                        add_header X-Content-Type-Options 'nosniff' always;
	                        add_header X-XSS-Protection '1; mode=block' always;
	                        `)
							// a browser negotiates its own TLS, which a page cannot
							// see, so each answer names the group of the connection
							// the lb ended, and ur.io's page Worker refuses to sign,
							// seal or open until it reads X25519MLKEM768 here
							// (sidecar DESIGN §18.8, §19; owner decision 821's
							// answer 4). $ssl_curve is empty over plain http, and
							// then nginx sends no header.
							self.raw(`
	                        add_header Sidecar-Tls-Group $ssl_curve always;
	                        `)
						}

						initCorsHeaders := func() {
							if 0 < len(corsOrigins) {
								if slices.Contains(corsOrigins, "*") {
									self.raw(`
	                                set $cors_origin '*';
	                                `)
								} else {
									// return the origin for the specific client making the request, per
									// https://developer.mozilla.org/en-US/docs/Web/HTTP/Headers/Access-Control-Allow-Origin
									self.raw(`
	                                set $cors_origin '';
	                                `)
									for _, corsOrigin := range corsOrigins {
										self.raw(`
	                                    if ($http_origin = '{{.corsOrigin}}') {
	                                        set $cors_origin '{{.corsOrigin}}';
	                                    }
	                                    `, map[string]any{
											"corsOrigin": corsOrigin,
										})
									}
								}
							}
						}

						addCorsHeaders := func() {
							// initCorsHeaders must have been added before this in the block
							// see mcp headers: https://modelcontextprotocol.io/specification/2025-06-18/basic/transports
							// and the x402 headers, in both protocol versions
							// (x402-foundation/x402 specs/transports-v2/http.md,
							// "Browser clients"): a browser client sends X-UR-X402
							// to ask for terms and its payment in PAYMENT-SIGNATURE
							// (v2) or X-PAYMENT (v1), and reads the terms in
							// PAYMENT-REQUIRED and the receipt in PAYMENT-RESPONSE
							// (v2) or X-PAYMENT-RESPONSE (v1). None is safelisted.
							// And the idempotency key of a POST (server
							// router/idempotency.go): a browser client sends it in
							// X-UR-Idempotency-Key, or a third party in the IETF
							// draft's Idempotency-Key, and reads Idempotent-Replayed
							// on a replayed answer and Retry-After on an answer
							// that asks it to retry with the same key (409 in
							// progress, 503 unavailable). The allow list must ship
							// before any browser client sends a key: a preflight
							// that does not allow it stops the request in the
							// browser. And WWW-Authenticate: an mcp 401 names the
							// protected resource metadata in its challenge
							// (rfc 9728 5.1), and a browser client reads it there
							// to find where to authorize; it is not safelisted.
							if 0 < len(corsOrigins) {
								self.raw(`
	                            # see https://enable-cors.org/server_nginx.html
	                            add_header 'Access-Control-Allow-Origin' $cors_origin always;
	                            add_header 'Access-Control-Allow-Methods' 'GET, POST, PUT, DELETE, OPTIONS' always;
	                            add_header 'Access-Control-Allow-Headers' 'DNT,User-Agent,X-Requested-With,If-Modified-Since,Cache-Control,Content-Type,Range,X-Client-Version,X-UR-ClientInfo,X-UR-Intended-Network-Id,Authorization,Accept,Mcp-Session-Id,MCP-Protocol-Version,Last-Event-ID,DPoP,If-Match,If-None-Match,X-UR-X402,PAYMENT-SIGNATURE,X-PAYMENT,Idempotency-Key,X-UR-Idempotency-Key' always;
	                            add_header 'Access-Control-Expose-Headers' 'Content-Length,Content-Range,Accept,Mcp-Session-Id,MCP-Protocol-Version,Last-Event-ID,ETag,Retry-After,Date,Sidecar-Tls-Group,PAYMENT-REQUIRED,PAYMENT-RESPONSE,X-PAYMENT-RESPONSE,Idempotent-Replayed,WWW-Authenticate' always;
	                            `)
								// The page Worker at the key origin (sidecar §18.8) refreshes and exchanges
								// its token with a DPoP proof, writes evs objects with PUT and DELETE under
								// If-Match and If-None-Match, and reads ETag and Retry-After from the
								// answers, all cross-origin, so each is listed for an allowed origin
								// (plan-SDK-small-readings #4). It reads Date as well, the api's clock,
								// which it signs its DPoP proof's iat by (sidecar §7.4, QD-776): Date is
								// not a CORS-safelisted response header, so a browser hides it from a
								// cross-origin fetch unless it is listed. Additive: only origins already
								// in a service's cors_origins reach any of them.
								// No service is sent credentialed cross-origin requests:
								// the browser clients send their jwt in Authorization and
								// the server drops cookies (server/session/cookies.go). So
								// the lb never sends Access-Control-Allow-Credentials, and
								// a page on an allowed origin cannot make a browser attach
								// a cookie or client certificate (lag.dev/PLAN.md W2).
								if corsEchoesOrigin {
									self.raw(`
	                                add_header 'Vary' 'Origin' always;
	                                `)
								}
							}
						}

						// the rewrite-phase cors origin and preflight, then the
						// add_header set nginx would only inherit if none were set
						addCorsPolicy := func() {
							initCorsHeaders()
							if 0 < len(corsOrigins) {
								self.block("if ($request_method = 'OPTIONS')", func() {
									// nginx inheritance model does not inheret `add_header` into a block where another `add_header` is defined
									// add all the headers inside a block where another `add_header` is defined
									addSecurityHeaders()
									addCorsHeaders()
									self.raw(`
	                            add_header 'Access-Control-Max-Age' 1728000;
	                            add_header 'Content-Type' 'text/plain; charset=utf-8';
	                            add_header 'Content-Length' 0;
	                            return 204;
	                            `)
								})
							}
							addSecurityHeaders()
							addCorsHeaders()
						}

						for _, routePrefix := range self.getRoutePrefixes(service) {
							if serviceConfig.IsStandardStatus() {
								statusLocation := templateString(
									"location ={{.routePrefix}}/status",
									map[string]any{
										"routePrefix": routePrefix,
									},
								)

								self.block(statusLocation, func() {
									self.raw(`
	                                deny all;
	                                `)
								})
							}

							upstream := fmt.Sprintf("service-block-%s", service)

							// services.yml route_rate_limits and
							// route_request_bodies: an exact location per route,
							// which proxies as the prefix location below does.
							// nginx selects an exact location over every prefix and
							// regex location, nested ones included, so the route's
							// settings reach its requests and no others. A
							// location's own limit_req replaces the http block's,
							// which nginx inherits only into a location that
							// declares none, so a limited route is counted in its
							// own zone and not in standardlimit.
							for _, exactRoute := range exactRoutes {
								streamed := serviceConfig.IsStreamable() || streamablePathsMatch(serviceConfig, exactRoute.path)
								routeLocation := templateString(
									"location = {{.routePrefix}}{{.path}}",
									map[string]any{
										"routePrefix": routePrefix,
										"path":        exactRoute.path,
									},
								)
								self.block(routeLocation, func() {
									if exactRoute.routeRateLimit != nil {
										self.raw(`
	                                    limit_req zone={{.zone}}{{.burst}} nodelay;
	                                    `, map[string]any{
											"zone":  services.RouteRateLimitZoneName(service, exactRoute.path),
											"burst": nginxBurst(exactRoute.routeRateLimit.Burst),
										})
									} else if serviceConfig.ServiceRateLimit != nil {
										// a route_request_bodies route with no
										// route_rate_limits entry counts in the
										// service's zone, as the prefix location
										// below would count it
										self.raw(nginxLimitReq(services.ServiceRateLimitZoneName(service), serviceConfig.ServiceRateLimit.Burst))
									}
									// the exact location replaces the matched uri, the
									// route prefix included, with the route's path
									self.raw(`
	                                proxy_pass http://{{.upstream}}{{.path}};
	                                `, map[string]any{
										"upstream": upstream,
										"path":     exactRoute.path,
									})
									self.addRouteRequestBody(exactRoute.routeRequestBody)
									self.addProxyRequestHeaders(streamed)
									addAltSvc()
									self.addProxyMode(serviceConfig)
									if streamed && !serviceConfig.IsStreamable() {
										self.addStreamableProxy()
									}
									addCorsPolicy()
								})
							}

							location := templateString(
								"location {{.routePrefix}}/",
								map[string]any{
									"routePrefix": routePrefix,
								},
							)

							self.block(location, func() {
								// services.yml service_rate_limit: a location's own
								// limit_req replaces the http block's. The nested
								// streamable location declares none, so it inherits
								// this one, and an exact route above is a sibling
								// that keeps its own, so each request counts once.
								if serviceConfig.ServiceRateLimit != nil {
									self.raw(nginxLimitReq(services.ServiceRateLimitZoneName(service), serviceConfig.ServiceRateLimit.Burst))
								}
								self.raw(`
	                            proxy_pass http://{{.upstream}}/;
	                            `, map[string]any{
									"upstream": upstream,
								})
								self.addProxyRequestHeaders(serviceConfig.IsStreamable())
								addAltSvc()
								self.addProxyMode(serviceConfig)
								addCorsPolicy()
								self.addStreamablePathsLocation(routePrefix, upstream, serviceConfig, func() {
									addAltSvc()
									addCorsPolicy()
								})
							})

							// the routes only the site's own sources reach, counted
							// as the prefix location counts the rest; no browser
							// calls them, so they answer no cors
							self.addInternalRouteLocations(routePrefix, upstream, serviceConfig, func() {
								if serviceConfig.ServiceRateLimit != nil {
									self.raw(nginxLimitReq(services.ServiceRateLimitZoneName(service), serviceConfig.ServiceRateLimit.Burst))
								}
								addAltSvc()
							})
						}
					}
				})
			}
		}
	}
}

// The service's internal_routes behind locationPrefix, a route prefix of its
// own hosts or an lb host's /by/ route to upstream: one location for each
// prefix, which nginx takes over the prefix location beside it and its nested
// streamable location, since `^~` ends the search before any regex location,
// and over any shorter prefix. It lets only the allowed sources through, as
// $remote_addr is after realip, so behind the tls split the PROXY header's
// address, and answers every other source 403 in its access phase, before
// anything reaches upstream. An allowed request reaches upstream at the same
// uri the prefix location would send. No exact location shares a path with one
// (services.ValidateInternalRoutes). body opens the location with what it needs
// beside the proxy.
func (self *NginxConfig) addInternalRouteLocations(
	locationPrefix string,
	upstream string,
	serviceConfig *services.ServiceConfig,
	body func(),
) {
	allowSubnets := serviceConfig.GetInternalRouteAllowSubnets()
	for _, prefix := range serviceConfig.GetInternalRoutePrefixes() {
		self.block("location ^~ "+locationPrefix+prefix, func() {
			body()
			for _, allowSubnet := range allowSubnets {
				self.raw(`
                allow {{.subnet}};
                `, map[string]any{
					"subnet": allowSubnet.String(),
				})
			}
			self.raw(`
            deny all;
            `)
			// the location's own uri part replaces the matched prefix, so the
			// route prefix comes off and the path reaches upstream unchanged
			self.raw(`
            proxy_pass http://{{.upstream}}{{.prefix}};
            `, map[string]any{
				"upstream": upstream,
				"prefix":   prefix,
			})
			self.addProxyRequestHeaders(serviceConfig.IsStreamable())
			self.addProxyMode(serviceConfig)
		})
	}
}

// The request headers every http proxy location sets. The lb-to-service
// contract headers (X-UR-*) are set here, in one place, over any
// client-supplied value. `streamed` marks a location whose request body the
// lb passes through as it arrives (addStreamableProxy): the service's router
// reads the mark to size its body deadlines for the client's pace rather than
// the lb's. A buffered location clears the mark so a client cannot claim it.
func (self *NginxConfig) addProxyRequestHeaders(streamed bool) {
	self.raw(`
    proxy_set_header Connection 'keep-alive';
    proxy_set_header X-UR-Forwarded-For $warp_client_addr:$remote_port;
    proxy_set_header X-Forwarded-For "";
    proxy_set_header X-Forwarded-Source-Port "";
    proxy_set_header Host $host;
    proxy_set_header Early-Data $ssl_early_data;
    proxy_set_header X-UR-Status-Token "";
    `)
	if streamed {
		self.raw(`
        proxy_set_header X-UR-Request-Buffering off;
        `)
	} else {
		self.raw(`
        proxy_set_header X-UR-Request-Buffering "";
        `)
	}
}

// the per-service proxy mode of a location: the websocket upgrade, or the
// streamed request body of a `streamable` service
func (self *NginxConfig) addProxyMode(serviceConfig *services.ServiceConfig) {
	if serviceConfig.IsWebsocket() {
		self.raw(`
        # support websocket upgrade
        proxy_set_header Upgrade $http_upgrade;
        proxy_set_header Connection 'upgrade';
        proxy_read_timeout 60s;
        proxy_send_timeout 60s;
        proxy_buffering off;
        `)
	} else if serviceConfig.IsStreamable() {
		self.addStreamableProxy()
	}
}

// The proxy settings of a location whose request body the lb streams to the
// service as it arrives instead of reading it whole first. The service sees
// the client's pace, and the read/send timeouts bound one operation of that
// stream. Once nginx has begun sending a streamed request it cannot retry it
// on a sibling block (proxy_next_upstream is defeated for it), and a stalled
// client holds a service connection for the duration, so this is for bodies
// that must stream, not a default.
func (self *NginxConfig) addStreamableProxy() {
	self.raw(`
    # support streamable http
    proxy_read_timeout 60s;
    proxy_send_timeout 60s;
    proxy_request_buffering off;
    proxy_buffering off;
    `)
}

// Nests, in the prefix location `locationPrefix/` that proxies `upstream`, one
// regex location for the service's `streamable_paths`, so that only those
// paths stream their request body (addStreamableProxy) while every other path
// of the service keeps the buffered, retry-covered default. The patterns are
// service-relative and implicitly anchored, like the api router's route
// patterns, and are composed behind the location prefix so the regex can
// only match inside this location.
//
// nginx does not inherit proxy_pass into a nested location, and a regex
// location cannot use the `http://upstream/` form that strips the prefix, so
// the location rewrites the prefix off the uri itself and proxies the changed
// uri, which nginx re-escapes exactly as it does for the prefix form. The
// rewrite carries `break` and so comes after every other rewrite-phase
// directive of the location: `body` emits what the outer location declares
// and a nested location neither runs nor inherits, its rewrite-phase set/if
// directives and, once it sets any, its add_header set.
func (self *NginxConfig) addStreamablePathsLocation(
	locationPrefix string,
	upstream string,
	serviceConfig *services.ServiceConfig,
	body func(),
) {
	streamablePaths := serviceConfig.GetStreamablePaths()
	if len(streamablePaths) == 0 || serviceConfig.IsStreamable() {
		return
	}

	location := fmt.Sprintf(
		"location ~ %s",
		nginxQuotedString(streamablePathsRegex(locationPrefix, streamablePaths)),
	)
	self.block(location, func() {
		if body != nil {
			body()
		}
		if locationPrefix != "" {
			self.raw(`
            rewrite {{.prefixRegex}} $1 break;
            `, map[string]any{
				"prefixRegex": nginxQuotedString("^" + regexp.QuoteMeta(locationPrefix) + "(/.*)$"),
			})
		}
		self.raw(`
        proxy_pass http://{{.upstream}};
        `, map[string]any{
			"upstream": upstream,
		})
		self.addProxyRequestHeaders(true)
		self.addStreamableProxy()
	})
}

// Whether the service streams the request body of an exact service-relative
// path: whether one of its `streamable_paths` matches the path whole, as the
// nested streamable location would. An exact route location takes such a
// request from that nested location, so it streams the same paths.
func streamablePathsMatch(serviceConfig *services.ServiceConfig, path string) bool {
	for _, streamablePath := range serviceConfig.GetStreamablePaths() {
		if regexp.MustCompile("^(?:" + streamablePath + ")$").MatchString(path) {
			return true
		}
	}
	return false
}

// the regex of the nested location: the location prefix, then any one of the
// service-relative patterns, matched whole
func streamablePathsRegex(locationPrefix string, streamablePaths []string) string {
	alternatives := make([]string, 0, len(streamablePaths))
	for _, streamablePath := range streamablePaths {
		alternatives = append(alternatives, "(?:"+streamablePath+")")
	}
	return "^" + regexp.QuoteMeta(locationPrefix) + "(?:" + strings.Join(alternatives, "|") + ")$"
}

// quotes s as one nginx configuration token. nginx collapses \" \' and \\
// and turns \t \r \n into control characters inside any token, so every
// backslash and double quote is escaped and a pattern reaches nginx byte for
// byte.
func nginxQuotedString(s string) string {
	return `"` + strings.NewReplacer(`\`, `\\`, `"`, `\"`).Replace(s) + `"`
}

// The route's own body buffer and stall timeout (services.RouteRequestBody)
// in its location, where they replace the http block's. A value the entry
// leaves unset is not emitted, so the location inherits the server-wide one,
// and a route without an entry (nil) gets nothing.
func (self *NginxConfig) addRouteRequestBody(routeRequestBody *services.RouteRequestBody) {
	if routeRequestBody == nil {
		return
	}
	// the services config validated both values when it loaded
	clientBodyBufferSize, err := routeRequestBody.ClientBodyBufferSizeBytes()
	if err != nil {
		panic(err)
	}
	clientBodyTimeout, err := routeRequestBody.ClientBodyTimeoutDuration()
	if err != nil {
		panic(err)
	}
	if 0 < clientBodyBufferSize {
		self.raw(`
        client_body_buffer_size {{.clientBodyBufferSize}};
        `, map[string]any{
			"clientBodyBufferSize": nginxSize(clientBodyBufferSize),
		})
	}
	if 0 < clientBodyTimeout {
		self.raw(`
        client_body_timeout {{.clientBodyTimeout}};
        `, map[string]any{
			"clientBodyTimeout": nginxSeconds(clientBodyTimeout),
		})
	}
}

// Adds, beside an lb host's prefix location `locationPrefix/` that proxies
// `upstream` (by/service or by/b), an exact location for each of the
// service's `route_request_bodies`, so a body sent to the route through the
// lb host is read as on the service's own hosts. The location proxies as the
// prefix location does, with the route's path in place of the matched uri,
// and streams the body when the prefix location's nested streamable location
// would have (addStreamablePathsLocation).
func (self *NginxConfig) addRouteRequestBodyLocations(
	locationPrefix string,
	upstream string,
	serviceConfig *services.ServiceConfig,
) {
	for _, routeRequestBody := range serviceConfig.RouteRequestBodies {
		streamed := serviceConfig.IsStreamable() || streamablePathsMatch(serviceConfig, routeRequestBody.Path)
		self.block("location = "+locationPrefix+routeRequestBody.Path, func() {
			self.addLbOperatorGuard()
			self.raw(`
            proxy_pass http://{{.upstream}}{{.path}};
            `, map[string]any{
				"upstream": upstream,
				"path":     routeRequestBody.Path,
			})
			self.addRouteRequestBody(routeRequestBody)
			self.addProxyRequestHeaders(streamed)
			self.addLbHiddenResponseHeaders()
			self.addProxyMode(serviceConfig)
			if streamed && !serviceConfig.IsStreamable() {
				self.addStreamableProxy()
			}
		})
	}
}

// a byte count as an nginx size, whose k and m are binary: whole mebibytes as
// m, whole kibibytes as k, else bytes
func nginxSize(byteCount int64) string {
	if byteCount%(1024*1024) == 0 {
		return fmt.Sprintf("%dm", byteCount/(1024*1024))
	}
	if byteCount%1024 == 0 {
		return fmt.Sprintf("%dk", byteCount/1024)
	}
	return fmt.Sprintf("%d", byteCount)
}

// a duration of whole seconds as an nginx time, e.g. 60s
func nginxSeconds(duration time.Duration) string {
	return fmt.Sprintf("%ds", int64(duration/time.Second))
}

// the burst parameter of a limit_req, e.g. " burst=150", or nothing for a
// burst that is not positive. nginx refuses `burst=0` and with it the whole
// config, so an lb rate_limit or route_rate_limits entry that left its burst
// unset made the lb fail to start; without the parameter the zone admits no
// burst, which is what an unset burst means.
func nginxBurst(burst int) string {
	if burst <= 0 {
		return ""
	}
	return fmt.Sprintf(" burst=%d", burst)
}

func (self *NginxConfig) addStreamUpstreamBlocks() {
	streamPortBlocks := self.streamPortBlocks()
	allPortServices := self.lbBlockInfo.lbBlock.AllPortServices()

	// the split sends to its service's 443 stream with a variable proxy_pass,
	// which finds only a defined upstream and otherwise fails each connection at
	// run time while `nginx -t` passes, so every split interface renders it
	if split := self.tlsSplit(); split != nil {
		splitService := split.GetService()
		rendered := false
		for _, portBlocks := range streamPortBlocks[splitService] {
			if _, ok := portBlocks[443]; ok {
				rendered = true
			}
		}
		if !slices.Contains(self.services(), splitService) || !rendered {
			panic(fmt.Errorf("lb block %s renders no %s for the tls split", self.lbBlockInfo.block, tlsSplitEdgeUpstream(split)))
		}
	}

	// Out.Printf("STREAM PORT BLOCKS %s\n", streamPortBlocks)
	// stream-service-block-<service>
	for _, service := range self.services() {
		blocks := maps.Keys(streamPortBlocks[service])
		sort.Strings(blocks)

		if len(blocks) == 0 {
			continue
		}

		servicesConfig := self.servicesConfig.Versions[0]
		serviceConfig := servicesConfig.Services[service]

		// a port may be declared for both tcp and udp (e.g. a memberlist gossip
		// port), but the upstream name is keyed by service+port only and the
		// upstream target is the same for both protocols, so emit each upstream
		// exactly once. Emitting per port-type produces an nginx
		// "duplicate upstream" emerg that aborts the whole lb config.
		emittedUpstream := map[int]bool{}
		allStreamPorts := serviceConfig.AllStreamPorts()
		// tcp before udp, so one config always renders the same bytes
		for _, portType := range sortedPortTypes(allStreamPorts) {
			ports := allStreamPorts[portType]
			for _, port := range ports {
				if allPortServices[portType][port] == service || self.tlsSplitUpstreamPort(service, portType, port) {
					if emittedUpstream[port] {
						continue
					}
					emittedUpstream[port] = true

					upstream := templateString(
						`upstream stream-service-block-{{.service}}-{{.port}}`,
						map[string]any{
							"service": service,
							"port":    port,
						},
					)

					self.block(upstream, func() {
						if serviceConfig.IsStateful() {
							self.raw(`
				            hash $remote_addr consistent;
				            `)
						} else {
							self.raw(`
	                        least_conn;
	                        `)
						}

						for _, block := range blocks {
							for _, portBlock := range streamPortBlocks[service][block] {
								if portBlock.port == port {
									blockInfo := self.blockInfos[service][block]
									upstreamServer := templateString("server {{.dockerNetwork}}:{{.externalPort}} weight={{.weight}} max_fails=0 max_conns=32768;",
										map[string]any{
											"dockerNetwork": servicesConfig.ServicesDockerNetwork,
											"externalPort":  portBlock.externalPort,
											"weight":        blockInfo.weight,
										},
									)
									self.raw(upstreamServer)
								}
							}
						}
					})

				}
			}
		}
	}
}

func (self *NginxConfig) addStreamServiceBlocks() {
	allPortServices := self.lbBlockInfo.lbBlock.AllPortServices()

	for _, service := range self.services() {
		serviceConfig := self.servicesConfig.Versions[0].Services[service]
		if !serviceConfig.IsExposed() {
			continue
		}

		allStreamPorts := serviceConfig.AllStreamPorts()
		// tcp before udp, so one config always renders the same bytes
		for _, portType := range sortedPortTypes(allStreamPorts) {
			ports := allStreamPorts[portType]
			for _, port := range ports {
				// the split's own server listens on tcp 443
				if self.tlsSplit() != nil && portType == "tcp" && port == 443 {
					continue
				}
				if allPortServices[portType][port] == service {
					self.block("server", func() {
						if portType == "udp" {
							self.raw(`
                            # UDP upstreams require the binary address family
                            # and port fields carried by PROXY protocol v2.
                            # Keep the UDP pseudo-session shorter than the
                            # connect server's PP address-state lifetime.
                            listen {{.port}} udp reuseport;
                            listen [::]:{{.port}} udp reuseport;
                            proxy_protocol v2;
                            proxy_timeout 30s;
                            # QUIC exchanges an unbounded number of datagrams
                            # in both directions during one pseudo-session.
                            proxy_requests 0;
                            `, map[string]any{
								"port": port,
							})
						} else {
							self.raw(`
                            listen {{.port}};
                            listen [::]:{{.port}};
                            proxy_protocol on;
                            `, map[string]any{
								"port": port,
							})
						}

						self.raw(`
                        proxy_pass stream-service-block-{{.service}}-{{.port}};
                        `, map[string]any{
							"service": service,
							"port":    port,
						})
					})
				}
			}
		}
	}
}

// The port types of a port type map, sorted, so a render that walks one does not
// take its order from map iteration.
func sortedPortTypes[V any](portTypeValues map[string]V) []string {
	portTypes := maps.Keys(portTypeValues)
	slices.Sort(portTypes)
	return portTypes
}

func (self *NginxConfig) getLbRoutePrefixes() []string {
	routePrefixes := []string{}
	for _, prefix := range self.servicesConfig.GetLbHiddenPrefixes() {
		routePrefix := fmt.Sprintf("/%s", prefix)
		routePrefixes = append(routePrefixes, routePrefix)
	}
	if len(routePrefixes) == 0 {
		routePrefixes = append(routePrefixes, "")
	}
	return routePrefixes
}

func (self *NginxConfig) getRoutePrefixes(service string) []string {
	routePrefixes := []string{}
	for _, prefix := range self.servicesConfig.GetHiddenPrefixes() {
		routePrefix := fmt.Sprintf("/%s", prefix)
		routePrefixes = append(routePrefixes, routePrefix)
	}
	for _, prefix := range self.servicesConfig.Versions[0].Services[service].GetHiddenPrefixes() {
		routePrefix := fmt.Sprintf("/%s", prefix)
		routePrefixes = append(routePrefixes, routePrefix)
	}
	if len(routePrefixes) == 0 {
		routePrefixes = append(routePrefixes, "")
	}
	return routePrefixes
}

type SystemdUnits struct {
	env            string
	targetWarpHome string
	targetWarpctl  string
	hostNetworking bool
	servicesConfig *services.ServicesConfig
	portBlocks     map[string]map[string]map[string]map[int]*PortBlock
	blockInfos     map[string]map[string]*BlockInfo
	// every lb interface, transparent ones included
	interfaceInfos map[string]*BlockInfo
}

func NewSystemdUnits(
	env string,
	targetWarpHome string,
	targetWarpctl string,
	hostNetworking bool,
) *SystemdUnits {
	servicesConfig := getServicesConfig(env)

	return &SystemdUnits{
		env:            env,
		targetWarpHome: targetWarpHome,
		targetWarpctl:  targetWarpctl,
		hostNetworking: hostNetworking,
		servicesConfig: servicesConfig,
		portBlocks:     getPortBlocks(env),
		blockInfos:     getBlockInfos(env),
		interfaceInfos: getInterfaceInfos(env),
	}
}

// host -> service -> block -> unit
func (self *SystemdUnits) Generate() map[string]map[string]map[string]*Units {
	hosts := maps.Keys(self.servicesConfig.Versions[0].Lb.Interfaces)

	hostsServicesUnits := map[string]map[string]map[string]*Units{}
	for _, host := range hosts {
		hostsServicesUnits[host] = self.generateForHost(host)
	}

	return hostsServicesUnits
}

type Units struct {
	serviceUnit string
	drainUnit   string
	shortBlock  string
}

func (self *SystemdUnits) generateForHost(host string) map[string]map[string]*Units {
	servicesUnits := map[string]map[string]*Units{}

	// generate:
	// - lb
	// - config updater
	// - services

	// the lb interfaces of the host that run a front, by interface name, each
	// with its routing table, which is also the mark its lb unit routes by
	type normalLbTable struct {
		interfaceName string
		routingTable  int
	}
	normalLbTables := []normalLbTable{}

	// include picks the host's services that get these units; nil is every one
	addServices := func(blockInfo *BlockInfo, routingTable int, include func(serviceConfig *services.ServiceConfig) bool) {
		for _, service := range self.services(host) {
			serviceBlockInfos, ok := self.blockInfos[service]
			if !ok {
				continue
			}

			switch service {
			case "lb", "config-updater":
				continue
			}

			servicesConfig := self.servicesConfig.Versions[0]
			serviceConfig := servicesConfig.Services[service]
			if include != nil && !include(serviceConfig) {
				continue
			}

			serviceUnits := map[string]*Units{}
			for block, _ := range serviceBlockInfos {
				parts := []string{}
				// parts = append(parts, fmt.Sprintf(`WARP_HOME="%s"`, self.targetWarpHome))

				parts = append(parts, []string{
					self.targetWarpctl,
					"service",
					"run",
					self.env,
					service,
					block,
				}...)

				// fmt.Printf("PORT BLOCKS RAW %v\n", self.portBlocks)
				// fmt.Printf("PORT BLOCKS RAW[%s][%s][%s] %v\n", "", service, block, self.portBlocks[""][service][block])

				if portBlocks, ok := self.portBlocks[""][service][block]; ok {
					// add port block strs

					orderedPorts := maps.Keys(portBlocks)
					slices.Sort(orderedPorts)
					portBlockParts := []string{}
					for _, port := range orderedPorts {
						portBlock := portBlocks[port]
						portBlockPart := fmt.Sprintf(
							"%d:%d:%s",
							portBlock.port,
							portBlock.externalPort,
							collapsePorts(portBlock.internalPorts),
						)
						portBlockParts = append(portBlockParts, portBlockPart)
					}
					part := fmt.Sprintf("--portblocks=%s", strings.Join(portBlockParts, ";"))
					parts = append(parts, part)
				}

				allExternalPorts := serviceConfig.AllExternalPorts()
				for _, portType := range []string{"tcp", "udp"} {
					// the public port is dnated on the routed interface, which only
					// exists for a block placed behind a transparent lb. Without it
					// the claim would be silently unpublished.
					if 0 < len(allExternalPorts[portType]) && blockInfo == nil {
						panic(fmt.Errorf(
							"Service %s claims external %s ports but %s has no transparent lb interface to publish them on.",
							service,
							portType,
							host,
						))
					}
				}
				if externalUdpPorts := allExternalPorts["udp"]; 0 < len(externalUdpPorts) {
					parts = append(parts, fmt.Sprintf("--externaludpports=%s", collapsePorts(externalUdpPorts)))
					// the block's own public port aliases ride the same dnat
					if externalForwardPorts := formatForwardPorts(serviceConfig.AllExternalForwardPorts()); externalForwardPorts != "" {
						parts = append(parts, fmt.Sprintf(`--forwardports="%s"`, externalForwardPorts))
					}
				}
				if externalTcpPorts := allExternalPorts["tcp"]; 0 < len(externalTcpPorts) {
					parts = append(parts, fmt.Sprintf("--externaltcpports=%s", collapsePorts(externalTcpPorts)))
				}

				parts = append(parts, fmt.Sprintf("--services_dockernet=%s", servicesConfig.ServicesDockerNetwork))
				if blockInfo == nil {
					// the lb_alt service on an lb_alt host binds every lb
					// interface of the host (lbalt_worker.go)
					parts = append(parts, self.lbAltServiceUnitArgs(host, service)...)
				}

				if blockInfo != nil {
					parts = append(parts, []string{
						fmt.Sprintf(`--rttable="%s:%d"`, blockInfo.interfaceName, routingTable),
						fmt.Sprintf("--dockernet=%s", blockInfo.lbBlock.DockerNetwork),
						fmt.Sprintf(`--transparent=%t`, blockInfo.lbBlock.Transparent),
						fmt.Sprintf(`--fwmark=%d`, routingTable),
					}...)
				} else if service == services.SmtpEdgeService && 0 < len(normalLbTables) {
					// the outbound mail edge sends from its host's shared lb
					// addresses (sidecar DESIGN §14.9, §19.4), behind no
					// transparent interface, so it would get no mark here. Its
					// own mark is the routing table of the host's first lb
					// interface by name, which that interface's lb unit already
					// routes by (`ip rule fwmark`), so the block reads it as
					// WARP_FWMARK and no routing table is made for it. A sending
					// address on another interface of the host names that
					// interface's table as its fwmark in smtpedge.yml.
					parts = append(parts, fmt.Sprintf(`--fwmark=%d`, normalLbTables[0].routingTable))
				}

				var vaultMode string
				if mode, ok := serviceConfig.Mount["vault"]; ok {
					vaultMode = mode
				} else {
					vaultMode = "yes"
				}

				var configMode string
				if mode, ok := serviceConfig.Mount["config"]; ok {
					configMode = mode
				} else {
					configMode = "yes"
				}

				var siteMode string
				if mode, ok := serviceConfig.Mount["site"]; ok {
					siteMode = mode
				} else {
					siteMode = "yes"
				}

				var dockerMode string
				if mode, ok := serviceConfig.Mount["docker"]; ok {
					dockerMode = mode
				} else {
					dockerMode = "no"
				}

				var dataMode string
				if mode, ok := serviceConfig.Mount["data"]; ok {
					dataMode = mode
				} else {
					dataMode = "no"
				}

				parts = append(parts, fmt.Sprintf("--mount_vault=%s", vaultMode))
				parts = append(parts, fmt.Sprintf("--mount_config=%s", configMode))
				parts = append(parts, fmt.Sprintf("--mount_site=%s", siteMode))
				parts = append(parts, fmt.Sprintf("--mount_docker=%s", dockerMode))
				parts = append(parts, fmt.Sprintf("--mount_data=%s", dataMode))
				// W12's run directory (sidecar DESIGN §19.5): written only where it is
				// mounted, so every other unit stays as it was and restarts for nothing
				if serviceConfig.Mount[services.RunMount] == MOUNT_MODE_YES {
					parts = append(parts, fmt.Sprintf("--mount_run=%s", MOUNT_MODE_YES))
				}
				capNetAdmin := "no"
				if serviceConfig.CapNetAdmin {
					capNetAdmin = "yes"
				}
				parts = append(parts, fmt.Sprintf("--cap_net_admin=%s", capNetAdmin))
				if serviceConfig.User != "" {
					parts = append(parts, fmt.Sprintf("--user=%s", serviceConfig.User))
				}
				for _, secretFile := range serviceConfig.SecretFiles {
					parts = append(parts, fmt.Sprintf("--secret-file=%s", secretFile))
				}
				if service == "grafana" {
					ringHosts := services.HostsForService(servicesConfig, service)
					parts = append(parts, fmt.Sprintf("--envvar=WARP_RING_HOSTS:%s", strings.Join(ringHosts, ",")))
				}

				statusMode := serviceConfig.GetStatusMode()

				parts = append(parts, fmt.Sprintf("--status=%s", statusMode))

				parts = append(parts, fmt.Sprintf("--domain=%s", self.servicesConfig.DomainNames()[0]))

				hostNetworking := "no"
				if self.hostNetworking {
					hostNetworking = "yes"
				}
				parts = append(parts, fmt.Sprintf("--host_networking=%s", hostNetworking))

				// in key order, so the same config always renders the same unit,
				// each ${WARP_DOMAIN} written out as the domain the block is handed
				orderedEnvVarKeys := maps.Keys(serviceConfig.EnvVars)
				sort.Strings(orderedEnvVarKeys)
				for _, key := range orderedEnvVarKeys {
					value := expandEnvVarDomain(serviceConfig.EnvVars[key], self.servicesConfig.DomainNames()[0])
					parts = append(parts, fmt.Sprintf("--envvar=%s:%s", key, value))
				}

				// the host's override, else the service's memory limit
				if memoryLimit := serviceConfig.HostMemoryLimitBytes(host); 0 < memoryLimit {
					parts = append(parts, fmt.Sprintf("--memory-limit=%s", ByteCountHumanReadable(memoryLimit)))
				}

				// the block's override, else the host's, else the service's
				// cores. The run worker gives each container it deploys
				// GOMAXPROCS = this limit.
				if cores := serviceConfig.GetHostBlockCores(host, block); 0 < cores {
					parts = append(parts, fmt.Sprintf("--core-limit=%d", cores))
				}

				if rateLimit := serviceConfig.RateLimit; rateLimit != nil {
					if 0 < len(rateLimit.ExcludeSubnets) {
						parts = append(parts, fmt.Sprintf("--limit-exclude-subnets=%s", strings.Join(rateLimit.ExcludeSubnets, ";")))
					}
				}

				serviceUnits[block] = &Units{
					serviceUnit: self.serviceUnit(service, block, block, parts),
					drainUnit:   self.drainUnit(service, block, parts),
					shortBlock:  block,
				}
			}
			var unitName string
			if blockInfo == nil {
				unitName = service
			} else {
				unitName = fmt.Sprintf("%s-%s", service, blockInfo.interfaceName)
			}
			servicesUnits[unitName] = serviceUnits
		}
	}

	// One unit per lb interface of the host, warp-<env>-lb-<interface>. On a
	// front it runs the interface's lb. A transparent interface runs no lb and
	// is not an lb block (getBlockInfos), but it keeps this unit byte for byte:
	// `service run <env> lb <host>-<interface> --transparent=true` never
	// deploys a container (RunWorker.Run). It only keeps the interface's
	// routing table, policy rules and masquerade in place, which the services
	// placed behind the interface route by. A new unit name would make the next
	// routine create-units and run-edges replace the unit on those hosts.
	lbUnits := map[string]*Units{}
	normalLbCount := 0
	// the host's front interfaces, with their routing tables, for the services
	// placed beside a front (host_overrides)
	type frontInterface struct {
		blockInfo    *BlockInfo
		routingTable int
	}
	frontInterfaces := []frontInterface{}
	for block, blockInfo := range self.interfaceInfos {
		if blockInfo.host != host {
			continue
		}

		parts := []string{}
		// parts = append(parts, fmt.Sprintf(`WARP_HOME="%s"`, self.targetWarpHome))

		parts = append(parts, []string{
			self.targetWarpctl,
			"service",
			"run",
			self.env,
			"lb",
			block,
		}...)

		routingTablesMap := map[int]bool{}
		if portBlocks, ok := self.portBlocks[host]["lb"][block]; ok {
			for _, portBlock := range portBlocks {
				routingTablesMap[portBlock.routingTable] = true
			}
		}
		routingTables := maps.Keys(routingTablesMap)
		if 1 != len(routingTables) {
			panic("Each lb block must have one routing table.")
		}
		routingTable := routingTables[0]

		parts = append(parts, []string{
			fmt.Sprintf(`--rttable="%s:%d"`, blockInfo.interfaceName, routingTable),
			fmt.Sprintf("--dockernet=%s", blockInfo.lbBlock.DockerNetwork),
			fmt.Sprintf(`--transparent=%t`, blockInfo.lbBlock.Transparent),
			fmt.Sprintf(`--fwmark=%d`, routingTable),
		}...)
		// an lb_alt interface: routing-only, splitting the interface across the
		// lb_alt service's blocks (lbalt_worker.go)
		parts = append(parts, self.lbAltLbUnitArgs(host, blockInfo.interfaceName)...)

		if portBlocks, ok := self.portBlocks[host]["lb"][block]; ok {
			// add port block strs in ascending port order
			orderedPorts := maps.Keys(portBlocks)
			slices.Sort(orderedPorts)
			portBlockParts := []string{}
			for _, port := range orderedPorts {
				portBlock := portBlocks[port]
				portBlockPart := fmt.Sprintf(
					"%d:%d:%s",
					portBlock.port,
					portBlock.externalPort,
					collapsePorts(portBlock.internalPorts),
				)
				portBlockParts = append(portBlockParts, portBlockPart)
			}
			part := fmt.Sprintf(`--portblocks="%s"`, strings.Join(portBlockParts, ";"))
			parts = append(parts, part)
		}
		if forwardPorts := formatForwardPorts(self.servicesConfig.Versions[0].Lb.AllForwardPorts()); forwardPorts != "" {
			parts = append(parts, fmt.Sprintf(`--forwardports="%s"`, forwardPorts))
		}
		if privatePorts := rollingPrivateForwardTargetPorts(self.servicesConfig); len(privatePorts) != 0 {
			parts = append(parts, fmt.Sprintf(`--privateports="%s"`, collapsePorts(privatePorts)))
		}
		if reservedUdpPorts := self.externalPorts(host, "udp"); len(reservedUdpPorts) != 0 {
			parts = append(parts, fmt.Sprintf(`--reservedudpports="%s"`, collapsePorts(reservedUdpPorts)))
		}
		if reservedTcpPorts := self.externalPorts(host, "tcp"); len(reservedTcpPorts) != 0 {
			parts = append(parts, fmt.Sprintf(`--reservedtcpports="%s"`, collapsePorts(reservedTcpPorts)))
		}

		parts = append(parts, fmt.Sprintf("--services_dockernet=%s", self.servicesConfig.Versions[0].ServicesDockerNetwork))

		vaultMode := "yes"
		configMode := "no"
		siteMode := "no"

		parts = append(parts, fmt.Sprintf("--mount_vault=%s", vaultMode))
		parts = append(parts, fmt.Sprintf("--mount_config=%s", configMode))
		parts = append(parts, fmt.Sprintf("--mount_site=%s", siteMode))

		statusMode := "standard"

		parts = append(parts, fmt.Sprintf("--status=%s", statusMode))
		// status are only exposed via the lb using the lb routes
		lbHiddenPrefix := self.servicesConfig.GetLbHiddenPrefix()
		if lbHiddenPrefix != "" {
			parts = append(parts, fmt.Sprintf("--status-prefix=%s", lbHiddenPrefix))
		}

		parts = append(parts, fmt.Sprintf("--domain=%s", self.servicesConfig.DomainNames()[0]))

		hostNetworking := "no"
		if self.hostNetworking {
			hostNetworking = "yes"
		}
		parts = append(parts, fmt.Sprintf("--host_networking=%s", hostNetworking))

		lbUnits[block] = &Units{
			serviceUnit: self.serviceUnit("lb", block, blockInfo.interfaceName, parts),
			drainUnit:   self.drainUnit("lb", block, parts),
			shortBlock:  blockInfo.interfaceName,
		}

		if blockInfo.lbBlock.Transparent {
			addServices(blockInfo, routingTable, nil)
		} else {
			normalLbCount += 1
			normalLbTables = append(normalLbTables, normalLbTable{interfaceName: blockInfo.interfaceName, routingTable: routingTable})
			frontInterfaces = append(frontInterfaces, frontInterface{blockInfo: blockInfo, routingTable: routingTable})
		}
	}
	servicesUnits["lb"] = lbUnits
	slices.SortFunc(normalLbTables, func(a normalLbTable, b normalLbTable) int {
		return strings.Compare(a.interfaceName, b.interfaceName)
	})

	// config-updater
	// enforce zero exposed ports for the config-updater
	configUpdaterUnits := map[string]*Units{}
	for block, _ := range self.blockInfos["config-updater"] {
		parts := []string{}
		// parts = append(parts, fmt.Sprintf(`WARP_HOME="%s"`, self.targetWarpHome))

		parts = append(parts, []string{
			self.targetWarpctl,
			"service",
			"run",
			self.env,
			"config-updater",
			block,
		}...)

		parts = append(parts, fmt.Sprintf("--services_dockernet=%s", self.servicesConfig.Versions[0].ServicesDockerNetwork))

		vaultMode := "no"
		configMode := "root"
		siteMode := "no"

		parts = append(parts, fmt.Sprintf("--mount_vault=%s", vaultMode))
		parts = append(parts, fmt.Sprintf("--mount_config=%s", configMode))
		parts = append(parts, fmt.Sprintf("--mount_site=%s", siteMode))

		statusMode := "no"

		parts = append(parts, fmt.Sprintf("--status=%s", statusMode))

		parts = append(parts, fmt.Sprintf("--domain=%s", self.servicesConfig.DomainNames()[0]))

		hostNetworking := "no"
		if self.hostNetworking {
			hostNetworking = "yes"
		}
		parts = append(parts, fmt.Sprintf("--host_networking=%s", hostNetworking))

		configUpdaterUnits[block] = &Units{
			serviceUnit: self.serviceUnit("config-updater", block, block, parts),
			drainUnit:   self.drainUnit("config-updater", block, parts),
			shortBlock:  block,
		}
	}
	servicesUnits["config-updater"] = configUpdaterUnits

	if 0 < normalLbCount {
		// services, except those placed beside one of the host's fronts
		addServices(nil, 0, func(serviceConfig *services.ServiceConfig) bool {
			return serviceConfig.HostInterface(host) == ""
		})
	}
	// A service placed beside a front (host_overrides.<host>.interface) gets
	// the units of that interface, as it would on a transparent interface:
	// the interface's routing table, docker network and fwmark, so it binds
	// the interface's bridge and answers through the interface. The front's
	// lb unit keeps that routing in place, an lb_alt one as a transparent one
	// does.
	for _, front := range frontInterfaces {
		interfaceName := front.blockInfo.interfaceName
		addServices(front.blockInfo, front.routingTable, func(serviceConfig *services.ServiceConfig) bool {
			return serviceConfig.HostInterface(host) == interfaceName
		})
	}

	return servicesUnits
}

func formatForwardPorts(forwardPorts map[string]map[int]int) string {
	protocols := maps.Keys(forwardPorts)
	slices.Sort(protocols)
	parts := []string{}
	for _, protocol := range protocols {
		publicPorts := maps.Keys(forwardPorts[protocol])
		slices.Sort(publicPorts)
		for _, publicPort := range publicPorts {
			parts = append(parts, fmt.Sprintf("%s:%d:%d", protocol, publicPort, forwardPorts[protocol][publicPort]))
		}
	}
	return strings.Join(parts, ";")
}

// Finds targets from the immediately previous services version that still
// exist on the current LB. A rolling
// deployment can have one previous LB generation serving while the new alias
// is activated, so its former target must not revert to a direct public port.
// Limiting this to one version avoids permanently reserving historical port
// numbers after a later config intentionally reuses them.
func rollingPrivateForwardTargetPorts(servicesConfig *services.ServicesConfig) []int {
	if servicesConfig == nil || len(servicesConfig.Versions) < 2 ||
		servicesConfig.Versions[0] == nil || servicesConfig.Versions[0].Lb == nil ||
		servicesConfig.Versions[1] == nil || servicesConfig.Versions[1].Lb == nil {
		return nil
	}

	currentServicePorts := map[int]bool{}
	for _, protocolPorts := range servicesConfig.Versions[0].Lb.AllPortServices() {
		for servicePort := range protocolPorts {
			currentServicePorts[servicePort] = true
		}
	}

	privateServicePorts := map[int]bool{}
	for _, protocolForwardPorts := range servicesConfig.Versions[1].Lb.AllForwardPorts() {
		for _, servicePort := range protocolForwardPorts {
			if currentServicePorts[servicePort] {
				privateServicePorts[servicePort] = true
			}
		}
	}
	privatePorts := maps.Keys(privateServicePorts)
	slices.Sort(privatePorts)
	return privatePorts
}

// How an env_vars value names the primary domain, the one every block is
// handed as WARP_DOMAIN, so a block can be given another service's url on the
// deployment's own domain with no name written in services.yml, such as the
// sidecar blocks' https://api.${WARP_DOMAIN}. An identifier, not a tunable.
const envVarDomainReference = "${WARP_DOMAIN}"

// value with each envVarDomainReference written out as domain. warpctl writes
// it out when it renders the unit, since systemd reads ${...} in a unit's
// command line as its own variable, which the unit does not set, and would make
// it empty. Every other ${...} reaches the unit as written, as before.
func expandEnvVarDomain(value string, domain string) string {
	return strings.ReplaceAll(value, envVarDomainReference, domain)
}

func (self *SystemdUnits) serviceUnit(service string, block string, shortBlock string, cmdArgs []string) string {
	// use journalctl for logging
	// StandardOutput=append:/var/log/warp/{{.env}}-{{.service}}-{{.shortBlock}}.out
	// StandardError=append:/var/log/warp/{{.env}}-{{.service}}-{{.shortBlock}}.err
	unit := templateString(`
    [Unit]
    Description=Warpctl {{.env}} {{.service}} {{.block}}
    Requires=network-online.target
    After=network-online.target
    Requires=docker.service
    After=docker.service
    ReloadPropagatedFrom=network-online.target docker.service

    [Service]
    Type=simple
    Environment="WARP_HOME={{.warpHome}}"
    ExecStart={{.cmd}}
    ExecStop=/bin/kill -s TERM $MAINPID
    TimeoutStopSec=60
    Restart=always
    LimitNOFILE=1048576

    [Install]
    WantedBy=multi-user.target
    `, map[string]any{
		"env":        self.env,
		"service":    service,
		"block":      block,
		"shortBlock": shortBlock,
		"warpHome":   self.targetWarpHome,
		"cmd":        strings.Join(cmdArgs, " "),
	})

	return unit
}

func (self *SystemdUnits) drainUnit(service string, block string, cmdArgs []string) string {
	// FIXME
	return ""
}

// Public ports of one port type owned by a host-pinned service block on this
// host. Exactly one block may dnat a given public port on an interface, so the
// lb is told to leave these alone; it keeps publishing the same port on the
// other protocol unless a block claims that one too.
func (self *SystemdUnits) externalPorts(host string, portType string) []int {
	servicesConfig := self.servicesConfig.Versions[0]
	externalPorts := []int{}
	for _, service := range self.services(host) {
		serviceConfig, ok := servicesConfig.Services[service]
		if !ok || serviceConfig == nil {
			continue
		}
		externalPorts = append(externalPorts, serviceConfig.AllExternalPorts()[portType]...)
	}
	slices.Sort(externalPorts)
	return slices.Compact(externalPorts)
}

func (self *SystemdUnits) services(host string) []string {
	// filter services based on which ones are exposed to the host

	servicesConfig := self.servicesConfig.Versions[0]

	services, ok := servicesConfig.HostServices[host]
	if !ok {
		for service, serviceConfig := range servicesConfig.Services {
			if serviceConfig.IncludesHost(host) {
				services = append(services, service)
			}
		}
	}
	sort.Strings(services)
	return services
}

// host -> commands
func getDockerNetworkCommands(env string) map[string][][]string {
	/*
	   # LB block network
	   docker network create --attachable --opt 'com.docker.network.bridge.name=warp1' --opt 'com.docker.network.bridge.enable_ip_masquerade=false' warp1 --ipv6 --subnet fd00:X::/64
	   # services network
	   docker network create --attachable --opt 'com.docker.network.bridge.name=warpsservices' warpsservices
	*/

	servicesConfig := getServicesConfig(env)

	hostNetworkCommands := map[string][][]string{}

	for host, lbBlocks := range servicesConfig.Versions[0].Lb.Interfaces {
		networkCommands := [][]string{}

		// services network
		servicesDockerNetwork := servicesConfig.Versions[0].ServicesDockerNetwork
		servicesNetworkCommand := []string{
			"docker", "network", "create", "--attachable",
			// interface name should be equal to the network name
			"--opt", fmt.Sprintf("com.docker.network.bridge.name=%s", servicesDockerNetwork),
			servicesDockerNetwork,
		}
		networkCommands = append(networkCommands, servicesNetworkCommand)

		for _, lbBlock := range lbBlocks {
			// block network

			// the ipv6 subnet is a hash of the docker network
			h := sha256.New()
			h.Write([]byte(lbBlock.DockerNetwork))
			b := h.Sum(nil)
			ipv6Subnet := fmt.Sprintf("fd00:%x:%x:%x::/64", b[0:2], b[2:4], b[4:6])

			blockNetworkCommand := []string{
				"docker", "network", "create", "--attachable",
				// interface name should be equal to the network name
				"--opt", fmt.Sprintf("com.docker.network.bridge.name=%s", lbBlock.DockerNetwork),
				// disable masquerade (snat) to preserve the source ip
				"--opt", "com.docker.network.bridge.enable_ip_masquerade=false",
				"--ipv6", "--subnet", ipv6Subnet,
				lbBlock.DockerNetwork,
			}
			networkCommands = append(networkCommands, blockNetworkCommand)
		}

		hostNetworkCommands[host] = networkCommands
	}

	return hostNetworkCommands
}
