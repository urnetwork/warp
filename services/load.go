package services

import (
	"errors"
	"fmt"
	"net/netip"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/coreos/go-semver/semver"
	"github.com/urnetwork/warp"
	"github.com/urnetwork/warp/yamlerror"
	"golang.org/x/exp/maps"
	"gopkg.in/yaml.v3"
)

// DefaultWarpHome mirrors server/env.go DefaultWarpHome.
var DefaultWarpHome = "/srv/warp"

// warpHome replicates server/env.go WarpHome (this package deliberately does not
// import github.com/urnetwork/server, which is a different module).
func warpHome() string {
	if warpHome := os.Getenv("WARP_HOME"); warpHome != "" {
		return warpHome
	}
	return DefaultWarpHome
}

// vaultHomeRoot replicates server/env.go VaultHomeRoot.
func vaultHomeRoot() string {
	if warpVaultHome := os.Getenv("WARP_VAULT_HOME"); warpVaultHome != "" {
		return warpVaultHome
	}
	return filepath.Join(warpHome(), "vault")
}

// Mirrors the warpctl config-root convention without importing that child
// package into its parent service/config package.
func configHomeRoot() string {
	if warpConfigHome := os.Getenv("WARP_CONFIG_HOME"); warpConfigHome != "" {
		return warpConfigHome
	}
	return filepath.Join(warpHome(), "config")
}

// resolveVaultPath returns <vaultDir>/<env>/<name> when that env-specific file
// exists (local dev layout), else <vaultDir>/<name> (a warp container mounts the
// env-specific vault directly at the root).
func resolveVaultPath(vaultDir string, env string, name string) string {
	envPath := filepath.Join(vaultDir, env, name)
	if _, err := os.Stat(envPath); err == nil {
		return envPath
	}
	return filepath.Join(vaultDir, name)
}

// No config file of that name in any layout resolveConfigPath reads.
var ErrConfigNotFound = errors.New("config file not found")

// Supports source-tree, container-root, and host version-directory layouts,
// choosing the newest semantic config version in the latter case.
func resolveConfigPath(configDir string, env string, name string) (string, error) {
	for _, configPath := range []string{
		filepath.Join(configDir, env, name),
		filepath.Join(configDir, name),
	} {
		if configInfo, err := os.Stat(configPath); err == nil && configInfo.Mode().IsRegular() {
			return configPath, nil
		}
	}

	entries, err := os.ReadDir(configDir)
	if err != nil {
		return "", err
	}
	versionNames := []string{}
	for _, entry := range entries {
		if entry.IsDir() {
			if _, err := semver.NewVersion(entry.Name()); err == nil {
				versionNames = append(versionNames, entry.Name())
			}
		}
	}
	slices.SortFunc(versionNames, func(a string, b string) int {
		aVersion, _ := semver.NewVersion(a)
		bVersion, _ := semver.NewVersion(b)
		if aVersion.LessThan(*bVersion) {
			return -1
		}
		if bVersion.LessThan(*aVersion) {
			return 1
		}
		return strings.Compare(a, b)
	})
	for versionIndex := len(versionNames) - 1; 0 <= versionIndex; versionIndex -= 1 {
		configPath := filepath.Join(configDir, versionNames[versionIndex], name)
		if configInfo, err := os.Stat(configPath); err == nil && configInfo.Mode().IsRegular() {
			return configPath, nil
		}
	}
	return "", fmt.Errorf("%w: %q beneath %s", ErrConfigNotFound, name, configDir)
}

// ServicesConfigPath is where LoadServicesConfigFrom reads env's services.yml in vaultDir.
func ServicesConfigPath(vaultDir string, env string) string {
	return resolveVaultPath(vaultDir, env, "services.yml")
}

// LoadServicesConfigFrom reads and parses the services config for env out of vaultDir.
func LoadServicesConfigFrom(vaultDir string, env string) (*ServicesConfig, error) {
	servicesConfigPath := ServicesConfigPath(vaultDir, env)
	data, err := os.ReadFile(servicesConfigPath)
	if err != nil {
		return nil, err
	}
	return ParseServicesConfig(data, servicesConfigPath, env)
}

// ParseServicesConfig parses a services.yml's text, with every check LoadServicesConfigFrom makes, and
// adds the default config-updater to the latest version as it does. servicesConfigPath names the text
// in errors, and env is the env the text is for, whose name the lb_alt chains carry (validateLbAlt).
func ParseServicesConfig(data []byte, servicesConfigPath string, env string) (*ServicesConfig, error) {
	var servicesConfig ServicesConfig
	if err := yaml.Unmarshal(data, &servicesConfig); err != nil {
		return nil, yamlerror.Decode(servicesConfigPath, data, &servicesConfig, err)
	}

	if len(servicesConfig.Versions) == 0 {
		return nil, fmt.Errorf("services config %s has no versions", servicesConfigPath)
	}

	// add a default config-updater if not defined
	if servicesConfig.Versions[0].Services == nil {
		servicesConfig.Versions[0].Services = map[string]*ServiceConfig{}
	}
	if _, ok := servicesConfig.Versions[0].Services["config-updater"]; !ok {
		exposed := false
		lbExposed := false
		servicesConfig.Versions[0].Services["config-updater"] = &ServiceConfig{
			Exposed:   &exposed,
			LbExposed: &lbExposed,
			Blocks: []map[string]int{
				map[string]int{"main": 1},
			},
		}
	}

	if err := validateRouters(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}
	if err := validateNoAccessLog(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}
	if err := validateNoFrameOptions(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}
	if err := validateDnsRecords(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}
	if err := validateDnsUnproxied(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}

	if err := validateLbStatusTokens(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}

	requestBodySettings := DefaultRequestBodySettings()
	lbAltVersions := lbAltDeclaringVersions(&servicesConfig)
	for versionIndex, version := range servicesConfig.Versions {
		if err := validateTransparentInterfaces(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateHostOverrides(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateForwardPorts(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateLbAlt(version, env); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateLbAltTlsServicePort(version, lbAltVersions); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateExternalPorts(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validatePublicPorts(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateRouterInterfaces(&servicesConfig, version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateExternalUdpForwardPorts(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateDnsAliases(version); err != nil {
			return nil, err
		}
		if err := validateRouterForwards(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateTlsSplit(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		if err := validateTlsEdgePorts(version); err != nil {
			return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
		}
		for service, serviceConfig := range version.Services {
			if _, err := version.ResolveCorsOrigins(service); err != nil {
				return nil, fmt.Errorf("services config %s version %d: %w", servicesConfigPath, versionIndex, err)
			}
			if serviceConfig.CapNetAdmin && !MayRequestCapNetAdmin(service) {
				return nil, fmt.Errorf("services config %s version %d: service %q grants cap_net_admin; only %s may request it", servicesConfigPath, versionIndex, service, strings.Join(capNetAdminServices, " and "))
			}
			if serviceConfig.Mount["docker"] == "yes" {
				return nil, fmt.Errorf("services config %s version %d: service %q requests the forbidden Docker API mount", servicesConfigPath, versionIndex, service)
			}
			// W12's run directory holds the dns signer's socket: the signers and connect alone mount it
			if runMode, ok := serviceConfig.Mount[RunMount]; ok {
				if runMode != "yes" && runMode != "no" {
					return nil, fmt.Errorf("services config %s version %d: service %q mounts run %q; it is yes or no", servicesConfigPath, versionIndex, service, runMode)
				}
				if runMode == "yes" && !MayMountRun(service) {
					return nil, fmt.Errorf("services config %s version %d: service %q requests the run mount; only %s and the dns signers (%s<host>) may mount it", servicesConfigPath, versionIndex, service, ConnectService, DnsSignerServicePrefix)
				}
			}
			// one signer a host, so a release deploys them host by host, and none behind the lb
			if IsDnsSignerService(service) && (len(serviceConfig.Hosts) != 1 || serviceConfig.IsExposed()) {
				return nil, fmt.Errorf("services config %s version %d: the dns signer %q must be unexposed and pinned to exactly one host", servicesConfigPath, versionIndex, service)
			}
			seenSecretFiles := map[string]bool{}
			for _, secretFile := range serviceConfig.SecretFiles {
				if secretFile == "" || filepath.Base(secretFile) != secretFile || !filepath.IsLocal(secretFile) {
					return nil, fmt.Errorf("services config %s version %d: service %q has unsafe secret file %q", servicesConfigPath, versionIndex, service, secretFile)
				}
				if !MayMountSecretFile(service, secretFile) {
					return nil, fmt.Errorf("services config %s version %d: service %q mounts the zone's signing key file %q; only the dns signers (%s<host>) may", servicesConfigPath, versionIndex, service, secretFile, DnsSignerServicePrefix)
				}
				if seenSecretFiles[secretFile] {
					return nil, fmt.Errorf("services config %s version %d: service %q repeats secret file %q", servicesConfigPath, versionIndex, service, secretFile)
				}
				seenSecretFiles[secretFile] = true
			}
			if !slices.IsSorted(serviceConfig.SecretFiles) {
				return nil, fmt.Errorf("services config %s version %d: service %q secret_files must be sorted", servicesConfigPath, versionIndex, service)
			}
			if err := ValidateRouteRateLimits(service, serviceConfig); err != nil {
				return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
			}
			if err := ValidateServiceRateLimit(serviceConfig); err != nil {
				return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
			}
			if err := ValidateInternalRoutes(serviceConfig); err != nil {
				return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
			}
			if err := ValidateNoSuccessAccessLog(serviceConfig); err != nil {
				return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
			}
			if err := ValidateRouteRequestBodies(serviceConfig, requestBodySettings); err != nil {
				return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
			}
			if err := validateBlockOverrides(serviceConfig); err != nil {
				return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
			}
			if 0 < len(serviceConfig.StreamablePaths) {
				if serviceConfig.IsStreamable() {
					return nil, fmt.Errorf("services config %s version %d: service %q streams every path already (streamable); streamable_paths is redundant", servicesConfigPath, versionIndex, service)
				}
				if serviceConfig.IsWebsocket() {
					return nil, fmt.Errorf("services config %s version %d: service %q is a websocket service; streamable_paths needs a plain http service", servicesConfigPath, versionIndex, service)
				}
				for _, streamablePath := range serviceConfig.StreamablePaths {
					if err := ValidateStreamablePath(streamablePath); err != nil {
						return nil, fmt.Errorf("services config %s version %d: service %q: %w", servicesConfigPath, versionIndex, service, err)
					}
				}
			}
		}
	}
	if err := validatePortBlockLbTypes(&servicesConfig); err != nil {
		return nil, fmt.Errorf("services config %s: %w", servicesConfigPath, err)
	}

	return &servicesConfig, nil
}

// Checks the public ports a service publishes on its own hosts. warp dnats each
// one to the port it allocated for that service port, so the claim is only
// meaningful for a host-pinned service, the port cannot also be an lb-fronted
// stream port of the same service (one port key cannot carry two lb types), and
// two services pinned to the same host cannot claim the same public port.
func validateExternalPorts(version *ServicesConfigVersion) error {
	if version == nil {
		return nil
	}

	type publicPortClaim struct {
		host     string
		portType string
		port     int
	}
	claimingServices := map[publicPortClaim]string{}

	orderedServices := maps.Keys(version.Services)
	sort.Strings(orderedServices)

	for _, service := range orderedServices {
		serviceConfig := version.Services[service]
		if serviceConfig == nil {
			continue
		}
		allExternalPorts := serviceConfig.AllExternalPorts()
		externalPortCount := 0
		for _, ports := range allExternalPorts {
			externalPortCount += len(ports)
		}
		if externalPortCount == 0 {
			continue
		}
		if len(serviceConfig.Hosts) == 0 {
			return fmt.Errorf("service %q declares external ports without a hosts list", service)
		}
		serviceHosts := HostsForService(version, service)

		orderedPortTypes := maps.Keys(allExternalPorts)
		sort.Strings(orderedPortTypes)
		for _, portType := range orderedPortTypes {
			streamPorts := serviceConfig.AllStreamPorts()[portType]
			httpPorts := serviceConfig.AllHttpPorts()[portType]
			claimedPorts := map[int]bool{}
			for _, publicPort := range allExternalPorts[portType] {
				if publicPort < 1 || 65535 < publicPort {
					return fmt.Errorf("service %q external %s port %d is outside 1..65535", service, portType, publicPort)
				}
				if claimedPorts[publicPort] {
					return fmt.Errorf("service %q repeats external %s port %d", service, portType, publicPort)
				}
				claimedPorts[publicPort] = true
				if slices.Contains(streamPorts, publicPort) || slices.Contains(httpPorts, publicPort) {
					return fmt.Errorf("service %q declares %s port %d as both an lb port and an external port", service, portType, publicPort)
				}

				// the same public port on two blocks of one host has no single owner
				for _, host := range serviceHosts {
					claim := publicPortClaim{host: host, portType: portType, port: publicPort}
					if claimingService, claimed := claimingServices[claim]; claimed {
						return fmt.Errorf("services %q and %q both claim external %s port %d on %s", claimingService, service, portType, publicPort, host)
					}
					claimingServices[claim] = service
				}
			}
		}
	}
	return nil
}

// Checks the public udp aliases a host-pinned service adds to its own dnat:
// each targets one of the service's external udp ports, rewrites a port the
// service does not already own, and claims a public udp port no other
// service owns or aliases on the same host.
func validateExternalUdpForwardPorts(version *ServicesConfigVersion) error {
	if version == nil {
		return nil
	}
	type publicPortClaim struct {
		host string
		port int
	}
	claimingServices := map[publicPortClaim]string{}

	orderedServices := maps.Keys(version.Services)
	sort.Strings(orderedServices)
	for _, service := range orderedServices {
		serviceConfig := version.Services[service]
		if serviceConfig == nil {
			continue
		}
		for _, host := range HostsForService(version, service) {
			for _, publicPort := range serviceConfig.ExternalUdpPorts {
				claimingServices[publicPortClaim{host: host, port: publicPort}] = service
			}
		}
	}
	for _, service := range orderedServices {
		serviceConfig := version.Services[service]
		if serviceConfig == nil || len(serviceConfig.ExternalUdpForwardPorts) == 0 {
			continue
		}
		if len(serviceConfig.Hosts) == 0 {
			return fmt.Errorf("service %q declares external udp forward ports without a hosts list", service)
		}
		serviceHosts := HostsForService(version, service)
		publicPorts := maps.Keys(serviceConfig.ExternalUdpForwardPorts)
		sort.Ints(publicPorts)
		for _, publicPort := range publicPorts {
			targetPort := serviceConfig.ExternalUdpForwardPorts[publicPort]
			if err := validateForwardPair("udp", publicPort, targetPort); err != nil {
				return fmt.Errorf("service %q external udp forward: %w", service, err)
			}
			if !slices.Contains(serviceConfig.ExternalUdpPorts, targetPort) {
				return fmt.Errorf("service %q external udp forward %d->%d targets a port that is not one of its external_udp_ports", service, publicPort, targetPort)
			}
			if slices.Contains(serviceConfig.ExternalUdpPorts, publicPort) {
				return fmt.Errorf("service %q external udp forward %d->%d rewrites a port the service already owns", service, publicPort, targetPort)
			}
			for _, host := range serviceHosts {
				claim := publicPortClaim{host: host, port: publicPort}
				if claimingService, claimed := claimingServices[claim]; claimed {
					return fmt.Errorf("services %q and %q both claim public udp port %d on %s", claimingService, service, publicPort, host)
				}
				claimingServices[claim] = service
			}
		}
	}
	return nil
}

// Checks that a transparent interface sets none of the lb front settings. No
// lb runs on a transparent interface (LbBlock.Transparent), so such a setting
// would apply to nothing. The forced external ports and the stream port
// services would also still take ports from the allocation.
// Checks the services' `host_overrides` (server proxy/UNIFYPROXY.md):
//   - an entry names one of its service's `hosts` and sets at least one
//     setting, with no negative cores and a memory limit that parses; a cores
//     override is refused while the service's env_vars set GOMAXPROCS, as for
//     block overrides;
//   - an `interface` is a non-transparent lb interface of that host, on a host
//     with no transparent interface (every service there already sits behind
//     it), and the service is not the lb_alt service, which fronts those
//     interfaces itself. Every override on one host names the same interface,
//     since the host's expose aliases resolve to it;
//   - a host-pinned service with public_ports placed on a host whose lb
//     interfaces all run a front names an interface there. Without one it
//     would get plain units, which bind the services network: no router port
//     opens its ports and no policy route answers from it.
func validateHostOverrides(version *ServicesConfigVersion) error {
	if version == nil {
		return nil
	}
	lbInterfaces := func(host string) map[string]*LbBlock {
		if version.Lb == nil {
			return nil
		}
		return version.Lb.Interfaces[host]
	}
	hasTransparent := func(host string) (string, bool) {
		interfaceNames := maps.Keys(lbInterfaces(host))
		sort.Strings(interfaceNames)
		for _, interfaceName := range interfaceNames {
			if lbBlock := lbInterfaces(host)[interfaceName]; lbBlock != nil && lbBlock.Transparent {
				return interfaceName, true
			}
		}
		return "", false
	}
	besideInterfaces := map[string]string{}
	besideServices := map[string]string{}
	orderedServices := maps.Keys(version.Services)
	sort.Strings(orderedServices)
	for _, service := range orderedServices {
		serviceConfig := version.Services[service]
		if serviceConfig == nil {
			continue
		}
		hosts := maps.Keys(serviceConfig.HostOverrides)
		sort.Strings(hosts)
		if 0 < len(hosts) && len(serviceConfig.Hosts) == 0 {
			return fmt.Errorf("service %q declares host_overrides without a hosts list", service)
		}
		for _, host := range hosts {
			hostOverride := serviceConfig.HostOverrides[host]
			if !slices.Contains(serviceConfig.Hosts, host) {
				return fmt.Errorf("service %q host override %q names none of the service's hosts %v", service, host, serviceConfig.Hosts)
			}
			if hostOverride == nil || (hostOverride.Interface == "" && hostOverride.MemoryLimit == "" && hostOverride.Cores == 0) {
				return fmt.Errorf("service %q host override %q sets nothing", service, host)
			}
			if hostOverride.Cores < 0 {
				return fmt.Errorf("service %q host override %q has negative cores %d", service, host, hostOverride.Cores)
			}
			if 0 < hostOverride.Cores {
				if _, ok := serviceConfig.EnvVars["GOMAXPROCS"]; ok {
					return fmt.Errorf("service %q host override %q sets cores, but the service's env_vars set GOMAXPROCS, which the container takes over the core limit", service, host)
				}
			}
			if hostOverride.MemoryLimit != "" {
				if memoryLimit, err := warp.ParseByteCount(hostOverride.MemoryLimit); err != nil || memoryLimit <= 0 {
					return fmt.Errorf("service %q host override %q memory_limit %q is not a positive byte count", service, host, hostOverride.MemoryLimit)
				}
			}
			if hostOverride.Interface == "" {
				continue
			}
			if serviceConfig.LbAlt != nil {
				return fmt.Errorf("service %q declares lb_alt and fronts the lb interfaces itself, so its host override %q may not name an interface", service, host)
			}
			lbBlock, ok := lbInterfaces(host)[hostOverride.Interface]
			if !ok {
				return fmt.Errorf("service %q host override %q interface %q is not an lb interface of the host", service, host, hostOverride.Interface)
			}
			if lbBlock != nil && lbBlock.Transparent {
				return fmt.Errorf("service %q host override %q interface %q is transparent; every service on the host already sits behind it", service, host, hostOverride.Interface)
			}
			if transparentInterface, ok := hasTransparent(host); ok {
				return fmt.Errorf("service %q host override %q names interface %q, but the host has the transparent interface %q, which every service there sits behind", service, host, hostOverride.Interface, transparentInterface)
			}
			if other, ok := besideInterfaces[host]; ok && other != hostOverride.Interface {
				return fmt.Errorf("services %q and %q sit beside different interfaces of %s (%s and %s); the host's expose aliases resolve to one", besideServices[host], service, host, other, hostOverride.Interface)
			}
			besideInterfaces[host] = hostOverride.Interface
			besideServices[host] = service
		}
		if 0 < len(serviceConfig.PublicPorts) {
			for _, host := range serviceConfig.Hosts {
				if len(lbInterfaces(host)) == 0 {
					continue
				}
				if _, ok := hasTransparent(host); ok {
					continue
				}
				if serviceConfig.HostInterface(host) == "" {
					return fmt.Errorf("service %q has public_ports and is placed on %s, whose lb interfaces all run a front; name the interface it sits beside (host_overrides.%s.interface)", service, host, host)
				}
			}
		}
	}
	return nil
}

func validateTransparentInterfaces(version *ServicesConfigVersion) error {
	if version == nil || version.Lb == nil {
		return nil
	}
	hosts := maps.Keys(version.Lb.Interfaces)
	sort.Strings(hosts)
	for _, host := range hosts {
		interfaceNames := maps.Keys(version.Lb.Interfaces[host])
		sort.Strings(interfaceNames)
		for _, interfaceName := range interfaceNames {
			lbBlock := version.Lb.Interfaces[host][interfaceName]
			if lbBlock == nil || !lbBlock.Transparent {
				continue
			}
			frontSettings := []struct {
				name string
				set  bool
			}{
				{"cores", lbBlock.Cores != 0},
				{"concurrent_clients", lbBlock.ConcurrentClients != 0},
				{"expected_connections_per_client", lbBlock.ExpectedConnectionsPerClient != 0},
				{"rate_limit", lbBlock.RateLimit != nil},
				{"keepalive", lbBlock.Keepalive != nil},
				{"dns_weight", lbBlock.DnsWeight != 0},
				{"external_ports", 0 < len(lbBlock.ExternalPorts)},
				{"tcp_stream_port_services", 0 < len(lbBlock.TcpStreamPortServices)},
				{"udp_stream_port_services", 0 < len(lbBlock.UdpStreamPortServices)},
				{"lb_alt", lbBlock.LbAlt != nil},
			}
			for _, frontSetting := range frontSettings {
				if frontSetting.set {
					return fmt.Errorf("%s %s is transparent, so no lb runs on it, but it sets the lb setting %s", host, interfaceName, frontSetting.name)
				}
			}
		}
	}
	return nil
}

func validateForwardPorts(version *ServicesConfigVersion) error {
	if version == nil || version.Lb == nil {
		return nil
	}

	lb := version.Lb
	allForwardPorts := lb.AllForwardPorts()
	hasForwardPorts := false
	for _, forwardPorts := range allForwardPorts {
		hasForwardPorts = hasForwardPorts || 0 < len(forwardPorts)
	}
	allocatedExternalPorts := map[int]bool{}
	if hasForwardPorts && version.ExternalPorts != nil {
		externalPorts, err := warp.ExpandAnyPorts(version.ExternalPorts)
		if err != nil {
			return fmt.Errorf("resolve external port pool for forward ports: %w", err)
		}
		for _, externalPort := range externalPorts {
			allocatedExternalPorts[externalPort] = true
		}
	}
	allPortServices := lb.AllPortServices()
	allDirectPorts := lb.AllStreamPorts()
	for protocol, forwardPorts := range allForwardPorts {
		portServices := allPortServices[protocol]
		directPorts := allDirectPorts[protocol]
		for publicPort, servicePort := range forwardPorts {
			if publicPort < 1 || 65535 < publicPort || servicePort < 1 || 65535 < servicePort {
				return fmt.Errorf("%s forward %d->%d uses a port outside 1..65535", protocol, publicPort, servicePort)
			}
			if publicPort == servicePort {
				return fmt.Errorf("%s forward %d->%d is an identity mapping", protocol, publicPort, servicePort)
			}
			if _, chained := forwardPorts[servicePort]; chained {
				return fmt.Errorf("%s forward %d->%d targets another forward port", protocol, publicPort, servicePort)
			}
			if _, directlyServed := portServices[publicPort]; directlyServed || slices.Contains(directPorts, publicPort) {
				return fmt.Errorf("%s forward port %d conflicts with a directly served lb port", protocol, publicPort)
			}
			if allocatedExternalPorts[publicPort] {
				return fmt.Errorf("%s forward port %d conflicts with the allocatable external port pool", protocol, publicPort)
			}

			service, ok := portServices[servicePort]
			if !ok || service == "" {
				return fmt.Errorf("%s forward %d->%d has no lb stream service target", protocol, publicPort, servicePort)
			}
			serviceConfig, ok := version.Services[service]
			if !ok || serviceConfig == nil || !slices.Contains(serviceConfig.AllStreamPorts()[protocol], servicePort) {
				return fmt.Errorf("%s forward %d->%d targets service %q without that stream port", protocol, publicPort, servicePort, service)
			}

			for host, lbBlocks := range lb.Interfaces {
				for interfaceName, lbBlock := range lbBlocks {
					if lbBlock == nil {
						continue
					}
					blockPortServices := lbBlock.AllPortServices()[protocol]
					if blockService, overridden := blockPortServices[servicePort]; overridden && blockService != service {
						return fmt.Errorf("%s forward %d->%d targets %q globally but %s/%s overrides it with %q", protocol, publicPort, servicePort, service, host, interfaceName, blockService)
					}
					if _, conflict := blockPortServices[publicPort]; conflict {
						return fmt.Errorf("%s forward port %d conflicts with directly served port on %s/%s", protocol, publicPort, host, interfaceName)
					}
					if forcedServicePort, conflict := lbBlock.ExternalPorts[publicPort]; conflict {
						return fmt.Errorf("%s forward port %d conflicts with forced external mapping to service port %d on %s/%s", protocol, publicPort, forcedServicePort, host, interfaceName)
					}
				}
			}
		}
	}
	return nil
}

// Checks the lb_alt setting (server/LBALT.md D2 and D4). One service may
// declare it, and only connect. An interface may override it, but not a
// transparent interface, and may turn it on only when a service declares it.
// On each interface where lb_alt is in effect (IsLbAltInterface):
//   - the lb_alt service is placed on the host, with blocks weighted so the
//     split can give each positive weight a bucket (LbAltBucketBlocks);
//   - no tcp stream is mapped, no udp stream is mapped to another service,
//     and the lb_alt service declares no tcp stream port, since lb_alt
//     forwards no streams;
//   - no other service claims one of its public udp ports (LbAltPublicPorts)
//     on the host, as an external udp port or an external udp forward port;
//   - each of its public ports is a row of LbAltPublicPortTable, since no
//     connect socket serves any other.
//
// And beyond single interfaces, on a host where lb_alt is enabled
// (IsLbAltHost), whose connect blocks write a chain on each of its
// non-transparent lb interfaces:
//   - no lb interface name holds a '-': the split's chain names,
//     WARP-<ENV>-LBA-<IFACE>-<BLOCK>, are split on it;
//   - each block chain name, for env, fits iptables' lbAltChainNameLimit, so
//     the shorter split and lb chain names fit too. warpctl resolves the
//     names only when a block promotes or an lb unit reconciles, and a name
//     over the limit would leave every connect block of the host with a
//     promotion that never completes;
//   - the interfaces give a service that sets no keepalive of its own the
//     same keepalive as nginx applies it (Keepalive.Resolve, which the route
//     render compares by too, so 15m and 900s are one time), when the
//     service has tcp port 80 and is placed on the host: the route file
//     holds one keepalive per service, so connect's route render would fail
//     on the host, and no connect generation could start there.
//
// And no service is named lba or lbt, or starts with either and a '-', whose
// block chains would be named like an interface's split chain or like the
// split's block chains.
//
// And lb.lb_alt_port_hash_sources holds only prefixes the split can match
// and list back (ParseLbAltPortHashSources).
//
// And lb.lb_alt_dns_tcp is on only where a service declares lb_alt, whose
// front alone serves tcp 53 (W9). An lb_alt interface publishes tcp 53 then
// only beside udp 53 (LbAltPublicPorts), so the per-interface checks above
// hold it to the table and to the host's other services' tcp ports.
//
// The lb_alt service's tcp port 443 is checked across versions, by
// validateLbAltTlsServicePort.
//
// An override to false on a front interface is never refused, so the rollback
// edit always loads. The lb front settings (cores, rate_limit, dns_weight,
// keepalive and the rest) stay allowed on an lb_alt interface, since a
// rollback puts them back in use, and the front and DNS read some of them.
func validateLbAlt(version *ServicesConfigVersion, env string) error {
	if version == nil {
		return nil
	}
	services := maps.Keys(version.Services)
	sort.Strings(services)
	for _, service := range services {
		name := strings.ToLower(service)
		for _, token := range []string{lbAltSplitChainToken, lbAltReplacementSplitChainToken} {
			if name == token || strings.HasPrefix(name, token+"-") {
				return fmt.Errorf("service %q is named like the lb_alt split chains (%s or %s, alone or before a '-'); its block chains would be taken for an interface's split chain or the split's block chains", service, lbAltSplitChainToken, lbAltReplacementSplitChainToken)
			}
		}
	}
	declaringServices := lbAltDeclaringServices(version)
	if 1 < len(declaringServices) {
		return fmt.Errorf("services %q and %q both declare lb_alt, but one service fronts the lb_alt interfaces", declaringServices[0], declaringServices[1])
	}
	lbAltService, declared := LbAltService(version)
	if declared && lbAltService != lbAltConnectService {
		return fmt.Errorf("service %q declares lb_alt, but only %s may front the lb interfaces", lbAltService, lbAltConnectService)
	}
	if version.Lb == nil {
		return nil
	}
	if _, err := ParseLbAltPortHashSources(version.Lb.LbAltPortHashSources); err != nil {
		return err
	}
	if version.Lb.LbAltDnsTcp && !declared {
		return errors.New("lb.lb_alt_dns_tcp is on, but no service declares lb_alt, whose front alone serves tcp 53")
	}

	hosts := maps.Keys(version.Lb.Interfaces)
	sort.Strings(hosts)
	for _, host := range hosts {
		interfaceNames := maps.Keys(version.Lb.Interfaces[host])
		sort.Strings(interfaceNames)
		lbAltHost := IsLbAltHost(version, host)
		for _, interfaceName := range interfaceNames {
			if lbAltHost && strings.Contains(interfaceName, "-") {
				return fmt.Errorf("%s %s: lb_alt is enabled on %s, whose lb interface names must hold no '-', since the lb_alt chain names split on it", host, interfaceName, host)
			}
			lbBlock := version.Lb.Interfaces[host][interfaceName]
			if lbBlock == nil || lbBlock.LbAlt == nil {
				continue
			}
			if lbBlock.Transparent {
				return fmt.Errorf("%s %s is transparent, so no lb runs on it, but it sets lb_alt", host, interfaceName)
			}
			if *lbBlock.LbAlt && !declared {
				return fmt.Errorf("%s %s sets lb_alt: true, but no service declares lb_alt", host, interfaceName)
			}
		}
		if !lbAltHost {
			continue
		}

		// the chains connect's blocks write, one per block on each front
		// interface, as warpctl names them; an interface's split and lb
		// chains are shorter than any of its block chains
		frontInterfaceNames := LbInterfaceNames(version, host)
		for _, interfaceName := range frontInterfaceNames {
			for _, blockWeight := range ServiceBlockWeights(version.Services[lbAltService]) {
				chain := strings.ToUpper(fmt.Sprintf("WARP-%s-%s-%s-%s", env, lbAltSplitChainToken, interfaceName, blockWeight.Block))
				if lbAltChainNameLimit < len(chain) {
					return fmt.Errorf("%s %s: lb_alt is enabled on %s, and block %s of %q would write the chain %s there, over iptables' %d characters; shorten the interface or block name", host, interfaceName, host, blockWeight.Block, lbAltService, chain, lbAltChainNameLimit)
				}
			}
		}

		// The keepalive an interface gives a service with none of its own, as
		// nginx resolves it per interface: the interface's, else
		// DefaultKeepalive. The route file holds one per service (warpctl's
		// renderLbAltRouteTable), for the services nginx would front on the
		// host, those of host_services or else every service that includes
		// the host, with tcp port 80.
		interfaceKeepalive := func(interfaceName string) *Keepalive {
			if lbBlock := version.Lb.Interfaces[host][interfaceName]; lbBlock != nil && lbBlock.Keepalive != nil {
				return lbBlock.Keepalive
			}
			return DefaultKeepalive()
		}
		// Whether two interfaces' keepalives are one as nginx applies them
		// (Keepalive.Resolve), the comparison of the route render: 2m and
		// 120s are one time, and every keepalive without connections is
		// none. Keepalives whose times do not resolve are compared as
		// written, since the route render refuses them whatever the other
		// interfaces give, as nginx does.
		sameKeepalive := func(keepalive *Keepalive, otherKeepalive *Keepalive) bool {
			resolvedKeepalive, err := keepalive.Resolve()
			otherResolvedKeepalive, otherErr := otherKeepalive.Resolve()
			if err == nil && otherErr == nil {
				return resolvedKeepalive == otherResolvedKeepalive
			}
			return *keepalive == *otherKeepalive
		}
		hostServices, listed := version.HostServices[host]
		if !listed {
			hostServices = []string{}
			for service, serviceConfig := range version.Services {
				if serviceConfig != nil && serviceConfig.IncludesHost(host) {
					hostServices = append(hostServices, service)
				}
			}
		}
		hostServices = slices.Sorted(slices.Values(hostServices))
		// connect's front enforces no internal_routes (InternalRoutes): the
		// route file carries none, so on an interface where lb_alt is in
		// effect a service's internal routes would answer every source, the
		// access restriction nginx keeps gone. Refused until the front
		// enforces them.
		for _, interfaceName := range frontInterfaceNames {
			if !IsLbAltInterface(version, host, interfaceName) {
				continue
			}
			for _, service := range hostServices {
				if serviceConfig := version.Services[service]; serviceConfig != nil && serviceConfig.InternalRoutes != nil {
					return fmt.Errorf("%s %s: lb_alt is in effect there, and service %q has internal_routes, which connect's lb_alt front does not enforce, so it would serve them to every source", host, interfaceName, service)
				}
			}
		}
		// an lb_alt host has a front interface (IsLbAltHost)
		for _, interfaceName := range frontInterfaceNames[1:] {
			if sameKeepalive(interfaceKeepalive(interfaceName), interfaceKeepalive(frontInterfaceNames[0])) {
				continue
			}
			for _, service := range hostServices {
				serviceConfig := version.Services[service]
				if serviceConfig == nil || serviceConfig.Keepalive != nil || !slices.Contains(serviceConfig.TcpPorts(), LbAltHttpServicePort) {
					continue
				}
				return fmt.Errorf("%s: lb_alt is enabled on %s, and its lb interfaces %s and %s give service %q, which sets no keepalive of its own, different keepalives; the lb_alt route file holds one per service", host, host, frontInterfaceNames[0], interfaceName, service)
			}
		}
	}

	hostInterfaceNames := LbAltInterfaces(version)
	if len(hostInterfaceNames) == 0 {
		return nil
	}
	// lb_alt is in effect somewhere, so a service declares it
	serviceConfig := version.Services[lbAltService]
	serviceHosts := HostsForService(version, lbAltService)
	_, splitErr := LbAltBucketBlocks(ServiceBlockWeights(serviceConfig), LbAltBucketCount)
	tcpStreamPorts := serviceConfig.StreamTcpPorts()

	otherServices := []string{}
	otherServiceHosts := map[string][]string{}
	for service, otherServiceConfig := range version.Services {
		if service == lbAltService || otherServiceConfig == nil {
			continue
		}
		otherServices = append(otherServices, service)
		otherServiceHosts[service] = HostsForService(version, service)
	}
	sort.Strings(otherServices)

	lbAltHosts := maps.Keys(hostInterfaceNames)
	sort.Strings(lbAltHosts)
	for _, host := range lbAltHosts {
		for _, interfaceName := range hostInterfaceNames[host] {
			if !slices.Contains(serviceHosts, host) {
				return fmt.Errorf("%s %s is lb_alt, but the lb_alt service %q is not placed on %s", host, interfaceName, lbAltService, host)
			}
			if splitErr != nil {
				return fmt.Errorf("%s %s is lb_alt, but the blocks of the lb_alt service %q cannot split its clients: %w", host, interfaceName, lbAltService, splitErr)
			}
			if 0 < len(tcpStreamPorts) {
				return fmt.Errorf("%s %s is lb_alt, but the lb_alt service %q declares the tcp stream ports %v, and lb_alt forwards no tcp stream", host, interfaceName, lbAltService, tcpStreamPorts)
			}

			effectivePortServices := EffectivePortServices(version.Lb, version.Lb.Interfaces[host][interfaceName])
			tcpPorts := maps.Keys(effectivePortServices["tcp"])
			sort.Ints(tcpPorts)
			if 0 < len(tcpPorts) {
				return fmt.Errorf("%s %s is lb_alt, but it maps the tcp stream port %d to %q, and lb_alt forwards no tcp stream", host, interfaceName, tcpPorts[0], effectivePortServices["tcp"][tcpPorts[0]])
			}
			udpPorts := maps.Keys(effectivePortServices["udp"])
			sort.Ints(udpPorts)
			for _, port := range udpPorts {
				if service := effectivePortServices["udp"][port]; service != lbAltService {
					return fmt.Errorf("%s %s is lb_alt, but it maps the udp stream port %d to %q, and only the lb_alt service %q serves udp there", host, interfaceName, port, service, lbAltService)
				}
			}

			publicPorts := LbAltPublicPorts(version, host, interfaceName)
			for _, protocol := range []string{"tcp", "udp"} {
				for _, publicPort := range publicPorts[protocol] {
					if _, ok := LbAltPublicPortServicePort(protocol, publicPort); !ok {
						return fmt.Errorf("%s %s is lb_alt, but it would publish the %s port %d, which no connect socket serves; an lb_alt interface publishes only tcp 80 and 443, udp 443, 4053 and 53, and with lb.lb_alt_dns_tcp tcp 53", host, interfaceName, protocol, publicPort)
					}
				}
			}

			for _, publicPort := range publicPorts["udp"] {
				for _, otherService := range otherServices {
					if !slices.Contains(otherServiceHosts[otherService], host) {
						continue
					}
					otherServiceConfig := version.Services[otherService]
					if slices.Contains(otherServiceConfig.ExternalUdpPorts, publicPort) {
						return fmt.Errorf("%s %s is lb_alt and publishes the udp port %d, which service %q also claims on %s as an external udp port", host, interfaceName, publicPort, otherService, host)
					}
					if _, claimed := otherServiceConfig.ExternalUdpForwardPorts[publicPort]; claimed {
						return fmt.Errorf("%s %s is lb_alt and publishes the udp port %d, which service %q also claims on %s as an external udp forward port", host, interfaceName, publicPort, otherService, host)
					}
				}
			}
			// and its tcp ports, which a host-pinned service's external tcp
			// ports could claim the same way
			for _, publicPort := range publicPorts["tcp"] {
				for _, otherService := range otherServices {
					if !slices.Contains(otherServiceHosts[otherService], host) {
						continue
					}
					if slices.Contains(version.Services[otherService].ExternalTcpPorts, publicPort) {
						return fmt.Errorf("%s %s is lb_alt and publishes the tcp port %d, which service %q also claims on %s as an external tcp port", host, interfaceName, publicPort, otherService, host)
					}
				}
			}
		}
	}
	return nil
}

// The services that declare lb_alt, true or false, in any version of the
// file, each with the newest version that does.
func lbAltDeclaringVersions(servicesConfig *ServicesConfig) map[string]int {
	serviceVersions := map[string]int{}
	for versionIndex, version := range servicesConfig.Versions {
		for _, service := range lbAltDeclaringServices(version) {
			if _, ok := serviceVersions[service]; !ok {
				serviceVersions[service] = versionIndex
			}
		}
	}
	return serviceVersions
}

// Checks, in one version, the tcp port 443 of each service that declares
// lb_alt in any version of the file (lbAltDeclaringVersions). The lb_alt
// front's tls socket takes service port 443 on tcp, which warpctl allocates
// with an lb type of its own, beside quic on udp. warpctl allocates a
// service's ports from every version of the file and keeps one lb type for a
// port across them, so the service may not list 443 as an http port or a tcp
// stream port in any version, whether or not that version declares lb_alt.
// The file would load, and then every port allocation and route render would
// fail on it.
func validateLbAltTlsServicePort(version *ServicesConfigVersion, lbAltVersions map[string]int) error {
	if version == nil {
		return nil
	}
	lbAltServices := maps.Keys(lbAltVersions)
	sort.Strings(lbAltServices)
	for _, service := range lbAltServices {
		serviceConfig := version.Services[service]
		if serviceConfig == nil {
			continue
		}
		servicePortLists := []struct {
			kind  string
			ports []int
		}{
			{kind: "http", ports: serviceConfig.HttpTcpPorts()},
			{kind: "tcp stream", ports: serviceConfig.StreamTcpPorts()},
		}
		for _, servicePortList := range servicePortLists {
			if slices.Contains(servicePortList.ports, LbAltHttpsServicePort) {
				return fmt.Errorf(
					"service %q lists the %s port %d, which the tls socket of its lb_alt front takes; version %d declares lb_alt for it, and warpctl keeps one lb type for a service port across every version",
					service,
					servicePortList.kind,
					LbAltHttpsServicePort,
					lbAltVersions[service],
				)
			}
		}
	}
	return nil
}

// Checks that each port of warpctl's port allocation keeps one lb type, in
// each version and across them. warpctl allocates, from every version, oldest
// first, a port block for each lb interface's ports and each service block's
// ports, and keeps a block's external and internal ports, and the port's lb
// type for each of tcp and udp, across versions (portBlocksOf): http, stream,
// external, or the lb_alt service's tls port. It panics on a port whose lb
// type would change, and such a file loaded before: units, the nginx and VyOS
// configs, the lb readiness poll and every lb_alt route render panicked.
//
// A port block belongs to one lb interface or one service block, so a port may
// take another lb type on a block the other versions do not list. The lb_alt
// service's tcp 443 is refused more broadly, and first, by
// validateLbAltTlsServicePort.
func validatePortBlockLbTypes(servicesConfig *ServicesConfig) error {
	const (
		httpLbType     = "an http port"
		streamLbType   = "a stream port"
		externalLbType = "an external port"
		lbAltTlsLbType = "the lb_alt front's tls port"
	)
	// a port of one port block, keyed as warpctl keys its port blocks: an lb
	// interface's by its host and interface, a service's by its service and
	// block alone
	type portBlockPort struct {
		host     string
		service  string
		block    string
		portType string
		port     int
	}
	type portBlockLbType struct {
		lbType       string
		versionIndex int
	}
	// the ports a service block lists of one port type and lb type
	type servicePortList struct {
		portType string
		ports    []int
		lbType   string
	}
	portBlockLbTypes := map[portBlockPort]portBlockLbType{}

	// oldest first, as warpctl allocates
	for versionIndex := len(servicesConfig.Versions) - 1; 0 <= versionIndex; versionIndex -= 1 {
		version := servicesConfig.Versions[versionIndex]
		if version == nil {
			continue
		}
		assign := func(owner string, port portBlockPort, lbType string) error {
			assigned, ok := portBlockLbTypes[port]
			if !ok {
				portBlockLbTypes[port] = portBlockLbType{lbType: lbType, versionIndex: versionIndex}
				return nil
			}
			if assigned.lbType == lbType {
				return nil
			}
			if assigned.versionIndex == versionIndex {
				return fmt.Errorf(
					"%s lists the %s port %d as both %s and %s in version %d, and warpctl gives a port one lb type",
					owner,
					port.portType,
					port.port,
					assigned.lbType,
					lbType,
					versionIndex,
				)
			}
			return fmt.Errorf(
				"%s lists the %s port %d as %s in version %d and as %s in version %d, and warpctl keeps one lb type for a port across every version of the file",
				owner,
				port.portType,
				port.port,
				assigned.lbType,
				assigned.versionIndex,
				lbType,
				versionIndex,
			)
		}

		if lb := version.Lb; lb != nil {
			hosts := maps.Keys(lb.Interfaces)
			sort.Strings(hosts)
			for _, host := range hosts {
				interfaceNames := maps.Keys(lb.Interfaces[host])
				sort.Strings(interfaceNames)
				for _, interfaceName := range interfaceNames {
					owner := fmt.Sprintf("lb interface %s %s", host, interfaceName)
					block := fmt.Sprintf("%s-%s", host, interfaceName)
					for _, port := range lb.HttpTcpPorts() {
						if err := assign(owner, portBlockPort{host: host, service: "lb", block: block, portType: "tcp", port: port}, httpLbType); err != nil {
							return err
						}
					}
					// the lb's stream ports and the stream port services in
					// effect on the interface, as warpctl merges them
					streamPorts := lb.AllStreamPorts()
					for portType, portServices := range EffectivePortServices(lb, lb.Interfaces[host][interfaceName]) {
						for port := range portServices {
							if !slices.Contains(streamPorts[portType], port) {
								streamPorts[portType] = append(streamPorts[portType], port)
							}
						}
					}
					portTypes := maps.Keys(streamPorts)
					sort.Strings(portTypes)
					for _, portType := range portTypes {
						ports := slices.Sorted(slices.Values(streamPorts[portType]))
						for _, port := range ports {
							if err := assign(owner, portBlockPort{host: host, service: "lb", block: block, portType: portType, port: port}, streamLbType); err != nil {
								return err
							}
						}
					}
				}
			}
		}

		lbAltService, lbAltDeclared := LbAltService(version)
		services := maps.Keys(version.Services)
		sort.Strings(services)
		for _, service := range services {
			serviceConfig := version.Services[service]
			if serviceConfig == nil {
				continue
			}
			blocks := []string{}
			for _, blockWeights := range serviceConfig.Blocks {
				for block := range blockWeights {
					if !slices.Contains(blocks, block) {
						blocks = append(blocks, block)
					}
				}
			}
			sort.Strings(blocks)
			servicePortLists := []servicePortList{
				{portType: "tcp", ports: serviceConfig.HttpTcpPorts(), lbType: httpLbType},
				{portType: "tcp", ports: serviceConfig.StreamTcpPorts(), lbType: streamLbType},
				{portType: "udp", ports: serviceConfig.StreamUdpPorts(), lbType: streamLbType},
				{portType: "tcp", ports: serviceConfig.ExternalTcpPorts, lbType: externalLbType},
				{portType: "udp", ports: serviceConfig.ExternalUdpPorts, lbType: externalLbType},
			}
			if lbAltDeclared && lbAltService == service {
				servicePortLists = append(servicePortLists, servicePortList{portType: "tcp", ports: []int{LbAltHttpsServicePort}, lbType: lbAltTlsLbType})
			}
			for _, block := range blocks {
				owner := fmt.Sprintf("service %q block %q", service, block)
				for _, servicePortList := range servicePortLists {
					for _, port := range servicePortList.ports {
						if err := assign(owner, portBlockPort{service: service, block: block, portType: servicePortList.portType, port: port}, servicePortList.lbType); err != nil {
							return err
						}
					}
				}
			}
		}
	}
	return nil
}

// LoadServicesConfig reads and parses the services config for env, resolving the
// vault dir from the environment (WARP_VAULT_HOME, else WARP_HOME/vault, else
// /srv/warp/vault).
func LoadServicesConfig(env string) (*ServicesConfig, error) {
	return LoadServicesConfigFrom(vaultHomeRoot(), env)
}

// Loads names/roles from ordinary config and overlays only matching passwords
// from the scoped vault file.
func LoadGrafanaConfigFrom(configDir string, vaultDir string, env string) (*GrafanaConfig, error) {
	grafanaConfigPath, err := resolveConfigPath(configDir, env, "grafana.yml")
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(grafanaConfigPath)
	if err != nil {
		return nil, err
	}

	var grafanaConfig GrafanaConfig
	if err := yaml.Unmarshal(data, &grafanaConfig); err != nil {
		return nil, err
	}
	secretPath := resolveVaultPath(vaultDir, env, "grafana.yml")
	secretData, err := os.ReadFile(secretPath)
	if err != nil {
		return nil, err
	}
	var secretConfig GrafanaConfig
	if err := yaml.Unmarshal(secretData, &secretConfig); err != nil {
		return nil, yamlerror.Decode(secretPath, secretData, &secretConfig, err)
	}

	configUsers := map[string]*GrafanaServiceUser{}
	for _, configUser := range grafanaConfig.Users {
		if configUser == nil || configUser.Name == "" {
			return nil, fmt.Errorf("Grafana config %s has an unnamed service user", grafanaConfigPath)
		}
		if configUser.Password != "" {
			return nil, fmt.Errorf("Grafana config %s contains password for %q", grafanaConfigPath, configUser.Name)
		}
		if configUsers[configUser.Name] != nil {
			return nil, fmt.Errorf("Grafana config %s repeats service user %q", grafanaConfigPath, configUser.Name)
		}
		configUsers[configUser.Name] = configUser
	}
	secretUsers := map[string]bool{}
	for _, secretUser := range secretConfig.Users {
		if secretUser == nil || secretUser.Name == "" {
			return nil, fmt.Errorf("Grafana secret %s has an unnamed service user", secretPath)
		}
		if 0 < len(secretUser.Roles) {
			return nil, fmt.Errorf("Grafana secret %s contains roles for %q", secretPath, secretUser.Name)
		}
		if secretUsers[secretUser.Name] {
			return nil, fmt.Errorf("Grafana secret %s repeats service user %q", secretPath, secretUser.Name)
		}
		secretUsers[secretUser.Name] = true
		configUser := configUsers[secretUser.Name]
		if configUser == nil {
			return nil, fmt.Errorf("Grafana secret user %q is absent from ordinary config", secretUser.Name)
		}
		configUser.Password = secretUser.Password
	}

	return &grafanaConfig, nil
}

// Resolves both ordinary config and vault roots from the environment.
func LoadGrafanaConfig(env string) (*GrafanaConfig, error) {
	return LoadGrafanaConfigFrom(configHomeRoot(), vaultHomeRoot(), env)
}

// Checks §13.4's split block (W1). Its roots are exact DNS names, none under
// another, so one wildcard each covers them. Its service declares tcp stream
// port 443 and runs on every host with an lb front, since each front renders the
// split's upstream to it and a variable proxy_pass to an upstream that is not
// there fails per connection while `nginx -t` passes. TCP 443 stays among the
// lb's http ports, whose servers the split moves to the socket, and no stream
// port or tcp_stream_port_services entry claims it, since the split's stream
// server listens there. Its sizes are positive.
func validateTlsSplit(version *ServicesConfigVersion) error {
	if version == nil || version.Lb == nil || version.Lb.TlsSplit == nil {
		return nil
	}
	split := version.Lb.TlsSplit
	roots := split.GetRoots()
	if len(roots) == 0 {
		return fmt.Errorf("tls_split names no roots")
	}
	for i, root := range roots {
		if !noAccessLogHostRegex.MatchString(root) {
			return fmt.Errorf("tls_split root %q is not a lowercase dns name", root)
		}
		for j, other := range roots {
			if i != j && (root == other || strings.HasSuffix(root, "."+other)) {
				return fmt.Errorf("tls_split root %q repeats or is under root %q", root, other)
			}
		}
	}

	service := split.GetService()
	serviceConfig, ok := version.Services[service]
	if !ok || serviceConfig == nil {
		return fmt.Errorf("tls_split service %q is not a service", service)
	}
	if !slices.Contains(serviceConfig.StreamTcpPorts(), 443) {
		return fmt.Errorf("tls_split service %q declares no tcp stream port 443", service)
	}
	serviceHosts := HostsForService(version, service)
	lbHosts := maps.Keys(version.Lb.Interfaces)
	sort.Strings(lbHosts)
	for _, host := range lbHosts {
		// a host whose interfaces are all transparent runs no lb, so no split
		// there needs the service (the proxy's hosts, the search signer's)
		if !slices.ContainsFunc(maps.Values(version.Lb.Interfaces[host]), func(lbBlock *LbBlock) bool {
			return lbBlock == nil || !lbBlock.Transparent
		}) {
			continue
		}
		if !slices.Contains(serviceHosts, host) {
			return fmt.Errorf("tls_split service %q does not run on lb host %s, whose split would send to nothing", service, host)
		}
	}

	if !slices.Contains(version.Lb.HttpTcpPorts(), 443) {
		return fmt.Errorf("tls_split needs 443 among the lb's ports, whose servers it moves to the socket")
	}
	if slices.Contains(version.Lb.StreamTcpPorts(), 443) {
		return fmt.Errorf("tls_split owns tcp 443, which the lb's tcp_stream_ports also claims")
	}
	if claimingService, claimed := version.Lb.TcpStreamPortServices[443]; claimed {
		return fmt.Errorf("tls_split owns tcp 443, which tcp_stream_port_services gives %q", claimingService)
	}
	for _, host := range lbHosts {
		interfaceNames := maps.Keys(version.Lb.Interfaces[host])
		sort.Strings(interfaceNames)
		for _, interfaceName := range interfaceNames {
			lbBlock := version.Lb.Interfaces[host][interfaceName]
			if lbBlock == nil {
				continue
			}
			if claimingService, claimed := lbBlock.TcpStreamPortServices[443]; claimed {
				return fmt.Errorf("tls_split owns tcp 443, which %s %s's tcp_stream_port_services gives %q", host, interfaceName, claimingService)
			}
		}
	}

	if split.ProxyBufferSize != "" {
		byteCount, err := split.GetProxyBufferByteCount()
		if err != nil || byteCount <= 0 {
			return fmt.Errorf("tls_split proxy_buffer_size %q is not a positive byte count", split.ProxyBufferSize)
		}
	}
	if split.ClientHello != nil && (split.ClientHello.TimeoutSeconds < 0 || split.ClientHello.MaxBytes < 0) {
		return fmt.Errorf("tls_split client_hello bounds must be positive")
	}
	return nil
}

// Holds the tls edge to its ports (§13.4, §19 W7, R-TLS-9; owner decisions 34,
// 68, 121): tcp 443 through the split, and 8443, 8883 and 5671 unsplit as
// stream ports, and nothing else, so no other port of the shared addresses
// reaches a user's listener (§22.5). The tls edge is tlsedge, and the split's
// service when it names another. Its tcp stream ports are those four, it has
// no udp stream port or public port of its own, and no lb or interface
// stream port service entry gives it any port outside them.
func validateTlsEdgePorts(version *ServicesConfigVersion) error {
	if version == nil {
		return nil
	}
	edgeServices := []string{TlsEdgeService}
	if version.Lb != nil && version.Lb.TlsSplit != nil && version.Lb.TlsSplit.GetService() != TlsEdgeService {
		edgeServices = append(edgeServices, version.Lb.TlsSplit.GetService())
	}
	for _, service := range edgeServices {
		serviceConfig, ok := version.Services[service]
		if !ok || serviceConfig == nil {
			continue
		}
		for _, port := range serviceConfig.StreamTcpPorts() {
			if !slices.Contains(TlsEdgePorts, port) {
				return fmt.Errorf("tls edge %q declares tcp stream port %d, outside %v", service, port, TlsEdgePorts)
			}
		}
		if ports := serviceConfig.StreamUdpPorts(); 0 < len(ports) {
			return fmt.Errorf("tls edge %q declares udp stream ports %v, and takes tcp only", service, ports)
		}
		for portType, ports := range serviceConfig.AllExternalPorts() {
			if 0 < len(ports) {
				return fmt.Errorf("tls edge %q declares external %s ports %v, and takes only lb ports", service, portType, ports)
			}
		}
		if version.Lb == nil {
			continue
		}
		checkPortServices := func(where string, streamPortServiceConfig *StreamPortServiceConfig) error {
			for portType, portServices := range streamPortServiceConfig.AllPortServices() {
				ports := maps.Keys(portServices)
				sort.Ints(ports)
				for _, port := range ports {
					if portServices[port] != service {
						continue
					}
					if portType != "tcp" || !slices.Contains(TlsEdgePorts, port) {
						return fmt.Errorf("%s gives tls edge %q %s port %d, outside tcp %v", where, service, portType, port, TlsEdgePorts)
					}
				}
			}
			return nil
		}
		if err := checkPortServices("the lb", &version.Lb.StreamPortServiceConfig); err != nil {
			return err
		}
		hosts := maps.Keys(version.Lb.Interfaces)
		sort.Strings(hosts)
		for _, host := range hosts {
			interfaceNames := maps.Keys(version.Lb.Interfaces[host])
			sort.Strings(interfaceNames)
			for _, interfaceName := range interfaceNames {
				lbBlock := version.Lb.Interfaces[host][interfaceName]
				if lbBlock == nil {
					continue
				}
				if err := checkPortServices(host+" "+interfaceName, &lbBlock.StreamPortServiceConfig); err != nil {
					return err
				}
			}
		}
	}
	return nil
}

// config/<env>/sidecar.yml's one key warp reads (§19.11; D-OPS-10): the lb
// interfaces the split's rollout holds out of DNS answers (W1).
type sidecarGatesConfig struct {
	Sidecar struct {
		Drained []string `yaml:"drained"`
	} `yaml:"sidecar"`
}

// config/<env>/sidecar.yml's `drained` (W1; plan-TLS-small-readings#16): the
// lb interfaces `warpctl dns` leaves out of the <env>-lb sets and the dns
// edges leave out of their answers, one list for both. The file is optional
// and inert when absent, so none is drained then; one that does not parse, or
// an entry empty or listed twice, is an error, since a drain that silently
// failed would put an interface under test into answers.
func LoadSidecarDrainedFrom(configDir string, env string) ([]string, error) {
	sidecarConfigPath, err := resolveConfigPath(configDir, env, "sidecar.yml")
	if errors.Is(err, ErrConfigNotFound) || errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(sidecarConfigPath)
	if err != nil {
		return nil, err
	}
	var gates sidecarGatesConfig
	if err := yaml.Unmarshal(data, &gates); err != nil {
		return nil, fmt.Errorf("sidecar config %s: %w", sidecarConfigPath, err)
	}
	seen := map[string]bool{}
	for _, name := range gates.Sidecar.Drained {
		if strings.TrimSpace(name) == "" || seen[name] {
			return nil, fmt.Errorf("sidecar config %s: drained entry %q is empty or repeated", sidecarConfigPath, name)
		}
		seen[name] = true
	}
	return gates.Sidecar.Drained, nil
}

// config/<env>/smtpedge.yml's keys warp reads (sidecar DESIGN §14.9; W7, W11):
// the outbound mail edge's sending addresses, each with the HELO name that is
// its PTR name and the fwmark that source-routes a dial from it. The file is
// the edge's own, which sidecar/smtpedgeservice reads whole; warp reads only
// these keys of it and passes over the rest.
type smtpEdgeSendingConfig struct {
	HeloDomain       string                    `yaml:"helo_domain"`
	SendingAddresses []*SmtpEdgeSendingAddress `yaml:"sending_addresses"`
}

// One sending address of the outbound mail edge, as smtpedge.yml lists it.
type SmtpEdgeSendingAddress struct {
	// an ipv4 address of one of the edge's hosts' lb interfaces
	Address string `yaml:"address"`
	// the address's PTR name, which HELO repeats and whose A record names
	// the address (FCrDNS)
	Helo string `yaml:"helo"`
	// 0 takes the block's own mark
	Fwmark int `yaml:"fwmark"`
}

// SmtpEdgeSending is what warp derives from the outbound mail edge's config:
// the router rule that admits outbound tcp 25 from these addresses alone
// (W7), and each HELO name's A record (W11).
type SmtpEdgeSending struct {
	// where it was read, for errors
	Path      string
	Addresses []*SmtpEdgeSendingAddress
}

// an ldh host name of two or more labels
var smtpEdgeHeloRegex = regexp.MustCompile(`^[a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+$`)

// config/<env>/smtpedge.yml's sending addresses (W7, W11). The file is
// optional: an env with none has no outbound mail edge, nil is returned, and
// warp changes nothing for it. One that is there is held to what the router
// rule and the records need: each address an ipv4 address listed once, each
// HELO name a lowercase host name under helo_domain listed once, each fwmark
// not negative. A file that does not parse or breaks a rule is an error,
// since a rule or a record built from half a list would admit or publish
// the wrong addresses.
func LoadSmtpEdgeSendingFrom(configDir string, env string) (*SmtpEdgeSending, error) {
	smtpEdgeConfigPath, err := resolveConfigPath(configDir, env, "smtpedge.yml")
	if errors.Is(err, ErrConfigNotFound) || errors.Is(err, os.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, err
	}
	data, err := os.ReadFile(smtpEdgeConfigPath)
	if err != nil {
		return nil, err
	}
	sending, err := ParseSmtpEdgeSending(data)
	if err != nil {
		return nil, fmt.Errorf("smtpedge config %s: %w", smtpEdgeConfigPath, err)
	}
	sending.Path = smtpEdgeConfigPath
	return sending, nil
}

// LoadSmtpEdgeSending reads the env's smtpedge.yml from the config home.
func LoadSmtpEdgeSending(env string) (*SmtpEdgeSending, error) {
	return LoadSmtpEdgeSendingFrom(configHomeRoot(), env)
}

// ParseSmtpEdgeSending reads the sending addresses of a smtpedge.yml document
// by LoadSmtpEdgeSendingFrom's rules.
func ParseSmtpEdgeSending(data []byte) (*SmtpEdgeSending, error) {
	var config smtpEdgeSendingConfig
	if err := yaml.Unmarshal(data, &config); err != nil {
		return nil, err
	}
	heloDomain := strings.ToLower(strings.TrimSuffix(config.HeloDomain, "."))
	if 0 < len(config.SendingAddresses) && !smtpEdgeHeloRegex.MatchString(heloDomain) {
		return nil, fmt.Errorf("helo_domain %q is not a host name", config.HeloDomain)
	}
	sending := &SmtpEdgeSending{}
	seenAddresses := map[string]bool{}
	seenHelos := map[string]bool{}
	for index, sendingAddress := range config.SendingAddresses {
		if sendingAddress == nil {
			return nil, fmt.Errorf("sending address %d is empty", index)
		}
		address, err := netip.ParseAddr(sendingAddress.Address)
		if err != nil || !address.Is4() {
			return nil, fmt.Errorf("sending address %d, %q, is not an ipv4 address", index, sendingAddress.Address)
		}
		helo := strings.ToLower(strings.TrimSuffix(sendingAddress.Helo, "."))
		if !smtpEdgeHeloRegex.MatchString(helo) || 253 < len(helo) || !strings.HasSuffix(helo, "."+heloDomain) {
			return nil, fmt.Errorf("sending address %d's helo %q is not a host name under helo_domain", index, sendingAddress.Helo)
		}
		if sendingAddress.Fwmark < 0 {
			return nil, fmt.Errorf("sending address %d's fwmark is negative", index)
		}
		if seenAddresses[address.String()] || seenHelos[helo] {
			return nil, fmt.Errorf("sending address %d repeats an address or a helo", index)
		}
		seenAddresses[address.String()] = true
		seenHelos[helo] = true
		sending.Addresses = append(sending.Addresses, &SmtpEdgeSendingAddress{
			Address: address.String(),
			Helo:    helo,
			Fwmark:  sendingAddress.Fwmark,
		})
	}
	return sending, nil
}

// SmtpEdgeSendingInterface is the lb interface that holds a sending address.
type SmtpEdgeSendingInterface struct {
	Host      string
	Interface string
	Block     *LbBlock
}

// LbInterfaces finds each sending address among a version's lb interfaces, in
// the list's order. The edge sends only from its own hosts' lb addresses
// (sidecar DESIGN §14.9, owner decision 124), so an address that is no lb
// interface's ipv4 is refused, and so is one on a host the version does not
// place the edge on, when it has the service: a router rule or an A record
// for anything else would admit or name an address the edge cannot send from.
func (self *SmtpEdgeSending) LbInterfaces(version *ServicesConfigVersion) ([]*SmtpEdgeSendingInterface, error) {
	sendingInterfaces := []*SmtpEdgeSendingInterface{}
	if self == nil {
		return sendingInterfaces, nil
	}
	if 0 < len(self.Addresses) && (version == nil || version.Lb == nil) {
		return nil, fmt.Errorf("smtpedge config %s lists sending addresses, and the services config has no lb interfaces", self.Path)
	}
	var edgeHosts []string
	hasEdge := false
	if version != nil {
		if _, ok := version.Services[SmtpEdgeService]; ok {
			hasEdge = true
			edgeHosts = HostsForService(version, SmtpEdgeService)
		}
	}
	for _, sendingAddress := range self.Addresses {
		var found *SmtpEdgeSendingInterface
		hosts := maps.Keys(version.Lb.Interfaces)
		sort.Strings(hosts)
		for _, host := range hosts {
			interfaceNames := maps.Keys(version.Lb.Interfaces[host])
			sort.Strings(interfaceNames)
			for _, interfaceName := range interfaceNames {
				lbBlock := version.Lb.Interfaces[host][interfaceName]
				if lbBlock == nil || lbBlock.Ipv4 == "" {
					continue
				}
				if address, err := netip.ParseAddr(lbBlock.Ipv4); err == nil && address.String() == sendingAddress.Address && found == nil {
					found = &SmtpEdgeSendingInterface{Host: host, Interface: interfaceName, Block: lbBlock}
				}
			}
		}
		if found == nil {
			return nil, fmt.Errorf("smtpedge config %s: sending address %s (%s) is no lb interface's ipv4", self.Path, sendingAddress.Address, sendingAddress.Helo)
		}
		if hasEdge && !slices.Contains(edgeHosts, found.Host) {
			return nil, fmt.Errorf("smtpedge config %s: sending address %s (%s) is on %s, which does not run %s", self.Path, sendingAddress.Address, sendingAddress.Helo, found.Host, SmtpEdgeService)
		}
		sendingInterfaces = append(sendingInterfaces, found)
	}
	return sendingInterfaces, nil
}

// a lowercase dns name whose labels may begin with _ (_dmarc, _report), with
// an optional leading *. for a wildcard
var dnsRecordNameRegex = regexp.MustCompile(`^(\*\.)?([a-z0-9_]([a-z0-9_-]*[a-z0-9])?\.)+[a-z0-9]([a-z0-9-]*[a-z0-9])?$`)

// an mx value: a preference and an exchange host
var dnsRecordMxRegex = regexp.MustCompile(`^([0-9]{1,5}) ([a-z0-9]([a-z0-9-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9-]*[a-z0-9])?)+)$`)

// Checks dns.records (W11): each name a lowercase dns name, listed once, with
// something to publish; each interface one of the latest version's lb
// interfaces, with an ipv4 address, since its A record holds that; each mx a
// preference of at most 65535 and an exchange host; each txt one
// character-string of printable ascii that needs no quoting rule beyond its
// quotes. A record no registrar domain covers is reported by warpctl dns, as
// other names are, not refused here.
func validateDnsRecords(servicesConfig *ServicesConfig) error {
	records := servicesConfig.DnsRecords()
	if len(records) == 0 {
		return nil
	}
	var latest *ServicesConfigVersion
	if 0 < len(servicesConfig.Versions) {
		latest = servicesConfig.Versions[0]
	}
	names := map[string]bool{}
	for _, record := range records {
		if record == nil {
			return fmt.Errorf("dns records has an empty entry")
		}
		if !dnsRecordNameRegex.MatchString(record.Name) || 253 < len(record.Name) {
			return fmt.Errorf("dns record %q is not a lowercase dns name", record.Name)
		}
		if names[record.Name] {
			return fmt.Errorf("dns record %q is listed twice", record.Name)
		}
		names[record.Name] = true
		if len(record.Interfaces) == 0 && len(record.Mx) == 0 && len(record.Txt) == 0 {
			return fmt.Errorf("dns record %q publishes nothing", record.Name)
		}
		seenInterfaces := map[DnsRecordInterface]bool{}
		for _, recordInterface := range record.Interfaces {
			if recordInterface == nil {
				return fmt.Errorf("dns record %q has an empty interface", record.Name)
			}
			if seenInterfaces[*recordInterface] {
				return fmt.Errorf("dns record %q names %s %s twice", record.Name, recordInterface.Host, recordInterface.Interface)
			}
			seenInterfaces[*recordInterface] = true
			var lbBlock *LbBlock
			if latest != nil && latest.Lb != nil {
				lbBlock = latest.Lb.Interfaces[recordInterface.Host][recordInterface.Interface]
			}
			if lbBlock == nil {
				return fmt.Errorf("dns record %q names %s %s, which is no lb interface of the latest version", record.Name, recordInterface.Host, recordInterface.Interface)
			}
			if lbBlock.Ipv4 == "" {
				return fmt.Errorf("dns record %q names %s %s, which has no ipv4 address", record.Name, recordInterface.Host, recordInterface.Interface)
			}
		}
		for _, mx := range record.Mx {
			match := dnsRecordMxRegex.FindStringSubmatch(mx)
			if match == nil {
				return fmt.Errorf("dns record %q mx %q is not a preference and a lowercase host", record.Name, mx)
			}
			preference, err := strconv.Atoi(match[1])
			if err != nil || 65535 < preference {
				return fmt.Errorf("dns record %q mx %q has a preference past 65535", record.Name, mx)
			}
		}
		for _, txt := range record.Txt {
			if txt == "" || 255 < len(txt) {
				return fmt.Errorf("dns record %q txt %q is empty or past 255 bytes", record.Name, txt)
			}
			for _, b := range []byte(txt) {
				if b < 0x20 || 0x7e < b || b == '"' || b == '\\' {
					return fmt.Errorf("dns record %q txt %q holds a byte that is not printable ascii, or a quote or backslash", record.Name, txt)
				}
			}
		}
		if hasDuplicate(record.Mx) || hasDuplicate(record.Txt) {
			return fmt.Errorf("dns record %q repeats a value", record.Name)
		}
	}
	return nil
}

// Whether a list holds one value twice.
func hasDuplicate(values []string) bool {
	seen := map[string]bool{}
	for _, value := range values {
		if seen[value] {
			return true
		}
		seen[value] = true
	}
	return false
}

// The bounds of an lb status token. The lower one keeps a token that is only
// compared as a hash far from guessable; both fit a header line and an nginx
// map key.
const (
	minLbStatusTokenBytes = 32
	maxLbStatusTokenBytes = 96
)

// Checks the operator status tokens: each of letters, digits, '-' and '_',
// which any header and nginx map key holds as written, within the bounds, and
// listed once, compared without case, as nginx's map compares. A refusal
// names the entry and never the token.
func validateLbStatusTokens(servicesConfig *ServicesConfig) error {
	tokenIndexes := map[string]int{}
	for i, token := range servicesConfig.LbStatusTokens {
		if len(token) < minLbStatusTokenBytes || maxLbStatusTokenBytes < len(token) {
			return fmt.Errorf("lb_status_tokens[%d] must be %d to %d characters", i, minLbStatusTokenBytes, maxLbStatusTokenBytes)
		}
		for _, r := range token {
			if !('a' <= r && r <= 'z' || 'A' <= r && r <= 'Z' || '0' <= r && r <= '9' || r == '-' || r == '_') {
				return fmt.Errorf("lb_status_tokens[%d] may hold only letters, digits, '-' and '_'", i)
			}
		}
		if firstIndex, ok := tokenIndexes[strings.ToLower(token)]; ok {
			return fmt.Errorf("lb_status_tokens[%d] duplicates lb_status_tokens[%d]", i, firstIndex)
		}
		tokenIndexes[strings.ToLower(token)] = i
	}
	return nil
}
