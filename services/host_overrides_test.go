package services

import (
	"strings"
	"testing"
)

// edge-0 runs two fronts and direct-0 a transparent interface. The proxy is
// placed on both; HOST_OVERRIDES and OTHER_SERVICE are replaced per case.
const hostOverridesValidationYaml = `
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
                eth1:
                    docker_network: warpeth1
            direct-0.example.com:
                eth0:
                    transparent: true
                    docker_network: warpeth0
    services:
        proxy:
            hosts:
                - direct-0.example.com
                - edge-0.example.com
            ports:
                - 80
                - 8080
            public_ports:
                8080: socks
HOST_OVERRIDES
            blocks:
                - g1: 1
OTHER_SERVICE
`

func hostOverridesYaml(hostOverrides string, otherService string) string {
	servicesYaml := strings.Replace(hostOverridesValidationYaml, "HOST_OVERRIDES\n", hostOverrides, 1)
	return strings.Replace(servicesYaml, "OTHER_SERVICE\n", otherService, 1)
}

const hostOverrideBesideEth1 = "            host_overrides:\n                edge-0.example.com:\n                    interface: eth1\n                    memory_limit: 28GiB\n                    cores: 8\n"

func TestHostOverridesLoad(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, hostOverridesYaml(hostOverrideBesideEth1, ""))
	if err != nil {
		t.Fatal(err)
	}
	proxy := servicesConfig.Latest().Services["proxy"]
	if got := proxy.HostInterface("edge-0.example.com"); got != "eth1" {
		t.Fatalf("edge-0 interface = %q, want eth1", got)
	}
	if got := proxy.HostInterface("direct-0.example.com"); got != "" {
		t.Fatalf("direct-0 interface = %q, want none", got)
	}
	if got := proxy.HostMemoryLimitBytes("edge-0.example.com"); got != 28*1024*1024*1024 {
		t.Fatalf("edge-0 memory limit = %d", got)
	}
	if got := proxy.HostMemoryLimitBytes("direct-0.example.com"); got != 0 {
		t.Fatalf("direct-0 memory limit = %d, want the service's (none)", got)
	}
	if got := proxy.GetHostBlockCores("edge-0.example.com", "g1"); got != 8 {
		t.Fatalf("edge-0 g1 cores = %d, want 8", got)
	}
	if got := HostBesideInterface(servicesConfig.Latest(), "edge-0.example.com"); got != "eth1" {
		t.Fatalf("edge-0 beside interface = %q, want eth1", got)
	}
}

func TestHostOverrideBlockCoresWin(t *testing.T) {
	servicesConfig, err := loadInlineServicesConfig(t, hostOverridesYaml(hostOverrideBesideEth1+"            block_overrides:\n                g1:\n                    cores: 12\n", ""))
	if err != nil {
		t.Fatal(err)
	}
	if got := servicesConfig.Latest().Services["proxy"].GetHostBlockCores("edge-0.example.com", "g1"); got != 12 {
		t.Fatalf("edge-0 g1 cores = %d, want the block override's 12", got)
	}
}

func TestHostOverridesRejected(t *testing.T) {
	for name, testCase := range map[string]struct {
		hostOverrides string
		otherService  string
		want          string
	}{
		"public ports on a front host without an interface": {
			hostOverrides: "",
			want:          `service "proxy" has public_ports and is placed on edge-0.example.com, whose lb interfaces all run a front`,
		},
		"a host the service is not placed on": {
			hostOverrides: hostOverrideBesideEth1 + "                edge-9.example.com:\n                    memory_limit: 1GiB\n",
			want:          `host override "edge-9.example.com" names none of the service's hosts`,
		},
		"no lb interface of the host": {
			hostOverrides: "            host_overrides:\n                edge-0.example.com:\n                    interface: eth9\n",
			want:          `interface "eth9" is not an lb interface of the host`,
		},
		"a transparent interface": {
			hostOverrides: hostOverrideBesideEth1 + "                direct-0.example.com:\n                    interface: eth0\n",
			want:          `interface "eth0" is transparent`,
		},
		"an empty entry": {
			hostOverrides: "            host_overrides:\n                edge-0.example.com: {}\n",
			want:          `host override "edge-0.example.com" sets nothing`,
		},
		"negative cores": {
			hostOverrides: "            host_overrides:\n                edge-0.example.com:\n                    interface: eth1\n                    cores: -1\n",
			want:          `negative cores -1`,
		},
		"a memory limit that does not parse": {
			hostOverrides: "            host_overrides:\n                edge-0.example.com:\n                    interface: eth1\n                    memory_limit: lots\n",
			want:          `memory_limit "lots" is not a positive byte count`,
		},
		"cores while env_vars set GOMAXPROCS": {
			hostOverrides: hostOverrideBesideEth1 + "            env_vars:\n                GOMAXPROCS: \"4\"\n",
			want:          `sets cores, but the service's env_vars set GOMAXPROCS`,
		},
		"two interfaces of one host": {
			hostOverrides: hostOverrideBesideEth1,
			otherService:  "        other:\n            hosts:\n                - edge-0.example.com\n            ports:\n                - 80\n            host_overrides:\n                edge-0.example.com:\n                    interface: eth0\n            blocks:\n                - g1: 1\n",
			want:          `services "other" and "proxy" sit beside different interfaces of edge-0.example.com`,
		},
		"host overrides without a hosts list": {
			hostOverrides: hostOverrideBesideEth1,
			otherService:  "        other:\n            ports:\n                - 80\n            host_overrides:\n                edge-0.example.com:\n                    memory_limit: 1GiB\n            blocks:\n                - g1: 1\n",
			want:          `service "other" declares host_overrides without a hosts list`,
		},
	} {
		err := loadInlineServices(t, hostOverridesYaml(testCase.hostOverrides, testCase.otherService))
		if err == nil || !strings.Contains(err.Error(), testCase.want) {
			t.Errorf("%s: err = %v, want it to contain %q", name, err, testCase.want)
		}
	}
}
