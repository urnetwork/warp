package services

// W9 (sidecar DESIGN §19.5; owner decision 808): lb.lb_alt_dns_tcp adds tcp
// 53 beside udp 53 on every lb_alt interface, to connect's dns socket, which
// serves the zone's edge role alone. Off, the default, nothing changes.

import (
	"reflect"
	"slices"
	"strings"
	"testing"
)

// lbAltServicesYaml with lb.lb_alt_dns_tcp on.
func lbAltDnsTcpYaml(t *testing.T, settings lbAltSettings) string {
	t.Helper()
	return lbAltInsertAfter(t, lbAltYaml(settings), "      ports: [80, 443]", "      lb_alt_dns_tcp: true")
}

// On, tcp 53 joins udp 53 on every lb_alt interface, and on no other; off, the
// default, each publishes what it did before W9. The lb unit's own flag
// (LbAltPublicPortsWithDnsTcp) decides in place of the version's setting.
func TestLbAltDnsTcpJoinsUdp53OnEveryLbAltInterface(t *testing.T) {
	version := loadLbAltVersion(t, lbAltDnsTcpYaml(t, lbAltSettings{connect: "true"}))
	if !LbAltDnsTcp(version) {
		t.Fatal("lb.lb_alt_dns_tcp reads as off")
	}
	want := map[string][]int{"tcp": {53, 80, 443}, "udp": {53, 443, 4053}}
	for _, interfaceName := range []string{"eth1", "eth2"} {
		if got := LbAltPublicPorts(version, "edge-a.example", interfaceName); !reflect.DeepEqual(got, want) {
			t.Fatalf("edge-a %s public ports = %v, want %v", interfaceName, got, want)
		}
	}
	// a transparent interface, and an interface of a host connect is not
	// placed on, are no lb_alt interfaces
	for _, hostInterface := range [][2]string{{"edge-a.example", "eth3"}, {"edge-b.example", "eth1"}} {
		if got := LbAltPublicPorts(version, hostInterface[0], hostInterface[1]); len(got) != 0 {
			t.Fatalf("%s %s public ports = %v, want none", hostInterface[0], hostInterface[1], got)
		}
	}
	if got := LbAltPublicPortsWithDnsTcp(version, "edge-a.example", "eth1", false); !reflect.DeepEqual(got, lbAltMainPublicPorts) {
		t.Fatalf("with the unit's flag off: %v, want %v", got, lbAltMainPublicPorts)
	}

	offVersion := loadLbAltVersion(t, lbAltYaml(lbAltSettings{connect: "true"}))
	if LbAltDnsTcp(offVersion) || LbAltDnsTcp(nil) || LbAltDnsTcp(&ServicesConfigVersion{}) {
		t.Fatal("lb.lb_alt_dns_tcp reads as on without the setting")
	}
	if got := LbAltPublicPorts(offVersion, "edge-a.example", "eth1"); !reflect.DeepEqual(got, lbAltMainPublicPorts) {
		t.Fatalf("off: %v, want %v", got, lbAltMainPublicPorts)
	}
	if got := LbAltPublicPortsWithDnsTcp(offVersion, "edge-a.example", "eth1", true); !reflect.DeepEqual(got, want) {
		t.Fatalf("with the unit's flag on: %v, want %v", got, want)
	}
}

// tcp 53 joins udp 53 only where udp 53 is public: an lb_alt interface whose
// lb forwards no udp 53 publishes no tcp 53 either, the setting on or not.
func TestLbAltDnsTcpNeedsUdp53(t *testing.T) {
	servicesYaml := lbAltReplace(t, lbAltDnsTcpYaml(t, lbAltSettings{connect: "true"}), "      udp_forward_ports:\n        53: 4053\n", "")
	version := loadLbAltVersion(t, servicesYaml)
	want := map[string][]int{"tcp": {80, 443}, "udp": {443, 4053}}
	if got := LbAltPublicPorts(version, "edge-a.example", "eth1"); !reflect.DeepEqual(got, want) {
		t.Fatalf("with no udp 53: %v, want %v", got, want)
	}
}

// The setting needs a service that declares lb_alt, whose front alone serves
// tcp 53; and with it on, another service on the host can't claim tcp 53, as
// it can't claim any other public port of an lb_alt interface.
func TestLoadServicesConfigRefusesTcp53ItCannotServe(t *testing.T) {
	_, err := loadInlineServicesConfig(t, lbAltDnsTcpYaml(t, lbAltSettings{}))
	if want := "lb.lb_alt_dns_tcp is on, but no service declares lb_alt"; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}

	withClaim := func(servicesYaml string) string {
		servicesYaml = lbAltReplace(t, servicesYaml, "      edge-a.example: [connect, api]\n", "      edge-a.example: [connect, api, resolver]\n")
		return servicesYaml + strings.Join([]string{
			"      resolver:",
			"        hosts: [edge-a.example]",
			"        exposed: false",
			"        external_tcp_ports: [53]",
			"        blocks:",
			"          - main: 1",
		}, "\n") + "\n"
	}
	_, err = loadInlineServicesConfig(t, withClaim(lbAltDnsTcpYaml(t, lbAltSettings{connect: "true"})))
	if want := `edge-a.example eth1 is lb_alt and publishes the tcp port 53, which service "resolver" also claims on edge-a.example as an external tcp port`; err == nil || !strings.Contains(err.Error(), want) {
		t.Fatalf("err = %v, want %q", err, want)
	}
	// off, tcp 53 is not lb_alt's, and the claim stands
	if _, err := loadInlineServicesConfig(t, withClaim(lbAltYaml(lbAltSettings{connect: "true"}))); err != nil {
		t.Fatalf("a tcp 53 claim with the setting off: %v", err)
	}
}

// A generation serves tcp 53's row only on its route file's say: the served
// table leaves it out without one, and it is the one row the split counts only
// where a block's chain DNATs it.
func TestLbAltServedPublicPortTableLeavesTcp53ToTheRouteFile(t *testing.T) {
	table := LbAltPublicPortTable()
	if got := LbAltServedPublicPortTable(true); !slices.Equal(got, table) {
		t.Fatalf("served with dns tcp = %v, want the whole table %v", got, table)
	}
	want := slices.DeleteFunc(slices.Clone(table), func(row LbAltPublicPort) bool { return row.DnsTcp })
	if len(want) != len(table)-1 {
		t.Fatalf("the table has %d dns tcp rows, want one", len(table)-len(want))
	}
	if got := LbAltServedPublicPortTable(false); !slices.Equal(got, want) {
		t.Fatalf("served without dns tcp = %v, want %v", got, want)
	}
	for _, c := range []struct {
		protocol string
		port     int
		dnsTcp   bool
	}{
		{protocol: "tcp", port: 53, dnsTcp: true},
		{protocol: "udp", port: 53, dnsTcp: false},
		{protocol: "tcp", port: 80, dnsTcp: false},
		{protocol: "tcp", port: 4053, dnsTcp: false},
		{protocol: "udp", port: 4053, dnsTcp: false},
	} {
		if got := IsLbAltDnsTcpPublicPort(c.protocol, c.port); got != c.dnsTcp {
			t.Errorf("%s %d is the dns tcp row: %t, want %t", c.protocol, c.port, got, c.dnsTcp)
		}
	}
	if servicePort, ok := LbAltPublicPortServicePort("tcp", 53); !ok || servicePort != LbAltWhodisServicePort {
		t.Fatalf("tcp 53 reaches service port %d (%t), want whodis's %d", servicePort, ok, LbAltWhodisServicePort)
	}
}
