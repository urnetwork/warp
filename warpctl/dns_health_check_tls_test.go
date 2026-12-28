package main

// Route53's health checks against the lb's generated nginx config: a check
// asks a server that is there, for a path it answers, and never over a TLS
// version the server does not take. dns_test.go's fake accepts any check, so
// only the two sides together show a check that could never pass, and a check
// that never passes takes the host out of the answers.

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/service/route53/types"
)

// The TLS versions, by nginx's names, that route53 documents for the endpoint
// of an HTTPS health check: "the endpoint must support TLS v1.0, v1.1, or
// v1.2" (Route 53 API reference, HealthCheckConfig, Type).
var route53CheckerTlsVersions = []string{"TLSv1", "TLSv1.1", "TLSv1.2"}

// What one http server block of a generated config says of a request to it.
type nginxTestServer struct {
	names     []string
	listens   [][]string
	protocols []string
	locations []string
}

// The http server blocks of config, each with the TLS versions it takes, its
// own or else the http block's.
func nginxTestServers(config string) []*nginxTestServer {
	servers := []*nginxTestServer{}
	httpProtocols := []string{}
	blocks := []string{}
	for _, line := range strings.Split(config, "\n") {
		line = strings.TrimSpace(line)
		if i := strings.Index(line, "#"); 0 <= i {
			line = strings.TrimSpace(line[:i])
		}
		inHttp := slices.Equal(blocks, []string{"http"})
		inServer := slices.Equal(blocks, []string{"http", "server"})
		if block, ok := strings.CutSuffix(line, "{"); ok {
			block = strings.TrimSpace(block)
			if inHttp && block == "server" {
				servers = append(servers, &nginxTestServer{})
			}
			if location, ok := strings.CutPrefix(block, "location "); ok && inServer {
				server := servers[len(servers)-1]
				server.locations = append(server.locations, location)
			}
			blocks = append(blocks, block)
			continue
		}
		if line == "}" {
			if 0 < len(blocks) {
				blocks = blocks[:len(blocks)-1]
			}
			continue
		}
		directive := strings.Fields(strings.TrimSuffix(line, ";"))
		if len(directive) < 2 {
			continue
		}
		switch {
		case inHttp && directive[0] == "ssl_protocols":
			httpProtocols = directive[1:]
		case inServer:
			server := servers[len(servers)-1]
			switch directive[0] {
			case "server_name":
				server.names = directive[1:]
			case "listen":
				server.listens = append(server.listens, directive[1:])
			case "ssl_protocols":
				server.protocols = directive[1:]
			}
		}
	}
	for _, server := range servers {
		if len(server.protocols) == 0 {
			server.protocols = httpProtocols
		}
	}
	return servers
}

// Why route53's check could never pass at an lb that runs config, nil when it
// can.
func nginxRefusesHealthCheck(config string, check types.HealthCheckConfig) error {
	host := aws.ToString(check.FullyQualifiedDomainName)
	path := aws.ToString(check.ResourcePath)
	https := false
	switch check.Type {
	case types.HealthCheckTypeHttp, types.HealthCheckTypeHttpStrMatch:
	case types.HealthCheckTypeHttps, types.HealthCheckTypeHttpsStrMatch:
		https = true
		if !aws.ToBool(check.EnableSNI) {
			return fmt.Errorf("the https check of %s sends no server name", host)
		}
	default:
		return fmt.Errorf("the check of %s is of type %s", host, check.Type)
	}
	listen := fmt.Sprintf("%d", aws.ToInt32(check.Port))
	if strings.Contains(aws.ToString(check.IPAddress), ":") {
		listen = "[::]:" + listen
	}
	for _, server := range nginxTestServers(config) {
		if !slices.Contains(server.names, host) {
			continue
		}
		if !slices.ContainsFunc(server.listens, func(params []string) bool {
			return params[0] == listen && slices.Contains(params, "ssl") == https
		}) {
			continue
		}
		if !slices.Contains(server.locations, "="+path) {
			return fmt.Errorf("%s on %s has no location for %s", host, listen, path)
		}
		if https && !slices.ContainsFunc(route53CheckerTlsVersions, func(version string) bool {
			return slices.Contains(server.protocols, version)
		}) {
			return fmt.Errorf("%s on %s takes %v, and route53's checkers %v", host, listen, server.protocols, route53CheckerTlsVersions)
		}
		return nil
	}
	return fmt.Errorf("no server for %s listens on %s with https %t", host, listen, https)
}

// Every health check a sync creates, in both address families, can pass at
// every lb block's nginx of the same services config.
func TestDnsRoute53HealthChecksPassAtTheLb(t *testing.T) {
	servicesYaml, err := os.ReadFile(filepath.Join("testdata", "services-vyos.yml"))
	if err != nil {
		t.Fatal(err)
	}
	mutated := lbAltVyosServicesYaml(t, string(servicesYaml), lbAltVyosInterfaces{ens1np0: true})
	mutated = lbAltEdgeReplace(t, mutated,
		"domain: example.com\ndomains:\n    example.com: route53\n",
		"domain: example.com\ndomains:\n    example.com: route53\nlb_hidden_prefixes:\n    - synthetic-lb-hidden-prefix\n",
	)
	env, _ := setupTestVaultWithTLS(t, []byte(mutated))
	input := dnsPlanInput{Env: env, ServicesConfig: getServicesConfig(env)}
	domains, err := dnsDerive(input)
	if err != nil {
		t.Fatal(err)
	}
	fake := &fakeRoute53{zone: "Z1"}
	if _, err := (&route53Provider{api: fake, ctx: context.Background()}).Apply(domains[0], input); err != nil {
		t.Fatal(err)
	}
	ipv4Checks, ipv6Checks := 0, 0
	for _, check := range fake.created {
		if strings.Contains(aws.ToString(check.IPAddress), ":") {
			ipv6Checks++
		} else {
			ipv4Checks++
		}
	}
	if ipv4Checks == 0 || ipv6Checks == 0 {
		t.Fatalf("the sync created %d ipv4 and %d ipv6 checks", ipv4Checks, ipv6Checks)
	}

	nginxConfig, err := NewNginxConfig(env, nil)
	if err != nil {
		t.Fatal(err)
	}
	blockConfigs := nginxConfig.Generate()
	if len(blockConfigs) == 0 {
		t.Fatal("the generator wrote no config")
	}
	for blockName, config := range blockConfigs {
		for _, check := range fake.created {
			if err := nginxRefusesHealthCheck(config, check); err != nil {
				t.Errorf("block %s: %s", blockName, err)
			}
		}
	}
}

// The rule itself, on a config with a TLS 1.3 server, one that takes TLS 1.2
// as well, and their plain http server.
func TestNginxRefusesHealthCheckOverATlsVersionItDoesNotTake(t *testing.T) {
	config := `
http {
    ssl_protocols TLSv1.3; # the servers' default
    server {
        listen 80;
        listen [::]:80;
        server_name lb.example.com api.example.com;
        location =/status {
            return 200;
        }
    }
    server {
        listen 443 ssl;
        listen [::]:443 ssl;
        server_name lb.example.com;
        location =/status {
            return 200;
        }
    }
    server {
        listen 443 ssl;
        server_name api.example.com;
        ssl_protocols TLSv1.2 TLSv1.3;
        location =/status {
            if ($blocked) {
                return 403;
            }
        }
    }
}
`
	check := func(checkType types.HealthCheckType, address string, port int32, host string, path string) types.HealthCheckConfig {
		return types.HealthCheckConfig{
			Type: checkType, IPAddress: aws.String(address), Port: aws.Int32(port), FullyQualifiedDomainName: aws.String(host),
			ResourcePath: aws.String(path), EnableSNI: aws.Bool(port == 443),
		}
	}
	withoutSni := check(types.HealthCheckTypeHttps, "192.0.2.1", 443, "api.example.com", "/status")
	withoutSni.EnableSNI = nil
	cases := []struct {
		label string
		check types.HealthCheckConfig
		want  string
	}{
		{label: "http", check: check(types.HealthCheckTypeHttp, "192.0.2.1", 80, "lb.example.com", "/status")},
		{label: "http over ipv6", check: check(types.HealthCheckTypeHttp, "2001:db8::1", 80, "lb.example.com", "/status")},
		{label: "https with tls 1.2", check: check(types.HealthCheckTypeHttps, "192.0.2.1", 443, "api.example.com", "/status")},
		{label: "https with tls 1.3 alone", check: check(types.HealthCheckTypeHttps, "192.0.2.1", 443, "lb.example.com", "/status"), want: "takes [TLSv1.3]"},
		{label: "a string match over https", check: check(types.HealthCheckTypeHttpsStrMatch, "2001:db8::1", 443, "lb.example.com", "/status"), want: "takes [TLSv1.3]"},
		{label: "https without a server name", check: withoutSni, want: "sends no server name"},
		{label: "https on the http port", check: check(types.HealthCheckTypeHttps, "192.0.2.1", 80, "lb.example.com", "/status"), want: "sends no server name"},
		{label: "http on the https port", check: check(types.HealthCheckTypeHttp, "192.0.2.1", 443, "lb.example.com", "/status"), want: "no server for"},
		{label: "an address family without a listener", check: check(types.HealthCheckTypeHttps, "2001:db8::1", 443, "api.example.com", "/status"), want: "no server for"},
		{label: "another path", check: check(types.HealthCheckTypeHttp, "192.0.2.1", 80, "lb.example.com", "/other"), want: "no location"},
		{label: "a tcp check", check: check(types.HealthCheckTypeTcp, "192.0.2.1", 443, "lb.example.com", ""), want: "is of type TCP"},
	}
	for _, c := range cases {
		err := nginxRefusesHealthCheck(config, c.check)
		if c.want == "" {
			if err != nil {
				t.Errorf("%s: %s", c.label, err)
			}
			continue
		}
		if err == nil || !strings.Contains(err.Error(), c.want) {
			t.Errorf("%s: %v, want %q", c.label, err, c.want)
		}
	}
}
