// nginx -t opens every listening socket of the config it checks: ngx_init_cycle
// binds each listen under -t as it does to serve, and forgives only a port
// already in use. nginx has no way to check a config without binding it. An
// unprivileged user may bind the config's wildcard listens below 1024 on
// macOS but not on a stock Linux host (net.ipv4.ip_unprivileged_port_start is
// 1024), so a check of the generated lb config on its production ports failed
// on Linux with "bind() to 0.0.0.0:80 failed (13: Permission denied)" for
// every block, and passed on macOS. So the checks here move each listen to a
// port the system hands out and change nothing else: the same check on every
// platform, by any user.

package main

import (
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"testing"
)

// Checks a local lb config (localNginxConfig) with nginx -t, its listens moved
// to test ports (unprivilegedNginxListens). Returns nginx's output, which ends
// with the moved ports when the check fails, and the config's path.
func checkNginxConfig(t *testing.T, nginxBinary string, config string) (string, string, error) {
	t.Helper()
	config, testPorts := unprivilegedNginxListens(t, config)

	dir := t.TempDir()
	confPath := filepath.Join(dir, "nginx.conf")
	if err := os.WriteFile(confPath, []byte(config), 0644); err != nil {
		t.Fatal(err)
	}
	for _, subdir := range []string{"logs", "run"} {
		if err := os.MkdirAll(filepath.Join(dir, subdir), 0755); err != nil {
			t.Fatal(err)
		}
	}

	cmd := exec.Command(nginxBinary, "-t", "-c", confPath, "-p", dir, "-e", filepath.Join(dir, "error.log"))
	output, err := cmd.CombinedOutput()
	if err != nil {
		moves := []string{}
		for _, port := range slices.Sorted(maps.Keys(testPorts)) {
			moves = append(moves, fmt.Sprintf("%d to %d", port, testPorts[port]))
		}
		output = fmt.Appendf(output, "listen ports moved for the check: %s\n", strings.Join(moves, ", "))
	}
	return string(output), confPath, err
}

// Moves every listen of an lb config to its own unprivileged port. Only the
// port changes: the address, the family and every option stay, and two listens
// share a test port exactly when they share a production port, whatever their
// protocol, so nginx checks the same sockets as in production (duplicate
// listen options, default servers, each socket's options). The test ports come
// from the system and are all held until the last is drawn, so no two
// production ports share one. A listen this cannot move, or one it missed,
// fails the test: no listen is checked on its production port.
// Returns the config and each production port's test port.
func unprivilegedNginxListens(t *testing.T, config string) (string, map[int]int) {
	t.Helper()
	testPorts := map[int]int{}
	reservations := []net.Listener{}
	defer func() {
		for _, reservation := range reservations {
			reservation.Close()
		}
	}()
	testPort := func(port int) int {
		if drawnPort, ok := testPorts[port]; ok {
			return drawnPort
		}
		reservation, err := net.Listen("tcp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		reservations = append(reservations, reservation)
		testPorts[port] = reservation.Addr().(*net.TCPAddr).Port
		return testPorts[port]
	}

	lines := strings.Split(config, "\n")
	moved := 0
	for i, line := range lines {
		fields := strings.Fields(line)
		if len(fields) < 2 || fields[0] != "listen" {
			continue
		}
		address, port, ok := nginxListenPort(strings.TrimSuffix(fields[1], ";"))
		if !ok {
			t.Fatalf("validation cannot move %q off its production port", strings.TrimSpace(line))
		}
		// the listen's first argument starts at the first word after "listen"
		start := strings.Index(line, "listen") + len("listen")
		start += len(line[start:]) - len(strings.TrimLeft(line[start:], " \t"))
		end := start + len(address) + len(strconv.Itoa(port))
		lines[i] = line[:start] + address + strconv.Itoa(testPort(port)) + line[end:]
		moved += 1
	}
	config = strings.Join(lines, "\n")

	// every listen nginx reads binds a test port, read as nginx reads the
	// config rather than by line
	testPortSet := map[int]bool{}
	for _, drawnPort := range testPorts {
		testPortSet[drawnPort] = true
	}
	listens := 0
	for _, directive := range nginxConfigDirectives(t, config) {
		if directive[0] != "listen" {
			continue
		}
		listens += 1
		if len(directive) < 2 {
			t.Fatal("validation found a listen with no address")
		}
		_, port, ok := nginxListenPort(directive[1])
		if !ok || !testPortSet[port] {
			t.Fatalf("validation left %q on a production port", strings.Join(directive, " "))
		}
	}
	if listens != moved {
		t.Fatalf("validation moved %d listens of the %d nginx reads", moved, listens)
	}
	return config, testPorts
}

// Splits a listen's first argument into its address part, with the colon,
// and its port: "80", "*:80", "192.0.2.1:80" or "[::]:80". A unix socket, an
// address without a port, or a port range is not ok.
func nginxListenPort(argument string) (string, int, bool) {
	address, portText := "", argument
	if i := strings.LastIndex(argument, ":"); 0 <= i {
		address, portText = argument[:i+1], argument[i+1:]
	}
	port, err := strconv.Atoi(portText)
	if err != nil || strconv.Itoa(port) != portText || port < 1 || 65535 < port {
		return "", 0, false
	}
	return address, port, true
}

// The directives of an nginx config as nginx reads them (ngx_conf_read_token),
// each one's words in order; a block's header is a directive of the words
// before its '{'. A word ends at white space, ';' or '{', and '}' at the start
// of a word closes a block. A '#' that starts a word comments out the rest of
// its line. A quote that starts a word quotes it to the matching quote, and a
// backslash keeps the next character.
func nginxConfigDirectives(t *testing.T, config string) [][]string {
	t.Helper()
	directives := [][]string{}
	words := []string{}
	endDirective := func() {
		if 0 < len(words) {
			directives = append(directives, words)
			words = []string{}
		}
	}
	for i := 0; i < len(config); {
		switch c := config[i]; c {
		case ' ', '\t', '\r', '\n':
			i += 1
		case ';', '{', '}':
			endDirective()
			i += 1
		case '#':
			for i < len(config) && config[i] != '\n' {
				i += 1
			}
		case '"', '\'':
			j := i + 1
			for ; j < len(config) && config[j] != c; j += 1 {
				if config[j] == '\\' {
					j += 1
				}
			}
			if len(config) <= j {
				t.Fatalf("config has an unterminated quote at byte %d", i)
			}
			words = append(words, config[i+1:j])
			i = j + 1
		default:
			j := i
			for ; j < len(config) && !strings.ContainsRune(" \t\r\n;{", rune(config[j])); j += 1 {
				if config[j] == '\\' {
					j += 1
				} else if config[j] == '$' && j+1 < len(config) && config[j+1] == '{' {
					// ${name} is a variable, not a block
					j += 1
				}
			}
			words = append(words, config[i:min(j, len(config))])
			i = j
		}
	}
	endDirective()
	return directives
}

// The listens nginx -t binds in the validation tests are the generated lb
// config's own, each on its test port and changed in nothing else, for every
// listen the lb generates: the default server, the lb and service servers on
// 80 and on 443 with and without reuseport, quic, and the tcp and udp stream
// ports, over both families. Needs no nginx, so a listen the move would leave
// on its production port fails here on every host, not only where nginx -t
// cannot bind it.
func TestNginxConfigValidationMovesEveryListenToATestPort(t *testing.T) {
	baseYaml, err := testServicesFS.ReadFile("testdata/services.yml")
	if err != nil {
		t.Fatal(err)
	}
	servicesYaml := nginxServicesWithLongStatusMapKey(t, baseYaml)

	// without a udp 443 stream the lb serves quic on 443. The first of each is
	// the latest version's, which the lb is generated from.
	quicYaml := string(servicesYaml)
	for _, udp443 := range []string{"            443: svc-c\n", "                - 443\n"} {
		if !strings.Contains(quicYaml, udp443) {
			t.Fatalf("test services fixture lacks the udp 443 stream %q", udp443)
		}
		quicYaml = strings.Replace(quicYaml, udp443, "", 1)
	}

	listenForms := map[string]bool{}
	for _, fixtureYaml := range [][]byte{servicesYaml, []byte(quicYaml)} {
		env, vaultDir := setupTestVaultWithTLS(t, fixtureYaml)
		nginxConfig, err := NewNginxConfig(env, nil)
		if err != nil {
			t.Fatal(err)
		}
		blockConfigs := nginxConfig.Generate()
		if len(blockConfigs) == 0 {
			t.Fatal("no lb block config generated")
		}
		for block, config := range blockConfigs {
			config = localNginxConfig(config, vaultDir)
			movedConfig, testPorts := unprivilegedNginxListens(t, config)

			productionPorts := map[int]int{}
			for port, testPort := range testPorts {
				if testPort < 1024 {
					t.Errorf("block %s moves port %d to privileged port %d", block, port, testPort)
				}
				if otherPort, ok := productionPorts[testPort]; ok {
					t.Errorf("block %s moves both %d and %d to %d", block, otherPort, port, testPort)
				}
				productionPorts[testPort] = port
			}

			directives := nginxConfigDirectives(t, config)
			movedDirectives := nginxConfigDirectives(t, movedConfig)
			if len(movedDirectives) != len(directives) {
				t.Fatalf("block %s has %d directives moved, %d before", block, len(movedDirectives), len(directives))
			}
			for i, directive := range directives {
				movedDirective := movedDirectives[i]
				if directive[0] != "listen" {
					if !slices.Equal(movedDirective, directive) {
						t.Errorf("block %s changes %q to %q", block, directive, movedDirective)
					}
					continue
				}
				address, port, ok := nginxListenPort(directive[1])
				if !ok {
					t.Fatalf("block %s has listen %q", block, directive)
				}
				want := slices.Clone(directive)
				want[1] = address + strconv.Itoa(testPorts[port])
				if !slices.Equal(movedDirective, want) {
					t.Errorf("block %s moves %q to %q, want %q", block, directive, movedDirective, want)
				}
				form := slices.Clone(directive[2:])
				if strings.HasPrefix(address, "[") {
					form = append(form, "ipv6")
				}
				listenForms[strings.Join(form, " ")] = true
			}
		}
	}

	// the fixtures reach every listen the lb generates
	for _, form := range []string{
		"default_server reuseport backlog=65535",
		"ssl reuseport backlog=65535",
		"ssl",
		"quic",
		"udp reuseport",
		"",
		"default_server reuseport backlog=65535 ipv6",
		"ssl reuseport backlog=65535 ipv6",
		"ssl ipv6",
		"quic ipv6",
		"udp reuseport ipv6",
		"ipv6",
	} {
		if !listenForms[form] {
			t.Errorf("no generated config listens with %q; listens are %q", form, slices.Sorted(maps.Keys(listenForms)))
		}
	}
}
