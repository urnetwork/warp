package warp

import (
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"syscall"
	"time"
)

// **important** warpctl config should align `worker_shutdown_timeout` with this
const DefaultDrainTimeout = 60 * time.Minute

func DefaultNginxSettings() *NginxSettings {
	return &NginxSettings{
		DrainTimeout: DefaultDrainTimeout,
		LogIdKey:     DefaultLogIdKeySettings(),
		LogScrubber:  DefaultNginxLogScrubberSettings(),
	}
}

type NginxSettings struct {
	// this should align with the `worker_shutdown_timeout` setting
	DrainTimeout time.Duration
	// how the log id key is read from the vault (log_id_key.go)
	LogIdKey *LogIdKeySettings
	// how nginx's streams are scrubbed (nginx_log_scrub.go)
	LogScrubber *NginxLogScrubberSettings
}

func NginxWithDefaults(configPath string, convertedConfigPath string, newLogIdScrubber NewLogIdScrubberFunction) (error, int) {
	return Nginx(configPath, convertedConfigPath, newLogIdScrubber, DefaultNginxSettings())
}

// `convertedConfigPath` is needed to support host networking. nginx's logs
// are hashed with what newLogIdScrubber makes of the vault's log id key (the
// lb passes connect's hasher, lb main.go); without it nginx is not started,
// since nothing could keep identifiers out of its logs.
func Nginx(configPath string, convertedConfigPath string, newLogIdScrubber NewLogIdScrubberFunction, settings *NginxSettings) (error, int) {
	if newLogIdScrubber == nil {
		return errors.New("nginx logs need an identifier scrubber"), -1
	}

	path := configPath
	if hostNetwork, err := warpHostNetwork(); err == nil {
		// use a predictable path to help debugging
		err := convertNginxConfigToHostNetwork(configPath, convertedConfigPath, hostNetwork)
		if err != nil {
			return err, -1
		}
		path = convertedConfigPath
		Err.Printf("Using converted nginx config: %s", path)
	}

	event := NewEvent()
	eventClose := event.SetOnSignals(syscall.SIGQUIT, syscall.SIGTERM)
	defer eventClose()

	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()

	ids := loadLogIdScrubber(
		vaultHomes(VaultHomeRoot(), os.Getenv("WARP_ENV")),
		newLogIdScrubber,
		settings.LogIdKey,
	)
	cmd, logScrubbers := newNginxCmd(path, ids, settings.LogScrubber)

	err := cmd.Start()
	if err != nil {
		return err, -1
	}
	defer cmd.Process.Kill()
	go func() {
		select {
		case <-ctx.Done():
			return
		case <-event.Ctx.Done():
		}

		cmd.Process.Signal(syscall.SIGQUIT)

		select {
		case <-ctx.Done():
			return
		case <-time.After(settings.DrainTimeout):
		}

		cmd.Process.Kill()
	}()

	err = cmd.Wait()
	// Wait joins the goroutines feeding the scrubbers, so a trailing entry with
	// no final newline is complete and can be flushed here without a race
	if flushErr := logScrubbers.Flush(); flushErr != nil {
		Err.Printf("Could not flush nginx logs: %s", flushErr)
	}
	if err != nil {
		return err, -1
	}
	return nil, cmd.ProcessState.ExitCode()
}

// nginx with both of its streams passing through scrubbers
// (nginx_log_scrub.go): the access log on stdout and the error log on stderr,
// hashed with ids. The scrubbers are returned so they can be flushed once
// nginx exits.
func newNginxCmd(path string, ids LogIdScrubber, settings *NginxLogScrubberSettings) (*exec.Cmd, nginxLogScrubbers) {
	cmd := exec.Command("nginx", "-g", "daemon off;", "-c", path)
	stdout := newNginxAccessLogScrubber(os.Stdout, ids, settings)
	stderr := newNginxErrorLogScrubber(os.Stderr, ids, settings)
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	return cmd, nginxLogScrubbers{stdout, stderr}
}

// nginx's stdout and stderr scrubbers, flushed together
type nginxLogScrubbers []*NginxLogScrubber

func (self nginxLogScrubbers) Flush() error {
	var errs []error
	for _, scrubber := range self {
		errs = append(errs, scrubber.Flush())
	}
	return errors.Join(errs...)
}

type HostNetwork struct {
	Ipv4      *netip.Addr
	Ipv6      *netip.Addr
	HostPorts map[int]int
}

func warpHostNetwork() (*HostNetwork, error) {
	ipv4 := os.Getenv("WARP_HOST_IPV4")
	ipv6 := os.Getenv("WARP_HOST_IPV6")
	if ipv4 == "" && ipv6 == "" {
		return nil, errors.New("WARP_HOST_IPV4 and WARP_HOST_IPV6 not set")
	}

	var ipv4Addr *netip.Addr
	var ipv6Addr *netip.Addr
	if ipv4 != "" {
		ipv4Addr_, err := netip.ParseAddr(ipv4)
		if err != nil {
			return nil, err
		}
		ipv4Addr = &ipv4Addr_
	}
	if ipv6 != "" {
		ipv6Addr_, err := netip.ParseAddr(ipv6)
		if err != nil {
			return nil, err
		}
		ipv6Addr = &ipv6Addr_
	}

	// service port -> host port
	hostPorts := map[int]int{}

	if ports := os.Getenv("WARP_PORTS"); ports != "" {
		portPairs := strings.Split(ports, ",")
		for _, portPair := range portPairs {
			parts := strings.Split(portPair, ":")
			if len(parts) != 2 {
				return nil, errors.New("Port pair must be service_port:host_port")
			}
			servicePort, err := strconv.Atoi(parts[0])
			if err != nil {
				return nil, err
			}
			hostPort, err := strconv.Atoi(parts[1])
			if err != nil {
				return nil, err
			}
			hostPorts[servicePort] = hostPort
		}
	}

	return &HostNetwork{
		Ipv4:      ipv4Addr,
		Ipv6:      ipv6Addr,
		HostPorts: hostPorts,
	}, nil
}

func convertNginxConfigToHostNetwork(path string, outPath string, hostNetwork *HostNetwork) error {
	content, err := os.ReadFile(path)
	if err != nil {
		return err
	}

	reusePort := false
	portCounts := map[netip.AddrPort]int{}

	out := []byte{}

	// groups:
	// 1 = indent
	// 2 = ip:port
	// 3 = port
	// 4 = options
	listenRe := regexp.MustCompile("(?m)(?:^|;)(\\s*)listen\\s+((?:[^;]+:)?(\\d+))(\\s+[^;]+)?;")

	allSubmatches := listenRe.FindAllSubmatchIndex(content, -1)

	i := 0
	for _, submatches := range allSubmatches {
		if i < submatches[0] {
			out = append(out, content[i:submatches[0]]...)
		}
		i = submatches[1]

		var addr netip.Addr
		addrOk := false
		var port int
		ipPort := string(content[submatches[4]:submatches[5]])
		addrPort, err := netip.ParseAddrPort(ipPort)
		if err == nil {
			addr = addrPort.Addr()
			addrOk = true
			port = int(addrPort.Port())
		} else {
			// just parse the port
			port, err = strconv.Atoi(string(content[submatches[6]:submatches[7]]))
			if err != nil {
				return err
			}
		}

		hostPort, portOk := hostNetwork.HostPorts[port]
		if !portOk {
			return fmt.Errorf("Missing host port for service port %d", port)
		}
		var hostAddr netip.Addr
		if addrOk {
			if addr.Is6() {
				if hostNetwork.Ipv6 == nil {
					return fmt.Errorf("IPv6 host network needed for port %d", port)
				}
				hostAddr = *hostNetwork.Ipv6
			} else {
				if hostNetwork.Ipv4 == nil {
					return fmt.Errorf("IPv4 host network needed for port %d", port)
				}
				hostAddr = *hostNetwork.Ipv4
			}
		} else {
			// the default nginx interface is ipv4
			if hostNetwork.Ipv4 == nil {
				return fmt.Errorf("IPv4 host network needed for port %d", port)
			}
			hostAddr = *hostNetwork.Ipv4
		}
		hostAddrPort := netip.AddrPortFrom(hostAddr, uint16(hostPort))

		portCounts[hostAddrPort] += 1
		firstListenOnHostPort := (portCounts[hostAddrPort] == 1)

		var template string
		// host network uses SO_REUSEPORT
		if reusePort && firstListenOnHostPort && !strings.Contains(string(content[submatches[8]:submatches[9]]), "reuseport") {
			template = fmt.Sprintf("${1}listen %s${4} reuseport;", hostAddrPort)
		} else {
			template = fmt.Sprintf("${1}listen %s${4};", hostAddrPort)
		}
		out = listenRe.Expand(out, []byte(template), content, submatches)
	}
	if i < len(content) {
		out = append(out, content[i:len(content)]...)
	}

	Err.Printf("Converted nginx config (%s): %s", outPath, string(out))

	err = os.WriteFile(outPath, out, 0555)
	if err != nil {
		return err
	}
	return nil
}
