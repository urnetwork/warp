package warp

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"net/netip"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"runtime"
	"slices"
	"strconv"
	"strings"
	"sync"
	"syscall"
	"time"
)

// **important** warpctl config should align `worker_shutdown_timeout` with this
const DefaultDrainTimeout = 60 * time.Minute

// What §13.4's SNI split (W1) keeps at run time beside each interface's nginx.
// warpctl's render names these paths, and the lb process makes them before
// nginx starts, since `nginx -t` needs both includes even while they are empty.
const (
	// The directory the lb process makes for the split's files.
	LbRunDir = "/run/warp-lb"
	// The http servers' 443 listener behind the split's stream server.
	LbHttpsSocketPath = "/run/warp-lb/https.sock"
	// The split map's custom-host lines, one `<host> <upstream>;` each, and the
	// line for the map version's probe name, which lbmap writes (D-TLS-12,
	// TLS-M6-01). Empty until then.
	LbTlsCustomHostsMapPath = "/run/warp-lb/tls-custom-hosts.map"
	// The port 80 redirect's custom names, one `server_name <host>;` each,
	// which the redirect server for the roots' names includes and lbmap
	// writes. Empty until then.
	LbTlsCustomHosts80Path = "/run/warp-lb/tls-custom-hosts-80.conf"
)

func DefaultNginxSettings() *NginxSettings {
	return &NginxSettings{
		DrainTimeout:        DefaultDrainTimeout,
		WorkerCheckInterval: 100 * time.Millisecond,
		LogIdKey:            DefaultLogIdKeySettings(),
		LogScrubber:         DefaultNginxLogScrubberSettings(),
	}
}

type NginxSettings struct {
	// this should align with the `worker_shutdown_timeout` setting
	DrainTimeout time.Duration
	// How often NginxControl reads the master's children while it waits for a
	// worker, at start or after a reload. A master forks its workers within
	// milliseconds of loading its config, so a tenth of a second keeps the wait
	// short without reading the process table hot. Must be positive.
	WorkerCheckInterval time.Duration
	// how the log id key is read from the vault (log_id_key.go)
	LogIdKey *LogIdKeySettings
	// how nginx's streams are scrubbed (nginx_log_scrub.go)
	LogScrubber *NginxLogScrubberSettings
}

func NginxWithDefaults(configPath string, convertedConfigPath string, newLogIdScrubber NewLogIdScrubberFunction) (error, int) {
	return Nginx(configPath, convertedConfigPath, newLogIdScrubber, DefaultNginxSettings())
}

// Makes runDir ready for an nginx whose config renders §13.4's split, before
// nginx starts: the directory itself, open to the workers that connect to
// its socket; no https.sock left behind, since bind fails on one, and Nginx's
// kill path leaves one when it ends nginx without a drain; and both custom
// host includes, empty when absent, since `nginx -t` refuses a config whose
// include is missing and lbmap writes them only once it runs (TLS-M6-01). An
// include already there is lbmap's, and stays. A file at the socket's path
// that is not a socket is refused rather than removed.
func PrepareLbRunDir(runDir string) error {
	if err := os.MkdirAll(runDir, 0755); err != nil {
		return err
	}
	socketPath := filepath.Join(runDir, filepath.Base(LbHttpsSocketPath))
	if info, err := os.Lstat(socketPath); err == nil {
		if info.Mode().Type() != os.ModeSocket {
			return fmt.Errorf("%s is not a socket", socketPath)
		}
		if err := os.Remove(socketPath); err != nil {
			return err
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	for _, includePath := range []string{LbTlsCustomHostsMapPath, LbTlsCustomHosts80Path} {
		path := filepath.Join(runDir, filepath.Base(includePath))
		file, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0644)
		if errors.Is(err, os.ErrExist) {
			continue
		}
		if err != nil {
			return err
		}
		if err := file.Close(); err != nil {
			return err
		}
	}
	return nil
}

// The config path nginx runs: configPath, or under host networking (the
// WARP_HOST_* variables set) its conversion to the host's addresses and
// ports, written to convertedConfigPath, a predictable path to help
// debugging. `nginx -t` and a reload must read this path, never the original.
func NginxRunConfigPath(configPath string, convertedConfigPath string) (string, error) {
	hostNetwork, err := warpHostNetwork()
	if err != nil {
		return configPath, nil
	}
	if err := convertNginxConfigToHostNetwork(configPath, convertedConfigPath, hostNetwork); err != nil {
		return "", err
	}
	Err.Printf("Using converted nginx config: %s", convertedConfigPath)
	return convertedConfigPath, nil
}

// `convertedConfigPath` is needed to support host networking. nginx's logs
// are hashed with what newLogIdScrubber makes of the vault's log id key (the
// lb passes connect's hasher, lb main.go); without it nginx is not started,
// since nothing could keep identifiers out of its logs.
func Nginx(configPath string, convertedConfigPath string, newLogIdScrubber NewLogIdScrubberFunction, settings *NginxSettings) (error, int) {
	if newLogIdScrubber == nil {
		return errors.New("nginx logs need an identifier scrubber"), -1
	}

	path, err := NginxRunConfigPath(configPath, convertedConfigPath)
	if err != nil {
		return err, -1
	}

	event := NewEvent()
	eventClose := event.SetOnSignals(syscall.SIGQUIT, syscall.SIGTERM)
	defer eventClose()

	process := NewNginxProcess(path, LoadNginxLogIdScrubber(newLogIdScrubber, settings), settings)
	if err := process.Start(event.Ctx); err != nil {
		return err, -1
	}
	return process.Wait()
}

// The arguments nginx runs path with: in the foreground, which `daemon off`
// keeps the master as this process's child, so its pid needs no pid file.
func nginxArgs(path string) []string {
	return []string{"-g", "daemon off;", "-c", path}
}

// The identifier scrubber of nginx's logs: what newLogIdScrubber makes of
// the vault's log id key, found as the services find it and read once, as
// nginx starts (loadLogIdScrubber). Without a usable key every identifier
// becomes its kind's marker.
func LoadNginxLogIdScrubber(newLogIdScrubber NewLogIdScrubberFunction, settings *NginxSettings) LogIdScrubber {
	return loadLogIdScrubber(
		vaultHomes(VaultHomeRoot(), os.Getenv("WARP_ENV")),
		newLogIdScrubber,
		settings.LogIdKey,
	)
}

// nginx with both of its streams passing through scrubbers
// (nginx_log_scrub.go): the access log on stdout and the error log on stderr,
// hashed with ids. The scrubbers are returned so they can be flushed once
// nginx exits.
func newNginxCmd(path string, ids LogIdScrubber, settings *NginxLogScrubberSettings) (*exec.Cmd, nginxLogScrubbers) {
	return newNginxCmdWithArgs("nginx", nginxArgs(path), ids, settings)
}

func newNginxCmdWithArgs(binary string, args []string, ids LogIdScrubber, settings *NginxLogScrubberSettings) (*exec.Cmd, nginxLogScrubbers) {
	cmd := exec.Command(binary, args...)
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

// The nginx master an lb process runs, as lbmap tests and reloads it
// (TLS-M6-01, §13.4): its pid and start time, `nginx -t` on the config path it
// runs, and a reload by SIGHUP. An lb's master runs under `daemon off`, as the
// lb process's own child, so nothing here reads a pid file.
//
// A reload is confirmed by the master's children, since the lb's error log is
// at error level and nginx says nothing there when a reload works: the master
// forks new workers only once it has loaded its config again, keeps the ones
// it has when that fails, and on success tells the old ones to stop, which
// then close their listeners and retitle themselves "is shutting down". So a
// reload is done once the master runs a child it did not run before the
// signal and every child from before it has exited or is shutting down: then
// only the new config takes connections, the rule W5's certs swap keeps too.
// Two things can stand in for that and are not caught here: a worker the
// master respawns after a crash, and a reload someone else signalled
// (sidecarctl's certs swap, W5) that read the config before lbmap rewrote its
// include. The dns edges' route probes are the check on both: an interface
// whose nginx does not route the probe name of the version it reported is not
// current for it (§13.4, FS-122).
//
// Implementations are safe for concurrent use.
type NginxControl interface {
	// Waits until the master runs a worker, which it forks only once it has
	// loaded its config, and answers the master. An error once the master has
	// exited or ctx ends.
	Master(ctx context.Context) (*NginxMaster, error)
	// Runs `nginx -t` on the config the master runs, with the master's own
	// arguments. Works before the master starts. The error carries nginx's
	// output, addresses scrubbed.
	Test(ctx context.Context) error
	// Sends the master SIGHUP and waits until it runs a child it did not run
	// before the signal and every child from before it has exited or is
	// shutting down. An error when no master runs, or that does not happen
	// before ctx ends, which is how a master that refused the config looks.
	Reload(ctx context.Context) error
}

// One nginx master: what a report names, and what changes when nginx
// restarts (§13.4: an interface whose master changed has loaded no version).
type NginxMaster struct {
	Pid int
	// When this process started it, or, for a master started elsewhere, when
	// its starter says it did.
	StartTime time.Time
}

// nginx as this process runs it: started once, then waited for. Safe for
// concurrent use; Start and Wait are each called once.
type NginxProcess struct {
	binary   string
	args     []string
	ids      LogIdScrubber
	settings *NginxSettings

	stateLock sync.Mutex
	// set at Start: the master and its control
	control *nginxMasterControl
	// closed when Start has run, whether or not it started nginx
	started chan struct{}
	// closed once the master has exited and its stderr is flushed
	exited   chan struct{}
	waitErr  error
	exitCode int
}

// nginx on path, in the foreground, as the lb runs it, its logs hashed with
// ids (LoadNginxLogIdScrubber). Not yet started.
func NewNginxProcess(path string, ids LogIdScrubber, settings *NginxSettings) *NginxProcess {
	return newNginxProcess("nginx", nginxArgs(path), ids, settings)
}

func newNginxProcess(binary string, args []string, ids LogIdScrubber, settings *NginxSettings) *NginxProcess {
	return &NginxProcess{
		binary:   binary,
		args:     slices.Clone(args),
		ids:      ids,
		settings: settings,
		started:  make(chan struct{}),
		exited:   make(chan struct{}),
	}
}

// Starts the master, its stdout and stderr through the log scrubbers
// (newNginxCmd). Once stopCtx
// ends the master gets SIGQUIT, a graceful drain, and is killed if it is still
// running after the settings' DrainTimeout.
func (self *NginxProcess) Start(stopCtx context.Context) error {
	defer close(self.started)
	if self.ids == nil {
		close(self.exited)
		return errors.New("nginx logs need an identifier scrubber")
	}
	cmd, logScrubbers := newNginxCmdWithArgs(self.binary, self.args, self.ids, self.settings.LogScrubber)
	if err := cmd.Start(); err != nil {
		close(self.exited)
		return err
	}
	master := &NginxMaster{Pid: cmd.Process.Pid, StartTime: time.Now()}
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		self.control = newNginxMasterControl(self.binary, self.args, master, self.exited, self.settings)
	}()
	go func() {
		err := cmd.Wait()
		// Wait joins the goroutines feeding the scrubbers, so a trailing entry
		// with no final newline is complete and can be flushed here without a
		// race
		if flushErr := logScrubbers.Flush(); flushErr != nil {
			Err.Printf("Could not flush nginx logs: %s", flushErr)
		}
		func() {
			self.stateLock.Lock()
			defer self.stateLock.Unlock()
			if err != nil {
				self.waitErr = err
				self.exitCode = -1
			} else {
				self.exitCode = cmd.ProcessState.ExitCode()
			}
		}()
		close(self.exited)
	}()
	go func() {
		select {
		case <-self.exited:
			return
		case <-stopCtx.Done():
		}

		cmd.Process.Signal(syscall.SIGQUIT)

		select {
		case <-self.exited:
			return
		case <-time.After(self.settings.DrainTimeout):
		}

		cmd.Process.Kill()
	}()
	return nil
}

// Waits for the master to exit: an error when it could not be waited for, else
// its exit code.
func (self *NginxProcess) Wait() (error, int) {
	<-self.exited
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.control == nil {
		return errors.New("nginx was not started"), -1
	}
	return self.waitErr, self.exitCode
}

// The master's control once Start has run, or nil when it started nothing.
func (self *NginxProcess) startedControl(ctx context.Context) (*nginxMasterControl, error) {
	select {
	case <-self.started:
	case <-ctx.Done():
		return nil, ctx.Err()
	}
	self.stateLock.Lock()
	defer self.stateLock.Unlock()
	if self.control == nil {
		return nil, errors.New("nginx did not start")
	}
	return self.control, nil
}

func (self *NginxProcess) Master(ctx context.Context) (*NginxMaster, error) {
	control, err := self.startedControl(ctx)
	if err != nil {
		return nil, err
	}
	return control.Master(ctx)
}

// Needs no running master, so lbmap tests the map it loads before nginx starts.
func (self *NginxProcess) Test(ctx context.Context) error {
	return runNginxTest(ctx, self.binary, self.args)
}

func (self *NginxProcess) Reload(ctx context.Context) error {
	var control *nginxMasterControl
	func() {
		self.stateLock.Lock()
		defer self.stateLock.Unlock()
		control = self.control
	}()
	if control == nil {
		return errors.New("nginx is not running")
	}
	return control.Reload(ctx)
}

// A control over a master started elsewhere: binary and args are the ones it
// runs, master its pid and start time, exited closes when it has exited (nil
// when its starter cannot tell, which leaves the pid's existence to decide).
// How a test harness that started nginx itself hands it to lbmap.
func NewNginxControl(binary string, args []string, master NginxMaster, exited <-chan struct{}, settings *NginxSettings) NginxControl {
	return newNginxMasterControl(binary, args, &master, exited, settings)
}

// One running master's control. Safe for concurrent use; it holds no mutable
// state.
type nginxMasterControl struct {
	binary   string
	args     []string
	master   *NginxMaster
	exited   <-chan struct{}
	settings *NginxSettings
}

func newNginxMasterControl(binary string, args []string, master *NginxMaster, exited <-chan struct{}, settings *NginxSettings) *nginxMasterControl {
	return &nginxMasterControl{
		binary:   binary,
		args:     slices.Clone(args),
		master:   master,
		exited:   exited,
		settings: settings,
	}
}

// Whether the master has exited: its exited channel closed, or with none,
// its pid gone.
func (self *nginxMasterControl) masterExited() bool {
	if self.exited != nil {
		select {
		case <-self.exited:
			return true
		default:
			return false
		}
	}
	return errors.Is(syscall.Kill(self.master.Pid, 0), syscall.ESRCH)
}

// Reads the master's children every WorkerCheckInterval until done says
// they are what it waits for. An error once the master exits or ctx ends.
func (self *nginxMasterControl) awaitChildren(ctx context.Context, done func(children map[int]string) bool) error {
	for {
		if self.masterExited() {
			return fmt.Errorf("nginx master %d exited", self.master.Pid)
		}
		children, err := nginxChildren(self.master.Pid)
		if err != nil {
			return err
		}
		if done(children) {
			return nil
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-self.exited:
		case <-time.After(self.settings.WorkerCheckInterval):
		}
	}
}

func (self *nginxMasterControl) Master(ctx context.Context) (*NginxMaster, error) {
	err := self.awaitChildren(ctx, func(children map[int]string) bool {
		return 0 < len(children)
	})
	if err != nil {
		return nil, err
	}
	master := *self.master
	return &master, nil
}

func (self *nginxMasterControl) Test(ctx context.Context) error {
	return runNginxTest(ctx, self.binary, self.args)
}

func (self *nginxMasterControl) Reload(ctx context.Context) error {
	if self.masterExited() {
		return fmt.Errorf("nginx master %d exited", self.master.Pid)
	}
	childrenBefore, err := nginxChildren(self.master.Pid)
	if err != nil {
		return err
	}
	if err := syscall.Kill(self.master.Pid, syscall.SIGHUP); err != nil {
		return fmt.Errorf("signal nginx master %d: %w", self.master.Pid, err)
	}
	err = self.awaitChildren(ctx, func(children map[int]string) bool {
		newChild := false
		for pid := range children {
			if _, before := childrenBefore[pid]; !before {
				newChild = true
			}
		}
		if !newChild {
			return false
		}
		// a child from before the signal that still takes connections would
		// serve the old config beside the new one
		for pid := range childrenBefore {
			if title, running := children[pid]; running && !strings.Contains(title, nginxShuttingDownTitle) {
				return false
			}
		}
		return true
	})
	if err != nil {
		return fmt.Errorf("nginx master %d did not move to new workers after the reload: %w", self.master.Pid, err)
	}
	return nil
}

// What nginx adds to a worker's title once it has stopped taking connections
// and drains the ones it has.
const nginxShuttingDownTitle = "is shutting down"

// The master's children, pid to process title, less those that have exited
// and wait to be reaped: from /proc on linux, where the lb runs; elsewhere
// from ps, which the tests on a desktop read.
func nginxChildren(parentPid int) (map[int]string, error) {
	if runtime.GOOS == "linux" {
		return nginxChildrenFromProc("/proc", parentPid)
	}
	output, err := exec.Command("ps", "-A", "-o", "pid=", "-o", "ppid=", "-o", "stat=", "-o", "command=").Output()
	if err != nil {
		return nil, fmt.Errorf("ps: %w", err)
	}
	return nginxChildrenFromPs(output, parentPid), nil
}

// The children in `ps -o pid=,ppid=,stat=,command=` output.
func nginxChildrenFromPs(output []byte, parentPid int) map[int]string {
	children := map[int]string{}
	for _, line := range strings.Split(string(output), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		pid, pidErr := strconv.Atoi(fields[0])
		ppid, ppidErr := strconv.Atoi(fields[1])
		if pidErr != nil || ppidErr != nil || ppid != parentPid || strings.HasPrefix(fields[2], "Z") {
			continue
		}
		children[pid] = strings.Join(fields[3:], " ")
	}
	return children
}

// The children in a proc file system mounted at procDir.
func nginxChildrenFromProc(procDir string, parentPid int) (map[int]string, error) {
	children := map[int]string{}
	entries, err := os.ReadDir(procDir)
	if err != nil {
		return nil, err
	}
	for _, entry := range entries {
		pid, err := strconv.Atoi(entry.Name())
		if err != nil {
			continue
		}
		// a process can exit between the listing and the read
		stat, err := os.ReadFile(filepath.Join(procDir, entry.Name(), "stat"))
		if err != nil {
			continue
		}
		// `pid (comm) state ppid ...`: comm may hold spaces and parentheses, so
		// the fields start after the last one
		closeParen := bytes.LastIndexByte(stat, ')')
		if closeParen < 0 {
			continue
		}
		fields := strings.Fields(string(stat[closeParen+1:]))
		if len(fields) < 2 || fields[0] == "Z" {
			continue
		}
		if ppid, err := strconv.Atoi(fields[1]); err != nil || ppid != parentPid {
			continue
		}
		// nginx writes its title over argv, padded with zero bytes
		cmdline, err := os.ReadFile(filepath.Join(procDir, entry.Name(), "cmdline"))
		if err != nil {
			continue
		}
		children[pid] = strings.TrimSpace(strings.ReplaceAll(string(cmdline), "\x00", " "))
	}
	return children, nil
}

// `nginx -t` with the master's arguments, so it reads the same config path,
// prefix and globals. Its output on a failure, addresses scrubbed.
func runNginxTest(ctx context.Context, binary string, args []string) error {
	cmd := exec.CommandContext(ctx, binary, append([]string{"-t"}, args...)...)
	output, err := cmd.CombinedOutput()
	if err != nil {
		if ctx.Err() != nil {
			return fmt.Errorf("nginx -t: %w", ctx.Err())
		}
		return fmt.Errorf("nginx -t: %w: %s", err, strings.TrimSpace(string(ScrubAddrs(output))))
	}
	return nil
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
	// 1 = where the listen starts: a line's start, or the ; that ends the
	//     directive before it on the same line or the line before. That ; is
	//     kept: a directive this does not rewrite, as §13.4's `listen unix:`
	//     is not, would otherwise lose its own ; to the listen after it
	// 2 = indent
	// 3 = ip:port
	// 4 = port
	// 5 = options
	listenRe := regexp.MustCompile("(?m)(^|;)(\\s*)listen\\s+((?:[^;]+:)?(\\d+))(\\s+[^;]+)?;")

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
		ipPort := string(content[submatches[6]:submatches[7]])
		addrPort, err := netip.ParseAddrPort(ipPort)
		if err == nil {
			addr = addrPort.Addr()
			addrOk = true
			port = int(addrPort.Port())
		} else {
			// just parse the port
			port, err = strconv.Atoi(string(content[submatches[8]:submatches[9]]))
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
		if reusePort && firstListenOnHostPort && 0 <= submatches[10] && !strings.Contains(string(content[submatches[10]:submatches[11]]), "reuseport") {
			template = fmt.Sprintf("${1}${2}listen %s${5} reuseport;", hostAddrPort)
		} else {
			template = fmt.Sprintf("${1}${2}listen %s${5};", hostAddrPort)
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
