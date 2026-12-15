package main

import (
	"bytes"
	"fmt"
	"maps"
	"net"
	"os"
	"os/exec"
	"os/user"
	"regexp"
	"runtime"
	"slices"
	"sort"
	"strconv"
	"strings"
	"sync"
	"text/template"

	"github.com/coreos/go-semver/semver"

	"github.com/urnetwork/warp"
)

/*
type CommandList struct {
    commands []*exec.Cmd
    ignore map[int]bool
    Dir string
}

func NewCommandList() *CommandList {
    return &CommandList{
        commands: []*exec.Cmd{},
        ignore: map[int]bool{},
    }
}

func (self *CommandList) Sudo(name string, args ...string) *CommandList {
    cmd := sudo(name, args...)
    cmd.Dir = self.Dir
    self.commands = append(self.commands, cmd)
    return self
}

func (self *CommandList) Docker(name string, args ...string) *CommandList {
    cmd := docker(name, args...)
    cmd.Dir = self.Dir
    self.commands = append(self.commands, cmd)
    return self
}

func (self *CommandList) Add(cmd *exec.Cmd) *CommandList {
    self.commands = append(self.commands, cmd)
    return self
}

func (self *CommandList) IgnoreErrors() {
    self.ignore[len(self.commands) - 1] = true
}

func (self *CommandList) Run() {
    for i, cmd := range self.commands {
        fmt.Printf("RUNNING COMMAND %s\n", cmd)
        err := cmd.Run()
        if err != nil {
            if ignore, ok := self.ignore[i]; !ok || !ignore  {
                panic(err)
            }
        }
    }
}
*/

func retry(n int, run func() error) (err error) {
	for range n {
		err = run()
		if err == nil {
			return
		}
	}
	// return the last error
	return
}

// commandOutput keeps command output available to callers that need to parse
// it without copying potentially very large diagnostic snapshots into the
// journal.
type commandOutput struct {
	stdout []byte
	stderr []byte
}

var runQuietFunc func(cmd *exec.Cmd) (commandOutput, error)

func runQuiet(cmd *exec.Cmd) (commandOutput, error) {
	if runQuietFunc != nil {
		return runQuietFunc(cmd)
	}

	stdout := &bytes.Buffer{}
	stderr := &bytes.Buffer{}
	cmd.Stdout = stdout
	cmd.Stderr = stderr
	err := cmd.Run()
	return commandOutput{
		stdout: stdout.Bytes(),
		stderr: stderr.Bytes(),
	}, err
}

// Matches an argument or environment name that names a secret. The value of a
// matching name never reaches a command log line (commandLogLine).
var secretNameRegex = regexp.MustCompile(`(?i)token|secret|key|password|pass|credential`)

// What a command log line shows in place of a secret value.
const redactedArgValue = "<redacted>"

// One argument with its secret value redacted: NAME=VALUE (after -e, --env,
// --build-arg, sudo or env), --NAME=VALUE and -NAME=VALUE (-eNAME=VALUE too),
// and --flag=NAME=VALUE (--env=NAME=VALUE), where NAME matches
// secretNameRegex. Any other argument is returned as is.
func redactSecretArg(arg string) string {
	name, value, ok := strings.Cut(arg, "=")
	if !ok {
		return arg
	}
	if secretNameRegex.MatchString(strings.TrimLeft(name, "-")) {
		return name + "=" + redactedArgValue
	}
	if strings.HasPrefix(name, "-") {
		// a flag whose value is a NAME=VALUE pair
		return name + "=" + redactSecretArg(value)
	}
	return arg
}

// The arguments with every secret value redacted: each argument's own
// (redactSecretArg), and the argument after a flag named like a secret that
// carries no value of its own (--password VALUE, --token VALUE). That next
// argument is redacted even when it starts with a dash, since a flag parser
// takes it as the value.
func redactSecretArgs(args []string) []string {
	redactedArgs := make([]string, len(args))
	valueIsSecret := false
	for i, arg := range args {
		if valueIsSecret {
			redactedArgs[i] = redactedArgValue
			valueIsSecret = false
			continue
		}
		redactedArgs[i] = redactSecretArg(arg)
		valueIsSecret = strings.HasPrefix(arg, "-") &&
			!strings.Contains(arg, "=") &&
			secretNameRegex.MatchString(strings.TrimLeft(arg, "-"))
	}
	return redactedArgs
}

// The command as runAndLog and outAndLog log it: like cmd.String(), the
// resolved path and the arguments, with every secret value redacted
// (redactSecretArgs). This is the second line of defense. A secret reaches a
// child through its environment (withSecretEnv), never its argv, where ps,
// sudo's own log and this line would carry it.
func commandLogLine(cmd *exec.Cmd) string {
	if len(cmd.Args) == 0 {
		return cmd.Path
	}
	name := cmd.Path
	if cmd.Err != nil || name == "" {
		// path resolution failed; report the requested name
		name = cmd.Args[0]
	}
	return strings.Join(append([]string{name}, redactSecretArgs(cmd.Args[1:])...), " ")
}

// Hands each secret to cmd in its environment, never its argv. For docker the
// caller passes `-e NAME` with no value, and the docker client copies the
// value from its own environment into the container.
// sudo resets the environment, so a sudo command (docker on linux) runs with
// -E, which keeps it. --preserve-env=NAME would keep only the secrets, but
// sudo writes each variable kept that way, value and all, into its own log
// (ENV=NAME=VALUE). -E needs sudoers' SETENV, which a rule permitting ALL
// commands implies: warpctl runs as root on the hosts and from an admin
// account elsewhere.
// No secrets leave cmd unchanged.
func withSecretEnv(cmd *exec.Cmd, secretEnvValues map[string]string) *exec.Cmd {
	if len(secretEnvValues) == 0 {
		return cmd
	}
	secretEnvNames := slices.Sorted(maps.Keys(secretEnvValues))
	if 0 < len(cmd.Args) && cmd.Args[0] == "sudo" {
		cmd.Args = slices.Insert(slices.Clone(cmd.Args), 1, "-E")
	}
	env := cmd.Env
	if env == nil {
		env = os.Environ()
	}
	env = slices.Clone(env)
	for _, secretEnvName := range secretEnvNames {
		// a later entry replaces an inherited one of the same name
		env = append(env, fmt.Sprintf("%s=%s", secretEnvName, secretEnvValues[secretEnvName]))
	}
	cmd.Env = env
	return cmd
}

var runAndLogFunc func(cmd *exec.Cmd) error

// Runs cmd, logging the command line (commandLogLine) before and with its
// exit after.
func runAndLog(cmd *exec.Cmd) error {
	if runAndLogFunc != nil {
		return runAndLogFunc(cmd)
	}
	commandLine := commandLogLine(cmd)
	Err.Printf("[run]%s\n", commandLine)
	err := cmd.Run()
	if err == nil {
		Err.Printf("%s (exited 0)\n", commandLine)
	} else {
		if exitError, ok := err.(*exec.ExitError); ok {
			Err.Printf("%s (exited %d)\n", commandLine, exitError.ExitCode())
		} else {
			Err.Printf("%s (error %s)\n", commandLine, err)
		}
	}
	return err
}

var outAndLogFunc func(cmd *exec.Cmd) ([]byte, error)

const maxCommandStderrLogBytes = 16 * 1024

// boundedCommandStderr keeps command failures actionable without allowing a
// noisy child process to copy an unbounded stderr stream into journald. Keep
// both ends: programs commonly put context first and the final cause last.
func boundedCommandStderr(stderr []byte) string {
	stderr = bytes.TrimSpace(stderr)
	if len(stderr) <= maxCommandStderrLogBytes {
		return string(stderr)
	}

	headBytes := maxCommandStderrLogBytes / 2
	tailBytes := maxCommandStderrLogBytes - headBytes
	omittedBytes := len(stderr) - headBytes - tailBytes
	return fmt.Sprintf(
		"%s\n... %d stderr bytes omitted ...\n%s",
		stderr[:headBytes],
		omittedBytes,
		stderr[len(stderr)-tailBytes:],
	)
}

// Runs cmd for its output, logging the command line (commandLogLine) before
// and with its exit and output after.
func outAndLog(cmd *exec.Cmd) ([]byte, error) {
	return outAndLogOutput(cmd, true)
}

// outAndLog for a command whose output must stay out of the log: docker
// inspect prints each container's environment, which can hold a secret
// (withSecretEnv). The exit line still gives the exit and any stderr.
func outAndLogWithoutOutput(cmd *exec.Cmd) ([]byte, error) {
	return outAndLogOutput(cmd, false)
}

// outAndLog and outAndLogWithoutOutput: logOutput puts a successful command's
// output on its exit line.
func outAndLogOutput(cmd *exec.Cmd, logOutput bool) ([]byte, error) {
	if outAndLogFunc != nil {
		return outAndLogFunc(cmd)
	}
	commandLine := commandLogLine(cmd)
	Err.Printf("[run]%s\n", commandLine)
	out, err := cmd.Output()
	if err == nil {
		if logOutput {
			Err.Printf("%s (exited 0): %s\n", commandLine, string(out))
		} else {
			Err.Printf("%s (exited 0)\n", commandLine)
		}
		return out, nil
	} else {
		if exitError, ok := err.(*exec.ExitError); ok {
			stderr := boundedCommandStderr(exitError.Stderr)
			if stderr == "" {
				Err.Printf("%s (exited %d)\n", commandLine, exitError.ExitCode())
			} else {
				// Quote the excerpt so binary protocol bytes and embedded newlines
				// remain one searchable journal record.
				Err.Printf("%s (exited %d): stderr=%q\n", commandLine, exitError.ExitCode(), stderr)
			}
		} else {
			Err.Printf("%s (error %s)\n", commandLine, err)
		}
		return nil, err
	}
}

// A command that needs root, for the effective user euid: the command itself
// when euid is root, and the command under sudo otherwise. The warp units on
// the hosts have no User=, so they run as root, and there sudo only added a
// process, a PAM session and auth and syslog lines to every command: every
// 5 s in every unit (docker ps) and every 30 s in every lb unit (ip,
// iptables). The lb_alt split writer (lbalt_split.go) and
// conntrackCommandForEuid decide the same way.
func privilegedCommandForEuid(euid int, name []string, args ...string) *exec.Cmd {
	flatArgs := []string{}
	flatArgs = append(flatArgs, name...)
	flatArgs = append(flatArgs, args...)
	if euid == 0 {
		return exec.Command(flatArgs[0], flatArgs[1:]...)
	}
	return exec.Command("sudo", flatArgs...)
}

func sudo(name string, args ...string) *exec.Cmd {
	return privilegedCommandForEuid(os.Geteuid(), []string{name}, args...)
}

var sudo2Func func(name []string, args ...string) *exec.Cmd

func sudo2(name []string, args ...string) *exec.Cmd {
	if sudo2Func != nil {
		return sudo2Func(name, args...)
	}
	return privilegedCommandForEuid(os.Geteuid(), name, args...)
}

func docker(name string, args ...string) *exec.Cmd {
	return dockerCommandForEuid(runtime.GOOS, os.Geteuid(), name, args...)
}

// The docker client on goos for the effective user euid: as root on linux
// (privilegedCommandForEuid), and as the user elsewhere. A client that runs
// as root without sudo gets root's home in HOME, as sudo gave it: the client
// reads its registry credentials from $HOME/.docker, which on the hosts is
// /root/.docker, while `service run` points warpctl's own HOME at the vault.
func dockerCommandForEuid(goos string, euid int, name string, args ...string) *exec.Cmd {
	flatArgs := []string{}
	flatArgs = append(flatArgs, name)
	flatArgs = append(flatArgs, args...)
	switch goos {
	case "linux":
		cmd := privilegedCommandForEuid(euid, []string{"docker"}, flatArgs...)
		if euid == 0 {
			// the last of duplicate keys wins
			cmd.Env = append(os.Environ(), "HOME="+rootHomeDir())
		}
		return cmd
	default:
		return exec.Command("docker", flatArgs...)
	}
}

// Root's home from the user database; /root when it has none.
var rootHomeDir = sync.OnceValue(func() string {
	if root, err := user.LookupId("0"); err == nil && root.HomeDir != "" {
		return root.HomeDir
	}
	return "/root"
})

func collapsePorts(ports []int) string {
	parts := []string{}

	sort.Ints(ports)
	for i := 0; i < len(ports); {
		j := i + 1
		for j < len(ports) && ports[j] == ports[j-1]+1 {
			j += 1
		}
		if i == j-1 {
			parts = append(parts, fmt.Sprintf("%d", ports[i]))
		} else {
			parts = append(parts, fmt.Sprintf("%d-%d", ports[i], ports[j-1]))
		}
		i = j
	}

	return strings.Join(parts, ",")
}

func templateString(text string, data ...map[string]any) string {
	unindentedText := indentAndTrimString(text, 0)
	t, err := template.New("").Parse(unindentedText)
	if err != nil {
		panic(err)
	}
	mergedData := map[string]any{}
	for _, d := range data {
		for key, value := range d {
			mergedData[key] = value
		}
	}
	out := &bytes.Buffer{}
	if err = t.Execute(out, mergedData); err != nil {
		panic(err)
	}
	return out.String()
}

func indentAndTrimString(text string, indent int) string {
	// use the minimum indent of a contentful line

	contentfulLineRegex := regexp.MustCompile("^(\\s*)\\S")
	minIndent := -1

	lines := strings.Split(text, "\n")
	for _, line := range lines {
		if contentfulLineStrs := contentfulLineRegex.FindStringSubmatch(line); contentfulLineStrs != nil {
			lineIndent := len(contentfulLineStrs[1])
			if minIndent < 0 || lineIndent < minIndent {
				minIndent = lineIndent
			}
		}
	}

	if minIndent < 0 {
		minIndent = 0
	}

	indentStr := strings.Repeat(" ", indent)

	indentedLines := []string{}
	for i, line := range lines {
		if len(line) <= minIndent {
			// trim first and least empty lines
			if 0 < i && i < len(lines)-1 {
				indentedLine := ""
				indentedLines = append(indentedLines, indentedLine)
			}
		} else {
			indentedLine := fmt.Sprintf("%s%s", indentStr, line[minIndent:])
			indentedLines = append(indentedLines, indentedLine)
		}

	}

	return strings.Join(indentedLines, "\n")
}

func gateway(ipNet net.IPNet) net.IP {
	ip := ipNet.IP.Mask(ipNet.Mask)
	ip[len(ip)-1] |= 0x01
	return ip
}

func semverSortWithBuild(versions []semver.Version) {
	slices.SortStableFunc(versions, semverCmpWithBuild)
}

func semverCmpWithBuild(a semver.Version, b semver.Version) int {
	// ignore the PreRelease field
	if a.Major == b.Major && a.Minor == b.Minor && a.Patch == b.Patch {
		if a.Metadata == b.Metadata {
			return 0
		} else if a.Metadata < b.Metadata {
			return -1
		} else {
			return 1
		}
	} else if a.LessThan(b) {
		return -1
	} else {
		return 1
	}
}

func mapStr[KT comparable, VT any](m map[KT]VT) string {
	str := func(a any) string {
		switch v := a.(type) {
		case int:
			return strconv.Itoa(v)
		case string:
			return v
		default:
			return fmt.Sprintf("%s", v)
		}
	}
	pairStrs := []string{}
	for k, v := range m {
		pairStr := fmt.Sprintf("%s:%s", str(k), str(v))
		pairStrs = append(pairStrs, pairStr)
	}
	return fmt.Sprintf("{%s}", strings.Join(pairStrs, ", "))
}

// ByteCount stays an alias here so warpctl's existing ByteCount usages compile.
// The common parsing helpers live in the parent warp package; re-export the
// ones warpctl still calls so their call sites don't need qualification.
type ByteCount = int64

var (
	expandAnyPorts         = warp.ExpandAnyPorts
	expandPorts            = warp.ExpandPorts
	ParseByteCount         = warp.ParseByteCount
	ByteCountHumanReadable = warp.ByteCountHumanReadable
)
