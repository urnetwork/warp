package main

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"net"
	"net/http"
	"os"
	"os/user"
	"path/filepath"
	"slices"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/docopt/docopt-go"
	"golang.org/x/exp/maps"

	"github.com/urnetwork/warp/services"
	"github.com/urnetwork/warp/switches"
	"github.com/urnetwork/warp/warpctl/dynamo"
)

// `warpctl switches`: opens or closes switches of sidecar.yml at the running
// services, without a deploy or a restart, and shows what was sent.

// How long a send waits for the blocks, and how often it asks them. By their
// intervals every block has a change within a minute; what is late is named and
// goes on by itself.
var (
	switchesWaitTimeout = 90 * time.Second
	switchesAskInterval = 5 * time.Second
)

// What the command needs of the table.
type switchesTable interface {
	switches.Table
	PutSwitches(ctx context.Context, env string, data []byte, revision int64, previousRevision int64) error
}

func requireSwitchesTable() switchesTable {
	client, err := dynamo.NewClient()
	if err != nil {
		panic(err)
	}
	return client
}

// The env's switches in the table, nil when nothing was sent.
func readSwitches(ctx context.Context, table switches.Table, env string) (*switches.Set, error) {
	data, err := table.GetSwitches(ctx, env)
	if err != nil || data == nil {
		return nil, err
	}
	return switches.Parse(env, data)
}

func switchesSend(opts docopt.Opts) {
	env, _ := opts.String("<env>")
	names, _ := opts["<switch>"].([]string)
	why, _ := opts.String("--why")
	open, _ := opts.Bool("open")
	yes, _ := opts.Bool("--yes")
	first, _ := opts.Bool("--first")

	setting := switches.Setting{State: switches.Closed, Who: switchesSender(), When: time.Now().UTC().Truncate(time.Second), Why: why}
	if open {
		setting.State = switches.Open
	}
	if percentStr, err := opts.String("--percent"); err == nil {
		percent, err := strconv.Atoi(percentStr)
		if err != nil {
			panic(fmt.Errorf("--percent must be a whole number from 0 to 100: %w", err))
		}
		setting.Percent = &percent
	}

	confirm := func() bool {
		if yes {
			return true
		}
		Out.Printf("Type %s to send it: ", env)
		answer, _ := bufio.NewReader(os.Stdin).ReadString('\n')
		return strings.TrimSpace(answer) == env
	}
	revision, err := sendSwitches(context.Background(), requireSwitchesTable(), env, names, setting, first, confirm)
	if err != nil {
		panic(err)
	}
	Out.Printf("Sent. Waiting for the blocks; to stop waiting changes nothing.\n")

	deadline := time.Now().Add(switchesWaitTimeout)
	for {
		blocks := askSwitchesBlocks(env)
		waiting := slices.ContainsFunc(blocks, func(block *switchesBlock) bool { return block.waits(revision) })
		if !waiting || deadline.Before(time.Now()) {
			printSwitchesBlocks(blocks, revision)
			return
		}
		time.Sleep(switchesAskInterval)
	}
}

// Sends setting for names over what the table holds, after confirm, and returns
// the revision. Nothing is sent when a name can't be switched live.
func sendSwitches(ctx context.Context, table switchesTable, env string, names []string, setting switches.Setting, first bool, confirm func() bool) (int64, error) {
	if strings.TrimSpace(setting.Why) == "" {
		return 0, errors.New("--why must say why, for whoever finds the switch later")
	}
	current, err := readSwitches(ctx, table, env)
	if err != nil {
		return 0, err
	}
	previousRevision := int64(0)
	if current != nil {
		previousRevision = current.Revision
	} else if !first {
		return 0, fmt.Errorf("the table holds no live switches of %s. If `warpctl switches status %s` shows that blocks go by a revision, the table lost them: send every switch it lost too. If nothing was ever sent, add --first", env, env)
	}
	next, err := current.With(env, names, setting)
	if err != nil {
		return 0, err
	}
	data, err := next.Encode()
	if err != nil {
		return 0, err
	}
	for _, name := range names {
		s, _ := switches.Find(name)
		was := "never sent live"
		if current != nil {
			if before, ok := current.Switches[name]; ok {
				was = formatSwitchState(before)
			}
		}
		Out.Printf("%s  %s: %s -> %s\n", env, name, was, formatSwitchState(setting))
		if setting.State == switches.Closed {
			Out.Printf("    closed means: %s\n", s.Closing)
		} else if s.OpensAtStart != "" {
			Out.Printf("    %s opens it only at its next start\n", s.OpensAtStart)
		}
	}
	if !confirm() {
		return 0, errors.New("nothing was sent")
	}
	return next.Revision, table.PutSwitches(ctx, env, data, next.Revision, previousRevision)
}

func formatSwitchState(setting switches.Setting) string {
	if setting.Percent != nil {
		return fmt.Sprintf("%s at %d%%", setting.State, *setting.Percent)
	}
	return setting.State
}

func switchesSender() string {
	name := "unknown"
	if sender, err := user.Current(); err == nil {
		name = sender.Username
	}
	host, _ := os.Hostname()
	return name + "@" + host
}

func switchesStatus(opts docopt.Opts) {
	env, _ := opts.String("<env>")

	set, err := readSwitches(context.Background(), requireSwitchesTable(), env)
	if err != nil {
		// the blocks still say what they go by
		Out.Printf("The table can't be read: %s\n", err)
	}
	path := filepath.Join(getWarpState().warpSettings.RequireConfigHome(), env, "sidecar.yml")
	sidecarYml, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		panic(err)
	}
	if err := printSwitches(set, sidecarYml, path); err != nil {
		panic(err)
	}
	revision := int64(0)
	if set != nil {
		revision = set.Revision
	}
	printSwitchesBlocks(askSwitchesBlocks(env), revision)
}

// Prints every switch that was sent, and each that differs from the config repo.
func printSwitches(set *switches.Set, sidecarYml []byte, path string) error {
	if set == nil {
		Out.Printf("The table holds no live switches: each block goes by its config version alone.\n")
		return nil
	}
	Out.Printf("Revision %d\n", set.Revision)
	names := maps.Keys(set.Switches)
	slices.Sort(names)
	for _, name := range names {
		setting := set.Switches[name]
		Out.Printf("  %-18s %-13s %s  %s: %s\n", name, formatSwitchState(setting), setting.When.Format(time.RFC3339), setting.Who, setting.Why)
	}
	differences, err := set.Differences(sidecarYml)
	if err != nil {
		return fmt.Errorf("%s: %w", path, err)
	}
	if len(differences) == 0 {
		Out.Printf("Each of them is the same in %s\n", path)
	}
	for _, difference := range differences {
		Out.Printf("DIFFERS  %s is %s live and %s in %s: the live one counts. Write it into the file, or send the switch again.\n",
			difference.Name, difference.Live, difference.File, path)
	}
	return nil
}

// One block on one host, and what it says of the switches it goes by.
type switchesBlock struct {
	host    string
	service string
	block   string
	// what the block answered; nil when err says why it didn't
	status *WarpStatusResponse
	err    error
}

// What server's status says when it finds a broken file at its start, and closes
// every live switch until its host has a good one again.
const switchesBroken = "broken"

// The revision the block goes by, false when it goes by none.
func (self *switchesBlock) revision() (int64, bool) {
	if self.status == nil || self.status.Switches == nil {
		return 0, false
	}
	revision, err := strconv.ParseInt(*self.status.Switches, 10, 64)
	return revision, err == nil
}

// Whether the block will have revision by itself, and hasn't yet. One that
// doesn't answer may.
func (self *switchesBlock) waits(revision int64) bool {
	has, ok := self.revision()
	return self.err != nil || (ok && has < revision) || (self.status.Switches != nil && *self.status.Switches == switchesBroken)
}

// What to tell the operator of a block that says something of switches or
// doesn't answer, "" when it goes by revision.
func (self *switchesBlock) problem(revision int64) string {
	switch has, ok := self.revision(); {
	case self.err != nil:
		return fmt.Sprintf("does not answer: %s", self.err)
	case ok && has < revision:
		return fmt.Sprintf("still goes by revision %d", has)
	case ok && revision < has:
		return fmt.Sprintf("goes by revision %d, newer than the table's: the table lost it", has)
	case !ok && *self.status.Switches == switchesBroken:
		return "found a broken file on its host and keeps every live switch closed"
	case !ok:
		return "takes no live switches: an older warpctl started it, so its host needs the new one and the block a new start"
	}
	return ""
}

// Tests put their own blocks here, so none contacts a host.
var askSwitchesBlocks = askSwitchesBlocksAtFronts

// Asks every block of every service that mounts config and has a status route,
// on each of its hosts, through that host's own front.
func askSwitchesBlocksAtFronts(env string) []*switchesBlock {
	config := getServicesConfig(env)
	blocks := switchesBlocks(config.Latest())
	prefix := config.GetLbHiddenPrefix()
	if prefix != "" {
		prefix += "/"
	}
	client := func(front string) *http.Client {
		dialer := &net.Dialer{Timeout: 5 * time.Second}
		return &http.Client{
			Timeout: 10 * time.Second,
			Transport: &http.Transport{
				DisableKeepAlives: true,
				TLSClientConfig:   sampleStatusTlsConfig.Clone(),
				DialContext: func(ctx context.Context, network string, addr string) (net.Conn, error) {
					_, port, err := net.SplitHostPort(addr)
					if err != nil {
						return nil, err
					}
					return dialer.DialContext(ctx, network, net.JoinHostPort(front, port))
				},
			},
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		}
	}
	var wait sync.WaitGroup
	for _, block := range blocks {
		if block.err != nil {
			continue
		}
		front := hostFrontAddress(config.Latest(), block.host)
		if front == "" {
			block.err = errors.New("the host has no front that can be asked")
			continue
		}
		statusUrl := fmt.Sprintf("https://%s-lb.%s/%sby/b/%s/%s/status", env, config.GetDomain(), prefix, block.service, block.block)
		wait.Add(1)
		go func() {
			defer wait.Done()
			block.status, block.err = fetchBlockStatus(client(front), statusUrl, config.GetLbStatusToken())
		}()
	}
	wait.Wait()
	return blocks
}

// Every block that mounts config, by host. One that can't be asked has its err.
func switchesBlocks(version *services.ServicesConfigVersion) []*switchesBlock {
	blocks := []*switchesBlock{}
	names := maps.Keys(version.Services)
	slices.Sort(names)
	for _, service := range names {
		config := version.Services[service]
		if service == "lb" || service == "config-updater" || !mountsConfig(config) {
			continue
		}
		for _, host := range services.HostsForService(version, service) {
			for _, weights := range config.Blocks {
				for _, name := range maps.Keys(weights) {
					block := &switchesBlock{host: host, service: service, block: name}
					if !config.IsStandardStatus() || !config.IsLbExposed() || config.HostInterface(host) != "" {
						block.err = errors.New("it has no status route at the host's front")
					}
					blocks = append(blocks, block)
				}
			}
		}
	}
	return blocks
}

// Whether its blocks mount a config version, as every service does unless it
// says otherwise (createUnits).
func mountsConfig(config *services.ServiceConfig) bool {
	mode, ok := config.Mount["config"]
	return !ok || mode == MOUNT_MODE_YES
}

// The address the env's names give for a host, as the status samples pick it.
func hostFrontAddress(version *services.ServicesConfigVersion, host string) string {
	if version.Lb == nil {
		return ""
	}
	addresses := []string{}
	for _, front := range version.Lb.Interfaces[host] {
		if !front.Transparent && front.Ipv4 != "" {
			addresses = append(addresses, front.Ipv4)
		}
	}
	if len(addresses) == 0 {
		return ""
	}
	return slices.Min(addresses)
}

func fetchBlockStatus(client *http.Client, statusUrl string, token string) (*WarpStatusResponse, error) {
	request, err := http.NewRequest("GET", statusUrl, nil)
	if err != nil {
		return nil, err
	}
	if token != "" && statusUrlCarriesToken(statusUrl) {
		request.Header.Set(lbStatusTokenHeader, token)
	}
	response, err := client.Do(request)
	if err != nil {
		return nil, errors.New("no connection")
	}
	defer response.Body.Close()
	if response.StatusCode != http.StatusOK {
		return nil, fmt.Errorf("http status %d", response.StatusCode)
	}
	status := &WarpStatusResponse{}
	if err := json.NewDecoder(io.LimitReader(response.Body, 1<<20)).Decode(status); err != nil {
		return nil, errors.New("the answer is no status")
	}
	return status, nil
}

// Prints the blocks that don't go by revision, and counts the rest.
func printSwitchesBlocks(blocks []*switchesBlock, revision int64) {
	good := 0
	silent := map[string]bool{}
	for _, block := range blocks {
		if block.err == nil && block.status.Switches == nil {
			silent[block.service] = true
		} else if problem := block.problem(revision); problem != "" {
			Out.Printf("LATE  %s %s %s %s\n", block.host, block.service, block.block, problem)
		} else {
			good += 1
		}
	}
	Out.Printf("%d blocks go by revision %d\n", good, revision)
	if 0 < len(silent) {
		names := maps.Keys(silent)
		slices.Sort(names)
		Out.Printf("Of these services some blocks said nothing of switches: they read none, or run a release from before them: %s\n", strings.Join(names, ", "))
	}
}
