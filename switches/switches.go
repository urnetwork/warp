// Package switches is the live switches: which of sidecar.yml's switches can
// change while services run, and the small file that carries them.
//
// A container mounts one config version and keeps it until its next start, so a
// change to config/<env>/sidecar.yml reaches no running service. `warpctl
// switches` puts the switches sent live into the deployment table, warpctl's
// workers put them on each host (host.go), and server lays them over the
// sidecar.yml of the version its container mounts. A switch that was sent keeps
// its state over every later config version, restart and release until it is sent
// again, so nothing reopens a switch that was closed in an emergency.
package switches

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"maps"
	"slices"
	"strings"
	"time"

	"gopkg.in/yaml.v3"
)

// The file's name in the host's directory and in the container's.
const FileName = "switches.yml"

// The directory in the host's warp home, beside the config home. Its
// name is no version, so no worker mounts it as one.
const DirName = "switches"

// Where a container sees that directory, and the variable that says so. A
// container without the variable was started by a warpctl that has no live
// switches, and reads its config version alone.
const (
	MountDir = "/srv/warp/switches"
	DirEnv   = "WARP_SWITCHES"
)

// A switch's states. Closed is the safe one.
const (
	Open   = "open"
	Closed = "closed"
)

// Switch is one switch of sidecar.yml that can be sent live.
type Switch struct {
	Name string
	// what closing it does, for the operator
	Closing string
	// whether it can be opened for a share of the networks
	Percent bool
	// what an opening alone does not reach until its next start, "" for nothing
	OpensAtStart string
}

// The one switch that closes by turning on: sidecar.yml's restore_hold.
const restoreHoldName = "restore_hold"

// The two that delete for good. Closed, they delete nothing, whatever
// sidecar.yml says; opened, they go by sidecar.yml, so that a deletion is only
// ever turned on there.
const (
	deletesName = "format2.deletes"
	graceName   = "downgrade_grace"
)

// All is every switch that can be sent live. Each opens and closes at a running
// service. Left out on purpose:
//   - that a network whose plan keeps its own storage does so is no switch at
//     all (owner decision 1493), so nothing here can turn it off.
//   - dnsedge and evs's blocks are read as a block starts.
//   - reseed belongs to a restore after the loss of a site.
//   - acl_contract_gate is a check: off, it lets more through.
var All = []Switch{
	{Name: "evs", Percent: true, Closing: "hosted storage answers 503"},
	{Name: "evs.writes", Closing: "hosted storage takes no writes and still reads"},
	{Name: deletesName, Closing: "what people replace or remove in hosted storage stays and is only counted; a deleted repo or network still goes when its time is over"},
	{Name: graceName, Closing: "nobody is warned of a plan's end, and no storage is deleted after one"},
	{Name: "gkm", Percent: true, Closing: "the key service answers 503"},
	{Name: "sockets", Percent: true, Closing: "sockets answers 503"},
	{Name: "dns", Percent: true, Closing: "the dns service's routes answer 503; the zone goes on answering"},
	{Name: "dns.writes", Closing: "the zone takes no changes and goes on answering"},
	{Name: "tlsedge", Percent: true, Closing: "published names take no new visitors"},
	{Name: "mxedge", Percent: true, Closing: "mail from outside is refused for now, and senders try again"},
	{Name: "smtpedge", Percent: true, Closing: "no mail goes out to the internet"},
	{Name: "compute", Percent: true, Closing: "remote models and cloud computers answer 503"},
	{Name: "availability", Closing: "the answer before enrollment is withheld"},
	{Name: "push", Closing: "devices poll instead of being told", OpensAtStart: "connect"},
	{Name: "wake", Closing: "phones are not woken"},
	{Name: "bridge", Closing: "clients are no longer told of Bridge"},
	{Name: "certs", Closing: "no certificate is ordered or renewed"},
	{Name: "storage_move", Closing: "no network moves its storage to our servers"},
	{Name: "plan_limits", Closing: "no plan's limit stops anybody; the guards against abuse and mail's daily amounts stay"},
	{Name: "escrow_draw_order", Closing: "today's draw order; the server refuses while a Team's credit runs"},
	{Name: restoreHoldName, Closing: "during a restore: api answers no public route, for every product"},
}

// Find is the switch of that name.
func Find(name string) (Switch, bool) {
	index := slices.IndexFunc(All, func(s Switch) bool { return s.Name == name })
	if index < 0 {
		return Switch{}, false
	}
	return All[index], true
}

// Setting is one switch as it was last sent.
type Setting struct {
	State string `yaml:"state"`
	// the share of networks an open switch lets in, nil to leave sidecar.yml's
	Percent *int      `yaml:"percent,omitempty"`
	Who     string    `yaml:"who"`
	When    time.Time `yaml:"when"`
	Why     string    `yaml:"why"`
}

// Set is every switch that was sent live in one env. Immutable once made.
type Set struct {
	Env string `yaml:"env"`
	// grows with each send. A host never goes back to a lower one.
	Revision int64              `yaml:"revision"`
	Switches map[string]Setting `yaml:"switches"`
}

// With is the set after names are sent as setting. A nil receiver is an env that
// nothing was sent in yet. The revision is the time, so it grows even when the
// table lost the last one.
func (self *Set) With(env string, names []string, setting Setting) (*Set, error) {
	if len(names) == 0 {
		return nil, errors.New("no switch is named")
	}
	next := &Set{Env: env, Revision: setting.When.Unix(), Switches: map[string]Setting{}}
	if self != nil {
		next.Revision = max(next.Revision, self.Revision+1)
		maps.Copy(next.Switches, self.Switches)
	}
	for _, name := range names {
		if _, ok := Find(name); !ok {
			return nil, fmt.Errorf("%q can't be switched live; these can: %s", name, strings.Join(Names(), ", "))
		}
		next.Switches[name] = setting
	}
	return next, next.check()
}

// Names is every switch's name, in All's order.
func Names() []string {
	names := []string{}
	for _, s := range All {
		names = append(names, s.Name)
	}
	return names
}

// A name All does not hold passes: a newer warpctl may know more switches than
// the program that reads the file, which ignores them.
func (self *Set) check() error {
	if self.Env == "" || self.Revision <= 0 {
		return errors.New("the live switches name no env or no revision")
	}
	for name, setting := range self.Switches {
		if setting.State != Open && setting.State != Closed {
			return fmt.Errorf("%s is neither %s nor %s", name, Open, Closed)
		}
		if setting.Percent == nil {
			continue
		}
		if *setting.Percent < 0 || 100 < *setting.Percent {
			return fmt.Errorf("%s has a percent outside 0 to 100", name)
		}
		if s, ok := Find(name); (ok && !s.Percent) || setting.State != Open {
			return fmt.Errorf("%s takes no percent", name)
		}
	}
	return nil
}

const (
	fileHeader = "# The live switches, sent with `warpctl switches`. Never edit this file: a changed one is refused.\n"
	sumHeader  = "# sha256 "
)

// Encode is the file's text. Its checksum lets a reader tell a file that is cut
// off or damaged from a shorter one, which YAML alone can't.
func (self *Set) Encode() ([]byte, error) {
	if err := self.check(); err != nil {
		return nil, err
	}
	body, err := yaml.Marshal(self)
	if err != nil {
		return nil, err
	}
	sum := sha256.Sum256(body)
	return slices.Concat([]byte(fileHeader+sumHeader+hex.EncodeToString(sum[:])+"\n"), body), nil
}

// Parse reads the text that Encode made for env, and refuses any other.
func Parse(env string, data []byte) (*Set, error) {
	rest, ok := bytes.CutPrefix(data, []byte(fileHeader+sumHeader))
	if !ok {
		return nil, errors.New("not a file of live switches")
	}
	sumText, body, ok := bytes.Cut(rest, []byte("\n"))
	if !ok {
		return nil, errors.New("the live switches are cut off")
	}
	if sum := sha256.Sum256(body); hex.EncodeToString(sum[:]) != string(sumText) {
		return nil, errors.New("the live switches are cut off or changed: the checksum does not match")
	}
	set := &Set{}
	if err := yaml.Unmarshal(body, set); err != nil {
		return nil, err
	}
	if err := set.check(); err != nil {
		return nil, err
	}
	if set.Env != env {
		return nil, fmt.Errorf("the live switches are those of %q, not of %q", set.Env, env)
	}
	return set, nil
}

// Difference is a switch that was sent live in another state than sidecar.yml
// has it.
type Difference struct {
	Name string
	Live string
	File string
}

// Differences compares the set with the text of a sidecar.yml, in All's order. A
// nil set differs from no file.
func (self *Set) Differences(sidecarYml []byte) ([]Difference, error) {
	file := struct {
		Sidecar map[string]yaml.Node `yaml:"sidecar"`
	}{}
	if err := yaml.Unmarshal(sidecarYml, &file); err != nil {
		return nil, err
	}
	differences := []Difference{}
	for _, s := range All {
		if self == nil {
			break
		}
		setting, ok := self.Switches[s.Name]
		if !ok {
			continue
		}
		state, percent, err := s.fileState(file.Sidecar)
		if err != nil {
			return nil, fmt.Errorf("%s: %w", s.Name, err)
		}
		difference := Difference{Name: s.Name, Live: setting.State, File: state}
		if setting.Percent != nil {
			difference.Live += fmt.Sprintf(" at %d%%", *setting.Percent)
			difference.File += fmt.Sprintf(" at %d%%", percent)
		}
		if difference.Live != difference.File {
			differences = append(differences, difference)
		}
	}
	return differences, nil
}

// The switch as sidecar.yml's keys have it. A key the file leaves out reads as
// server reads it: closed, but for writes and the restore's hold.
func (self Switch) fileState(keys map[string]yaml.Node) (state string, percent int, err error) {
	name, writes := strings.CutSuffix(self.Name, ".writes")
	node := keys[strings.TrimSuffix(name, ".deletes")]
	open := false
	if name == deletesName || name == graceName {
		modes := struct {
			Purge string `yaml:"purge"`
			Drop  string `yaml:"drop"`
			Mode  string `yaml:"mode"`
		}{}
		if node.Kind != 0 {
			err = node.Decode(&modes)
		}
		open = modes.Purge == "on" || modes.Drop == "on" || modes.Mode == "on" || modes.Mode == "warn"
	} else if name == restoreHoldName {
		held := false
		if node.Kind != 0 {
			err = node.Decode(&held)
		}
		open = !held
	} else {
		gate := struct {
			Enabled bool  `yaml:"enabled"`
			Writes  *bool `yaml:"writes"`
			Percent int   `yaml:"percent"`
		}{}
		if node.Kind != 0 {
			err = node.Decode(&gate)
		}
		open, percent = gate.Enabled, gate.Percent
		if writes {
			open = gate.Writes == nil || *gate.Writes
		}
	}
	if open {
		return Open, percent, err
	}
	return Closed, percent, err
}
