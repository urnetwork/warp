//go:build !windows

package switches

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"syscall"
	"time"
)

// Table holds each env's live switches.
type Table interface {
	// The env's file as Encode made it, nil when nothing was ever sent.
	GetSwitches(ctx context.Context, env string) ([]byte, error)
}

// HostSettings are the times of one worker.
type HostSettings struct {
	// How often a host looks into the table, however many workers it runs.
	LookInterval time.Duration
	// The most one look waits for the table.
	LookTimeout time.Duration
}

func DefaultHostSettings() *HostSettings {
	return &HostSettings{LookInterval: 10 * time.Second, LookTimeout: 5 * time.Second}
}

// Host keeps an env's file on one host as the table has it. Every worker of the
// host runs one on the same directory, and the first whose turn it is looks for
// all of them, so a worker that hangs or deploys holds nobody up. A look that
// fails, finds nothing or finds a damaged file changes nothing: what was sent
// before stands. Safe to use from several processes.
type Host struct {
	Env      string
	Dir      string
	Table    Table
	Settings *HostSettings
	Log      func(format string, args ...any)

	lastLog string
}

// Run looks in turns until ctx ends.
func (self *Host) Run(ctx context.Context) {
	ticker := time.NewTicker(self.Settings.LookInterval / 2)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			if self.takeTurn(time.Now()) {
				self.LookOnce(ctx)
			}
		}
	}
}

// LookOnce looks now, whoever's turn it is, and logs what is new.
func (self *Host) LookOnce(ctx context.Context) {
	line := ""
	if set, err := self.look(ctx); err != nil {
		line = fmt.Sprintf("Live switches: %s\n", err)
	} else if set != nil {
		line = fmt.Sprintf("Live switches of revision %d are on this host\n", set.Revision)
	}
	if line != "" && line != self.lastLog {
		self.Log("%s", line)
	}
	self.lastLog = line
}

func (self *Host) look(ctx context.Context) (*Set, error) {
	ctx, cancel := context.WithTimeout(ctx, self.Settings.LookTimeout)
	defer cancel()
	data, err := self.Table.GetSwitches(ctx, self.Env)
	if err != nil {
		return nil, fmt.Errorf("the table can't be read, so the last ones stand: %w", err)
	}
	if data == nil {
		return nil, nil
	}
	set, err := Parse(self.Env, data)
	if err != nil {
		return nil, fmt.Errorf("the table holds a broken file, so the last ones stand: %w", err)
	}
	return set, self.write(set, data)
}

// Whether this worker is the one to look now: the first to ask after an
// interval in which nobody looked.
func (self *Host) takeTurn(now time.Time) bool {
	turn, err := os.OpenFile(filepath.Join(self.Dir, ".look"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		// each worker looks for itself then
		return true
	}
	defer turn.Close()
	if err := syscall.Flock(int(turn.Fd()), syscall.LOCK_EX|syscall.LOCK_NB); err != nil {
		return false
	}
	info, err := turn.Stat()
	// an empty file was made by this call: nobody looked yet
	if err == nil && 0 < info.Size() {
		if age := now.Sub(info.ModTime()); 0 <= age && age < self.Settings.LookInterval {
			return false
		}
	}
	if _, err := turn.WriteAt([]byte("1"), 0); err != nil {
		return true
	}
	os.Chtimes(turn.Name(), now, now)
	return true
}

// Puts data in place of the host's file unless that one is as new. A reader sees
// the old file or the new one, never a part.
func (self *Host) write(set *Set, data []byte) error {
	lock, err := os.OpenFile(filepath.Join(self.Dir, ".write"), os.O_RDWR|os.O_CREATE, 0600)
	if err != nil {
		return err
	}
	defer lock.Close()
	if err := syscall.Flock(int(lock.Fd()), syscall.LOCK_EX); err != nil {
		return err
	}

	path := filepath.Join(self.Dir, FileName)
	current, err := os.ReadFile(path)
	if err != nil && !errors.Is(err, fs.ErrNotExist) {
		return err
	}
	if bytes.Equal(current, data) {
		return nil
	}
	// a damaged file does not parse and is replaced
	if currentSet, err := Parse(self.Env, current); err == nil && set.Revision <= currentSet.Revision {
		return fmt.Errorf("the table holds revision %d and this host has %d, which stands", set.Revision, currentSet.Revision)
	}

	// what a run that was killed here left
	if left, err := filepath.Glob(filepath.Join(self.Dir, ".new-*")); err == nil {
		for _, leftPath := range left {
			os.Remove(leftPath)
		}
	}
	next, err := os.CreateTemp(self.Dir, ".new-*")
	if err != nil {
		return err
	}
	defer os.Remove(next.Name())
	defer next.Close()
	if _, err := next.Write(data); err != nil {
		return err
	}
	if err := next.Chmod(0644); err != nil {
		return err
	}
	// on the disk before its name, or a power loss could leave an empty file
	if err := next.Sync(); err != nil {
		return err
	}
	if err := os.Rename(next.Name(), path); err != nil {
		return err
	}
	if dir, err := os.Open(self.Dir); err == nil {
		dir.Sync()
		dir.Close()
	}
	return nil
}
