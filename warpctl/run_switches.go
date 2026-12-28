package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"

	"github.com/urnetwork/warp/switches"
)

// The live switches on a host (the switches package). Every worker whose block
// mounts config keeps them, in one directory of the warp home, and mounts that
// directory read-only into its containers. A change reaches a running container
// without a restart: the directory is mounted, not the file, so the container
// sees the file that a rename puts in its place.
//
// The directory stands beside the config home, not in it: playbook-edges.yml
// deletes all but the newest directories there, and a container goes on seeing a
// mounted directory that was deleted, not the one made after it.

// The worker's part, nil for a block that mounts no config.
func newSwitchesHost(settings *WarpSettings, env string, configMountMode string, table switches.Table) *switches.Host {
	if configMountMode == MOUNT_MODE_NO {
		return nil
	}
	return &switches.Host{
		Env:      env,
		Dir:      filepath.Join(filepath.Dir(settings.RequireConfigHome()), switches.DirName),
		Table:    table,
		Settings: switches.DefaultHostSettings(),
		Log:      Err.Printf,
	}
}

// Looks once before the first deploy, so a new host starts no block on a switch
// that was closed, then in turns until ctx ends. Without the directory the block
// runs on its config version alone, as before.
func (self *RunWorker) startSwitches(ctx context.Context) {
	if self.switchesHost == nil {
		return
	}
	err := os.MkdirAll(self.switchesHost.Dir, 0755)
	if err == nil {
		// a service that runs as a user of its own reads it too, whatever the umask
		err = os.Chmod(self.switchesHost.Dir, 0755)
	}
	if err != nil {
		Err.Printf("This block runs without live switches: %s\n", err)
		self.switchesHost = nil
		return
	}
	self.switchesHost.LookOnce(ctx)
	go self.switchesHost.Run(ctx)
}

// The docker arguments that mount the live switches, none for a block without.
func (self *RunWorker) switchesMountArgs() []string {
	if self.switchesHost == nil || self.configMountMode != MOUNT_MODE_YES {
		return nil
	}
	return []string{
		"--mount",
		fmt.Sprintf("type=bind,source=%s,target=%s,readonly", self.switchesHost.Dir, switches.MountDir),
	}
}
