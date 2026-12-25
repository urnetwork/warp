package main

import (
	"encoding/json"
	"errors"
	"fmt"
	"runtime"
	"strings"
	"syscall"
	"time"

	"github.com/coreos/go-semver/semver"
)

// The config-updater's image holds several GB of models. On a host without the
// disk space for it the pull fills the disk, fails, and docker drops what it
// had. The run loop polls every few seconds and would pull it again each time,
// without end. So the next pull of that version waits, longer after each
// failure, and the log says how much space is missing.
//
// Another version is pulled at once, since the way out is to promote the last
// one again. So is any version after the unit was restarted. Only the
// config-updater waits: it keeps no container running, so no service is down
// meanwhile, and the services' own images are small.

const pullSpaceFirstWait = 1 * time.Minute
const pullSpaceMaxWait = 1 * time.Hour

// A pull that failed because the disk is full.
type pullSpaceError struct {
	reason string
}

func (self *pullSpaceError) Error() string {
	return self.reason
}

// Holds back one version after its pulls failed for space. The zero value holds
// nothing. Used by the run loop alone.
type pullSpaceWait struct {
	version  semver.Version
	wait     time.Duration
	nextTime time.Time
}

func (self *pullSpaceWait) holds(version *semver.Version, now time.Time) bool {
	return 0 < self.wait && self.version == *version && now.Before(self.nextTime)
}

// Notes the failed deploy of a version, if it failed for space, and logs when
// the next pull is.
func (self *pullSpaceWait) deployFailed(version *semver.Version, err error, now time.Time) {
	var spaceErr *pullSpaceError
	if !errors.As(err, &spaceErr) {
		return
	}
	if self.version != *version || self.wait == 0 {
		self.version = *version
		self.wait = pullSpaceFirstWait
	} else {
		self.wait = min(2*self.wait, pullSpaceMaxWait)
	}
	self.nextTime = now.Add(self.wait)
	Err.Printf("Config version %s is not pulled: %s. Next try in %s.\n", version, spaceErr, self.wait)
}

// Pulls a service's image. A config-updater pull that finds the disk full
// returns a pullSpaceError.
func (self *RunWorker) pullImage(imageName string) error {
	var stderr strings.Builder
	pullCmd := docker("pull", imageName)
	pullCmd.Stderr = &stderr
	err := runAndLog(pullCmd)
	if err == nil {
		return nil
	}
	if stderr.Len() != 0 {
		Err.Printf("Pull failed: stderr=%q\n", boundedCommandStderr([]byte(stderr.String())))
	}
	if self.service == "config-updater" && strings.Contains(stderr.String(), syscall.ENOSPC.Error()) {
		return &pullSpaceError{reason: missingPullSpace(imageName)}
	}
	return err
}

// How much disk space an image needs that did not fit, as far as docker tells.
// The need is about twice the download: docker holds the compressed layers,
// with some image stores for good, beside the unpacked ones, and models don't
// compress. Layers that the host already has make it less.
func missingPullSpace(imageName string) string {
	reason := "the disk is full"
	freeByteCount, err := dockerFreeByteCount()
	if err != nil {
		return fmt.Sprintf("%s (its free space is unknown: %s)", reason, err)
	}
	pullByteCount, err := imagePullByteCount(imageName)
	if err != nil {
		return fmt.Sprintf("%s, with %d bytes free now (the image's size is unknown: %s)", reason, freeByteCount, err)
	}
	neededByteCount := 2 * pullByteCount
	return fmt.Sprintf(
		"%s, about %d bytes are missing: about %d are needed and %d are free now",
		reason,
		max(0, neededByteCount-freeByteCount),
		neededByteCount,
		freeByteCount,
	)
}

// The free space where docker keeps images: its own directory, or containerd's
// where docker uses that image store. With two disks, the fuller one.
func dockerFreeByteCount() (int64, error) {
	out, err := runQuiet(docker("info", "--format", "{{.DockerRootDir}}"))
	if err != nil {
		return 0, err
	}
	var stat syscall.Statfs_t
	if err := syscall.Statfs(strings.TrimSpace(string(out.stdout)), &stat); err != nil {
		return 0, err
	}
	freeByteCount := int64(stat.Bavail) * int64(stat.Bsize)
	if err := syscall.Statfs("/var/lib/containerd", &stat); err == nil {
		freeByteCount = min(freeByteCount, int64(stat.Bavail)*int64(stat.Bsize))
	}
	return freeByteCount, nil
}

// The compressed size of an image's layers for this host's architecture.
func imagePullByteCount(imageName string) (int64, error) {
	out, err := runQuiet(docker("manifest", "inspect", "--verbose", imageName))
	if err != nil {
		return 0, err
	}
	type manifest struct {
		Layers []struct {
			Size int64 `json:"size"`
		} `json:"layers"`
	}
	platformManifests := []struct {
		Descriptor struct {
			Platform struct {
				Architecture string `json:"architecture"`
			} `json:"platform"`
		}
		SchemaV2Manifest manifest
		OCIManifest      manifest
	}{}
	if err := json.Unmarshal(out.stdout, &platformManifests); err != nil {
		return 0, err
	}
	for _, platformManifest := range platformManifests {
		if platformManifest.Descriptor.Platform.Architecture != runtime.GOARCH {
			continue
		}
		byteCount := int64(0)
		for _, layer := range append(platformManifest.SchemaV2Manifest.Layers, platformManifest.OCIManifest.Layers...) {
			byteCount += layer.Size
		}
		return byteCount, nil
	}
	return 0, fmt.Errorf("no manifest for %s", runtime.GOARCH)
}
