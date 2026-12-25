package main

import (
	"bytes"
	"cmp"
	"errors"
	"fmt"
	"io"
	"io/fs"
	"log"
	"os"
	"path/filepath"
	"strings"
	"syscall"

	"github.com/coreos/go-semver/semver"
	"github.com/docopt/docopt-go"
)

// this value is set via the linker, e.g.
// -ldflags "-X main.Version=$WARP_VERSION-$WARP_VERSION_CODE"
var Version string

var Out *log.Logger
var Err *log.Logger

func init() {
	Out = log.New(os.Stdout, "", log.Ldate|log.Ltime|log.Lshortfile)
	Err = log.New(os.Stderr, "", log.Ldate|log.Ltime|log.Lshortfile)
}

// The name of a version that is still being built ends in this. warpctl's run
// worker mounts no such directory.
const stagingSuffix = ".tmp"

// The most that isSameFile reads from one file before it turns to the other. A
// hard disk moves its head at each turn, so a small buffer would make the
// comparison of several GB slow.
const compareByteCount = 4 * 1024 * 1024

/*
Puts every config version of the image, `<source_dir>/<version>`, on the host
as `<dest_dir>/<version>`, in a safe sequence:
 1. if `<dest_dir>/<version>` exists, stop
 2. if `<dest_dir>/<version>.tmp` exists, remove it
 3. build `<dest_dir>/<version>.tmp`
 4. mv `<dest_dir>/<version>.tmp` to `<dest_dir>/<version>`

The files of `<shared_dir>` belong to every version of the image. The image
keeps large files there that rarely change, in a layer of their own (see the
Dockerfile).

A file that the newest complete version on the host already has is hard linked
in step 3, and every other file is copied. So the versions on a host share the
files that did not change between them. Nothing may write to a file of a
published version in place, since that would change it in other versions too.
Removing a version is safe: a file stays until its last version goes.

A run that was killed leaves its `<version>.tmp`, which can hold several GB. The
next run removes it, whatever version that run is for.

Each run ends each of its versions with exactly one of these lines in its log. A
release waits for them, so their words must stay (all/deploy-rollout.zsh in the
build repository):

	Config version <version> is complete.
	Config version <version> failed: <reason>
*/
func main() {
	usage := `Warp control. Fluid iteration and zero downtime continuous release.

Usage:
    config-updater <source_dir> <dest_dir> [<shared_dir>]

Options:
    -h --help                  Show this screen.
    --version                  Show version.`

	opts, err := docopt.ParseArgs(usage, os.Args[1:], Version)
	if err != nil {
		panic(err)
	}

	sourceDir, _ := opts.String("<source_dir>")
	destDir, _ := opts.String("<dest_dir>")
	sharedDir, _ := opts.String("<shared_dir>")

	if err := updateConfig(sourceDir, destDir, sharedDir); err != nil {
		panic(err)
	}
}

// Runs the sequence above for each version in `sourceDir`. A version that fails
// is logged and left out, and the others go on. An empty `sharedDir` is none.
func updateConfig(sourceDir string, destDir string, sharedDir string) error {
	entries, err := os.ReadDir(sourceDir)
	if err != nil {
		return err
	}

	destLock, err := lockDir(destDir)
	if err != nil {
		Err.Printf("Cannot lock %s. Another config-updater may run beside this one. (%s)\n", destDir, err)
	} else {
		defer destLock.Close()
		removeUnfinishedVersions(destDir)
	}

	for _, entry := range entries {
		if !entry.IsDir() {
			continue
		}
		version, err := semver.NewVersion(entry.Name())
		if err != nil {
			Err.Printf("Ignoring non-version dir (%s)\n", entry.Name())
			continue
		}
		sourceRootPaths := []string{filepath.Join(sourceDir, entry.Name())}
		if sharedDir != "" {
			sourceRootPaths = append(sourceRootPaths, sharedDir)
		}

		if err := installVersion(sourceRootPaths, destDir, version); err != nil {
			Err.Printf("Config version %s failed: %s\n", version, err)
		} else {
			Err.Printf("Config version %s is complete.\n", version)
		}
	}
	return nil
}

// Puts one version into `destDir`, unless it is there. After an error it is not
// there, and the next run can try again.
func installVersion(sourceRootPaths []string, destDir string, version *semver.Version) error {
	targetRootPath := filepath.Join(destDir, version.String())
	if info, err := os.Stat(targetRootPath); err == nil && info.IsDir() {
		Err.Printf("Target path already exists. Will not copy. (%s)\n", targetRootPath)
		return nil
	} else if err == nil {
		return fmt.Errorf("%s is not a directory", targetRootPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	targetTempRootPath := targetRootPath + stagingSuffix
	if _, err := os.Stat(targetTempRootPath); !errors.Is(err, os.ErrNotExist) {
		Err.Printf("Removing existing partial directory. (%s)\n", targetTempRootPath)
		if err := os.RemoveAll(targetTempRootPath); err != nil {
			return fmt.Errorf("remove partial directory: %w", err)
		}
	}

	previousRootPath := newestConfigPath(destDir)
	Err.Printf("Copy %s -> %s (previous version %q)\n", strings.Join(sourceRootPaths, ", "), targetTempRootPath, previousRootPath)
	configCopy, err := copyConfig(sourceRootPaths, previousRootPath, targetTempRootPath)
	if err == nil {
		Err.Printf("%s\n", configCopy)
		Err.Printf("Move %s -> %s\n", targetTempRootPath, targetRootPath)
		err = os.Rename(targetTempRootPath, targetRootPath)
	}
	if err != nil {
		// several GB may be in it
		if err := os.RemoveAll(targetTempRootPath); err != nil {
			Err.Printf("Error removing partial directory. (%s)\n", err)
		}
		return err
	}
	return nil
}

// Waits until no other config-updater holds `dir`, and holds it until the
// returned file is closed or the process ends. The run worker starts a new
// container before it stops the one it replaces. For the same version both
// would build the same directory, and the first to finish would publish what
// the other has only half copied.
func lockDir(dir string) (*os.File, error) {
	dirFile, err := os.Open(dir)
	if err != nil {
		return nil, err
	}
	err = syscall.Flock(int(dirFile.Fd()), syscall.LOCK_EX|syscall.LOCK_NB)
	if errors.Is(err, syscall.EWOULDBLOCK) {
		Err.Printf("Waiting for another config-updater. (%s)\n", dir)
		for {
			err = syscall.Flock(int(dirFile.Fd()), syscall.LOCK_EX)
			if !errors.Is(err, syscall.EINTR) {
				break
			}
		}
	}
	if err != nil {
		dirFile.Close()
		return nil, err
	}
	return dirFile, nil
}

// Removes the unfinished directory of every version in `destDir`. The caller
// must hold the lock on `destDir`: an updater holds it for as long as it builds
// a version, so a directory found here belongs to a run that has ended.
func removeUnfinishedVersions(destDir string) {
	entries, err := os.ReadDir(destDir)
	if err != nil {
		Err.Printf("Cannot list the versions in %s. (%s)\n", destDir, err)
		return
	}
	for _, entry := range entries {
		versionStr, staging := strings.CutSuffix(entry.Name(), stagingSuffix)
		if !staging || !entry.IsDir() {
			continue
		}
		if _, err := semver.NewVersion(versionStr); err != nil {
			continue
		}
		unfinishedPath := filepath.Join(destDir, entry.Name())
		Err.Printf("Removing the partial directory of a run that ended. (%s)\n", unfinishedPath)
		if err := os.RemoveAll(unfinishedPath); err != nil {
			Err.Printf("Error removing partial directory. (%s)\n", err)
		}
	}
}

// The newest complete version in `destDir`, or empty where there is none. It
// only chooses which files are compared, so an unreadable directory costs
// copies and nothing else.
func newestConfigPath(destDir string) string {
	entries, err := os.ReadDir(destDir)
	if err != nil {
		Err.Printf("Cannot list the versions in %s. (%s)\n", destDir, err)
		return ""
	}
	var newestVersion *semver.Version
	newestPath := ""
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasSuffix(entry.Name(), stagingSuffix) {
			continue
		}
		version, err := semver.NewVersion(entry.Name())
		if err != nil {
			continue
		}
		if newestVersion == nil || compareConfigVersions(*newestVersion, *version) < 0 {
			newestVersion = version
			newestPath = filepath.Join(destDir, entry.Name())
		}
	}
	return newestPath
}

// The order in which warpctl's run worker picks the version to mount
// (semverCmpWithBuild in warpctl/util.go): the build metadata decides between
// equal numbers, and a pre-release does not count.
func compareConfigVersions(a semver.Version, b semver.Version) int {
	return cmp.Or(
		cmp.Compare(a.Major, b.Major),
		cmp.Compare(a.Minor, b.Minor),
		cmp.Compare(a.Patch, b.Patch),
		cmp.Compare(a.Metadata, b.Metadata),
	)
}

// Counts what copyConfig did, for the log.
type configCopy struct {
	linkCount     int
	linkByteCount int64
	copyCount     int
	copyByteCount int64
	// the last link that failed; the file was copied
	linkErr error
}

func (self *configCopy) String() string {
	summary := fmt.Sprintf(
		"Linked %d files (%d bytes), copied %d files (%d bytes)",
		self.linkCount,
		self.linkByteCount,
		self.copyCount,
		self.copyByteCount,
	)
	if self.linkErr != nil {
		summary += fmt.Sprintf(", with links that failed (%s)", self.linkErr)
	}
	return summary
}

// One file of a version that is being built.
type configFile struct {
	sourcePath string
	targetPath string
	// the same file in the previous version, or empty where there is none
	previousPath string
	byteCount    int64
}

// The bytes that are free on the disk of `dir`. Tests replace it.
var freeByteCount = func(dir string) (int64, error) {
	var stat syscall.Statfs_t
	if err := syscall.Statfs(dir, &stat); err != nil {
		return 0, err
	}
	return int64(stat.Bavail) * int64(stat.Bsize), nil
}

// Builds `targetRootPath` from the trees at `sourceRootPaths`. A file that is
// the same at its path in `previousRootPath` becomes a hard link to that one.
// Where a link is not possible, such as on another filesystem, it is copied. An
// empty `previousRootPath` is none. No two sources may have the same file. It
// copies nothing when the disk has no space for all of it, since a full disk
// would hit every service on the host.
func copyConfig(sourceRootPaths []string, previousRootPath string, targetRootPath string) (*configCopy, error) {
	files := []*configFile{}
	neededByteCount := int64(0)
	for _, sourceRootPath := range sourceRootPaths {
		err := filepath.Walk(sourceRootPath, func(path string, info fs.FileInfo, err error) error {
			if err != nil {
				return err
			}
			relPath, err := filepath.Rel(sourceRootPath, path)
			if err != nil {
				return err
			}
			targetPath := filepath.Join(targetRootPath, relPath)
			if info.IsDir() {
				return os.MkdirAll(targetPath, info.Mode())
			}

			file := &configFile{sourcePath: path, targetPath: targetPath, byteCount: info.Size()}
			if previousRootPath != "" {
				previousPath := filepath.Join(previousRootPath, relPath)
				if isSameFile(path, previousPath) {
					file.previousPath = previousPath
				}
			}
			if file.previousPath == "" {
				neededByteCount += file.byteCount
			}
			files = append(files, file)
			return nil
		})
		if err != nil {
			return nil, err
		}
	}

	if availableByteCount, err := freeByteCount(targetRootPath); err != nil {
		Err.Printf("Cannot read the free space. (%s)\n", err)
	} else if availableByteCount < neededByteCount {
		return nil, fmt.Errorf(
			"%d bytes of disk space are missing for %s: %d are needed and %d are free",
			neededByteCount-availableByteCount,
			targetRootPath,
			neededByteCount,
			availableByteCount,
		)
	}

	configCopy := &configCopy{}
	for _, file := range files {
		if file.previousPath != "" {
			err := os.Link(file.previousPath, file.targetPath)
			if err == nil {
				configCopy.linkCount += 1
				configCopy.linkByteCount += file.byteCount
				continue
			}
			configCopy.linkErr = err
		}
		byteCount, err := copyFile(file.sourcePath, file.targetPath)
		if err != nil {
			return nil, err
		}
		configCopy.copyCount += 1
		configCopy.copyByteCount += byteCount
	}
	return configCopy, nil
}

// Whether the regular file at `previousPath` has the size, mode and content of
// the one at `sourcePath`. A file that cannot be read is not the same.
//
// The content is read in full at every update, large files too. Nothing cheaper
// proves it: a published file's time is when it was copied, and a version in
// its path is only a promise. Reading costs less than the copy it saves, needs
// two small buffers, and finds a file that was damaged or edited on the host,
// which a link would pass on to every later version.
func isSameFile(sourcePath string, previousPath string) bool {
	previousInfo, err := os.Lstat(previousPath)
	if err != nil || !previousInfo.Mode().IsRegular() {
		return false
	}
	source, err := os.Open(sourcePath)
	if err != nil {
		return false
	}
	defer source.Close()
	sourceInfo, err := source.Stat()
	if err != nil || sourceInfo.Size() != previousInfo.Size() || sourceInfo.Mode() != previousInfo.Mode() {
		return false
	}
	previous, err := os.Open(previousPath)
	if err != nil {
		return false
	}
	defer previous.Close()

	// one byte more than the file, so that the first read of a small file finds its end
	bufferByteCount := min(sourceInfo.Size()+1, compareByteCount)
	sourceBuffer := make([]byte, bufferByteCount)
	previousBuffer := make([]byte, bufferByteCount)
	for {
		sourceByteCount, sourceErr := io.ReadFull(source, sourceBuffer)
		previousByteCount, previousErr := io.ReadFull(previous, previousBuffer)
		if !bytes.Equal(sourceBuffer[:sourceByteCount], previousBuffer[:previousByteCount]) {
			return false
		}
		if sourceErr != nil || previousErr != nil {
			// both ended at the same byte, or one could not be read
			return sourceErr == previousErr && (sourceErr == io.EOF || sourceErr == io.ErrUnexpectedEOF)
		}
	}
}

// Streams `sourcePath` into a new file with the same mode, whatever the umask,
// so that the next update finds the mode unchanged. It never opens a file that
// exists, since that one could be a link to an older version's. The content is
// on the disk when it returns: a power loss after the version is published must
// not leave a file short, because a published version is not copied again.
func copyFile(sourcePath string, targetPath string) (byteCount int64, returnErr error) {
	source, err := os.Open(sourcePath)
	if err != nil {
		return 0, err
	}
	defer source.Close()
	sourceInfo, err := source.Stat()
	if err != nil {
		return 0, err
	}

	target, err := os.OpenFile(targetPath, os.O_WRONLY|os.O_CREATE|os.O_EXCL, 0600)
	if err != nil {
		return 0, err
	}
	defer func() {
		if err := target.Close(); returnErr == nil {
			returnErr = err
		}
	}()
	byteCount, err = io.Copy(target, source)
	if err != nil {
		return byteCount, err
	}
	if err := target.Chmod(sourceInfo.Mode()); err != nil {
		return byteCount, err
	}
	return byteCount, target.Sync()
}
