package main

import (
	"bufio"
	"bytes"
	"errors"
	"io/fs"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"testing"
)

// A test starts a config-updater process of its own by running this test
// program with this set.
const testProcessEnv = "CONFIG_UPDATER_TEST_PROCESS"

func TestMain(m *testing.M) {
	if os.Getenv(testProcessEnv) != "" {
		main()
		return
	}
	os.Exit(m.Run())
}

type testFile struct {
	content string
	mode    os.FileMode
}

// Makes the files under `rootPath` with exactly these modes.
func writeTestTree(t *testing.T, rootPath string, files map[string]testFile) {
	t.Helper()
	for relPath, file := range files {
		path := filepath.Join(rootPath, relPath)
		if err := os.MkdirAll(filepath.Dir(path), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(path, []byte(file.content), 0600); err != nil {
			t.Fatal(err)
		}
		if err := os.Chmod(path, file.mode); err != nil {
			t.Fatal(err)
		}
	}
}

// Fails unless `rootPath` holds these files and no others.
func checkTestTree(t *testing.T, rootPath string, files map[string]testFile) {
	t.Helper()
	fileCount := 0
	err := filepath.WalkDir(rootPath, func(path string, entry fs.DirEntry, err error) error {
		if err != nil || entry.IsDir() {
			return err
		}
		fileCount += 1
		relPath, err := filepath.Rel(rootPath, path)
		if err != nil {
			return err
		}
		file, ok := files[relPath]
		if !ok {
			t.Errorf("%s has an unexpected file %s", rootPath, relPath)
			return nil
		}
		info, err := entry.Info()
		if err != nil {
			return err
		}
		if info.Mode() != file.mode {
			t.Errorf("%s has mode %s, want %s", path, info.Mode(), file.mode)
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if string(content) != file.content {
			t.Errorf("%s holds %q, want %q", path, content, file.content)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if fileCount != len(files) {
		t.Errorf("%s has %d files, want %d", rootPath, fileCount, len(files))
	}
}

func isTestLink(t *testing.T, aPath string, bPath string) bool {
	t.Helper()
	aInfo, err := os.Lstat(aPath)
	if err != nil {
		t.Fatal(err)
	}
	bInfo, err := os.Lstat(bPath)
	if err != nil {
		t.Fatal(err)
	}
	return os.SameFile(aInfo, bInfo)
}

func checkTestMissing(t *testing.T, path string) {
	t.Helper()
	if _, err := os.Lstat(path); !errors.Is(err, os.ErrNotExist) {
		t.Errorf("%s exists (%v)", path, err)
	}
}

// Fails unless `update` ends exactly these versions, each with the line that a
// release waits for: complete, or failed with a reason that has these words.
func checkTestResults(t *testing.T, update func() error, versionReasons map[string]string) {
	t.Helper()
	var log bytes.Buffer
	Err.SetOutput(&log)
	defer Err.SetOutput(os.Stderr)
	if err := update(); err != nil {
		t.Fatal(err)
	}
	resultCount := 0
	for _, line := range strings.Split(log.String(), "\n") {
		_, result, found := strings.Cut(line, ": Config version ")
		if !found {
			continue
		}
		resultCount += 1
		version, _, _ := strings.Cut(result, " ")
		reason, ok := versionReasons[version]
		if !ok || reason == "" && result != version+" is complete." ||
			reason != "" && (!strings.HasPrefix(result, version+" failed: ") || !strings.Contains(result, reason)) {
			t.Errorf("result %q, want reason %q", result, reason)
		}
	}
	if resultCount != len(versionReasons) {
		t.Errorf("%d results for %d versions:\n%s", resultCount, len(versionReasons), &log)
	}
}

func startTestProcess(t *testing.T, args ...string) (*exec.Cmd, *bufio.Reader) {
	t.Helper()
	cmd := exec.Command(os.Args[0], args...)
	cmd.Env = append(os.Environ(), testProcessEnv+"=1")
	logs, err := cmd.StderrPipe()
	if err != nil {
		t.Fatal(err)
	}
	if err := cmd.Start(); err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		cmd.Process.Kill()
		cmd.Wait()
	})
	return cmd, bufio.NewReader(logs)
}

func TestCopyConfigCopiesNestedFiles(t *testing.T) {
	sourceRoot := filepath.Join(t.TempDir(), "source")
	targetRoot := filepath.Join(t.TempDir(), "target")
	files := map[string]testFile{"nested/config.yml": {"key: value\n", 0644}}
	writeTestTree(t, sourceRoot, files)

	if _, err := copyConfig([]string{sourceRoot}, "", targetRoot); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, targetRoot, files)
}

func TestCopyConfigReturnsTargetErrors(t *testing.T) {
	sourceRoot := t.TempDir()
	writeTestTree(t, sourceRoot, map[string]testFile{"config.yml": {"key: value\n", 0644}})

	targetRoot := filepath.Join(t.TempDir(), "target")
	if err := os.WriteFile(targetRoot, []byte("not a directory\n"), 0644); err != nil {
		t.Fatal(err)
	}

	if _, err := copyConfig([]string{sourceRoot}, "", targetRoot); err == nil {
		t.Fatal("expected copyConfig to return an error")
	}
}

func TestUpdateConfigLinksOnlyUnchangedFiles(t *testing.T) {
	// 0664 is not what a new file gets under this umask, and must still be found unchanged
	defer syscall.Umask(syscall.Umask(022))
	dir := t.TempDir()
	sharedDir, destDir := filepath.Join(dir, "shared"), filepath.Join(dir, "dest")
	sharedFiles := map[string]testFile{"models/1.0.0/a.litertlm": {strings.Repeat("model", 100_000), 0644}}
	writeTestTree(t, sharedDir, sharedFiles)

	previousFiles := map[string]testFile{
		"same.yml":           {"same: true\n", 0664},
		"nested/same.yml":    {"nested: true\n", 0600},
		"empty.yml":          {"", 0644},
		"same-size.yml":      {"key: a\n", 0644},
		"longer.yml":         {"key: a\n", 0644},
		"mode.yml":           {"mode: true\n", 0644},
		"removed.yml":        {"removed: true\n", 0644},
		"file-then-dir/file": {"was a file in a dir\n", 0644},
	}
	files := map[string]testFile{
		"same.yml":        {"same: true\n", 0664},
		"nested/same.yml": {"nested: true\n", 0600},
		"empty.yml":       {"", 0644},
		"same-size.yml":   {"key: b\n", 0644},
		"longer.yml":      {"key: a\nkey: b\n", 0644},
		"mode.yml":        {"mode: true\n", 0600},
		"added.yml":       {"added: true\n", 0644},
		"file-then-dir":   {"now a file\n", 0644},
	}
	for version, versionFiles := range map[string]map[string]testFile{"1.0.0+1": previousFiles, "1.0.0+2": files} {
		writeTestTree(t, filepath.Join(dir, "source-"+version, version), versionFiles)
		for relPath, file := range sharedFiles {
			versionFiles[relPath] = file
		}
	}

	if err := updateConfig(filepath.Join(dir, "source-1.0.0+1"), destDir, sharedDir); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(destDir, "1.0.0+1"), previousFiles)
	if err := updateConfig(filepath.Join(dir, "source-1.0.0+2"), destDir, sharedDir); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(destDir, "1.0.0+2"), files)
	// the older version is as it was
	checkTestTree(t, filepath.Join(destDir, "1.0.0+1"), previousFiles)

	for relPath, link := range map[string]bool{
		"same.yml":                true,
		"nested/same.yml":         true,
		"empty.yml":               true,
		"models/1.0.0/a.litertlm": true,
		"same-size.yml":           false,
		"longer.yml":              false,
		"mode.yml":                false,
	} {
		if isTestLink(t, filepath.Join(destDir, "1.0.0+1", relPath), filepath.Join(destDir, "1.0.0+2", relPath)) != link {
			t.Errorf("%s: linked = %t, want %t", relPath, !link, link)
		}
	}

	// removing the older version leaves the newer one whole
	if err := os.RemoveAll(filepath.Join(destDir, "1.0.0+1")); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(destDir, "1.0.0+2"), files)
}

func TestUpdateConfigLeavesPublishedVersion(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	writeTestTree(t, filepath.Join(sourceDir, "1.0.0"), map[string]testFile{"a.yml": {"image\n", 0644}})
	published := map[string]testFile{"a.yml": {"host\n", 0644}}
	writeTestTree(t, filepath.Join(destDir, "1.0.0"), published)

	checkTestResults(t, func() error { return updateConfig(sourceDir, destDir, "") }, map[string]string{"1.0.0": ""})
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), published)
	checkTestMissing(t, filepath.Join(destDir, "1.0.0.tmp"))
}

// Around the ends of the buffer, where a comparison could stop too early.
func TestIsSameFileComparesToLastByte(t *testing.T) {
	dir := t.TempDir()
	for _, byteCount := range []int{0, 1, compareByteCount - 1, compareByteCount, compareByteCount + 1, 2 * compareByteCount} {
		content := bytes.Repeat([]byte("a"), byteCount)
		writeTestTree(t, dir, map[string]testFile{"source": {string(content), 0644}, "previous": {string(content), 0644}})
		if !isSameFile(filepath.Join(dir, "source"), filepath.Join(dir, "previous")) {
			t.Errorf("%d equal bytes are not the same", byteCount)
		}
		if byteCount == 0 {
			continue
		}
		content[byteCount-1] = 'b'
		writeTestTree(t, dir, map[string]testFile{"previous": {string(content), 0644}})
		if isSameFile(filepath.Join(dir, "source"), filepath.Join(dir, "previous")) {
			t.Errorf("%d bytes with another last byte are the same", byteCount)
		}
	}
}

func TestNewestConfigPathIsNewestCompleteVersion(t *testing.T) {
	destDir := t.TempDir()
	if path := newestConfigPath(destDir); path != "" {
		t.Fatalf("newest of none = %q", path)
	}
	for _, name := range []string{
		"2026.9.30+1000",
		"2026.10.2-host+1001",
		"2026.10.2+1002",
		"2026.10.2-host+1003.tmp",
		"2026.11.1+1004.tmp",
		"not-a-version",
	} {
		if err := os.Mkdir(filepath.Join(destDir, name), 0755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(destDir, "2026.12.1+1005"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if path := newestConfigPath(destDir); path != filepath.Join(destDir, "2026.10.2+1002") {
		t.Fatalf("newest = %q", path)
	}
}

// Every file is in place, and the updater died before the rename.
func TestUpdateConfigRepairsVersionThatWasNotRenamed(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	previousFiles := map[string]testFile{"a.yml": {"a\n", 0644}, "b.yml": {"b1\n", 0644}}
	files := map[string]testFile{"a.yml": {"a\n", 0644}, "b.yml": {"b2\n", 0644}}
	writeTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), files)
	previousPath, stagingPath := filepath.Join(destDir, "1.0.0"), filepath.Join(destDir, "2.0.0.tmp")
	if _, err := copyConfig([]string{filepath.Join(sourceDir, "2.0.0")}, previousPath, stagingPath); err != nil {
		t.Fatal(err)
	}
	checkTestMissing(t, filepath.Join(destDir, "2.0.0"))

	if err := updateConfig(sourceDir, destDir, ""); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(destDir, "2.0.0"), files)
	checkTestTree(t, previousPath, previousFiles)
	checkTestMissing(t, stagingPath)
}

// An unfinished directory of an earlier run holds a link to the older version,
// a file that is cut short and one that the image does not have.
func TestUpdateConfigReplacesUnfinishedDirectory(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	previousFiles := map[string]testFile{"a.yml": {"a1\n", 0644}}
	files := map[string]testFile{"a.yml": {"a2\n", 0644}, "b.yml": {"whole\n", 0644}}
	writeTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), files)
	stagingPath := filepath.Join(destDir, "2.0.0.tmp")
	writeTestTree(t, stagingPath, map[string]testFile{"b.yml": {"wh", 0600}, "other.yml": {"other\n", 0644}})
	if err := os.Link(filepath.Join(destDir, "1.0.0", "a.yml"), filepath.Join(stagingPath, "a.yml")); err != nil {
		t.Fatal(err)
	}

	if err := updateConfig(sourceDir, destDir, ""); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(destDir, "2.0.0"), files)
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)
	checkTestMissing(t, stagingPath)
}

// Killed runs for other versions left their directories, one with a link to the
// published version. They go, also when this run has nothing to publish, and
// nothing else in the config directory does.
func TestUpdateConfigRemovesUnfinishedOtherVersions(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	files := map[string]testFile{"a.yml": {"a\n", 0644}}
	writeTestTree(t, filepath.Join(sourceDir, "1.0.0"), files)
	writeTestTree(t, filepath.Join(destDir, "1.0.0"), files)
	unfinishedNames := []string{"0.9.0-host+5.tmp", "2.0.0.tmp"}
	for _, name := range unfinishedNames {
		writeTestTree(t, filepath.Join(destDir, name), map[string]testFile{"models/a.litertlm": {"mod", 0600}})
		if err := os.Link(filepath.Join(destDir, "1.0.0", "a.yml"), filepath.Join(destDir, name, "a.yml")); err != nil {
			t.Fatal(err)
		}
	}
	otherPath := filepath.Join(dir, "other")
	writeTestTree(t, otherPath, files)
	writeTestTree(t, filepath.Join(destDir, "notes.tmp"), files)
	writeTestTree(t, destDir, map[string]testFile{"3.0.0.tmp": {"a file\n", 0644}})
	if err := os.Symlink(otherPath, filepath.Join(destDir, "4.0.0.tmp")); err != nil {
		t.Fatal(err)
	}

	if err := updateConfig(sourceDir, destDir, ""); err != nil {
		t.Fatal(err)
	}
	for _, name := range unfinishedNames {
		checkTestMissing(t, filepath.Join(destDir, name))
	}
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), files)
	checkTestTree(t, filepath.Join(destDir, "notes.tmp"), files)
	checkTestTree(t, otherPath, files)
	for _, name := range []string{"3.0.0.tmp", "4.0.0.tmp"} {
		if _, err := os.Lstat(filepath.Join(destDir, name)); err != nil {
			t.Error(err)
		}
	}
}

// A version that cannot be copied leaves nothing behind, and the others go on.
func TestUpdateConfigRemovesVersionThatFailed(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	files := map[string]testFile{"a.yml": {"a\n", 0644}}
	for _, version := range []string{"1.0.0", "2.0.0", "3.0.0"} {
		writeTestTree(t, filepath.Join(sourceDir, version), files)
	}
	// opens and cannot be read
	if err := os.Symlink(t.TempDir(), filepath.Join(sourceDir, "2.0.0", "z.yml")); err != nil {
		t.Fatal(err)
	}

	checkTestResults(t, func() error { return updateConfig(sourceDir, destDir, "") }, map[string]string{
		"1.0.0": "",
		"2.0.0": "is a directory",
		"3.0.0": "",
	})
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), files)
	checkTestTree(t, filepath.Join(destDir, "3.0.0"), files)
	checkTestMissing(t, filepath.Join(destDir, "2.0.0"))
	checkTestMissing(t, filepath.Join(destDir, "2.0.0.tmp"))
}

// Only what has to be copied counts, and a version that doesn't fit is not
// started. It goes in once there is space.
func TestUpdateConfigSaysHowMuchSpaceIsMissing(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	previousFiles := map[string]testFile{"model": {strings.Repeat("m", 1000), 0644}, "a.yml": {"a1\n", 0644}}
	files := map[string]testFile{"model": previousFiles["model"], "a.yml": {"a2\n", 0644}, "b.yml": {"1234567", 0644}}
	writeTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), files)
	availableByteCount := int64(6)
	defer func(previous func(string) (int64, error)) { freeByteCount = previous }(freeByteCount)
	freeByteCount = func(dir string) (int64, error) {
		if dir != filepath.Join(destDir, "2.0.0.tmp") {
			t.Errorf("free space of %s", dir)
		}
		return availableByteCount, nil
	}

	update := func() error { return updateConfig(sourceDir, destDir, "") }
	checkTestResults(t, update, map[string]string{"2.0.0": "4 bytes of disk space are missing"})
	checkTestMissing(t, filepath.Join(destDir, "2.0.0"))
	checkTestMissing(t, filepath.Join(destDir, "2.0.0.tmp"))
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)

	availableByteCount = 10
	checkTestResults(t, update, map[string]string{"2.0.0": ""})
	checkTestTree(t, filepath.Join(destDir, "2.0.0"), files)
}

// Two sources with the same file fail, and never write through a link into the
// older version.
func TestCopyConfigDoesNotWriteIntoLinks(t *testing.T) {
	dir := t.TempDir()
	previousPath := filepath.Join(dir, "previous")
	previousFiles := map[string]testFile{"a.yml": {"a1\n", 0644}}
	writeTestTree(t, previousPath, previousFiles)
	writeTestTree(t, filepath.Join(dir, "source"), previousFiles)
	writeTestTree(t, filepath.Join(dir, "shared"), map[string]testFile{"a.yml": {"a2\n", 0644}})

	sourceRootPaths := []string{filepath.Join(dir, "source"), filepath.Join(dir, "shared")}
	if _, err := copyConfig(sourceRootPaths, previousPath, filepath.Join(dir, "target")); !errors.Is(err, os.ErrExist) {
		t.Fatalf("copy over a link: %v", err)
	}
	checkTestTree(t, previousPath, previousFiles)
}

func TestCopyConfigCopiesAcrossFilesystems(t *testing.T) {
	previousPath, err := os.MkdirTemp("/dev/shm", "config-updater-test-")
	if err != nil {
		t.Skipf("no second filesystem: %s", err)
	}
	defer os.RemoveAll(previousPath)
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(previousPath, "probe"), nil, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Link(filepath.Join(previousPath, "probe"), filepath.Join(dir, "probe")); !errors.Is(err, syscall.EXDEV) {
		t.Skipf("the temporary directory is not on another filesystem: %v", err)
	}
	files := map[string]testFile{"a.yml": {"a\n", 0644}, "nested/b.yml": {"b\n", 0600}}
	writeTestTree(t, previousPath, files)
	writeTestTree(t, filepath.Join(dir, "source"), files)

	configCopy, err := copyConfig([]string{filepath.Join(dir, "source")}, previousPath, filepath.Join(dir, "target"))
	if err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(dir, "target"), files)
	if configCopy.linkCount != 0 || configCopy.copyCount != 2 || !errors.Is(configCopy.linkErr, syscall.EXDEV) {
		t.Fatalf("copy = %s", configCopy)
	}
}

// Starts an updater for version 2.0.0 that has made
// a.yml and waits for the content of m.yml. The returned file is where that
// content goes.
func startBlockedTestProcess(t *testing.T, sourceDir string, destDir string) (*exec.Cmd, *os.File) {
	t.Helper()
	pipePath := filepath.Join(sourceDir, "2.0.0", "m.yml")
	if err := syscall.Mkfifo(pipePath, 0644); err != nil {
		t.Fatal(err)
	}
	if err := os.Chmod(pipePath, 0644); err != nil {
		t.Fatal(err)
	}
	cmd, _ := startTestProcess(t, sourceDir, destDir)
	// returns once the updater has opened the pipe
	pipe, err := os.OpenFile(pipePath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { pipe.Close() })
	if _, err := os.Stat(filepath.Join(destDir, "2.0.0.tmp", "a.yml")); err != nil {
		t.Fatal(err)
	}
	checkTestMissing(t, filepath.Join(destDir, "2.0.0"))
	return cmd, pipe
}

func TestUpdateConfigRepairsAfterKill(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	previousFiles := map[string]testFile{"a.yml": {"a\n", 0644}}
	files := map[string]testFile{"a.yml": {"a\n", 0644}, "m.yml": {"m\n", 0644}, "z.yml": {"z\n", 0644}}
	writeTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), map[string]testFile{"a.yml": files["a.yml"], "z.yml": files["z.yml"]})

	cmd, _ := startBlockedTestProcess(t, sourceDir, destDir)
	if err := cmd.Process.Kill(); err != nil {
		t.Fatal(err)
	}
	cmd.Wait()
	checkTestMissing(t, filepath.Join(destDir, "2.0.0"))
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)

	if err := os.Remove(filepath.Join(sourceDir, "2.0.0", "m.yml")); err != nil {
		t.Fatal(err)
	}
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), map[string]testFile{"m.yml": files["m.yml"]})
	if err := updateConfig(sourceDir, destDir, ""); err != nil {
		t.Fatal(err)
	}
	checkTestTree(t, filepath.Join(destDir, "2.0.0"), files)
	checkTestTree(t, filepath.Join(destDir, "1.0.0"), previousFiles)
	if !isTestLink(t, filepath.Join(destDir, "1.0.0", "a.yml"), filepath.Join(destDir, "2.0.0", "a.yml")) {
		t.Error("a.yml is a copy after the repair")
	}
}

// A second updater for the same version, as a restarted run worker starts it,
// leaves the first one's directory alone and finds the version published.
func TestUpdateConfigWaitsForAnotherUpdater(t *testing.T) {
	dir := t.TempDir()
	sourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "dest")
	files := map[string]testFile{"a.yml": {"a\n", 0644}, "m.yml": {"m\n", 0644}, "z.yml": {"z\n", 0644}}
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), map[string]testFile{"a.yml": files["a.yml"], "z.yml": files["z.yml"]})
	if err := os.MkdirAll(destDir, 0755); err != nil {
		t.Fatal(err)
	}

	first, pipe := startBlockedTestProcess(t, sourceDir, destDir)
	second, secondLogs := startTestProcess(t, sourceDir, destDir)
	line, err := secondLogs.ReadString('\n')
	if err != nil || !strings.Contains(line, "Waiting for another config-updater") {
		t.Fatalf("the second updater does not wait: %q, %v", line, err)
	}
	if _, err := pipe.WriteString("m\n"); err != nil {
		t.Fatal(err)
	}
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	if err := first.Wait(); err != nil {
		t.Fatal(err)
	}
	var secondLog bytes.Buffer
	if _, err := secondLog.ReadFrom(secondLogs); err != nil {
		t.Fatal(err)
	}
	if err := second.Wait(); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(secondLog.String(), "Target path already exists") {
		t.Errorf("the second updater did not find the version:\n%s", &secondLog)
	}
	checkTestTree(t, filepath.Join(destDir, "2.0.0"), files)
	checkTestMissing(t, filepath.Join(destDir, "2.0.0.tmp"))
}

// An updater for another version leaves the directory of a running one alone,
// and starts only when that one has published it.
func TestUpdateConfigLeavesDirectoryOfRunningUpdater(t *testing.T) {
	dir := t.TempDir()
	sourceDir, nextSourceDir, destDir := filepath.Join(dir, "source"), filepath.Join(dir, "next"), filepath.Join(dir, "dest")
	files := map[string]testFile{"a.yml": {"a\n", 0644}, "m.yml": {"m\n", 0644}, "z.yml": {"z\n", 0644}}
	nextFiles := map[string]testFile{"a.yml": files["a.yml"], "m.yml": files["m.yml"], "z.yml": {"z3\n", 0644}}
	writeTestTree(t, filepath.Join(sourceDir, "2.0.0"), map[string]testFile{"a.yml": files["a.yml"], "z.yml": files["z.yml"]})
	writeTestTree(t, filepath.Join(nextSourceDir, "3.0.0"), nextFiles)
	// what an earlier run left goes when the first updater starts, and not later
	writeTestTree(t, filepath.Join(destDir, "1.0.0.tmp"), files)

	running, pipe := startBlockedTestProcess(t, sourceDir, destDir)
	checkTestMissing(t, filepath.Join(destDir, "1.0.0.tmp"))
	unfinishedPath := filepath.Join(destDir, "2.0.0.tmp", "a.yml")
	unfinishedInfo, err := os.Lstat(unfinishedPath)
	if err != nil {
		t.Fatal(err)
	}
	next, nextLogs := startTestProcess(t, nextSourceDir, destDir)
	line, err := nextLogs.ReadString('\n')
	if err != nil || !strings.Contains(line, "Waiting for another config-updater") {
		t.Fatalf("the next updater does not wait: %q, %v", line, err)
	}
	if info, err := os.Lstat(unfinishedPath); err != nil || !os.SameFile(info, unfinishedInfo) {
		t.Fatalf("the running updater's file is gone or another one: %v", err)
	}

	if _, err := pipe.WriteString("m\n"); err != nil {
		t.Fatal(err)
	}
	if err := pipe.Close(); err != nil {
		t.Fatal(err)
	}
	if err := running.Wait(); err != nil {
		t.Fatal(err)
	}
	var nextLog bytes.Buffer
	if _, err := nextLog.ReadFrom(nextLogs); err != nil {
		t.Fatal(err)
	}
	if err := next.Wait(); err != nil {
		t.Fatal(err)
	}
	if strings.Contains(nextLog.String(), "Removing") {
		t.Errorf("the next updater removed a directory:\n%s", &nextLog)
	}
	checkTestTree(t, filepath.Join(destDir, "2.0.0"), files)
	checkTestTree(t, filepath.Join(destDir, "3.0.0"), nextFiles)
	// made by the running updater before the other one started
	if info, err := os.Lstat(filepath.Join(destDir, "2.0.0", "a.yml")); err != nil || !os.SameFile(info, unfinishedInfo) {
		t.Errorf("the published file is not the one the running updater made: %v", err)
	}
}
