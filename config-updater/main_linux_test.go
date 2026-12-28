package main

import (
	"bytes"
	"crypto/sha256"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"syscall"
	"testing"
)

// A test's config-updater process gets this many bytes of memory on top of what
// the program has when it starts.
const testMemoryEnv = "CONFIG_UPDATER_TEST_MEMORY"

func init() {
	memory := os.Getenv(testMemoryEnv)
	if memory == "" {
		return
	}
	if err := limitTestMemory(memory); err != nil {
		panic(err)
	}
}

func limitTestMemory(memory string) error {
	byteCount, err := strconv.ParseUint(memory, 10, 64)
	if err != nil {
		return err
	}
	status, err := os.ReadFile("/proc/self/status")
	if err != nil {
		return err
	}
	var usedKib uint64
	_, field, found := bytes.Cut(status, []byte("\nVmData:"))
	if !found {
		return fmt.Errorf("no VmData in /proc/self/status")
	}
	if _, err := fmt.Sscan(string(field), &usedKib); err != nil {
		return err
	}
	limit := usedKib*1024 + byteCount
	return syscall.Setrlimit(syscall.RLIMIT_DATA, &syscall.Rlimit{Cur: limit, Max: limit})
}

// A model of 2.5 or 3.5 GB must not need its size in memory, neither when it is
// copied nor when it is compared.
func TestUpdateConfigCopiesFileLargerThanMemory(t *testing.T) {
	const memoryByteCount = 64 * 1024 * 1024
	const modelByteCount = 4 * memoryByteCount
	dir := t.TempDir()
	sharedDir, destDir := filepath.Join(dir, "shared"), filepath.Join(dir, "dest")
	writeTestTree(t, sharedDir, map[string]testFile{"models/a.litertlm": {"start", 0644}})
	modelPath := filepath.Join(sharedDir, "models", "a.litertlm")
	model, err := os.OpenFile(modelPath, os.O_WRONLY, 0)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := model.WriteAt([]byte("end"), modelByteCount-3); err != nil {
		t.Fatal(err)
	}
	if err := model.Close(); err != nil {
		t.Fatal(err)
	}

	t.Setenv(testMemoryEnv, strconv.Itoa(memoryByteCount))
	for _, version := range []string{"1.0.0", "2.0.0"} {
		sourceDir := filepath.Join(dir, "source-"+version)
		writeTestTree(t, filepath.Join(sourceDir, version), map[string]testFile{"a.yml": {version, 0644}})
		cmd, logs := startTestProcess(t, sourceDir, destDir, sharedDir)
		log, err := io.ReadAll(logs)
		if err != nil {
			t.Fatal(err)
		}
		if err := cmd.Wait(); err != nil {
			t.Fatalf("%s: %s\n%s", version, err, log)
		}
		if hashTestFile(t, filepath.Join(destDir, version, "models", "a.litertlm")) != hashTestFile(t, modelPath) {
			t.Fatalf("%s: the model changed\n%s", version, log)
		}
	}
	if !isTestLink(t, filepath.Join(destDir, "1.0.0", "models", "a.litertlm"), filepath.Join(destDir, "2.0.0", "models", "a.litertlm")) {
		t.Fatal("the unchanged model was copied")
	}
}

func hashTestFile(t *testing.T, path string) string {
	t.Helper()
	file, err := os.Open(path)
	if err != nil {
		t.Fatal(err)
	}
	defer file.Close()
	hash := sha256.New()
	if _, err := io.Copy(hash, file); err != nil {
		t.Fatal(err)
	}
	return string(hash.Sum(nil))
}
