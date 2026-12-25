package main

import (
	"fmt"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Release wrappers may use umask 077 to protect logs and credentials. The
// configuration resource tree must still retain the reviewed source modes,
// including restrictive modes, rather than inheriting that wrapper's mask.
func TestWarpConfigTreePreservesModesUnderPrivateUmask(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	makefile, err := filepath.Abs("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	for _, mask := range []string{"077", "022"} {
		t.Run(mask, func(t *testing.T) {
			source, work := t.TempDir(), t.TempDir()
			dirs := map[string]os.FileMode{"main": 0755, "main/nested": 0770, "all": 0700, "all/shared": 0750}
			for _, name := range []string{"main", "main/nested", "all", "all/shared"} {
				p := filepath.Join(source, name)
				if err := os.Mkdir(p, 0700); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, dirs[name]); err != nil {
					t.Fatal(err)
				}
			}
			files := map[string]os.FileMode{"main/settings.yml": 0644, "main/nested/private.yml": 0600, "main/nested/reader.yml": 0640, "all/shared/resource.bin": 0444}
			for name, mode := range files {
				p := filepath.Join(source, name)
				if err := os.WriteFile(p, []byte(name), 0600); err != nil {
					t.Fatal(err)
				}
				if err := os.Chmod(p, mode); err != nil {
					t.Fatal(err)
				}
			}
			cmd := exec.Command("sh", "-c", "umask \"$1\"; shift; exec make \"$@\"", "mode-test", mask,
				"-C", work, "-f", makefile, "warp_config_tree")
			cmd.Env = append(os.Environ(), "WARP_ENV=main", "WARP_VERSION=1.2.3", "WARP_CONFIG_HOME="+source, "WARP_CONFIG_RESTART=no")
			if out, err := cmd.CombinedOutput(); err != nil {
				t.Fatalf("make: %v\n%s", err, out)
			}
			tree := filepath.Join(work, "build/main/config/1.2.3")
			for name, mode := range files {
				rel := strings.SplitN(name, "/", 2)[1]
				for _, p := range []string{filepath.Join(source, name), filepath.Join(tree, rel)} {
					info, err := os.Stat(p)
					if err != nil {
						t.Fatal(err)
					}
					if info.Mode().Perm() != mode {
						t.Errorf("%s mode %04o, want %04o", p, info.Mode().Perm(), mode)
					}
					data, err := os.ReadFile(p)
					if err != nil || string(data) != name {
						t.Fatalf("content changed: %s: %v", p, err)
					}
				}
			}
			for rel, mode := range map[string]os.FileMode{".": 0755, "nested": 0770, "shared": 0750, "config-updater.yml": 0644} {
				info, err := os.Stat(filepath.Join(tree, rel))
				if err != nil {
					t.Fatal(err)
				}
				if info.Mode().Perm() != mode {
					t.Error(fmt.Sprintf("%s mode %04o, want %04o", rel, info.Mode().Perm(), mode))
				}
			}
		})
	}
}

// The Makefile's warp_config_tree target assembles the config tree the image
// carries. It adds config-updater.yml only for WARP_CONFIG_RESTART=no, and
// removes it otherwise, so the build decides the restart behavior, not a file
// that happens to sit in the config repo. It runs from a scratch dir so the
// source tree's build/ stays untouched.
func TestWarpConfigTreeMarksRestartOnlyWhenAsked(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	makefile, err := filepath.Abs("Makefile")
	if err != nil {
		t.Fatal(err)
	}

	configHome := t.TempDir()
	for path, content := range map[string]string{
		"main/settings.yml":       "key: value\n",
		"main/nested/deep.yml":    "deep: true\n",
		"all/pro.yml":             "shared: true\n",
		"main/config-updater.yml": "restart: false\n", // must not survive a default build
	} {
		full := filepath.Join(configHome, path)
		if err := os.MkdirAll(filepath.Dir(full), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(full, []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}

	workDir := t.TempDir()
	version := "2026.9.25+1055000000"
	tree := filepath.Join(workDir, "build", "main", "config", version)

	run := func(restart string) {
		t.Helper()
		cmd := exec.Command("make", "-C", workDir, "-f", makefile, "warp_config_tree")
		cmd.Env = append(os.Environ(),
			"WARP_ENV=main",
			"WARP_VERSION="+version,
			"WARP_CONFIG_HOME="+configHome,
			"WARP_CONFIG_RESTART="+restart,
		)
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make warp_config_tree (WARP_CONFIG_RESTART=%q): %v\n%s", restart, err, out)
		}
	}
	marker := func() (string, bool) {
		t.Helper()
		data, err := os.ReadFile(filepath.Join(tree, "config-updater.yml"))
		if os.IsNotExist(err) {
			return "", false
		}
		if err != nil {
			t.Fatal(err)
		}
		return string(data), true
	}

	run("no")
	for _, rel := range []string{"settings.yml", "nested/deep.yml", "pro.yml"} {
		if _, err := os.Stat(filepath.Join(tree, rel)); err != nil {
			t.Errorf("config tree is missing %s: %v", rel, err)
		}
	}
	if content, ok := marker(); !ok || !strings.Contains(content, "restart: false") {
		t.Fatalf("WARP_CONFIG_RESTART=no: config-updater.yml = %q, %v; want restart: false", content, ok)
	}

	// the same work dir again: the target rebuilds the tree and drops the file
	run("yes")
	if content, ok := marker(); ok {
		t.Fatalf("WARP_CONFIG_RESTART=yes: config-updater.yml present: %q", content)
	}

	run("")
	if content, ok := marker(); ok {
		t.Fatalf("WARP_CONFIG_RESTART unset: config-updater.yml present: %q", content)
	}
}

// The models' folder goes to shared/, with each file's time set from its
// content: the same for a new checkout and another config version, and another
// one for other content of the same size.
func TestWarpConfigTreeMovesModelsToShared(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	makefile, err := filepath.Abs("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	work := t.TempDir()
	sharedDir := filepath.Join(work, "build/main/shared")
	// each run has a config checkout of its own, with new file times
	run := func(version string, umask string, files map[string]testFile) map[string]time.Time {
		t.Helper()
		configHome := t.TempDir()
		writeTestTree(t, configHome, files)
		cmd := exec.Command("sh", "-c", "umask \"$1\"; shift; exec make \"$@\"", "shared-test", umask,
			"-C", work, "-f", makefile, "warp_config_tree")
		cmd.Env = append(os.Environ(), "WARP_ENV=main", "WARP_VERSION="+version, "WARP_CONFIG_HOME="+configHome, "WARP_CONFIG_RESTART=")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make: %v\n%s", err, out)
		}
		checkTestTree(t, filepath.Join(work, "build/main/config", version), map[string]testFile{"settings.yml": files["main/settings.yml"]})
		checkTestMissing(t, filepath.Join(work, "build/main/config", version, "models"))
		info, err := os.Stat(sharedDir)
		if err != nil {
			t.Fatal(err)
		}
		if info.Mode().Perm() != 0755 {
			t.Errorf("shared has mode %s", info.Mode())
		}
		times := map[string]time.Time{}
		err = filepath.Walk(sharedDir, func(path string, info os.FileInfo, err error) error {
			if err == nil {
				times[strings.TrimPrefix(path, sharedDir)] = info.ModTime()
			}
			return err
		})
		if err != nil {
			t.Fatal(err)
		}
		return times
	}

	model, manifest := testFile{"model bytes", 0644}, testFile{`{"size":1}`, 0444}
	files := map[string]testFile{
		"main/settings.yml":                {"version: 1\n", 0644},
		"all/models/1.0.0+1/a.litertlm":    model,
		"all/models/1.0.0+1/manifest.json": manifest,
	}
	first := run("1.0.0+1", "022", files)
	checkTestTree(t, sharedDir, map[string]testFile{"models/1.0.0+1/a.litertlm": model, "models/1.0.0+1/manifest.json": manifest})

	files["main/settings.yml"] = testFile{"version: 2\n", 0644}
	second := run("1.0.0+2", "077", files)
	if !maps.EqualFunc(first, second, time.Time.Equal) {
		t.Errorf("times changed with the config version: %v and %v", first, second)
	}

	files["all/models/1.0.0+1/manifest.json"] = testFile{`{"size":2}`, 0444}
	third := run("1.0.0+3", "022", files)
	if manifestPath := "/models/1.0.0+1/manifest.json"; third[manifestPath].Equal(first[manifestPath]) {
		t.Error("a changed file of the same size has the time of the old one")
	}
	if modelPath := "/models/1.0.0+1/a.litertlm"; !third[modelPath].Equal(first[modelPath]) {
		t.Error("an unchanged file has a new time")
	}

	// a config without models leaves nothing of the build before it
	delete(files, "all/models/1.0.0+1/manifest.json")
	delete(files, "all/models/1.0.0+1/a.litertlm")
	files["all/shared.yml"] = files["main/settings.yml"]
	files["main/settings.yml"] = testFile{"version: 4\n", 0644}
	configHome := t.TempDir()
	writeTestTree(t, configHome, files)
	cmd := exec.Command("make", "-C", work, "-f", makefile, "warp_config_tree")
	cmd.Env = append(os.Environ(), "WARP_ENV=main", "WARP_VERSION=1.0.0+4", "WARP_CONFIG_HOME="+configHome, "WARP_CONFIG_RESTART=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make: %v\n%s", err, out)
	}
	checkTestTree(t, sharedDir, map[string]testFile{})
}

func TestWarpConfigTreeLeavesModelsOutOfCommunity(t *testing.T) {
	if _, err := exec.LookPath("make"); err != nil {
		t.Skip("make is not installed")
	}
	makefile, err := filepath.Abs("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	work, configHome := t.TempDir(), t.TempDir()
	files := map[string]testFile{"settings.yml": {"community: true\n", 0644}, "shared.yml": {"shared: true\n", 0644}}
	writeTestTree(t, filepath.Join(configHome, "community"), map[string]testFile{"settings.yml": files["settings.yml"]})
	writeTestTree(t, filepath.Join(configHome, "all"), map[string]testFile{
		"shared.yml":              files["shared.yml"],
		"models/1.0.0/a.litertlm": {"model bytes", 0644},
	})
	cmd := exec.Command("make", "-C", work, "-f", makefile, "warp_config_tree")
	cmd.Env = append(os.Environ(), "WARP_ENV=community", "WARP_VERSION=1.0.0", "WARP_CONFIG_HOME="+configHome, "WARP_CONFIG_RESTART=")
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("make: %v\n%s", err, out)
	}
	checkTestTree(t, filepath.Join(work, "build/community/config/1.0.0"), files)
	// the image copies this folder, so it stays, empty
	checkTestTree(t, filepath.Join(work, "build/community/shared"), map[string]testFile{})
}
