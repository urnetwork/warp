package warp

import (
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
)

// The images a warp release builds start only from base images pinned by
// digest, so a swapped base cannot enter a release, and every image Makefile
// has BuildKit write the digest of the index it pushed, which the release
// checks against the registry (build repo, all/release-checkpoints.zsh).
// Test fixtures (testdata) build no release image.

var digestPinnedImagePattern = regexp.MustCompile(`@sha256:[0-9a-f]{64}$`)

// Every file named Dockerfile or Makefile in the repository outside testdata,
// by path.
func releaseBuildFiles(t *testing.T, name string) map[string]string {
	t.Helper()
	files := map[string]string{}
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() && (entry.Name() == ".git" || entry.Name() == "testdata" || entry.Name() == "node_modules") {
			return filepath.SkipDir
		}
		if entry.Type().IsRegular() && entry.Name() == name {
			data, err := os.ReadFile(path)
			if err != nil {
				return err
			}
			files[path] = string(data)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	return files
}

func TestReleaseDockerfilesPinTheirBaseImagesByDigest(t *testing.T) {
	dockerfiles := releaseBuildFiles(t, "Dockerfile")
	if len(dockerfiles) == 0 {
		t.Fatal("found no Dockerfile")
	}
	argPattern := regexp.MustCompile(`^ARG\s+([A-Za-z_][A-Za-z0-9_]*)=(\S+)`)
	for path, dockerfile := range dockerfiles {
		args := map[string]string{}
		stages := map[string]bool{}
		for _, line := range strings.Split(dockerfile, "\n") {
			line = strings.TrimSpace(line)
			if match := argPattern.FindStringSubmatch(line); match != nil {
				args[match[1]] = match[2]
				continue
			}
			fields := strings.Fields(line)
			if len(fields) < 2 || !strings.EqualFold(fields[0], "FROM") {
				continue
			}
			fields = fields[1:]
			for 0 < len(fields) && strings.HasPrefix(fields[0], "--") {
				fields = fields[1:]
			}
			if len(fields) == 0 {
				t.Errorf("%s: FROM without an image: %q", path, line)
				continue
			}
			image := fields[0]
			if !stages[image] {
				if name, ok := strings.CutPrefix(image, "$"); ok {
					image = args[strings.Trim(name, "{}")]
				}
				if !digestPinnedImagePattern.MatchString(image) {
					t.Errorf("%s: base image %q is not pinned by digest (%q)", path, image, line)
				}
			}
			// a later FROM may start from this stage
			if 3 <= len(fields) && strings.EqualFold(fields[1], "AS") {
				stages[fields[2]] = true
			}
		}
	}
}

func TestReleaseMakefilesRecordThePushedImageDigest(t *testing.T) {
	makefiles := releaseBuildFiles(t, "Makefile")
	imageMakefiles := 0
	for path, makefile := range makefiles {
		if !strings.Contains(makefile, "docker buildx build") {
			continue
		}
		imageMakefiles++
		if !strings.Contains(makefile, "\nWARP_DOCKER_METADATA_FILE ?= build/image-metadata.json\n") {
			t.Errorf("%s: no default WARP_DOCKER_METADATA_FILE", path)
		}
		if strings.Count(makefile, "docker buildx build") != strings.Count(makefile, `--metadata-file "$(WARP_DOCKER_METADATA_FILE)"`) {
			t.Errorf("%s: a docker buildx build does not write --metadata-file \"$(WARP_DOCKER_METADATA_FILE)\"", path)
		}
	}
	if imageMakefiles == 0 {
		t.Fatal("found no image Makefile")
	}
}
