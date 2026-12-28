package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"crypto/rand"
	"encoding/json"
	"io"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
)

// Builds both architectures from `work`, which holds the
// Dockerfile and the config trees, into a local archive. It returns each
// architecture's layer digests, first layer first, and a reader of the archive's
// blobs. The docker context is the release host's, desktop-linux, or
// WARP_TEST_DOCKER_CONTEXT; buildx itself reads BUILDX_BUILDER.
func buildTestConfigImage(t *testing.T, work string) (map[string][]string, func(string) []byte) {
	t.Helper()
	for _, arch := range []string{"amd64", "arm64"} {
		p := filepath.Join(work, "build/linux", arch, "config-updater")
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte("synthetic "+arch+" executable"), 0755); err != nil {
			t.Fatal(err)
		}
	}
	dockerContext := os.Getenv("WARP_TEST_DOCKER_CONTEXT")
	if dockerContext == "" {
		dockerContext = "desktop-linux"
	}
	output := filepath.Join(t.TempDir(), "image.tar")
	cmd := exec.Command("docker", "--context", dockerContext, "buildx", "build", "--progress=plain", "--platform=linux/arm64/v8,linux/amd64", "--build-arg=warp_env=main", "--no-cache", "--provenance=false", "--output=type=oci,dest="+output, work)
	if out, err := cmd.CombinedOutput(); err != nil {
		t.Fatalf("local dual-architecture build: %v\n%s", err, out)
	}
	f, err := os.Open(output)
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	blobs := map[string][]byte{}
	reader := tar.NewReader(f)
	for {
		h, err := reader.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		blobs[h.Name], err = io.ReadAll(reader)
		if err != nil {
			t.Fatal(err)
		}
	}
	type descriptor struct {
		Digest   string
		Platform struct{ Architecture string }
	}
	type manifest struct {
		Manifests []descriptor
		Layers    []descriptor
	}
	decode := func(data []byte) manifest {
		var m manifest
		if err := json.Unmarshal(data, &m); err != nil {
			t.Fatal(err)
		}
		return m
	}
	blob := func(digest string) []byte { return blobs["blobs/"+strings.Replace(digest, ":", "/", 1)] }
	index := decode(blobs["index.json"])
	// OCI exporters may wrap the architecture index in another index.
	if len(index.Manifests) == 1 {
		index = decode(blob(index.Manifests[0].Digest))
	}
	layersByArchitecture := map[string][]string{}
	for _, d := range index.Manifests {
		if d.Platform.Architecture != "amd64" && d.Platform.Architecture != "arm64" {
			continue
		}
		layers := []string{}
		for _, layer := range decode(blob(d.Digest)).Layers {
			layers = append(layers, layer.Digest)
		}
		if len(layers) == 0 {
			t.Fatal("image has no layers")
		}
		layersByArchitecture[d.Platform.Architecture] = layers
	}
	if len(layersByArchitecture) != 2 {
		t.Fatalf("missing architectures: %v", layersByArchitecture)
	}
	return layersByArchitecture, blob
}

func openTestLayer(t *testing.T, layer []byte) *tar.Reader {
	t.Helper()
	if len(layer) > 2 && layer[0] == 0x1f && layer[1] == 0x8b {
		gz, err := gzip.NewReader(bytes.NewReader(layer))
		if err != nil {
			t.Fatal(err)
		}
		return tar.NewReader(gz)
	}
	return tar.NewReader(bytes.NewReader(layer))
}

// Exercise the real recipe with a small, synthetic tree, never production
// config or registry publication. Opt in because Docker and network access
// for the frontend image are required.
func TestConfigImageSharesCompleteTreeAcrossArchitectures(t *testing.T) {
	if os.Getenv("WARP_TEST_CONFIG_IMAGE") != "1" {
		t.Skip("set WARP_TEST_CONFIG_IMAGE=1 to run the local Docker integration test")
	}
	work := t.TempDir()
	dockerfile, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(work, "Dockerfile"), dockerfile, 0644); err != nil {
		t.Fatal(err)
	}
	files := map[string][]byte{
		"1.0.0/arindb/1.0.0/arin.mmdb":         []byte("historical database"),
		"1.0.0/arindb/2.0.0/arin.mmdb":         bytes.Repeat([]byte("latest database\n"), 262144),
		"1.0.0/arindb/2.0.0/arin-old.mmdb":     []byte("protected previous database"),
		"1.0.0/arindb/2.0.0/manifest.json":     []byte("latest manifest"),
		"1.0.0/arindb/2.0.0/manifest-old.json": []byte("previous manifest"),
		"1.0.0/mmdb/1.0.0/geolite2.mmdb":       []byte("geo database"),
		"1.0.0/private.yml":                    []byte("synthetic private config"),
	}
	// A directory COPY must retain archive files, as the old directory ADD
	// did; neither may unpack an archive nested inside that directory.
	var archive bytes.Buffer
	tw := tar.NewWriter(&archive)
	if err := tw.WriteHeader(&tar.Header{Name: "unexpected-extracted-file", Mode: 0644, Size: 3}); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write([]byte("tar")); err != nil {
		t.Fatal(err)
	}
	if err := tw.Close(); err != nil {
		t.Fatal(err)
	}
	files["1.0.0/nested.tar"] = archive.Bytes()
	for name, content := range files {
		p := filepath.Join(work, "build/main/config", name)
		if err := os.MkdirAll(filepath.Dir(p), 0755); err != nil {
			t.Fatal(err)
		}
		mode := os.FileMode(0644)
		if strings.HasSuffix(name, "private.yml") {
			mode = 0600
		}
		if err := os.WriteFile(p, content, mode); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(work, "build/main/shared"), 0755); err != nil {
		t.Fatal(err)
	}
	layersByArchitecture, blob := buildTestConfigImage(t, work)
	configLayer := ""
	for _, layers := range layersByArchitecture {
		last := layers[len(layers)-1]
		if configLayer != "" && configLayer != last {
			t.Fatalf("config layer differs between architectures: %s and %s", configLayer, last)
		}
		configLayer = last
	}
	layer := blob(configLayer)
	tr := openTestLayer(t, layer)
	seen := map[string]bool{}
	for {
		h, err := tr.Next()
		if err == io.EOF {
			break
		}
		if err != nil {
			t.Fatal(err)
		}
		if h.Typeflag != tar.TypeReg {
			continue
		}
		rel := strings.TrimPrefix(h.Name, "root/config/")
		want, ok := files[rel]
		if !ok {
			t.Fatalf("unexpected config layer file %q", h.Name)
		}
		got, err := io.ReadAll(tr)
		if err != nil || !bytes.Equal(got, want) {
			t.Fatalf("content changed for %s: %v", rel, err)
		}
		mode := int64(0644)
		if strings.HasSuffix(rel, "private.yml") {
			mode = 0600
		}
		if h.Mode != mode {
			t.Fatalf("mode changed for %s: %04o, want %04o", rel, h.Mode, mode)
		}
		seen[rel] = true
	}
	if len(seen) != len(files) {
		t.Fatalf("retained %d files, want %d", len(seen), len(files))
	}
	t.Logf("both architectures share complete config layer %s (%d compressed bytes)", configLayer, len(layer))
}

// A host pulls and stores a layer again when its bytes or the layers under it
// change. The models' layer has none under it and must be the same bytes in the
// next config version, whose files a new checkout gave new times. A model that
// did change must arrive with its new content, also when it has the same size.
func TestConfigImageKeepsModelsLayer(t *testing.T) {
	if os.Getenv("WARP_TEST_CONFIG_IMAGE") != "1" {
		t.Skip("set WARP_TEST_CONFIG_IMAGE=1 to run the local Docker integration test")
	}
	makefile, err := filepath.Abs("Makefile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	// one build directory for all versions, as on the release host
	work := t.TempDir()
	if err := os.WriteFile(filepath.Join(work, "Dockerfile"), dockerfile, 0644); err != nil {
		t.Fatal(err)
	}
	model := make([]byte, 3*1024*1024)
	if _, err := rand.Read(model); err != nil {
		t.Fatal(err)
	}
	build := func(version string, files map[string]testFile) (string, map[string]string) {
		t.Helper()
		configHome := t.TempDir()
		writeTestTree(t, configHome, files)
		cmd := exec.Command("make", "-C", work, "-f", makefile, "warp_config_tree")
		cmd.Env = append(os.Environ(), "WARP_ENV=main", "WARP_VERSION="+version, "WARP_CONFIG_HOME="+configHome, "WARP_CONFIG_RESTART=no")
		if out, err := cmd.CombinedOutput(); err != nil {
			t.Fatalf("make: %v\n%s", err, out)
		}
		layersByArchitecture, blob := buildTestConfigImage(t, work)
		modelsLayer := layersByArchitecture["amd64"][0]
		if other := layersByArchitecture["arm64"][0]; other != modelsLayer {
			t.Fatalf("%s: the models' layer differs between architectures: %s and %s", version, modelsLayer, other)
		}
		contents := map[string]string{}
		reader := openTestLayer(t, blob(modelsLayer))
		for {
			h, err := reader.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				t.Fatal(err)
			}
			if h.Typeflag != tar.TypeReg {
				continue
			}
			content, err := io.ReadAll(reader)
			if err != nil {
				t.Fatal(err)
			}
			contents[h.Name] = string(content)
		}
		return modelsLayer, contents
	}
	files := map[string]testFile{
		"main/settings.yml":              {"version: 1\n", 0644},
		"all/shared.yml":                 {"shared: true\n", 0644},
		"all/models/1.0.0/a.litertlm":    {string(model), 0644},
		"all/models/1.0.0/manifest.json": {`{"size":1}`, 0644},
	}
	first, contents := build("1.0.0", files)
	if len(contents) != 2 || contents["shared/models/1.0.0/a.litertlm"] != string(model) || contents["shared/models/1.0.0/manifest.json"] != `{"size":1}` {
		t.Fatalf("the first layer holds %d files, want the two of the models' folder", len(contents))
	}

	files["main/settings.yml"] = testFile{"version: 2\n", 0644}
	if second, _ := build("1.0.1", files); second != first {
		t.Errorf("the models' layer changed with the config version: %s and %s", first, second)
	}

	files["all/models/1.0.0/manifest.json"] = testFile{`{"size":2}`, 0644}
	if _, contents := build("1.0.2", files); contents["shared/models/1.0.0/manifest.json"] != `{"size":2}` {
		t.Errorf("a changed file has its old content in the image: %q", contents["shared/models/1.0.0/manifest.json"])
	}
}
