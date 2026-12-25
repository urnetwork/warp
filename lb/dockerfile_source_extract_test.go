package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// The image is built for linux/amd64 and linux/arm64 on an arm64 machine, so
// the amd64 stages run under emulation. Ubuntu 26.04's GNU tar
// (1.35+dfsg-4ubuntu0.4) extracts through a syscall that this emulation
// answers with ENOSYS: "Cannot mkdir: Function not implemented" for every
// directory below the top one. That stopped the first multi-arch build of the
// 26.04 image at its amd64 nginx-build stage, after the arm64 stage had passed.
// libarchive's bsdtar extracts there, so the build stage installs
// libarchive-tools and extracts the checksum-verified nginx source with
// bsdtar, and no GNU tar extracts in that stage.
func TestDockerfileExtractsNginxSourceWithBsdtar(t *testing.T) {
	dockerfileBytes, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(dockerfileBytes)

	// the nginx-build stage: from its FROM to the next one
	stageStarts := regexp.MustCompile(`(?m)^FROM\s`).FindAllStringIndex(dockerfile, -1)
	if len(stageStarts) != 2 {
		t.Fatalf("Dockerfile has %d stages, want the build and runtime stages", len(stageStarts))
	}
	buildStage := dockerfile[stageStarts[0][0]:stageStarts[1][0]]
	if !strings.Contains(buildStage, " AS nginx-build") {
		t.Fatal("the first stage is not nginx-build")
	}
	// Dockerfile line continuations joined, so each RUN reads as one command
	buildStage = regexp.MustCompile(`\\\n\s*`).ReplaceAllString(buildStage, " ")

	if !regexp.MustCompile(`(?m)^RUN apt-get update .*apt-get install -y --no-install-recommends .*\blibarchive-tools\b`).MatchString(buildStage) {
		t.Error("the nginx-build stage does not install libarchive-tools (bsdtar)")
	}
	gnuTarExtract := regexp.MustCompile(`(^|[\s;&|(])tar\s+(-[A-Za-z]*x|--extract|x[A-Za-z]*f)`)
	for _, line := range strings.Split(buildStage, "\n") {
		if gnuTarExtract.MatchString(line) {
			t.Errorf("the nginx-build stage extracts with GNU tar, which fails under amd64 emulation: %q", strings.TrimSpace(line))
		}
	}

	extract := "bsdtar -xf nginx.tar.gz -C nginx --strip-components 1"
	verify := `echo "${NGINX_SOURCE_SHA256}  nginx.tar.gz" | sha256sum --check --strict`
	extractAt := strings.Index(buildStage, extract)
	verifyAt := strings.Index(buildStage, verify)
	if extractAt < 0 {
		t.Errorf("the nginx-build stage does not extract the source with %q", extract)
	}
	if verifyAt < 0 || (extractAt >= 0 && extractAt < verifyAt) {
		t.Error("the nginx-build stage must verify the source checksum before it extracts the source")
	}
}
