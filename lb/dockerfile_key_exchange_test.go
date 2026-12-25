package main

import (
	"os"
	"regexp"
	"strings"
	"testing"
)

// warpctl's generated config offers the hybrid X25519MLKEM768 first
// (warpctl/nginx_ecdh_curve_test.go), and nginx refuses to start with a group
// its OpenSSL does not know; OpenSSL 3.5 is the first that knows this one.
// Both stages must build on one base pinned by digest, and the image build
// must load the group in the built nginx, so a base without OpenSSL 3.5 fails
// the build instead of the lb.
func TestDockerfileBuildsNginxWithHybridKeyExchange(t *testing.T) {
	dockerfileBytes, err := os.ReadFile("Dockerfile")
	if err != nil {
		t.Fatal(err)
	}
	dockerfile := string(dockerfileBytes)

	pinnedBase := regexp.MustCompile(`(?m)^ARG UBUNTU_IMAGE=ubuntu:[0-9]+\.[0-9]+@sha256:[0-9a-f]{64}$`)
	if !pinnedBase.MatchString(dockerfile) {
		t.Error("Dockerfile does not pin its Ubuntu base by digest in ARG UBUNTU_IMAGE")
	}
	stages := regexp.MustCompile(`(?m)^FROM\s+(\S+)`).FindAllStringSubmatch(dockerfile, -1)
	if len(stages) != 2 {
		t.Fatalf("Dockerfile has %d stages, want the build and runtime stages", len(stages))
	}
	for _, stage := range stages {
		if stage[1] != "${UBUNTU_IMAGE}" {
			t.Errorf("Dockerfile stage is FROM %s, want the pinned ${UBUNTU_IMAGE}", stage[1])
		}
	}

	for _, requiredPart := range []string{
		"ssl_ecdh_curve X25519MLKEM768;",
		"nginx -t -c /tmp/hybrid-group-check.conf",
	} {
		if !strings.Contains(dockerfile, requiredPart) {
			t.Errorf("Dockerfile omits the hybrid key exchange build check %q", requiredPart)
		}
	}
}
