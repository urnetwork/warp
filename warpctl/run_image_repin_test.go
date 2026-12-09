package main

import (
	"slices"
	"testing"

	"github.com/coreos/go-semver/semver"
)

// A record that re-pins the version a block runs to other content is a new
// target: the block deploys the newly pinned image.
func TestRunWorkerDeploysVersionRepinnedToOtherImage(t *testing.T) {
	imageRef := "fixture/test-api@" + pinRunImageDigest
	result := runPinnedImageWorker(t,
		map[string]map[string]string{"version": {"S": "2.0.0"}, "image-digest": {"S": pinRunImageDigest}},
		func(pulled string) string { return " " + pulled },
		func(worker *RunWorker) {
			worker.deployedVersion = semver.New("2.0.0")
			worker.deployedImageDigest = pinRunOtherImageDigest
		},
	)
	if !slices.Equal(result.pulls, []string{imageRef}) || len(result.runs) != 1 {
		t.Fatalf("pulls %v, runs %d; want the re-pinned %s started once\n%s", result.pulls, len(result.runs), imageRef, result.log)
	}
}
