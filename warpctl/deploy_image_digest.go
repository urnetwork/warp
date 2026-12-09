package main

// A deploy pins the version's image by its content digest (IMAGE-DIGESTS.md).
// The digest comes from the build that published the image, never from the
// registry: the registry is only checked against it, and every tag the deploy
// sets and every record it writes names the pinned content.

import (
	"crypto/sha256"
	"errors"
	"fmt"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/warp/warpctl/dynamo"
)

// The digest a deploy pins (--image-digest). It is required, except by the
// future-image preflight, which runs before the image exists and so takes
// none.
func deployImageDigest(opts docopt.Opts, futureImagePreflight bool) (string, error) {
	imageDigest, _ := opts.String("--image-digest")
	if futureImagePreflight {
		if imageDigest != "" {
			return "", errors.New("--allow-missing-image checks no image, so it takes no --image-digest")
		}
		return "", nil
	}
	if imageDigest == "" {
		return "", errors.New(
			"warpctl deploy needs --image-digest=sha256:<64 hex>, the digest of the version's image as its build recorded it " +
				"(warpctl/IMAGE-DIGESTS.md); nothing was deployed",
		)
	}
	if err := dynamo.CheckImageDigest(imageDigest); err != nil {
		return "", fmt.Errorf("--image-digest has %w; nothing was deployed", err)
	}
	return imageDigest, nil
}

// Reads the image index the registry serves for imageName, byte for byte, and
// refuses unless its sha256 is the pinned digest: a tag that moved since the
// build is refused before any tag or record changes.
func verifyRegistryImageDigest(imageName string, imageDigest string, dir string) error {
	cmd := docker("buildx", "imagetools", "inspect", "--raw", imageName)
	cmd.Dir = dir
	// the index itself stays out of the log
	out, err := outAndLogWithoutOutput(cmd)
	if err != nil {
		return fmt.Errorf("cannot verify versioned deployment image: %w", err)
	}
	registryDigest := fmt.Sprintf("sha256:%x", sha256.Sum256(out))
	if registryDigest != imageDigest {
		return fmt.Errorf(
			"versioned deployment image %s is %s in the registry, not the pinned %s; refusing to deploy, nothing was changed",
			imageName,
			registryDigest,
			imageDigest,
		)
	}
	return nil
}
