package main

// A deploy pins the version's image by its content digest, and the pin is
// signed (IMAGE-DIGESTS.md). The digest comes from the build that published
// the image, never from the registry: the registry is only checked against it,
// and every tag the deploy sets and every record it writes names the pinned
// content. The signature file comes with the digest, made by a key warpctl
// trusts (image_pin.go); the deploy checks it before it reads the registry,
// and every record carries it for the hosts to check again.

import (
	"crypto/sha256"
	"errors"
	"fmt"
	"io"
	"os"

	"github.com/docopt/docopt-go"
	"github.com/urnetwork/warp/warpctl/dynamo"
)

// The digest a deploy pins (--image-digest) and the pin's signature file
// (--image-signatures). Both are required, except by the future-image
// preflight, which runs before the image exists and so takes neither.
func deployImagePin(opts docopt.Opts, futureImagePreflight bool) (string, []byte, error) {
	imageDigest, _ := opts.String("--image-digest")
	imageSignaturesPath, _ := opts.String("--image-signatures")
	if futureImagePreflight {
		if imageDigest != "" || imageSignaturesPath != "" {
			return "", nil, errors.New("--allow-missing-image checks no image, so it takes no --image-digest or --image-signatures")
		}
		return "", nil, nil
	}
	if imageDigest == "" {
		return "", nil, errors.New(
			"warpctl deploy needs --image-digest=sha256:<64 hex>, the digest of the version's image as its build recorded it " +
				"(warpctl/IMAGE-DIGESTS.md); nothing was deployed",
		)
	}
	if err := dynamo.CheckImageDigest(imageDigest); err != nil {
		return "", nil, fmt.Errorf("--image-digest has %w; nothing was deployed", err)
	}
	if imageSignaturesPath == "" {
		return "", nil, errors.New(
			"warpctl deploy needs --image-signatures=<file>, the pin's signature file (warpctl/IMAGE-DIGESTS.md); nothing was deployed",
		)
	}
	imageSignatures, err := readImagePinSigsFile(imageSignaturesPath)
	if err != nil {
		return "", nil, fmt.Errorf("--image-signatures: %w; nothing was deployed", err)
	}
	return imageDigest, imageSignatures, nil
}

// Reads a signature file, refusing one over the size limit without reading
// the rest.
func readImagePinSigsFile(path string) ([]byte, error) {
	file, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer file.Close()
	sigs, err := io.ReadAll(io.LimitReader(file, imagePinSigsMaxSize+1))
	if err != nil {
		return nil, err
	}
	if imagePinSigsMaxSize < len(sigs) {
		return nil, fmt.Errorf("the signature file is over %d bytes", imagePinSigsMaxSize)
	}
	return sigs, nil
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
