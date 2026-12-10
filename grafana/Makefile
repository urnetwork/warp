
.PHONY: all clean build warp_build warp_build_image

# BuildKit writes the digest of the image index it pushed here. A release
# sets WARP_DOCKER_METADATA_FILE and checks that digest against the index the
# registry then serves (build repo, all/release-checkpoints.zsh).
WARP_DOCKER_METADATA_FILE ?= build/image-metadata.json

all: clean build

clean:
	rm -rf build

build:
	env GOOS=linux GOARCH=arm64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/linux/arm64/
	env GOOS=linux GOARCH=amd64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/linux/amd64/

warp_build:
	@echo "warp_build must be run through warpctl build so govulncheck gates image publication." >&2
	@false

warp_build_image:

	# --progress=plain to Dockerfile command output
	docker buildx build --progress=plain \
		--build-arg warp_env=${WARP_ENV} \
	--platform linux/arm64/v8,linux/amd64 \
	-t ${WARP_DOCKER_NAMESPACE}/${WARP_DOCKER_IMAGE}:${WARP_DOCKER_VERSION} \
	--metadata-file "$(WARP_DOCKER_METADATA_FILE)" \
	--no-cache \
	--push \
	.
