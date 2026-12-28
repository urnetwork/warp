
.PHONY: all clean build warp_build warp_build_image warp_config_tree

all: clean build

clean:
	rm -rf build

# the image has no libc, so the linux binaries are static
build:
	env CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/linux/arm64/
	env CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/linux/amd64/
	env GOOS=darwin GOARCH=arm64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/darwin/arm64/
	env GOOS=darwin GOARCH=amd64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/darwin/amd64/

warp_build:
	@echo "warp_build must be run through warpctl build so govulncheck gates image publication." >&2
	@false

# The config tree the image carries: the env's config with the shared all/
# files on top, under the version this build publishes.
#
# WARP_CONFIG_RESTART=no (`warpctl build --config_restart=no`) adds
# config-updater.yml, which tells the warpctl run worker that a running block
# takes this config at its next deploy instead of restarting for it, whatever
# its service version (holdConfigVersion in warpctl/run.go). A release passes
# it, since the rollout redeploys every block it can. Otherwise a new config
# version restarts running services, as it always has, and the file is absent.
#
# The models/ folder, several GB, goes to build/<env>/shared instead, which the
# image keeps in a layer of its own (see the Dockerfile). That layer must be the
# same bytes for the same files, or every host pulls and stores all models
# again, and a checkout gives files new times. So a file's time is set from its
# content. One fixed time would be unsafe: docker takes a file whose size and
# time did not change for the one it already has, and would put its old content
# into the image.
warp_config_tree:
	rm -rf build/${WARP_ENV}/config/${WARP_VERSION} build/${WARP_ENV}/shared
	mkdir -p build/${WARP_ENV}/config build/${WARP_ENV}/shared
	cp -pR ${WARP_CONFIG_HOME}/${WARP_ENV} build/${WARP_ENV}/config/${WARP_VERSION}
	cp -pR ${WARP_CONFIG_HOME}/all/* build/${WARP_ENV}/config/${WARP_VERSION}/
	rm -f build/${WARP_ENV}/config/${WARP_VERSION}/config-updater.yml
	if [ "${WARP_CONFIG_RESTART}" = "no" ]; then \
		printf '# written by warpctl build --config_restart=no\nrestart: false\n' \
			> build/${WARP_ENV}/config/${WARP_VERSION}/config-updater.yml; \
		chmod 0644 build/${WARP_ENV}/config/${WARP_VERSION}/config-updater.yml; \
	fi
	if [ -d build/${WARP_ENV}/config/${WARP_VERSION}/models ]; then \
		mv build/${WARP_ENV}/config/${WARP_VERSION}/models build/${WARP_ENV}/shared/models; \
	fi
	# the community hosts run providers, and nothing there serves the models
	if [ "${WARP_ENV}" = community ]; then rm -rf build/community/shared/models; fi
	chmod 0755 build/${WARP_ENV}/shared
	find build/${WARP_ENV}/shared -type f | while IFS= read -r path; do \
		sum=$$(cksum < "$$path") && sum=$${sum%% *} && \
		TZ=UTC touch -t $$(printf '%04d%02d%02d%02d%02d.%02d' \
			$$((1990 + sum / 29030400 % 30)) $$((1 + sum / 2419200 % 12)) $$((1 + sum / 86400 % 28)) \
			$$((sum / 3600 % 24)) $$((sum / 60 % 60)) $$((sum % 60))) "$$path" || exit 1; \
	done
	TZ=UTC find build/${WARP_ENV}/shared -type d -exec touch -t 199001010000 {} +

warp_build_image: warp_config_tree
	docker buildx build --progress=plain \
		--build-arg warp_env=${WARP_ENV} \
		--platform linux/arm64/v8,linux/amd64 \
		-t ${WARP_DOCKER_NAMESPACE}/${WARP_DOCKER_IMAGE}:${WARP_DOCKER_VERSION} \
		--no-cache \
		--push \
		.
