
NGINX_COMMIT := 11d11b5f0d3d8ace5215e1a77918e9dc219ce7db
NGINX_SOURCE_SHA256 := dbc96585a7ddc6f3c3a8faae9487ecdf5ad4e1e2eeb77a8b26e69d935434c9de
NGINX_LOCAL_PREFIX := $(CURDIR)/build/nginx-local
NGINX_PERF_PREFIX := $(CURDIR)/build/nginx-perf
NGINX_SOURCE_DIR := build/nginx-local-source
# The pinned source's archive when one is already on this machine, used in
# place of the download and held to the same checksum.
NGINX_LOCAL_TARBALL ?=
# OpenSSL's compiler and linker flags, for a host whose headers are off the
# default path, e.g. NGINX_LOCAL_CC_OPT=-I/opt/homebrew/opt/openssl@3/include
# NGINX_LOCAL_LD_OPT=-L/opt/homebrew/opt/openssl@3/lib. nginx_perf takes
# pkg-config's unless they are given.
NGINX_LOCAL_CC_OPT ?=
NGINX_LOCAL_LD_OPT ?=
# nginx_local's modules beside stream: ssl, realip, stream ssl and ssl_preread
# for the SNI split. nginx_perf sets its own.
NGINX_SSL_FLAGS = --with-http_ssl_module --with-http_realip_module --with-stream_ssl_module --with-stream_ssl_preread_module --with-cc-opt="$(NGINX_LOCAL_CC_OPT)" --with-ld-opt="$(NGINX_LOCAL_LD_OPT)"

.PHONY: all clean build nginx_local nginx_perf warp_build warp_build_image

all: clean build

clean:
	rm -rf build

build:
	env GOOS=linux GOARCH=arm64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/linux/arm64/
	env GOOS=linux GOARCH=amd64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/linux/amd64/
	env GOOS=darwin GOARCH=arm64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/darwin/arm64/
	env GOOS=darwin GOARCH=amd64 go build -ldflags "-X main.Version=${WARP_VERSION}" -o build/darwin/amd64/

# Build the exact NGINX source used by the load-balancer image for local
# configuration, UDP upstream PROXY protocol v2 and SNI split tests: ssl,
# realip, stream ssl and ssl_preread for §13.4's split (TLS-M5-02), whose tests
# take this binary as NGINX_SPLIT_BINARY. The split's modules need OpenSSL's
# headers, which this build used to avoid, so it checks for them first and
# stops with what to install. It still needs no PCRE or zlib: the rewrite and
# gzip modules stay out.
nginx_local: $(NGINX_LOCAL_PREFIX)/sbin/nginx
	"$(NGINX_LOCAL_PREFIX)/sbin/nginx" -V

# The carrier baseline terminates TLS in the pinned nginx. Its binary and
# build directory are separate from nginx_local's.
nginx_perf: $(NGINX_PERF_PREFIX)/sbin/nginx
	"$<" -V

$(NGINX_PERF_PREFIX)/sbin/nginx: NGINX_LOCAL_PREFIX := $(NGINX_PERF_PREFIX)
$(NGINX_PERF_PREFIX)/sbin/nginx: NGINX_SOURCE_DIR := build/nginx-perf-source
$(NGINX_PERF_PREFIX)/sbin/nginx: NGINX_LOCAL_CC_OPT = $(shell pkg-config --cflags openssl 2>/dev/null)
$(NGINX_PERF_PREFIX)/sbin/nginx: NGINX_LOCAL_LD_OPT = $(shell pkg-config --libs-only-L openssl 2>/dev/null)
$(NGINX_PERF_PREFIX)/sbin/nginx: NGINX_SSL_FLAGS = --with-http_ssl_module --with-cc-opt="$(NGINX_LOCAL_CC_OPT)" --with-ld-opt="$(NGINX_LOCAL_LD_OPT)"

# Both builds' ssl modules need OpenSSL's headers, so a host with a compiler
# checks for them first and stops with what to install. Without a compiler,
# configure is what stops.
$(NGINX_LOCAL_PREFIX)/sbin/nginx $(NGINX_PERF_PREFIX)/sbin/nginx: Makefile
	mkdir -p $(NGINX_SOURCE_DIR)
	@if command -v $${CC:-cc} >/dev/null 2>&1; then \
		printf '#include <openssl/ssl.h>\nint main(void) { return OPENSSL_init_ssl(0, NULL) == 0; }\n' > $(NGINX_SOURCE_DIR)/openssl-check.c; \
		$${CC:-cc} $(NGINX_LOCAL_CC_OPT) -c -o $(NGINX_SOURCE_DIR)/openssl-check.o $(NGINX_SOURCE_DIR)/openssl-check.c 2>/dev/null || { \
			echo "nginx_local builds ssl, realip and ssl_preread for the SNI split, and nginx_perf builds ssl, which need OpenSSL's headers, and none were found." >&2; \
			echo "Install them (Debian: libssl-dev; macOS: brew install openssl@3), and pass their path where it is not the compiler's default:" >&2; \
			echo "  make nginx_local NGINX_LOCAL_CC_OPT=-I/opt/homebrew/opt/openssl@3/include NGINX_LOCAL_LD_OPT=-L/opt/homebrew/opt/openssl@3/lib" >&2; \
			exit 1; }; \
	fi
	@if [ -n "$(NGINX_LOCAL_TARBALL)" ]; then \
		cp "$(NGINX_LOCAL_TARBALL)" $(NGINX_SOURCE_DIR)/nginx.tar.gz; \
	else \
		curl --fail --location --retry 3 \
			--output $(NGINX_SOURCE_DIR)/nginx.tar.gz \
			"https://codeload.github.com/nginx/nginx/tar.gz/$(NGINX_COMMIT)"; \
	fi
	@if command -v sha256sum >/dev/null 2>&1; then \
		printf '%s  %s\n' "$(NGINX_SOURCE_SHA256)" $(NGINX_SOURCE_DIR)/nginx.tar.gz | sha256sum -c -; \
	elif command -v shasum >/dev/null 2>&1; then \
		printf '%s  %s\n' "$(NGINX_SOURCE_SHA256)" $(NGINX_SOURCE_DIR)/nginx.tar.gz | shasum -a 256 -c -; \
	else \
		printf '%s\n' 'NGINX source verification requires sha256sum or shasum' >&2; \
		exit 127; \
	fi
	rm -rf $(NGINX_SOURCE_DIR)/nginx "$(NGINX_LOCAL_PREFIX)"
	mkdir -p $(NGINX_SOURCE_DIR)/nginx
	tar --extract --gzip \
		--file $(NGINX_SOURCE_DIR)/nginx.tar.gz \
		--directory $(NGINX_SOURCE_DIR)/nginx \
		--strip-components=1
	cd $(NGINX_SOURCE_DIR)/nginx && ./auto/configure \
		--build="urnetwork-$(NGINX_COMMIT)" \
		--prefix="$(NGINX_LOCAL_PREFIX)" \
		--with-stream $(NGINX_SSL_FLAGS) \
		--without-http_rewrite_module \
		--without-http_gzip_module
	$(MAKE) -C $(NGINX_SOURCE_DIR)/nginx
	$(MAKE) -C $(NGINX_SOURCE_DIR)/nginx install

warp_build:
	@echo "warp_build must be run through warpctl build so govulncheck gates image publication." >&2
	@false

warp_build_image:
	# generate the config
	mkdir -p build/${WARP_ENV}/nginx.conf
	warpctl lb create-config ${WARP_ENV} --out=build/${WARP_ENV}/nginx.conf;
	echo "{\"version\":\"${WARP_VERSION}\",\"status\":\"ok\"}" > build/${WARP_ENV}/status.json
	# build the units for reference
	mkdir -p build/${WARP_ENV}/systemd
	warpctl service create-units ${WARP_ENV} --out=build/${WARP_ENV}/systemd;

	# --no-cache to always regenerate the encryption data
	# --progress=plain to Dockerfile command output
	docker buildx build --progress=plain \
		--build-arg warp_env=${WARP_ENV} \
		--platform linux/arm64/v8,linux/amd64 \
		-t ${WARP_DOCKER_NAMESPACE}/${WARP_DOCKER_IMAGE}:${WARP_DOCKER_VERSION} \
		--provenance=mode=max \
		--sbom=true \
		--no-cache \
		--push \
		.
