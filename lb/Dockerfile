# Ubuntu 26.04 LTS ships OpenSSL 3.5, the first OpenSSL with the hybrid
# post-quantum key exchange X25519MLKEM768 that the generated config offers
# first (warpctl/config.go), and which a sidecar's own client requires
# (sidecar DESIGN §19, owner decision 821's answer 4; question
# sig-plan-lb-openssl). Ubuntu 24.04's OpenSSL 3.0 does not know it, and
# nginx refuses to start with that config; each stage refuses an older
# OpenSSL. Both stages use the official multi-arch index, pinned by digest
# like the nginx source below; change the tag and the digest together.
ARG UBUNTU_IMAGE=ubuntu:26.04@sha256:a8417def3fc37c2d8cf513fe69ef871d415a45a27847779fae461c5047710edd

FROM ${UBUNTU_IMAGE} AS nginx-build

# This is the first upstream nginx commit that can emit PROXY protocol v2 to
# UDP backends. Pin both the immutable commit and the downloaded source bytes;
# do not float on a branch, tag, package repository, or redirect target.
ARG NGINX_COMMIT=11d11b5f0d3d8ace5215e1a77918e9dc219ce7db
ARG NGINX_SOURCE_SHA256=dbc96585a7ddc6f3c3a8faae9487ecdf5ad4e1e2eeb77a8b26e69d935434c9de

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        build-essential \
        ca-certificates \
        curl \
        libarchive-tools \
        libpcre2-dev \
        libssl-dev \
        zlib1g-dev \
    && rm -rf /var/lib/apt/lists/* \
    && dpkg --compare-versions "$(dpkg-query --showformat='${Version}' --show libssl-dev)" ge 3.5

# The amd64 stages run under emulation on an arm64 build machine, where Ubuntu
# 26.04's GNU tar cannot extract ("Cannot mkdir: Function not implemented").
# libarchive's bsdtar can, so the verified source is extracted with it on both
# platforms (dockerfile_source_extract_test.go).
WORKDIR /src
RUN curl --fail --location --retry 3 \
        --output nginx.tar.gz \
        "https://codeload.github.com/nginx/nginx/tar.gz/${NGINX_COMMIT}" \
    && echo "${NGINX_SOURCE_SHA256}  nginx.tar.gz" | sha256sum --check --strict \
    && mkdir nginx \
    && bsdtar -xf nginx.tar.gz -C nginx --strip-components 1 \
    && rm nginx.tar.gz

WORKDIR /src/nginx
# §13.4's SNI split (W1) needs the stream module's ssl_preread and the http
# module's realip, beside ssl; lb/tls_split_test.go holds both this and
# nginx_local to them. The lb process makes /run/warp-lb before nginx starts.
RUN ./auto/configure \
        --build="urnetwork-${NGINX_COMMIT}" \
        --prefix=/etc/nginx \
        --sbin-path=/usr/sbin/nginx \
        --modules-path=/usr/lib/nginx/modules \
        --conf-path=/etc/nginx/nginx.conf \
        --error-log-path=/var/log/nginx/error.log \
        --http-log-path=/var/log/nginx/access.log \
        --pid-path=/run/nginx.pid \
        --lock-path=/run/nginx.lock \
        --http-client-body-temp-path=/var/cache/nginx/client_temp \
        --http-proxy-temp-path=/var/cache/nginx/proxy_temp \
        --http-fastcgi-temp-path=/var/cache/nginx/fastcgi_temp \
        --http-uwsgi-temp-path=/var/cache/nginx/uwsgi_temp \
        --http-scgi-temp-path=/var/cache/nginx/scgi_temp \
        --user=www-data \
        --group=www-data \
        --with-compat \
        --with-file-aio \
        --with-threads \
        --with-pcre-jit \
        --with-http_ssl_module \
        --with-http_v2_module \
        --with-http_v3_module \
        --with-http_realip_module \
        --with-http_stub_status_module \
        --with-http_gzip_static_module \
        --with-stream \
        --with-stream_ssl_module \
        --with-stream_ssl_preread_module \
        --with-cc-opt='-O2 -fstack-protector-strong -D_FORTIFY_SOURCE=3 -fPIC' \
        --with-ld-opt='-Wl,-z,relro -Wl,-z,now -Wl,--as-needed' \
    && make -j"$(nproc)" \
    && strip objs/nginx \
    && objs/nginx -V

FROM ${UBUNTU_IMAGE}

ARG TARGETPLATFORM
ARG warp_env
ARG NGINX_COMMIT=11d11b5f0d3d8ace5215e1a77918e9dc219ce7db
ARG NGINX_SOURCE_SHA256=dbc96585a7ddc6f3c3a8faae9487ecdf5ad4e1e2eeb77a8b26e69d935434c9de
ENV WARP_ENV=$warp_env

LABEL org.opencontainers.image.source="https://github.com/urnetwork/warp" \
      org.opencontainers.image.title="URnetwork edge load balancer" \
      org.opencontainers.image.vendor="URnetwork" \
      org.opencontainers.image.nginx.commit="${NGINX_COMMIT}" \
      org.opencontainers.image.nginx.source-sha256="${NGINX_SOURCE_SHA256}"

RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates \
        libpcre2-8-0 \
        openssl \
        zlib1g \
    && rm -rf /var/lib/apt/lists/* \
    && mkdir -p \
        /etc/nginx/modules-enabled \
        /usr/share/doc/nginx \
        /var/cache/nginx/client_temp \
        /var/cache/nginx/fastcgi_temp \
        /var/cache/nginx/proxy_temp \
        /var/cache/nginx/scgi_temp \
        /var/cache/nginx/uwsgi_temp \
        /var/log/nginx

COPY --from=nginx-build /src/nginx/objs/nginx /usr/sbin/nginx
COPY --from=nginx-build /src/nginx/LICENSE /usr/share/doc/nginx/copyright

# Fail the image build if the copied binary or its runtime linkage is broken,
# and retain the exact build/module list in the build log for provenance.
RUN ldd /usr/sbin/nginx \
    && nginx -V \
    && openssl version \
    && openssl version | awk '{ split($2, v, "."); exit !(3 < v[1] || (v[1] == 3 && 5 <= v[2])) }'

# The generated config offers X25519MLKEM768 first. Fail the image build, not
# the lb at start, if this nginx and its OpenSSL cannot load that group.
RUN printf '%s\n' \
        'events {}' \
        'http { server { listen 127.0.0.1:9443 ssl; ssl_reject_handshake on; ssl_ecdh_curve X25519MLKEM768; } }' \
        >/tmp/hybrid-group-check.conf \
    && nginx -t -c /tmp/hybrid-group-check.conf \
    && rm /tmp/hybrid-group-check.conf

RUN openssl dhparam -dsaparam -out /etc/nginx/dhparam.pem 4096

COPY nginx/mime.types /etc/nginx/mime.types
ADD build/${WARP_ENV}/nginx.conf /srv/warp/nginx.conf

COPY build/${WARP_ENV}/status.json /srv/warp/status/status.json

COPY build/$TARGETPLATFORM/lb /usr/local/sbin/lb

# See https://ubuntu.com/blog/avoiding-dropped-connections-in-nginx-containers-with-stopsignal-sigquit
STOPSIGNAL SIGQUIT
CMD ["/usr/local/sbin/lb"]
