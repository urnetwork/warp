# syntax=docker/dockerfile:1

# The updater is a static binary that only copies files, so the image has no
# base. With one, the shared layer below would lie on a layer that changes:
# docker stores a layer by its own content and every layer under it, so each new
# base would have the hosts store all shared files again.
FROM scratch
# https://www.docker.com/blog/faster-multi-platform-builds-dockerfile-cross-compilation-guide/

ARG TARGETPLATFORM
ARG warp_env
ENV WARP_ENV=$warp_env

# The large files that rarely change, under a path without the config version.
# This stays the first layer, so that a host pulls and stores it once for all
# config versions with the same files. It goes to the top of the image, since
# docker would make a parent directory with the time of the build, which would
# change the layer every time.
COPY --link build/$WARP_ENV/shared /shared

COPY build/$TARGETPLATFORM/config-updater /usr/local/sbin/config-updater

# Keep the versioned resource tree in an independent layer so both
# target architectures can share it without copying it into each base snapshot.
COPY --link build/$WARP_ENV/config /root/config

CMD ["/usr/local/sbin/config-updater", "/root/config", "/srv/warp/config", "/shared"]
