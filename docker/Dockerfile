# One static binary per architecture, for any Linux distribution, and a small image with it.
#   docker/build.sh                                               binaries and archives in dist/
#   docker build -f docker/Dockerfile -t sys_monitor_agent .      the image
ARG ALPINE=3.23

# Always runs on the architecture of the build machine and cross-compiles: under emulation
# the compiler would be many times slower.
FROM --platform=$BUILDPLATFORM docker.io/library/alpine:${ALPINE} AS build
ARG TARGETARCH
RUN apk add --no-cache clang lld llvm cmake make
RUN case "$TARGETARCH" in \
        amd64) arch=x86_64 ;; \
        arm64) arch=aarch64 ;; \
        *) echo "unsupported architecture: $TARGETARCH" >&2; exit 1 ;; \
    esac \
    && echo "$arch" > /arch \
    && apk add --no-cache --no-scripts --initdb --root /sysroot --arch "$arch" \
        --keys-dir "/usr/share/apk/keys/$arch" --repositories-file /etc/apk/repositories \
        musl-dev gcc libstdc++-dev linux-headers boost-dev openssl-dev openssl-libs-static
WORKDIR /src
COPY CMakeLists.txt sys_monitor_agent.cpp boost_json.cpp ./
RUN arch="$(cat /arch)" && target="$arch-alpine-linux-musl" \
    && cmake -S . -B /build -DCMAKE_BUILD_TYPE=Release -DSTATIC=ON -DUSE_SSL=ON \
        -DCMAKE_SYSTEM_NAME=Linux -DCMAKE_SYSTEM_PROCESSOR="$arch" -DCMAKE_SYSROOT=/sysroot \
        -DCMAKE_FIND_ROOT_PATH_MODE_PROGRAM=NEVER -DCMAKE_FIND_ROOT_PATH_MODE_PACKAGE=ONLY \
        -DCMAKE_FIND_ROOT_PATH_MODE_LIBRARY=ONLY -DCMAKE_FIND_ROOT_PATH_MODE_INCLUDE=ONLY \
        -DCMAKE_CXX_COMPILER=clang++ -DCMAKE_CXX_COMPILER_TARGET="$target" \
        -DCMAKE_EXE_LINKER_FLAGS=-fuse-ld=lld \
    && cmake --build /build \
    && if llvm-readelf -l /build/dsp | grep -q INTERP; then echo "the binary is not static" >&2; exit 1; fi

# Only the file, for docker/build.sh
FROM scratch AS binary
COPY --from=build /build/dsp /sys_monitor_agent

FROM docker.io/library/alpine:${ALPINE} AS runtime
# ps and ss of busybox do not have the needed options
RUN apk add --no-cache procps-ng iproute2-ss ca-certificates tzdata
COPY --from=build /build/dsp /usr/local/bin/sys_monitor_agent
COPY docker/entrypoint.sh /usr/local/bin/entrypoint.sh
COPY LICENSE THIRD_PARTY_LICENSES /usr/share/licenses/sys_monitor_agent/
USER 65534:65534
ENTRYPOINT ["/bin/sh", "/usr/local/bin/entrypoint.sh"]
