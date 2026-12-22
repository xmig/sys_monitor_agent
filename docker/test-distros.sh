#!/usr/bin/env bash
# Runs the binary from dist/ in the images of the distributions that clouds offer.
#   docker/test-distros.sh [amd64|arm64] [image ...]
# A container has the kernel of this machine, so old kernels are not covered.
set -euo pipefail
cd "$(dirname "$0")/.."

engine="${CONTAINER_ENGINE:-docker}"
case "$(uname -m)" in aarch64|arm64) arch=arm64 ;; *) arch=amd64 ;; esac
case "${1:-}" in amd64|arm64) arch="$1"; shift ;; esac

images=("$@")
[[ ${#images[@]} -gt 0 ]] || images=(
    docker.io/library/ubuntu:20.04
    docker.io/library/ubuntu:22.04
    docker.io/library/ubuntu:24.04
    docker.io/library/ubuntu:26.04
    docker.io/library/debian:11
    docker.io/library/debian:12
    docker.io/library/debian:13
    docker.io/library/debian:sid
    docker.io/library/amazonlinux:2
    docker.io/library/amazonlinux:2023
    docker.io/library/almalinux:8         # RHEL 8, Oracle Linux 8
    docker.io/library/almalinux:9
    docker.io/library/almalinux:10
    docker.io/library/fedora:rawhide      # what RHEL will be
    docker.io/opensuse/leap:15.6          # SLES 15
    docker.io/opensuse/leap:16.0          # SLES 16
    mcr.microsoft.com/azurelinux/base/core:3.0
    docker.io/library/alpine:3.23
)

binary="$(echo "$PWD"/dist/sys_monitor_agent-*-linux-"$arch"/sys_monitor_agent)"
[[ -x "$binary" ]] || { echo "Run docker/build.sh $arch first" >&2; exit 1; }

check() {
    local image="$1" output metric missing=""
    # These need nothing from the distribution
    local metrics="cpu memory net disk diskio psi vmstat date"
    output="$("$engine" run --rm --platform "linux/$arch" --security-opt label=disable \
        -v "$binary:/agent:ro" --entrypoint /bin/sh "$image" -c \
        'timeout 5 /agent 127.0.0.1 9 2 "--actions=cpu,memory,net,disk,diskio,psi,vmstat,date,df,ps,tcp" -p 2>&1; true' 2>&1)" || true
    [[ -e /proc/pressure || "$(uname -s)" != Linux ]] || metrics="${metrics/psi /}"
    for metric in $metrics; do
        grep -q "\"action\":\"monitor-$metric\"" <<<"$output" || missing+=" $metric"
    done
    local extra=""
    for metric in df ps tcp; do
        grep -q "\"action\":\"monitor-$metric\"" <<<"$output" && extra+=" $metric"
    done
    if [[ -n "$missing" ]]; then
        printf 'FAIL  %-45s missing:%s\n%s\n' "$image" "$missing" "$(tail -c 600 <<<"$output")"
        return 1
    fi
    printf 'ok    %-45s also:%s\n' "$image" "${extra:- -}"
}

# JOBS at a time; each one mostly waits
failed=0
pids=()
for image in "${images[@]}"; do
    check "$image" &
    pids+=("$!")
    if [[ ${#pids[@]} -ge ${JOBS:-4} ]]; then
        wait "${pids[0]}" || failed=1
        pids=("${pids[@]:1}")
    fi
done
for pid in ${pids[@]+"${pids[@]}"}; do
    wait "$pid" || failed=1
done
exit "$failed"
