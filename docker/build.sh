#!/usr/bin/env bash
# Builds dist/sys_monitor_agent-VERSION-linux-ARCH.tar.gz and dist/SHA256SUMS.
#   docker/build.sh [amd64] [arm64]      both by default
#   CONTAINER_ENGINE=podman docker/build.sh
set -euo pipefail
cd "$(dirname "$0")/.."

engine="${CONTAINER_ENGINE:-docker}"
version="$(sed -n 's/^std::string VERSION = "\([0-9.]*\).*/\1/p' sys_monitor_agent.cpp)"
[[ -n "$version" ]] || { echo "no VERSION in sys_monitor_agent.cpp" >&2; exit 1; }
[[ $# -gt 0 ]] || set -- amd64 arm64

rm -rf dist
for arch in "$@"; do
    name="sys_monitor_agent-$version-linux-$arch"
    # Not --output: podman on a Mac does not have it
    "$engine" build --platform "linux/$arch" --target binary -t "sys_monitor_agent_binary:$arch" \
        -f docker/Dockerfile .
    mkdir -p "dist/$name"
    container="$("$engine" create --platform "linux/$arch" "sys_monitor_agent_binary:$arch" /none)"
    "$engine" cp "$container:/sys_monitor_agent" "dist/$name/sys_monitor_agent"
    "$engine" rm "$container" >/dev/null
    chmod 755 "dist/$name/sys_monitor_agent"
    cp LICENSE THIRD_PARTY_LICENSES README.md install-service.sh sys_monitor_agent.service sys_monitor_agent.env.example "dist/$name/"
    tar -C dist -czf "dist/$name.tar.gz" "$name"
done

cd dist
if command -v sha256sum >/dev/null; then sha256sum -- *.tar.gz; else shasum -a 256 -- *.tar.gz; fi > SHA256SUMS
cat SHA256SUMS
