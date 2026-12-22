#!/usr/bin/env bash
# Builds ./sys_monitor_agent on Linux and macOS.
# With Slack support: ./compile.sh -DUSE_SSL=ON
set -euo pipefail
cd "$(dirname "$0")"

cmake -S . -B build -DCMAKE_BUILD_TYPE=Release "$@"
cmake --build build
cp build/dsp sys_monitor_agent
