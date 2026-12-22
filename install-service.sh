#!/usr/bin/env bash
# Installs the built agent as a systemd service. Existing settings are kept; nothing is started.
set -euo pipefail
cd "$(dirname "$0")"

if [[ "$(uname -s)" != Linux ]] || ! command -v systemctl >/dev/null; then
    echo "systemd is needed" >&2; exit 1
fi
if [[ $EUID -ne 0 ]]; then
    echo "Run it with sudo" >&2; exit 1
fi
if [[ ! -x sys_monitor_agent ]]; then
    echo "Build the agent first: ./compile.sh" >&2; exit 1
fi

if ! id -u sysmon >/dev/null 2>&1; then
    useradd --system --user-group --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin sysmon
fi
install -m 755 sys_monitor_agent /usr/local/bin/sys_monitor_agent
install -d -m 755 /var/lib/sys_monitor_agent
install -m 644 sys_monitor_agent.service /etc/systemd/system/sys_monitor_agent.service
if [[ ! -e /etc/sys_monitor_agent.env ]]; then
    install -m 600 sys_monitor_agent.env.example /etc/sys_monitor_agent.env
    echo "Settings: /etc/sys_monitor_agent.env - set the address and the API key"
fi
systemctl daemon-reload

echo "Start:   systemctl enable --now sys_monitor_agent"
echo "Update:  systemctl restart sys_monitor_agent"
