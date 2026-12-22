#!/bin/sh
# The same settings as in /etc/sys_monitor_agent.env of the systemd service.
# SYSMON_APIKEY and SYSMON_SLACKPATH are read by the agent itself.
set -eu

# shellcheck disable=SC2086  # SYSMON_OPTIONS is a list of options
exec sys_monitor_agent \
    "${SYSMON_ADDRESS:?set SYSMON_ADDRESS to the IP address of the backend}" \
    "${SYSMON_PORT:-9999}" \
    "${SYSMON_PERIOD:-30}" \
    "--actions=${SYSMON_ACTIONS:-cpu:30,memory:30,net:30,tcp:30,ps:30,disk:60[/],diskio:30,psi:30,vmstat:30}" \
    ${SYSMON_OPTIONS:-} "$@"
