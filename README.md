Pretty much simple collect statistics agent for Linux.

collects statistics and sent it via UDP / Multicast as Json files.

Compiling:
sudo apt-get update
sudo apt-get install -y g++ cmake libboost-dev
./compile.sh

macOS (debugging only):
brew install cmake boost
./compile.sh

With Slack notifications (needs libssl-dev / openssl@3):
./compile.sh -DUSE_SSL=ON


Starting:

./sys_monitor_agent HOSTNAME UDP_PORT default_timeout --actions='actions - comma separated' [-p | -d]
possible actions:
cpu:SEC             - CPU monitoring     
disk:SEC[/;/data]   - disk space checking   - in this case check '/' and '/data' mountpoint
ps:SEC              - list of ALL processes 
df:SEC[/;/data]     - almost the same as 'disk'
memory:SEC          - memory usage
python:SEC          - Python processes
docker:SEC          - docker containers
net:SEC             - network rates, bytes per second
tcp:SEC             - listening TCP sockets
hostinfo:SEC        - OS and kernel
host:SEC[h1;h2]     - whether port 22 of the hosts is open
diskio:SEC          - disk throughput, operations, latency, load   (Linux only)
psi:SEC             - time lost waiting for CPU, memory and disks  (Linux 4.20+)
vmstat:SEC          - swapping, major page faults, OOM kills       (Linux only)

--tcpport=PORT      - also serve the packets over TCP, one per line
--tcphost=ADDRESS   - where to listen, 127.0.0.1 by default. There is no authorization
                      and packets carry the appkey, so think before opening it to the network

example - for test print:
./sys_monitor_agent 127.0.0.1 9999 30 --actions='tcp:30,disk:30[/],ps:30,df:30[/],net:30,memory:30,python:30,docker:60' -p

example - for prod as daemon:
./sys_monitor_agent 127.0.0.1 9999 30 --actions='tcp:30,disk:30[/],ps:30,df:30[/],net:30,memory:30,python:30,docker:60' -d

Running as a systemd service (instead of -d; restarts after a failure, errors go to the journal):
./compile.sh
sudo ./install-service.sh
sudo nano /etc/sys_monitor_agent.env      # address, port, API key, actions
sudo systemctl enable --now sys_monitor_agent
journalctl -u sys_monitor_agent -f

The API key may be given in the SYSMON_APIKEY environment variable: unlike --apikey, `ps` does not show it.

Slack (a build with -DUSE_SSL=ON): the webhook path, /services/XXX/YYY/ZZZ, goes to SYSMON_SLACKPATH or
--slackpath. Messages: a host of host:SEC[...] is down, and dailyreport[HH-MM] (UTC). The server needs the
ca-certificates package: Slack's certificate is verified.

Ready builds
One static file per architecture (amd64, arm64) runs on any Linux distribution. It includes Slack support.
Archives are in GitHub Releases, images in ghcr.io/xmig/sys_monitor_agent.

tar -xzf sys_monitor_agent-VERSION-linux-amd64.tar.gz && cd sys_monitor_agent-VERSION-linux-amd64
sudo ./install-service.sh

In Docker (settings as in sys_monitor_agent.env.example, see docker/compose.yml):
SYSMON_ADDRESS=... SYSMON_APIKEY=... docker compose -f docker/compose.yml up -d
The image has no docker client and no iftop, so those two actions do not work in it.

Building them here, with Docker or CONTAINER_ENGINE=podman:
docker/build.sh                 - dist/*.tar.gz for both architectures
docker/test-distros.sh          - run the binary in the images of 18 distributions
Publishing: set VERSION in sys_monitor_agent.cpp, then push a tag vVERSION.


License: MIT, see LICENSE.
