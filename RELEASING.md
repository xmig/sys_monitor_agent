# Building, testing and publishing

Everything goes through `./release.sh`; run it without arguments for a summary.

| Command | What it does |
|---|---|
| `./release.sh build [amd64] [arm64]` | static binaries and archives in `dist/` |
| `./release.sh test [amd64\|arm64]` | runs the built binary in the images of 18 distributions |
| `./release.sh publish` | tags `main` on GitHub, waits for the release and verifies it |
| `./release.sh verify [VERSION]` | downloads a published release, checks sums and contents |

## What is needed

- **build, test**: Docker or podman, on Linux or macOS. The one that is running is used, Docker first;
  `CONTAINER_ENGINE=podman` chooses explicitly. The compiler is inside the container.
- **publish, verify**: the [GitHub CLI](https://cli.github.com), logged in with `gh auth login`.
  Publishing needs write access to the repository.

To compile only for this machine, without containers, use `./compile.sh` (see README.md).

## Building

The sources are cross-compiled in Alpine Linux with clang and linked statically with musl, so one file per
architecture runs on any distribution. `dist/` is deleted and filled again:

    dist/sys_monitor_agent-VERSION-linux-amd64.tar.gz
    dist/sys_monitor_agent-VERSION-linux-arm64.tar.gz
    dist/SHA256SUMS

An archive has the binary, the systemd service with `install-service.sh`, README and the licenses.

A virtual machine of Docker or podman with 2 GB of memory is enough.

## Testing

`test` starts the binary in every image for five seconds and checks that these metrics arrive: cpu, memory, net,
disk, diskio, psi, vmstat, date. `also:` lists those that need programs of the distribution (`ps`, `ss`, `df`);
minimal images lack them, and this is not a failure.

    ./release.sh test                                             # architecture of this machine
    docker/test-distros.sh arm64 docker.io/library/debian:12      # chosen images
    JOBS=1 ./release.sh test                                      # one at a time, 4 by default

The other architecture runs under emulation, slowly; GitHub tests both on real machines. Containers use the
kernel of this machine, so old kernels are not covered.

## Publishing a version

1. Raise `VERSION` in `sys_monitor_agent.cpp`.
2. `./release.sh build && ./release.sh test`
3. Commit, open a pull request, wait for its checks, merge it.
4. Update the checkout (`git switch main && git pull`) and wait for the workflow of `main` to pass.
5. `./release.sh publish`

`publish` stops before changing anything if the local commit differs from `main` on GitHub, files of the build
have uncommitted changes, the version is already published, or the workflow of `main` has not passed. Then it
asks for confirmation (`--yes` skips the question) and creates the tag `vVERSION`.

Nothing is uploaded from this machine. The tag starts `.github/workflows/build.yml`, which builds and tests again
and publishes the archives in GitHub Releases and the image `ghcr.io/OWNER/sys_monitor_agent` with the tags
`vVERSION` and `latest`.

## If the publishing fails

- A temporary error, such as a registry not answering: `gh run rerun RUN --failed`, then `./release.sh verify`.
- An error in the code: fix it and publish the next version. Do not move a tag that people may have downloaded.
- In a fork, the first image is private until changed in the settings of the package on GitHub.

## Licenses of libraries

`THIRD_PARTY_LICENSES` has the licenses of what is linked into the binary: OpenSSL, musl, Boost, libstdc++. Update it
when a library is added or when `ALPINE` in `docker/Dockerfile` changes and brings new major versions.
