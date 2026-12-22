#!/usr/bin/env bash
# Builds, tests and publishes the agent. Details: RELEASING.md
#   ./release.sh build [amd64] [arm64]    archives in dist/, both architectures by default
#   ./release.sh test [amd64|arm64]       run the built binary in 18 distributions
#   ./release.sh publish [--yes]          tag the main branch on GitHub, wait for the release, verify it
#   ./release.sh verify [VERSION]         download a published release and check it
# Variables: CONTAINER_ENGINE=docker|podman, JOBS=4 (distributions tested at a time)
set -euo pipefail
cd "$(dirname "$0")"

die() { echo "release.sh: $*" >&2; exit 1; }
usage() { sed -n '2,7s/^# \{0,1\}//p' release.sh; }

version="$(sed -n 's/^std::string VERSION = "\([0-9.]*\).*/\1/p' sys_monitor_agent.cpp)"
[[ -n "$version" ]] || die "no VERSION in sys_monitor_agent.cpp"

pick_engine() {
    if [[ -z "${CONTAINER_ENGINE:-}" ]]; then
        if docker info >/dev/null 2>&1; then CONTAINER_ENGINE=docker
        elif podman info >/dev/null 2>&1; then CONTAINER_ENGINE=podman
        else die "neither docker nor podman is running"
        fi
    fi
    export CONTAINER_ENGINE
    echo "Container engine: $CONTAINER_ENGINE"
}

pick_repo() {
    command -v gh >/dev/null || die "install the GitHub CLI: https://cli.github.com"
    gh auth status >/dev/null 2>&1 || die "log in first: gh auth login"
    repo="$(gh repo view --json nameWithOwner -q .nameWithOwner)"
}

verify() {
    local ver="$1" dir file files
    dir="$(mktemp -d)"
    # shellcheck disable=SC2064  # the path is known now
    trap "rm -rf '$dir'" EXIT
    gh release download "v$ver" --repo "$repo" --dir "$dir"
    if command -v sha256sum >/dev/null; then (cd "$dir" && sha256sum --check SHA256SUMS)
    else (cd "$dir" && shasum -a 256 --check SHA256SUMS); fi
    for arch in amd64 arm64; do
        files="$(tar -tzf "$dir/sys_monitor_agent-$ver-linux-$arch.tar.gz")"
        for file in sys_monitor_agent install-service.sh LICENSE THIRD_PARTY_LICENSES; do
            grep -q "/$file\$" <<<"$files" || die "no $file in the $arch archive"
        done
    done
    echo "Verified: https://github.com/$repo/releases/tag/v$ver"
}

publish() {
    local tag="v$version" sha ci answer run=""
    # Everything is taken from GitHub, so git needs no access to it
    sha="$(gh api "repos/$repo/commits/main" -q .sha)"

    # What was built and tested here must be what gets published
    [[ "$(git rev-parse 'HEAD^{tree}')" == "$(gh api "repos/$repo/commits/main" -q .commit.tree.sha)" ]] \
        || die "the local commit differs from main on GitHub: merge the changes, then update this checkout"
    git diff --quiet HEAD -- sys_monitor_agent.cpp boost_json.cpp CMakeLists.txt docker .github \
        LICENSE THIRD_PARTY_LICENSES README.md install-service.sh sys_monitor_agent.service sys_monitor_agent.env.example \
        || die "files of the build have uncommitted changes"
    if [[ -n "$(gh api "repos/$repo/git/matching-refs/tags/$tag" -q ".[] | select(.ref == \"refs/tags/$tag\") | .ref")" ]]; then
        die "$tag exists already: raise VERSION in sys_monitor_agent.cpp"
    fi
    ci="$(gh run list --repo "$repo" --workflow build.yml --branch main --commit "$sha" --limit 1 \
        --json status,conclusion -q '.[0] | "\(.status) \(.conclusion)"')"
    [[ "$ci" == "completed success" ]] || die "the workflow of main has not passed: ${ci:-no run}"

    echo "Publishing $tag of $repo from commit ${sha:0:7}: a public release and the image ghcr.io/$repo"
    if [[ "${1:-}" != --yes ]]; then
        read -r -p "Continue? [y/N] " answer
        [[ "$answer" == [yY]* ]] || die "cancelled"
    fi
    gh api "repos/$repo/git/refs" -f "ref=refs/tags/$tag" -f "sha=$sha" -q .ref

    for _ in 1 2 3 4 5 6 7 8 9 10 11 12; do
        run="$(gh run list --repo "$repo" --workflow build.yml --branch "$tag" --limit 1 --json databaseId -q '.[].databaseId')"
        [[ -z "$run" ]] || break
        sleep 5
    done
    [[ -n "$run" ]] || die "the workflow did not start, see https://github.com/$repo/actions"
    echo "Waiting, about 6 minutes: https://github.com/$repo/actions/runs/$run"
    gh run watch "$run" --repo "$repo" --exit-status --interval 15 >/dev/null \
        || die "failed: gh run view $run --log-failed"
    verify "$version"
}

command="${1:-}"
[[ $# -eq 0 ]] || shift
case "$command" in
    build) pick_engine; docker/build.sh "$@" ;;
    test) pick_engine; docker/test-distros.sh "$@" ;;
    publish) pick_repo; publish "$@" ;;
    verify) pick_repo; verify "${1:-$version}" ;;
    *) usage; [[ -z "$command" || "$command" == help || "$command" == -h || "$command" == --help ]] || exit 1 ;;
esac
