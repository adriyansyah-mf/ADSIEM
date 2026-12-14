#!/usr/bin/env bash
# Builds the agent packages twice from the same source and compares SHA-256.
# Answers the open question in docs/operations/multi-node-packages.md: are the
# package-builder outputs byte-identical across independent builds?
#
# Needs Docker with BuildKit. Run on a Docker host, never on a production node.
# Exit 0: every package is identical in both builds. Exit 1: any difference
# (both hash lists are printed). Exit 2: the build or hashing failed.
#
# Usage: scripts/check-package-reproducible.sh [UPDATE_KEYS]
set -euo pipefail

root="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
keys="${1:-${UPDATE_KEYS:-}}"
tag="adsiem-pkgcheck-$$"

cleanup() { docker rmi -f "$tag-a" "$tag-b" >/dev/null 2>&1 || true; }
trap cleanup EXIT

# Same command as the package-builder service in docker-compose.yml.
# --no-cache: a cached second build would trivially match and prove nothing.
build() {
  docker build --no-cache -f "$root/agent/Dockerfile.packages" \
    --build-arg "UPDATE_KEYS=$keys" -t "$1" "$root/agent" >&2
}

# The packages live in the image at /src/dist/packages (what publish-packages.sh
# copies to the agent_packages volume). Hash every siem-agent* file, sorted.
hashes() {
  docker run --rm --entrypoint sh "$1" -c \
    'cd dist/packages && sha256sum siem-agent* | sort -k2'
}

build "$tag-a" || { echo "build A failed" >&2; exit 2; }
build "$tag-b" || { echo "build B failed" >&2; exit 2; }
a="$(hashes "$tag-a")" || { echo "hashing A failed" >&2; exit 2; }
b="$(hashes "$tag-b")" || { echo "hashing B failed" >&2; exit 2; }

echo "== build A =="; echo "$a"
echo "== build B =="; echo "$b"

if [ -z "$a" ]; then
  echo "no packages found in the image" >&2
  exit 2
fi
if [ "$a" = "$b" ]; then
  echo "REPRODUCIBLE: both builds are byte-identical"
  exit 0
fi
echo "NOT REPRODUCIBLE: the builds differ" >&2
exit 1
