#!/usr/bin/env bash
# tools/get-capstone.sh [dir] -- fetch the Capstone source ReverseMe is built against (default vendor/capstone).
# build.sh runs this when the source is missing. The commit is pinned: to move to a newer one, change it here.
set -euo pipefail
COMMIT=26d632ecf83967ad3981d65ca28f87ce0e393ec6
URL="${RM_CAPSTONE_URL:-https://github.com/capstone-engine/capstone.git}"
DIR="${1:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)/vendor/capstone}"
[ -f "$DIR/cs.c" ] && exit 0
echo "Fetching capstone ${COMMIT:0:10} -> $DIR"
mkdir -p "$DIR"
git -C "$DIR" init -q
git -C "$DIR" fetch -q --depth 1 "$URL" "$COMMIT"
git -C "$DIR" -c advice.detachedHead=false checkout -q FETCH_HEAD
