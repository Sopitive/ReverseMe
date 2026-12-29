#!/usr/bin/env bash
# sigs_gen.sh -- (re)generate the library signature sets in sigs/ (docs/SIGS.md).
#
#   bash tools/sigs_gen.sh [MSVC_LIB_DIR] [UCRT_LIB_DIR] [TAG]
#     MSVC_LIB_DIR  default ~/tools/msvc/14.29/lib/x64          (VC/Tools/MSVC/<ver>/lib/x64)
#     UCRT_LIB_DIR  default ~/tools/msvc/sdk/Lib/ucrt/x64       (Windows Kits/10/Lib/<sdk>/ucrt/x64)
#     TAG           default 14.29                               (set names: msvc<TAG>-<lib>)
#
# Committed: msvc14.29-msvcrt, -msvcprt, -libvcruntime (the static parts a /MD binary links)
# and reach-crt (transferred from reach_tag_test.exe). The big /MT sets (libcmt = the same
# objects as msvcrt, libcpmt, sdk-libucrt) are gitignored; this script makes them.
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
rmbin="${REVERSEME_BIN:-$here/build/reverseme}"
lib="${1:-$HOME/tools/msvc/14.29/lib/x64}"
ucrt="${2:-$HOME/tools/msvc/sdk/Lib/ucrt/x64}"
tag="${3:-14.29}"
mkdir -p "$here/sigs"
for l in msvcrt msvcprt libvcruntime libcmt libcpmt; do
    [ -f "$lib/$l.lib" ] || { echo "skip $l (no $lib/$l.lib)"; continue; }
    "$rmbin" sigs make --lib "msvc$tag-$l" --toolset "$tag" --to "$here/sigs/msvc$tag-$l.sig" "$lib/$l.lib"
done
if [ -f "$ucrt/libucrt.lib" ]; then
    "$rmbin" sigs make --lib sdk-libucrt --to "$here/sigs/sdk-libucrt.sig" "$ucrt/libucrt.lib"
fi
