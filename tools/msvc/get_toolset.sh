#!/bin/bash
# Install an MSVC toolset for tools/msvc/cl.sh (wine) with mstorsjo/msvc-wine's vsdownload.py.
#   tools/msvc/get_toolset.sh <msvc-wine checkout> <dest dir> [vs major] [cache dir]
# Default: VS major 15 (2017, 15.9 = toolset 14.16, cl 19.16). The packages come from Microsoft's
# channel manifest; vsdownload.py checks every payload's sha256 against it and stops on a mismatch.
# Accepts the Visual Studio build-tools licence for you (--accept-license): read it first.
# Result: <dest>/{bin/x64,include,lib/x64}, the layout cl.sh expects next to `14.29` (cl.sh picks
# the toolset with RM_MSVC_VER=14.16). The Windows SDK is not downloaded: cl.sh reuses ../sdk.
set -euo pipefail
msw="${1:?msvc-wine checkout}"; dest="${2:?dest dir}"; major="${3:-15}"; cache="${4:-$HOME/.cache/msvc-dl}"
tmp="$(mktemp -d)"
mkdir -p "$cache"
python3 -I "$msw/vsdownload.py" --major "$major" --accept-license --architecture x64 \
    --with-atl no --with-asan no --with-dia no --with-msbuild no --with-devcmd no --with-workload no \
    --with-sdk no --skip-recommended \
    --ignore Microsoft.Windows.UniversalCRT.Msu.7 --ignore Microsoft.Windows.UniversalCRT.Msu.8 \
    --ignore Microsoft.Windows.UniversalCRT.Msu.81 \
    --cache "$cache" --dest "$tmp"
msvc="$(echo "$tmp"/VC/Tools/MSVC/*)"
mkdir -p "$dest/bin" "$dest/lib"
cp -r "$msvc/bin/Hostx64/x64" "$dest/bin/x64"
cp -r "$msvc/include" "$dest/include"
cp -r "$msvc/lib/x64" "$dest/lib/x64"
echo "installed $(basename "$msvc") -> $dest (unpacked copy left in $tmp)"
