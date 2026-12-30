#!/bin/bash
# Install the EXACT cl / link build an original was compiled with, next to its toolset, for tools/msvc/cl.sh (wine).
#   tools/msvc/get_exact_cl.sh <build> [toolset] [manifest-history checkout]
#   e.g. tools/msvc/get_exact_cl.sh 27050          (reach_tag_test / sapien: cl 19.16.27050)
#        tools/msvc/get_exact_cl.sh 27049          (halo4_tag_test)
# The build is the Rich header's cl build (emit writes it into a tree's Makefile as MSVC_CL_BUILD; `reverseme msvcbuild`
# warns when the cl it runs differs and switches to <toolset>.<build> by itself once that directory exists).
#
# Microsoft's VS 2017 channel manifest only lists the newest 15.9 servicing release; the older ones are found in
# roblabla/msvc-manifest-history (branch release-15: the manifest of every 15.9.x since 15.9.36). The compiler and linker
# are one package, Microsoft.VisualCpp.Tools.HostX64.TargetX64 (version 14.16.<build>); its payload is fetched from
# download.visualstudio.microsoft.com and checked against the sha256 in the manifest URL. Result:
#   <msvc dir>/<toolset>.<build>/bin/x64   the base toolset's bin/x64 with that package's cl / c1 / c1xx / c2 / link over it
#   <msvc dir>/<toolset>.<build>/include, lib -> ../<toolset>/include, lib   (headers and libraries: the base toolset's)
# Use: RM_MSVC_VER=14.16.27050 tools/msvc/cl.sh ...
set -euo pipefail
build="${1:?cl build, e.g. 27050}"; toolset="${2:-14.16}"
msvc="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
[ -d "$HOME/tools/msvc/$toolset" ] && msvc="$HOME/tools/msvc"
[ -d "$msvc/$toolset/bin/x64" ] || { echo "no base toolset $msvc/$toolset (tools/msvc/get_toolset.sh first)" >&2; exit 2; }
case "$toolset" in 14.16) branch=release-15 ;; 14.2*) branch=release-16 ;; *) echo "toolset $toolset: no manifest branch known" >&2; exit 2 ;; esac
work="$(mktemp -d)"
trap 'rm -rf "$work"' EXIT
hist="${3:-$work/mh}"
[ -d "$hist/.git" ] || git clone -q --branch "$branch" https://github.com/roblabla/msvc-manifest-history "$hist"
url="$(cd "$hist" && python3 -I - "$toolset.$build" <<'EOF'
import json, subprocess, sys
want = sys.argv[1]
for h in subprocess.check_output(['git', 'log', '--format=%h', '--', 'manifest.json']).decode().split():
    try: m = json.loads(subprocess.check_output(['git', 'show', h + ':manifest.json'], stderr=subprocess.DEVNULL))
    except Exception: continue
    for p in m.get('packages', []):
        if p['id'] == 'Microsoft.VisualCpp.Tools.HostX64.TargetX64' and p['version'] == want:
            print(p['payloads'][0]['url']); sys.exit(0)
sys.exit(1)
EOF
)" || { echo "cl build $toolset.$build is in no manifest of the history" >&2; exit 3; }
echo "package $toolset.$build: $url"
curl -sSL -o "$work/tools.vsix" "$url"
want="$(basename "$(dirname "$url")")"; got="$(sha256sum "$work/tools.vsix" | cut -d' ' -f1)"
[ "$want" = "$got" ] || { echo "sha256 mismatch: manifest $want, downloaded $got" >&2; exit 4; }
unzip -q "$work/tools.vsix" -d "$work/x"
src="$(echo "$work"/x/Contents/VC/Tools/MSVC/*/bin/Hostx64/x64)"
[ -f "$src/cl.exe" ] || { echo "no cl.exe in the package" >&2; exit 5; }
dest="$msvc/$toolset.$build"
mkdir -p "$dest/bin"
cp -a "$msvc/$toolset/bin/x64" "$dest/bin/"
cp -a "$src/." "$dest/bin/x64/"
ln -sfn "../$toolset/include" "$dest/include"
ln -sfn "../$toolset/lib" "$dest/lib"
echo "installed $dest"
RM_MSVC_VER="$toolset.$build" "$msvc/cl.sh" 2>&1 | grep -m1 Version || true
