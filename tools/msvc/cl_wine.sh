#!/bin/bash
# MSVC under wine: tools/msvc/cl_wine.sh <cl args>   (paths: Z:\... or relative to CWD)
#   RM_MSVC_DIR   the tree holding the toolsets (default ~/tools/msvc): <ver>/{bin/x64,include,lib/x64} + sdk/{Include,Lib}
#   RM_MSVC_VER   the toolset dir to run (default 14.29; 14.16 = VS 2017 15.9, cl 19.16 -- see tools/msvc/get_toolset.sh)
#   RM_MSVC_TOOL  another tool of that toolset (link.exe, lib.exe, dumpbin.exe ...), default cl.exe
# build.py uses it when ~/tools/msvc/cl.sh does not exist; RM_MSVC_CL overrides both. WINEPREFIX defaults to $RM_MSVC_DIR/prefix.
T="${RM_MSVC_DIR:-$HOME/tools/msvc}"
V="${RM_MSVC_VER:-14.29}"
[ -d "$T/$V/bin/x64" ] || { echo "cl_wine.sh: no toolset $T/$V" >&2; exit 2; }
export WINEPREFIX="${WINEPREFIX:-$T/prefix}" WINEDEBUG=-all WINEDLLOVERRIDES="mscoree,mshtml="
w() { echo "Z:${1//\//\\}"; }
export INCLUDE="$(w "$T/$V/include");$(w "$T/sdk/Include/ucrt");$(w "$T/sdk/Include/um");$(w "$T/sdk/Include/shared")"
export LIB="$(w "$T/$V/lib/x64");$(w "$T/sdk/Lib/ucrt/x64");$(w "$T/sdk/Lib/um/x64")"
export WINEPATH="$(w "$T/$V/bin/x64")"
exec wine "$T/$V/bin/x64/${RM_MSVC_TOOL:-cl.exe}" "$@"
