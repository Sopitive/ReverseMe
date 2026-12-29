#!/bin/bash
# Flag calibration: build every 6th src file with each flag set, compare with bytecmp.py.
# usage: [RM_MSVC_VER=14.16] [EMIT=dir PE=dll PY=python] tools/msvc/calib.sh <work root>   (every file as C++; the toolset is cl.sh's, default 14.29;
#        one <work root>/<tag>/ per flag set; summary on stdout)
set -u
R="$(cd "$(dirname "${BASH_SOURCE[0]}")/../.." && pwd)"; W="$1"
EMIT="${EMIT:-$R/.reverseme/emit/haloreach}"   # an `emit --target msvc` tree
PE="${PE:-/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/haloreach/haloreach.dll}"
PY="${PY:-$R/tools/.uvenv/bin/python}"          # Python 3 with capstone + pefile
FILES=$(ls "$EMIT/src" | awk 'NR % 6 == 1' | paste -sd,)
B="/O2 /Gy /Oi /fp:precise /GF"
declare -A SETS=(
  [gs_off]="$B /GS-"            [gs_on]="$B /GS"
  [ob1]="$B /GS /Ob1"           [fpfast]="$B /GS /fp:fast"
  [intel]="$B /GS /favor:INTEL64" [avx]="$B /GS /arch:AVX"
  [oy_off]="$B /GS /Oy-"        [os]="/O1 /Gy /Oi /fp:precise /GF /GS"
  [ob0]="$B /GS /Ob0"           [os_ob0]="/O1 /Gy /Oi /fp:precise /GF /GS /Ob0"
  [os_fast]="/O1 /Gy /Oi /fp:fast /GF /GS" [ob0_fast]="$B /GS /Ob0 /fp:fast"
  [os_ob1]="/O1 /Gy /Oi /fp:precise /GF /GS /Ob1"
)
for t in "${!SETS[@]}"; do
  [ -f "$W/$t/sum.txt" ] && continue
  python3 -I "$R/tools/msvc/build.py" "$EMIT" "$W/$t" --jobs 12 --lang "${LANG_MODE:-cpp}" --files "$FILES" --flags "${SETS[$t]}" >"$W/$t.log" 2>&1
  "$PY" -I "$R/tools/emit/bytecmp.py" "$EMIT" "$W/$t/obj" "$PE" >"$W/$t/sum.txt"
done
for t in "${!SETS[@]}"; do echo "== $t: ${SETS[$t]}"; grep -E "identical|median sim|weighted|ratio|compared" "$W/$t/sum.txt"; done
