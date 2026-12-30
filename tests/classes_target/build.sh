#!/usr/bin/env bash
# Build the class fixture with MSVC 14.29 (wine) twice (RTTI on / off) and extract the ground truth from its PDB.
#   bash tests/classes_target/build.sh [outdir]        default: ~/.cache/reverseme-classes/test/build
# Outputs: cls.dll (/GR), cls_nrtti.dll (/GR-), and for each <name>.truth.json {rva: [decorated names]} (+ .names.json for `names import --from file`).
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:-$HOME/.cache/reverseme-classes/test/build}"
cl="${RM_MSVC:-$HOME/tools/msvc/cl.sh}"
mkdir -p "$out"
w() { echo "Z:${1//\//\\}"; }
for v in rtti nrtti; do
  gr=/GR; nm=cls; [ "$v" = nrtti ] && { gr=/GR-; nm=cls_nrtti; }
  "$cl" /nologo /Brepro /c /O1 /Zi /GS /MD /W0 /EHsc $gr /std:c++17 /DNDEBUG "/Fd$(w "$out/$nm.vc.pdb")" "/Fo$(w "$out/$nm.obj")" "$(w "$here/cls.cpp")" > "$out/$nm.cl.log" 2>&1 || { cat "$out/$nm.cl.log" >&2; exit 1; }
  RM_MSVC_TOOL=link.exe "$cl" /nologo /Brepro /DLL /DEBUG:FULL /INCREMENTAL:NO /OPT:NOREF /OPT:NOICF "/OUT:$(w "$out/$nm.dll")" "/PDB:$(w "$out/$nm.pdb")" "$(w "$out/$nm.obj")" > "$out/$nm.link.log" 2>&1 || { cat "$out/$nm.link.log" >&2; exit 1; }
  python3 -I "$here/../templ/fixture/truth.py" "$out/$nm.dll" "$out/$nm.pdb" "$out/$nm.truth.json"
done
echo "fixtures in $out"
