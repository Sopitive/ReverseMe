#!/usr/bin/env bash
# Build the template fixture with MSVC 14.29 (wine) and extract the ground truth from its PDB.
#   bash tests/templ/fixture/build.sh [outdir]      default: ~/.cache/reverseme-templ/fx
#   ICF=1 bash ...                                  link with /OPT:ICF (identical code folded: several names per address)
# Outputs: tpl_fixture.dll (debug directory kept off), truth.json {rva: decorated name}, sizes.json
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
out="${1:-$HOME/.cache/reverseme-templ/fx}"
cl="${RM_MSVC:-$HOME/tools/msvc/cl.sh}"
mkdir -p "$out"
opticf=NOICF; [ -n "${ICF:-}" ] && opticf=ICF
w() { echo "Z:${1//\//\\}"; }
"$cl" /nologo /Brepro /c /O2 /Zi /GS /MD /W0 /EHsc /std:c++17 /DNDEBUG "/Fd$(w "$out/vc.pdb")" "/Fo$(w "$out/tpl_fixture.obj")" "$(w "$here/tpl_fixture.cpp")" > "$out/cl.log" 2>&1 || { cat "$out/cl.log" >&2; exit 1; }
RM_MSVC_TOOL=link.exe "$cl" /nologo /Brepro /DLL /DEBUG:FULL /INCREMENTAL:NO /OPT:NOREF /OPT:${opticf} "/OUT:$(w "$out/tpl_fixture.dll")" "/PDB:$(w "$out/tpl_fixture.pdb")" "$(w "$out/tpl_fixture.obj")" > "$out/link.log" 2>&1 || { cat "$out/link.log" >&2; exit 1; }
python3 -I "$here/truth.py" "$out/tpl_fixture.dll" "$out/tpl_fixture.pdb" "$out/truth.json"
echo "fixture: $out/tpl_fixture.dll ($(stat -c %s "$out/tpl_fixture.dll") bytes), truth: $out/truth.json"
