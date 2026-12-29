#!/usr/bin/env bash
# ref_ida.sh -- run tools/ref_ida.py under an idalib-capable Python.
#   bash tools/ref_ida.sh --idb <i64-or-exe> --out <jsonl> --rvas 0x678780,... [--skip-existing]
# env: REVERSEME_IDADIR  (default ~/ida-pro-9.3)
#      REVERSEME_IDA_VENV (default ~/.cache/reverseme/idavenv; created on first use with uv or python3 -m venv)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
idadir="${REVERSEME_IDADIR:-$HOME/ida-pro-9.3}"
venv="${REVERSEME_IDA_VENV:-$HOME/.cache/reverseme/idavenv}"
export IDADIR="$idadir"
if [ ! -x "$venv/bin/python" ] || ! "$venv/bin/python" -c 'import idapro' >/dev/null 2>&1; then
    whl="$(ls "$idadir"/idalib/python/idapro-*.whl 2>/dev/null | head -n1)"
    [ -n "$whl" ] || { echo "ref_ida.sh: no idalib wheel under $idadir/idalib/python" >&2; exit 2; }
    mkdir -p "$(dirname "$venv")"
    if command -v uv >/dev/null 2>&1; then
        uv venv -q "$venv" && VIRTUAL_ENV="$venv" uv pip install -q "$whl"
    else
        python3 -m venv "$venv" && "$venv/bin/pip" install -q "$whl"
    fi
    # point idalib at this IDA install (writes ~/.idapro/ida-config.json)
    "$venv/bin/python" "$idadir/idalib/python/py-activate-idalib.py" -d "$idadir" >/dev/null
fi
exec "$venv/bin/python" "$here/ref_ida.py" "$@"
