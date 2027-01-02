#!/usr/bin/env bash
# tests/protobuf.sh [path/to/reverseme] -- .proto files recovered from programs: each kind of generated code is made with protoc from
# tests/protobuf, read back, compiled again, and the two descriptions compared byte for byte. Needs protoc; C# needs mcs or is left out.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
command -v protoc > /dev/null || { echo "SKIP  protoc is not installed"; exit 0; }
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1 TMPDIR="$W"
python3 -I "$ROOT/tests/protobuf.py" "$B" "$W" "$ROOT/tests/protobuf"
