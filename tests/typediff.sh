#!/usr/bin/env bash
# tests/typediff.sh [path/to/reverseme] -- two builds of a program with known changes between their types: Unreal in each form its records
# had since 5.0 (tests/typediff_fake.cpp), Unity IL2CPP, .NET and types of one's own. Every planted change has to come out with its grade,
# nothing else may, and a build compared with itself has to give nothing.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="$W" REVERSEME_NO_PREFETCH=1 TMPDIR="$W"
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
for v in 500 501 505 507; do for n in old new; do
  clang++ -std=c++17 -target x86_64-pc-windows-msvc -fno-exceptions -fno-rtti -mno-stack-arg-probe -O1 -w -DUE=$v $([ $n = new ] && echo -DNEW) -c "$ROOT/tests/typediff_fake.cpp" -o "$W/t.o" &&
  "$LD" /dll /noentry /nodefaultlib /opt:noref "/out:$W/$n$v.dll" "$W/t.o" > "$W/link" 2>&1 || { echo "FAIL  cannot build the $n $v file"; cat "$W/link"; exit 1; }
done; done
python3 -I "$ROOT/tests/typediff.py" "$B" "$W" "$ROOT/tests"
