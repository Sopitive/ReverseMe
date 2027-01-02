#!/bin/bash
# names_live.sh [reverseme]: names written by another process show in a running engine; wrappers of memcpy / memset (names_live.py)
cd "$(dirname "$0")" || exit 2
RM=$(realpath "${1:-../build/reverseme}"); O=$(mktemp -d); trap 'rm -rf "$O"' EXIT
mkdir -p "$O/.reverseme"
x86_64-w64-mingw32-gcc -O2 -shared -nostdlib -fno-builtin -o "$O/live.dll" names_live.c -lmsvcrt || exit 2
python3 -I names_live.py "$RM" "$O/live.dll" "$O"
