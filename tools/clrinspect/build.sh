#!/usr/bin/env bash
# build rmclr.exe (win-x64 single file) into tools/clrinspect/bin/rmclr.exe, and the deadlock test target into
# tests/clr_deadlock/bin/ (self-contained, so its DAC sits next to coreclr.dll)
set -euo pipefail
here="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
dotnet publish "$here/rmclr.csproj" -c Release -o "$here/bin" --nologo -v q
if [ "${1:-}" = --test ]; then
    t="$here/../../tests/clr_deadlock"
    dotnet publish "$t/clr_deadlock.csproj" -c Release -o "$t/bin" --nologo -v q
fi
ls -la "$here/bin/rmclr.exe"
