#!/usr/bin/env bash
export WINEDEBUG=-all
cd "$(dirname "$0")"
exec wine ./rmtarget.exe
