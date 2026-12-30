#!/usr/bin/env bash
# tests/help_selfcheck.sh [path/to/reverseme] -- the CLI's self-documentation must not rot.
#   1. `help --selfcheck`: every verb/alias the dispatcher accepts has an entry and vice
#      versa, examples name real verbs, every getenv()'d variable is documented.
#   2. an independent grep of src/Cli.cpp's dispatcher against `help --list`.
#   3. `help <verb>` == `<verb> --help` == `<verb> -h`, exit 0, for every verb and alias.
#   4. the no-argument overview is at most 40 lines; unknown verbs exit 2 with suggestions.
#   5. docs/COMMANDS.md is what `help --markdown` prints (regenerate it when this fails).
#   6. (when a C compiler is available) help paths open no file at all (LD_PRELOAD shim).
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="${1:-$ROOT/build/reverseme}"
FAIL=0
W="$(mktemp -d "${TMPDIR:-/tmp}/rmhelp.XXXXXX")"
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; }

"$B" help --selfcheck > "$W/selfcheck" 2>&1 && ok "help --selfcheck: $(tail -1 "$W/selfcheck")" \
  || { cat "$W/selfcheck"; fail "help --selfcheck"; }

# 2. independent: spellings in RunCli vs the registry's --list
SRC_VERBS="$(awk '/^int RunCli\(/{on=1} on' "$ROOT/src/Cli.cpp" | grep -oE 'cmd == "[^"]+"' | sed -E 's/cmd == "(.*)"/\1/'
             grep -oE 'strcmp\(argv\[1\], "[^"]+"\)' "$ROOT/src/main.cpp" | sed -E 's/.*"(.*)".*/\1/')"
SRC_VERBS="$(printf '%s\n' "$SRC_VERBS" | grep -v '^__' | LC_ALL=C sort -u)"
REG_VERBS="$("$B" help --list | cut -f1 | LC_ALL=C sort -u)"
D="$(diff <(printf '%s\n' "$SRC_VERBS") <(printf '%s\n' "$REG_VERBS"))"
[ -z "$D" ] && ok "dispatcher spellings == registry spellings ($(printf '%s\n' "$REG_VERBS" | wc -l))" \
  || { printf '%s\n' "$D"; fail "dispatcher vs registry (< only in src/Cli.cpp, > only in the registry)"; }

# 3. three ways to ask for one verb's entry print the same thing
n=0
while IFS=$'\t' read -r spelling verb _; do
  case "$spelling" in help|--help|-h) continue;; esac
  a="$("$B" help "$spelling" 2>&1)"; ra=$?
  b="$("$B" "$spelling" --help 2>&1)"; rb=$?
  c="$("$B" "$spelling" -h 2>&1)"; rc=$?
  if [ $ra -ne 0 ] || [ $rb -ne 0 ] || [ $rc -ne 0 ] || [ "$a" != "$b" ] || [ "$a" != "$c" ]; then
    fail "help $spelling / $spelling --help / $spelling -h differ (exit $ra/$rb/$rc)"
  fi
  n=$((n + 1))
done < <("$B" help --list)
ok "help <verb> == <verb> --help == <verb> -h for $n spellings"

# 4. overview length, unknown verb
L="$("$B" 2>&1 | wc -l)"; [ "$L" -le 40 ] && ok "no-arg overview: $L lines" || fail "no-arg overview is $L lines (> 40)"
"$B" calers x > /dev/null 2> "$W/unk"; r=$?
[ $r -eq 2 ] && grep -q 'did you mean:.*callers' "$W/unk" && ok "unknown verb: exit 2 + did-you-mean" || fail "unknown verb handling (exit $r)"
"$B" callers > /dev/null 2> "$W/unk"; r=$?
[ $r -eq 2 ] && grep -q 'reverseme help callers' "$W/unk" && ok "missing arguments: exit 2 + synopsis" || fail "missing-argument handling (exit $r)"

# 5. committed reference is current
if [ -f "$ROOT/docs/COMMANDS.md" ]; then
  "$B" help --markdown | diff -q - "$ROOT/docs/COMMANDS.md" > /dev/null && ok "docs/COMMANDS.md is current" \
    || fail "docs/COMMANDS.md is stale: build/reverseme help --markdown > docs/COMMANDS.md"
fi

# 6. help opens no files (needs cc; skipped otherwise)
if command -v cc > /dev/null; then
  T="$(mktemp -d)"
  cat > "$T/shim.c" <<'EOF'
#define _GNU_SOURCE
#include <dlfcn.h>
#include <stdlib.h>
#include <stdio.h>
#include <sys/stat.h>
static void note(const char* p) { const char* f = getenv("RM_SHIM_LOG"); if (f && p) { FILE* o = ((FILE*(*)(const char*, const char*))dlsym(RTLD_NEXT, "fopen"))(f, "a"); if (o) { fprintf(o, "%s\n", p); fclose(o); } } }
int open(const char* p, int f, int m) { note(p); return ((int(*)(const char*, int, int))dlsym(RTLD_NEXT, "open"))(p, f, m); }
int openat(int d, const char* p, int f, int m) { note(p); return ((int(*)(int, const char*, int, int))dlsym(RTLD_NEXT, "openat"))(d, p, f, m); }
FILE* fopen(const char* p, const char* m) { note(p); return ((FILE*(*)(const char*, const char*))dlsym(RTLD_NEXT, "fopen"))(p, m); }
int stat(const char* p, struct stat* s) { note(p); return ((int(*)(const char*, struct stat*))dlsym(RTLD_NEXT, "stat"))(p, s); }
int statx(int d, const char* p, int f, unsigned m, void* s) { note(p); return ((int(*)(int, const char*, int, unsigned, void*))dlsym(RTLD_NEXT, "statx"))(d, p, f, m, s); }
EOF
  if cc -shared -fPIC -o "$T/shim.so" "$T/shim.c" -ldl 2> /dev/null; then
    bad=0
    for c in "" "help" "help func" "func --help" "callers mylib.dll x --help" "help addresses" "howto who-calls" "apropos vtable" "docs usage --no-pager" "callers"; do
      : > "$T/log"; RM_SHIM_LOG="$T/log" LD_PRELOAD="$T/shim.so" "$B" $c > /dev/null 2>&1
      [ -s "$T/log" ] && { fail "'reverseme $c' opened files: $(head -3 "$T/log" | tr '\n' ' ')"; bad=1; }
    done
    [ $bad -eq 0 ] && ok "help paths open no files (10 commands)"
  fi
  find "$T" -type f -delete; rmdir "$T"
fi
find "$W" -type f -delete; rmdir "$W"
[ $FAIL -eq 0 ] && { echo "// help_selfcheck: all passed"; exit 0; } || { echo "// help_selfcheck: $FAIL failure(s)"; exit 1; }
