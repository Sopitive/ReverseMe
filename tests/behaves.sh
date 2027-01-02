#!/usr/bin/env bash
# tests/behaves.sh [path/to/reverseme] -- `behaves`: names carried between differently optimised builds of tests/behaves.c by what the
# functions do. The names it gives to a build without any are checked against the linker's map.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"; B="$(realpath "${1:-$ROOT/build/reverseme}")"
W="$(mktemp -d)"; trap 'rm -rf "$W"' EXIT; export REVERSEME_ANNOT_DIR="$W/a" REVERSEME_ROOT="${REVERSEME_ROOT:-$ROOT}" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1
mkdir -p "$W/cache"; cd "$W" || exit 1
LD="$(command -v lld-link || ls /usr/lib/llvm-*/bin/lld-link 2>/dev/null | tail -1)"
FAIL=0; ok() { echo "ok    $*"; }; fail() { echo "FAIL  $*"; FAIL=1; }
build() {   # <name> <source> <clang options> -- <link options>
  local n=$1 s=$2 c=(); shift 2; while [ "$1" != -- ]; do c+=("$1"); shift; done; shift
  clang --target=x86_64-pc-windows-msvc -fno-builtin -mno-stack-arg-probe -w "${c[@]}" -c "$s" -o "$n.obj" && "$LD" /dll /nodefaultlib /entry:DllMain /opt:noicf "/map:$n.map" "/out:$n.dll" "$@" "$n.obj" > link 2>&1 || { echo "FAIL  cannot build $n"; cat link; exit 1; }
}
SRC="$ROOT/tests/behaves.c"
build o1 "$SRC" -O1 '-DEXPORT=__declspec(dllexport)' --
build o3 "$SRC" -O3 '-DEXPORT=__declspec(dllexport)' --
build bare "$SRC" -O3 -DEXPORT= -- /export:kept_name=table_init
cat > other.c <<'C'
#define X __declspec(dllexport) __declspec(noinline)
int _fltused; static double g[9];
X int f1(int *p) { int s = 7; for (int i = 0; i < 12; ++i) s = s * 31 + p[i * 3]; return s; }
X void f2(double *a, double k) { for (int i = 0; i < 6; ++i) a[i] = a[i] * k + i; }
X void f3(short *a, short *b) { for (int i = 0; i < 10; ++i) a[i] = b[9 - i] - 5; }
X long long f4(long long **p) { return p[2][1] * 17 + p[3][0]; }
X void f5(int *o, int n) { o[40] = n * n; o[41] = n / 7; o[42] = n % 13; }
X int f6(char *s) { int n = 0; while (*s && n < 90) n += *s++ == ';' ? 10 : 1; return n ^ 0x55; }
X void f7(double *o) { for (int i = 0; i < 9; ++i) { o[i] += g[i]; g[i] = o[i] - 2; } }
X void f8(unsigned long long *m) { m[0] ^= m[5] << 9; m[5] -= m[1]; m[1] = ~m[0]; }
X int f9(int *p, int k) { int lo = 0, hi = 30; while (lo < hi) { int m = (lo + hi) / 2; if (p[m] < k) lo = m + 1; else hi = m; } return lo + 100; }
X void f10(int **p) { int *t = p[4]; p[4] = p[6]; p[6] = t; t[3]++; }
X void f11(unsigned char *p) { p[100] = p[0] + p[50]; p[101] = p[1] * 3; p[102] = p[2] >> 2; }
int __stdcall DllMain(void *a, unsigned b, void *c) { return 1; }
C
build other other.c -O2 --

"$B" behaves index o1.dll --out o1.db > out 2> err
if grep -q "libunicorn not found\|unicorn.dll not found" err; then echo "SKIP  Unicorn is not installed"; exit 0; fi
grep -q '^// wrote o1.db: .* 36 with names' out && ok "index: $(cut -c4- out | tail -1)" || { cat out err; fail "index"; }

"$B" behaves eval o1.dll o3.dll --json > eval.json 2> err || { cat err; fail "eval"; }
python3 -I - eval.json <<'P' && ok "eval: O1 to O3, $(cat eval.json | tr -d '{}"' | cut -d, -f3-7)" || fail "eval: $(cat eval.json)"
import json, sys
e = json.load(open(sys.argv[1])); sys.exit(not (e["named_in_both"] >= 36 and e["right"] >= 14 and e["wrong"] == 0 and e["right"] + e["wrong"] + e["split_part"] + e["withheld"] == e["with_signal"]))
P

check() { python3 -I - "$@" <<'P'
# match's JSON against the map: every name on the right address, marked a guess; the tiny functions withheld
import json, re, sys
m = json.load(open(sys.argv[1])); true = {}; base = None
for l in open(sys.argv[2]):
    b = re.search(r"load address is ([0-9a-fA-F]+)", l); base = int(b[1], 16) if b else base
    f = re.match(r"\s*0001:[0-9a-fA-F]+\s+(\S+)\s+([0-9a-fA-F]{16})", l)
    if f: true[int(f[2], 16) - base] = f[1]
g = {int(x["rva"], 16): x for x in m["guesses"]}
bad = [(hex(r), x["name"], true.get(r)) for r, x in g.items() if true.get(r) != x["name"] or x["guess"] is not True]
names = {x["name"] for x in g.values()}
if bad: print("wrong:", bad)
if names & {"tiny_zero", "tiny_id", "table_init"}: print("should be withheld:", names & {"tiny_zero", "tiny_id", "table_init"}); bad = 1
if len(g) < int(sys.argv[3]): print("only", len(g), "names"); bad = 1
if m["little_in_common"]: print("said to have little in common"); bad = 1
sys.exit(bool(bad))
P
}
"$B" behaves match bare.dll o1.db --json > m.json 2> err && check m.json bare.map 13 && ok "match: every proposed name is right, $(grep -o '"guess":true' m.json | wc -l) names, by database" || { cat err; fail "match with a database"; }
"$B" behaves match bare.dll o1.dll --json 2>/dev/null | cmp -s - <(sed 's/x/x/' m.json) && ok "match: the same with the program itself" || fail "match: a database and its program give different answers"
"$B" behaves match bare.dll o1.db > t.txt 2>/dev/null; grep -q 'GUESS' t.txt && grep -Eq '^  \+0x[0-9A-F]+ +[a-z_0-9]+\?  ' t.txt && ok "text output marks guesses" || { cat t.txt; fail "text output"; }

# a Linux program passes its arguments in other registers; what it does is the same
if clang --target=x86_64-linux-gnu -fuse-ld=lld -nostdlib -shared -fPIC -fno-builtin -w -O2 '-DEXPORT=__attribute__((visibility("default")))' "$SRC" -o linux.so 2> err; then
  "$B" behaves eval o1.dll linux.so --json > eval.json 2> err
  python3 -I -c 'import json,sys; e=json.load(open("eval.json")); sys.exit(not (e["right"] >= 10 and e["wrong"] == 0))' 2>/dev/null && ok "Windows to Linux: $(tr -d '{}"' < eval.json | cut -d, -f5,7)" || { cat err eval.json; fail "Windows to Linux"; }
else echo "skip  no Linux target"; fi

# writing: low confidence, by=behaves, and the name that was there stays
[ ! -e a ] || [ -z "$(ls a)" ] && ok "nothing written without --apply" || fail "written without --apply"
"$B" behaves match bare.dll o1.db --apply > t.txt 2>&1; n=$(cat a/*.jsonl 2>/dev/null | wc -l)
[ "$n" -ge 13 ] && ! grep -v '"confidence":"low".*"by":"behaves"' a/*.jsonl && ! grep -q '"name":"table_init"' a/*.jsonl && ok "--apply wrote $n low-confidence names and left kept_name alone" || { cat t.txt; fail "--apply"; }
"$B" behaves match bare.dll o1.db --apply > t.txt 2>&1; [ "$(cat a/*.jsonl | wc -l)" = "$n" ] && ok "a second --apply changes nothing" || fail "a second --apply wrote again"
"$B" behaves index bare.dll --out bare.db > out 2>/dev/null; grep -q ' 1 with names' out && ok "guesses are not passed on as names" || { cat out; fail "guesses in a database"; }

# a program that shares nothing
"$B" behaves match other.dll o1.db --apply > t.txt 2>&1; r=$?; [ $r = 3 ] && grep -q "very little in common" t.txt && ok "an unrelated program gets a warning and no names" || { cat t.txt; fail "unrelated program (exit $r)"; }

# damaged files: a message, no crash
python3 -I - <<'P'
import random
random.seed(5); d = open("o1.db", "rb").read(); e = open("o1.dll", "rb").read()
for i in range(12):
    for src, n in ((d, "x%d.db" % i), (e, "x%d.dll" % i)):
        b = bytearray(src)
        for _ in range(8): b[random.randrange(8, len(b))] ^= 1 << random.randrange(8)
        if i % 3 == 0: b = b[:random.randrange(200, len(b))]
        open(n, "wb").write(b)
P
bad=0; for i in $(seq 0 11); do for c in "match bare.dll x$i.db" "index x$i.dll --out y.db"; do timeout 60 "$B" behaves $c > /dev/null 2> err; r=$?; [ $r -le 3 ] || { echo "exit $r: $c"; tail -3 err; bad=1; }; done; done
[ $bad = 0 ] && ok "damaged databases and programs" || fail "damaged files"
head -c 300 o1.db > cut.db; "$B" behaves match bare.dll cut.db > /dev/null 2> err; [ $? = 2 ] && grep -q "is damaged" err && ok "a cut database is refused" || { cat err; fail "cut database"; }
exit $FAIL
