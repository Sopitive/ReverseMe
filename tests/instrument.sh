#!/usr/bin/env bash
# tests/instrument.sh [path/to/reverseme] -- `instrument` (JavaScript, Frida-compatible subset) and
# `trace`, against tests/instrument_target/itarget.exe ONLY (the scratch Wine prefix of
# tests/live_session.sh). Every script runs in the reverseme process; the target is attached to for
# the length of one run and left byte-identical afterwards.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
S="${RM_INSTR_SCRATCH:-$HOME/.cache/reverseme-instr}"
export WINEPREFIX="$S/wineprefix" WINEDEBUG=-all XDG_RUNTIME_DIR="$S/run"
export REVERSEME_ANNOT_DIR="$S/annot-instrument-test" REVERSEME_DLL_ROOTS="$S/t"
W="$S/test"; mkdir -p "$S/run" "$W" "$REVERSEME_ANNOT_DIR"
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
has()  { grep -q -- "$2" <<<"$1" && ok "$3" || { fail "$3"; printf '      wanted /%s/ in:\n%s\n' "$2" "$(head -12 <<<"$1")"; }; }

[ -f "$S/t/itarget.exe" ] || { echo "SKIP: $S/t/itarget.exe not built (tests/live_session.sh builds the scratch target)"; exit 0; }
P="$(pgrep -x itarget.exe | head -1)"
if [ -z "$P" ]; then
  (cd "$S/t" && setsid wine ./itarget.exe 50 > itarget.out 2>&1 &)
  for _ in $(seq 1 50); do sleep 0.2; P="$(pgrep -x itarget.exe | head -1)"; [ -n "$P" ] && break; done
  sleep 2
fi
[ -n "$P" ] || { echo "FAIL  itarget.exe did not start"; exit 1; }
echo "target pid $P"
"$B" detach >/dev/null 2>&1

code_bytes() {   # a hash of the target's .text as it is in memory now
  python3 -I - "$P" "$S/t/itarget.exe" <<'EOF'
import sys, struct, hashlib
pid, path = sys.argv[1], sys.argv[2]
d = open(path, 'rb').read(); nt = struct.unpack_from('<I', d, 0x3C)[0]
ns = struct.unpack_from('<H', d, nt + 6)[0]; so = struct.unpack_from('<H', d, nt + 20)[0]
h = hashlib.sha256(); mem = open('/proc/%s/mem' % pid, 'rb')
for i in range(ns):
    o = nt + 24 + so + i * 40; vs, va, rs, rp, ch = struct.unpack_from('<IIII', d, o + 8)[0:4] + (struct.unpack_from('<I', d, o + 36)[0],)
    if ch & 0x20000000:
        mem.seek(0x140000000 + va); h.update(mem.read(min(vs, rs)))
print(h.hexdigest())
EOF
}
file_bytes() {
  python3 -I - "$S/t/itarget.exe" <<'EOF'
import sys, struct, hashlib
d = open(sys.argv[1], 'rb').read(); nt = struct.unpack_from('<I', d, 0x3C)[0]
ns = struct.unpack_from('<H', d, nt + 6)[0]; so = struct.unpack_from('<H', d, nt + 20)[0]
h = hashlib.sha256()
for i in range(ns):
    o = nt + 24 + so + i * 40; vs, va, rs, rp = struct.unpack_from('<IIII', d, o + 8); ch = struct.unpack_from('<I', d, o + 36)[0]
    if ch & 0x20000000: h.update(d[rp:rp + min(vs, rs)])
print(h.hexdigest())
EOF
}
FB="$(file_bytes)"
[ "$(code_bytes)" = "$FB" ] && ok "code == file before any run" || fail "code != file before any run"

run() { timeout 90 "$B" instrument "$P" "$@" 2>&1 | grep -v '^\[ReverseMe\]'; }

# 1. enter / exit counts, recursion depth, return values (it_fact), two threads (it_work)
cat > "$W/counts.js" <<'EOF'
const fact = Module.getExportByName(null, 'it_fact'), work = Module.getExportByName(null, 'it_work');
let en = 0, lv = 0, maxd = 0, rets = [], th = new Set(), ids = new Set(), rounds = 0;
Interceptor.attach(fact, { onEnter(a) { en++; maxd = Math.max(maxd, this.depth); }, onLeave(r) { lv++; if (rets.length < 5) rets.push(r.toInt32()); } });
Interceptor.attach(work, { onEnter(a) { th.add(this.threadId); ids.add(a[0].toInt32()); rounds++; } });
setTimeout(() => { send({ en, lv, maxd, rets, threads: th.size, ids: Array.from(ids).sort(), work: rounds >= 4 }); RM.exit(0); }, 1500);
EOF
OUT="$(run "$W/counts.js")"
has "$OUT" '"en":[1-9][0-9]*,"lv":' "it_fact entered"
EN="$(grep -o '"en":[0-9]*' <<<"$OUT" | cut -d: -f2)"; LV="$(grep -o '"lv":[0-9]*' <<<"$OUT" | cut -d: -f2)"
[ -n "$EN" ] && [ "$EN" -ge 5 ] && [ $((EN - LV)) -le 5 ] && [ $((EN % 5)) -le 4 ] && ok "enter/exit counts agree (enter $EN, leave $LV)" || fail "enter/exit counts ($EN/$LV)"
has "$OUT" '"maxd":4' "recursion depth reaches 4"
has "$OUT" '"rets":\[1,2,6,24,120\]' "return values 1,2,6,24,120"
has "$OUT" '"threads":2' "it_work hit from two threads"
has "$OUT" '"ids":\[0,1\]' "worker ids 0 and 1"

# 2. argument replace, int return replace, float return replace, memory write -- observed in the target
cat > "$W/replace.js" <<'EOF'
const add = Module.getExportByName(null, 'it_add'), store = Module.getExportByName(null, 'it_store'), scale = Module.getExportByName(null, 'it_scale');
const lastAdd = Module.getExportByName(null, 'g_last_add'), lastScale = Module.getExportByName(null, 'g_last_scale');
let n = 0, seen = {};
Interceptor.attach(add, { onEnter(a) { this.r = a[0].toInt32(); if (n === 0) a[1] = ptr(1000); }, onLeave(r) { if (n === 1) r.replace(ptr(0x5151)); n++; } });
Interceptor.attach(scale, { onLeave(r) { this.context.xmm0 = 3.25; } });
Interceptor.attach(store, { onEnter(a) {
  if (n === 1) seen.arg = Number(lastAdd.readS64()) - a[0].toInt32();
  if (n === 2) seen.ret = lastAdd.readS64();
  if (n >= 2) { seen.f = lastScale.readDouble(); send(seen); RM.exit(0); }
} });
EOF
OUT="$(run "$W/replace.js")"
has "$OUT" '"arg":1000' "argument replaced (it_add(r,7) -> it_add(r,1000))"
has "$OUT" '"ret":"20817"' "return value replaced (0x5151)"
has "$OUT" '"f":3.25' "float return replaced through context.xmm0"

# 3. memory, scan, NativeFunction, hexdump, strings, symbols
cat > "$W/mem.js" <<'EOF'
const g = Module.getExportByName(null, 'g_marker'), pt = Module.getExportByName(null, 'g_pt');
const out = { str: g.readCString(), scan: Memory.scanSync(g, 32, '4d 2d ?? 4e').length, dump: hexdump(g, { length: 16 }).split('\n')[1].indexOf('52 4d 2d 49') > 0 };
const x = pt.readS32(); pt.writeS32(9); out.write = pt.readS32(); pt.writeS32(x);
out.sym = RM.symbolize(Module.getExportByName(null, 'it_add'));
out.mods = Process.enumerateModules().length > 3; out.k32 = !!Module.findExportByName('kernel32.dll', 'VirtualAlloc');
let n = 0;
Interceptor.attach(Module.getExportByName(null, 'it_store'), { onEnter(a) {
  const mul = new NativeFunction(Module.getExportByName(null, 'it_mul3'), 'int64', ['int64', 'int64', 'int64']);
  const sc = new NativeFunction(Module.getExportByName(null, 'it_scale'), 'double', ['double', 'float']);
  out.mul = mul(3, 4, 5).toString(); out.sc = sc(1.5, 2); out.bt = Thread.backtrace(this.context).length > 0;
  const p = Memory.allocUtf8String('hello, world'); out.len = new NativeFunction(Module.getExportByName(null, 'it_strlen'), 'int64', ['pointer'])(p).toString();
  send(out); RM.exit(0);
} });
EOF
OUT="$(run "$W/mem.js")"
has "$OUT" '"str":"RM-INSTR-MARKER-0123"' "readCString"
has "$OUT" '"scan":1' "Memory.scanSync with wildcards"
has "$OUT" '"dump":true' "hexdump"
has "$OUT" '"write":9' "writeS32 / readS32"
has "$OUT" '"sym":"itarget.exe!it_add"' "RM.symbolize"
has "$OUT" '"k32":true' "Module.findExportByName in another module"
has "$OUT" '"mul":"60"' "NativeFunction (3 int64 arguments) from a hook"
has "$OUT" '"sc":3' "NativeFunction with double and float arguments"
has "$OUT" '"len":"12"' "Memory.allocUtf8String + NativeFunction(pointer)"
has "$OUT" '"bt":true' "Thread.backtrace"

# 4. user types: RM.struct and a decoded pointer argument in trace
"$B" types itarget.exe import "$ROOT/tests/instrument_target/it_types.h" >/dev/null 2>&1
"$B" types itarget.exe set-arg it_point a1 "struct it_point *" >/dev/null 2>&1
OUT="$(run --eval 'const o = RM.struct(Module.getExportByName(null,"g_pt"), "it_point"); send({x:o.x,y:o.y,w:o.w,tag:o.tag}); RM.exit(0)')"
has "$OUT" '"x":3,"y":4,"w":1.5,"tag":"PT"' "RM.struct reads fields by name from the imported user type"
OUT="$(timeout 60 "$B" trace "$P" it_point it_add --max-hits 4 2>&1 | grep -v '^\[ReverseMe\]')"
has "$OUT" 'it_add([0-9a-fx]*, 7)' "trace: it_add with its arguments"
has "$OUT" 'it_point(0x[0-9a-f]* {x=3, y=4, w=1.5, tag="PT"})' "trace: the struct argument decoded by its user type"
has "$OUT" '=> 0x[0-9a-f]*\|=> [0-9]' "trace: return values"
OUT="$(timeout 60 "$B" trace "$P" 'it_f*' --max-hits 6 --json 2>/dev/null)"
python3 -I -c 'import sys, json; r = [json.loads(l) for l in sys.stdin if l.startswith("{")]; assert r and all("fn" in x and "event" in x for x in r); assert any(x["depth"] >= 2 for x in r); print("ok   ", len(r), "json events")' <<<"$OUT" && PASS=$((PASS + 1)) || fail "trace --json"

# 5. a throwing hook is reported; the target keeps running and the script goes on
G0="$(grep -o 'round' /dev/null; "$B" instrument "$P" --eval 'send(Module.getExportByName(null,"g_round").readS64().toString()); RM.exit(0)' 2>/dev/null | tail -1)"
OUT="$(run --eval 'Interceptor.attach(Module.getExportByName(null,"it_add"), { onEnter() { throw new Error("boom from onEnter"); } }); setTimeout(() => RM.exit(0), 700)')"
has "$OUT" 'boom from onEnter' "an exception in onEnter is reported"
has "$OUT" 'script error' "...and counted"
G1="$("$B" instrument "$P" --eval 'send(Module.getExportByName(null,"g_round").readS64().toString()); RM.exit(0)' 2>/dev/null | tail -1)"
[ -n "$G1" ] && [ "$G1" != "$G0" ] && ok "the target kept running after script errors (round $G0 -> $G1)" || fail "target stalled ($G0 -> $G1)"
OUT="$("$B" instrument "$P" --eval 'this is not javascript' 2>&1)"; RC=$?
[ $RC -ne 0 ] && grep -q 'script' <<<"$OUT" && ok "a syntax error exits non-zero" || fail "syntax error handling ($RC)"
OUT="$(timeout 30 "$B" instrument "$P" --eval 'Interceptor.replace(0, 0)' 2>&1)"
has "$OUT" 'not supported' "unsupported API says so"

# 6. --timeout, --json
T0=$(date +%s); "$B" instrument "$P" --eval 'setInterval(() => {}, 100)' --timeout 2 >/dev/null 2>&1; T1=$(date +%s)
[ $((T1 - T0)) -le 8 ] && ok "--timeout stops a script that never exits" || fail "--timeout ($((T1 - T0)) s)"
OUT="$("$B" instrument "$P" --json --eval 'console.log("hi"); send({a:1}); RM.exit(0)' 2>/dev/null)"
has "$OUT" '{"type":"log","level":"info","payload":"hi"}' "--json: console.log as a JSON line"
has "$OUT" '{"type":"send","payload":{"a":1}}' "--json: send() as a JSON line"

# 7. the target is clean afterwards, and ^C (SIGINT) detaches
[ "$(code_bytes)" = "$FB" ] && ok "code == file after every run" || fail "code != file after the runs"
( "$B" instrument "$P" --eval 'Interceptor.attach(Module.getExportByName(null,"it_add"), { onEnter() {} }); setInterval(() => {}, 100)' >/dev/null 2>&1 & echo $! > "$W/pid" )
sleep 2.5; kill -INT "$(cat "$W/pid")" 2>/dev/null; sleep 2
[ "$(code_bytes)" = "$FB" ] && ok "SIGINT: breakpoints removed, code == file" || fail "SIGINT left the code modified"
OUT="$(run --eval 'send(Process.id); RM.exit(0)')"; has "$OUT" "$P" "the target still answers after SIGINT"

echo "// instrument: $PASS passed, $FAIL failed"
exit $((FAIL > 0))
