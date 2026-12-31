#!/usr/bin/env bash
# C++ try / catch recovered from the x64 EH tables (dc/TryCatch.cpp): a DLL built here, decompiled, read back.
set -euo pipefail
root=$(cd "$(dirname "$0")/.." && pwd)
rm_bin=$(realpath "${1:-$root/build/reverseme}")
command -v clang++ >/dev/null && command -v lld-link >/dev/null || { echo "SKIP  try_catch: needs clang++ and lld-link"; exit 0; }
work=$(mktemp -d)
trap 'rm -rf "$work"' EXIT
cd "$work"
cat > rt.cpp <<'CPP'   # the runtime's part, apart: the compiler must not see that nothing is thrown
extern "C" int __CxxFrameHandler3(...) { return 1; }
void (*volatile raise)(void *, void *);
extern "C" void __stdcall _CxxThrowException(void *o, void *t) { for (;;) raise(o, t); }
class type_info { public: virtual ~type_info(); };
type_info::~type_info() {}
void operator delete(void *, unsigned long long) noexcept {}
CPP
cat > t.cpp <<'CPP'
void operator delete(void *, unsigned long long) noexcept;
namespace app { struct failed { int code; }; }
extern "C" { int _fltused = 0; volatile int sink;
__declspec(noinline) int risky(int x) { if (x == 7) throw app::failed{ x }; sink = x; return x + 1; }
__declspec(noinline) void quiet(int x) { sink = x * 3; }
__declspec(dllexport) int all(int x) { int r; try { r = risky(x); } catch (...) { quiet(1); r = -5; } return r; }
__declspec(dllexport) int typed(int x) { int r = 0; try { r = risky(x); } catch (app::failed &) { r = 77; } catch (...) { r = 78; } return r + 1; }
__declspec(dllexport) int object(int x) { try { return risky(x); } catch (const app::failed &e) { return e.code * 2; } }
__declspec(dllexport) int after(int x) { int r; try { r = risky(x); } catch (...) { r = 9; } return risky(r); }
__declspec(dllexport) int again(int x) { try { return risky(x); } catch (...) { quiet(2); throw; } }
__declspec(dllexport) int shared(int x, int *y) { int r; try { if (!y) r = risky(2); else if (y[1] > 3 && y[2] > 0) r = risky(x); else r = 0; } catch (app::failed &) { quiet(1); r = 0; } catch (...) { quiet(2); r = 0; } return r; }
__declspec(dllexport) int plain(int x) { return risky(x) + 4; }
}
CPP
cc=(clang++ --target=x86_64-pc-windows-msvc -O1 -fexceptions -fcxx-exceptions)
"${cc[@]}" -c rt.cpp -o rt.obj; "${cc[@]}" -S t.cpp -o t.s
# `shared` as cl lays it out: its `r = 0` once, inside the function, where the try block jumps and both catch blocks go on
python3 - <<'PY'
import re
s = open('t.s').read(); i = s.index('\nshared:'); j = s.index('.seh_handlerdata', i); f = s[i:j]
for a, b in ((r'\tmovl\t\$0, (-?\d+)\(%rbp\).*\n', ''), (r'\tmovl\t%eax, -?\d+\(%rbp\).*\n', '\tjmp\t.Lshared_join\n'),
             (r'\tmovl\t-?\d+\(%rbp\), %eax.*\n', '\txorl\t%eax, %eax\n.Lshared_join:\n')):
    f, n = re.subn(a, b, f)
    if not n: raise SystemExit('try_catch.sh: clang lays `shared` out differently now: ' + a)
open('t.s', 'w').write(s[:i] + f + s[j:])
PY
# the same program with the tables of clang before 2025: no `nop` behind a call at the end of a state, and one added to the addresses
mkdir -p old; python3 - <<'PY'
import re
s = open('t.s').read()
s = re.sub(r'(\tcallq\t.*\n)\tnop\n', r'\1', s)
s = re.sub(r'(\.Ltmp\d+@IMGREL)(\s+# IP\n)', r'\1+1\2', s)
if '@IMGREL+1' not in s: raise SystemExit('try_catch.sh: clang writes its IP-to-state map differently now')
open('old/t.s', 'w').write(s)
PY
bad=0
for layout in . old; do
pushd $layout > /dev/null; [ $layout = . ] && tag= || tag="older clang: "; ln -sf "$work/rt.obj" rt_.obj
"${cc[@]}" -c t.s -o t.obj
lld-link /nologo /dll /noentry /nodefaultlib /force:unresolved /out:t.dll t.obj rt_.obj 2>/dev/null
mkdir -p .reverseme; printf 't.dll\t%s\n' "$PWD/t.dll" > .reverseme/dllpaths.txt
export REVERSEME_ROOT="$PWD" REVERSEME_ANNOT_DIR="$PWD/annot" REVERSEME_CACHE_DIR="$PWD/cache" REVERSEME_QUIET_NAMES=1
ok() { echo "PASS  $tag$1"; }
no() { echo "FAIL  $tag$1"; bad=1; }
base=$(python3 - <<'PY'
import struct
d = open('t.dll', 'rb').read(); pe = struct.unpack_from('<I', d, 60)[0]; o = pe + 24
base = struct.unpack_from('<Q', d, o + 24)[0]; er = struct.unpack_from('<I', d, o + 112)[0]
n, so = struct.unpack_from('<HxxxxxxxxxxxxH', d, pe + 6)
s = [struct.unpack_from('<8sIIII', d, o + so + 40 * i) for i in range(n)]
off = lambda r: next(r - va + ro for _, vs, va, rs, ro in s if va <= r < va + max(vs, rs))
e = struct.unpack_from('<10I', d, off(er) + 0)
for i in range(e[6]):
    q = off(struct.unpack_from('<I', d, off(e[8]) + 4 * i)[0]); nm = d[q:d.index(b'\0', q)].decode()
    k = struct.unpack_from('<H', d, off(e[9]) + 2 * i)[0]
    print(nm, hex(base + struct.unpack_from('<I', d, off(e[7]) + 4 * k)[0]))
PY
)
while read -r name va; do "$rm_bin" func t.dll "$va" --compilable > "$name.c" 2>/dev/null || true; done <<< "$base"
flat() { tr -s ' \n' '  ' < "$1.c"; }
one() { flat "$1" | grep -qE "$2" && ok "$1: $3" || { no "$1: $3"; cat "$1.c"; }; }
none() { flat "$1" | grep -qE "$2" && { no "$1: $3"; cat "$1.c"; } || ok "$1: $3"; }
one all 'try \{[^}]*(risky|sub_[0-9A-F]+)\(a1\)[^}]*\} catch \(\.\.\.\) \{' "the call that can throw is in the try block" 
one typed 'catch \((const )?struct app::failed &\) \{[^}]*\} catch \(\.\.\.\) \{' "a typed catch, then catch (...)"
one object 'catch \((const )?struct app::failed &__rm_exc\) \{.*__rm_exception\(\)' "the exception object is named and used"
one after 'try \{[^}]*\} catch \(\.\.\.\) \{[^}]*\}.*(risky|sub_[0-9A-F]+)\(' "the second call is after the try statement"
one again 'try \{.*\} catch \(\.\.\.\) \{.*(_CxxThrowException|sub_[0-9A-F]+)\((0|nullptr), (0|nullptr)\)' "throw; stays in the catch block"
one shared 'try \{.*(risky|sub_[0-9A-F]+)\(a1\).*\} catch \([^)]*failed &\) \{.*\} catch \(\.\.\.\) \{' "the tail its body and its catch blocks share is in each of them"
none plain 'try \{|catch' "no try block where there is none"
for n in all typed object after again shared plain; do none $n 'try/catch is not in this C|decompiler bug' "nothing left out"; done
popd > /dev/null; done
export REVERSEME_ROOT="$work" REVERSEME_ANNOT_DIR="$work/annot" REVERSEME_CACHE_DIR="$work/cache"; tag=
# cl's own layouts, in a program that has them (REVERSEME_HALOREACH=/path/to/haloreach.dll): a tail the try block and both catch
# blocks share, and a guarded static's initialisation moved behind the function's `ret`
if [ -n "${REVERSEME_HALOREACH:-}" ]; then
  printf 'haloreach.dll\t%s\n' "$REVERSEME_HALOREACH" >> .reverseme/dllpaths.txt
  for va in 0x180794B80 0x180794450; do
    "$rm_bin" func haloreach.dll $va --compilable > hr_$va.c 2>/dev/null || true
    one hr_$va 'try \{.*\} catch \(unsigned char \*__rm_exc\) \{.*\} catch \(\.\.\.\) \{' "the try statement of a real function"
    none hr_$va 'try/catch is not in this C|decompiler bug' "nothing left out"
  done
else echo "SKIP  try_catch: cl's layouts need REVERSEME_HALOREACH"; fi
exit $bad
