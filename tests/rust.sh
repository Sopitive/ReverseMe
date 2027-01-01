#!/bin/bash
# tests/rust.sh -- `rust`: compiler, crates and panic locations of stripped programs built here, against what the source and an
# unstripped build say.   RUST_BIN=<reverseme> (default build/reverseme); skipped without rustc. Targets not installed are left out.
set -u
ROOT="$(cd "$(dirname "$0")/.." && pwd)"; BIN="${RUST_BIN:-$ROOT/build/reverseme}"; W="$(mktemp -d)"; trap 'rm -r "$W"' EXIT
pass=0; fail=0; ok() { echo "ok    $1"; pass=$((pass+1)); }; bad() { echo "FAIL  $1"; fail=$((fail+1)); }
command -v rustc > /dev/null || { echo "skip  no rustc installed"; exit 0; }
mkdir -p "$W/app/src" "$W/dep"
cat > "$W/dep/lib.rs" <<'R'
#[inline(never)] pub fn dep_pick(v: &[u32], i: usize) -> u32 { v[i] } // DEP
R
cat > "$W/app/src/main.rs" <<'R'
#[inline(never)] #[no_mangle] pub extern "C" fn own_index(v: &Vec<u32>, i: usize) -> u32 { v[i] } // own_index
#[inline(never)] #[no_mangle] pub extern "C" fn own_unwrap(s: &String) -> i32 { s.parse::<i32>().unwrap() } // own_unwrap
#[inline(never)] #[no_mangle] pub extern "C" fn own_divide(a: i32, b: i32) -> i32 {
    a / b } // own_divide
#[inline(never)] #[no_mangle] pub extern "C" fn own_message(n: usize) { if n > 90 { panic!("too many: {n}") } } // own_message
fn main() {
    let a: Vec<String> = std::env::args().collect(); let v = vec![1, 2, 3];
    own_message(a.len());
    println!("{} {} {} {}", own_index(&v, a.len()), own_unwrap(&a.len().to_string()), own_divide(9, a.len() as i32), dep::dep_pick(&v, a.len()));
}
R
cat > "$W/check.py" << 'P'
import json, sys
d, src, syms = json.load(open(sys.argv[1])), open(sys.argv[2]).read().splitlines(), sys.argv[3]
line = {l.rsplit("// ", 1)[1].strip(): i + 1 for i, l in enumerate(src) if "// own_" in l}; assert len(line) == 4
at = {}
for l in d["locations"]:
    if l["file"].endswith("src/main.rs"): at.setdefault(l["line"], set()).update(l["functions"])
assert set(line.values()) <= set(at), (line, at)
c = {(x["name"], x["version"]) for x in d["crates"]}; assert ("some-dep", "1.2.3-rc.1") in c, c
assert any("some-dep" in l["file"] and l["line"] == 1 for l in d["locations"])
if syms != "-":
    name = {l.split()[2]: int(l.split()[0], 16) for l in open(syms) if len(l.split()) == 3}
    for n, i in line.items(): assert any(int(f, 16) == name[n] for f in at[i]), (n, hex(name[n]), at[i])
print("lines", sorted(at), "traced" if syms != "-" else "")
P
REL="$(rustc -vV | sed -n 's/^release: //p')"
for t in x86_64-unknown-linux-gnu x86_64-unknown-linux-musl x86_64-pc-windows-gnu x86_64-pc-windows-msvc; do
  [ -d "$(rustc --print sysroot)/lib/rustlib/$t" ] || { echo "skip  $t: target not installed"; continue; }
  L=(); [ $t = x86_64-pc-windows-msvc ] && { command -v lld-link > /dev/null && L=(-C linker=lld-link) || { echo "skip  $t: no lld-link"; continue; }; }
  M="--remap-path-prefix=$W/dep=/home/u/.cargo/registry/src/index.crates.io-1949cf8c6b5b557f/some-dep-1.2.3-rc.1/src"; O=(--edition 2021 --target $t -C opt-level=2 -C debuginfo=0 -C codegen-units=1)
  rustc "${O[@]}" $M --crate-type rlib --crate-name dep -o "$W/libdep.rlib" "$W/dep/lib.rs" 2> "$W/err" || { bad "$t: dependency"; head -3 "$W/err"; continue; }
  (cd "$W/app" && rustc "${O[@]}" $M "${L[@]}" --extern dep="$W/libdep.rlib" -o "$W/full" src/main.rs 2> "$W/err" && rustc "${O[@]}" $M "${L[@]}" -C strip=symbols --extern dep="$W/libdep.rlib" -o "$W/bin" src/main.rs 2>> "$W/err") || { grep -q 'kernel32\|msvcrt\|\.lib' "$W/err" && [ $t = x86_64-pc-windows-msvc ] && { echo "skip  $t: no Windows import libraries"; continue; }; bad "$t: does not build"; head -3 "$W/err"; continue; }
  "$BIN" rust "$W/bin" --locations --json > "$W/j" 2> "$W/err" || { bad "$t: not read"; head -3 "$W/err"; continue; }
  nm "$W/full" 2>/dev/null | grep -i ' t ' > "$W/syms"; "$BIN" rust "$W/full" --locations --json > "$W/jf" 2>/dev/null
  if grep -q ' own_index$' "$W/syms"; then s="$W/syms"; r=$(python3 -I "$W/check.py" "$W/jf" "$W/app/src/main.rs" "$s" 2>&1) && ok "$t: each panic belongs to its function ($r)" || { bad "$t: functions"; echo "$r" | tail -2; }; else echo "skip  $t: no symbols to compare functions with"; fi
  r=$(python3 -I "$W/check.py" "$W/j" "$W/app/src/main.rs" - 2>&1) && ok "$t: stripped: lines, crate and version" || { bad "$t: stripped"; echo "$r" | tail -2; }
  v=$(python3 -I -c 'import json,sys; print(json.load(open(sys.argv[1]))["rustc"])' "$W/jf"); [ "$v" = "$REL" ] && ok "$t: compiler $v" || { [ -z "$v" ] && case "$REL" in *-*) true;; *) false;; esac && ok "$t: nightly compiler not named" || bad "$t: compiler '$v', is $REL"; }
done
for t in x86_64-pc-windows-gnu x86_64-pc-windows-msvc; do
  [ -d "$(rustc --print sysroot)/lib/rustlib/$t" ] || continue; L=(); [ $t = x86_64-pc-windows-msvc ] && L=(-C linker=lld-link)
  mkdir -p "$W/$t"; r=$(python3 -I "$ROOT/tests/rust_abi.py" "$BIN" "$W/$t" $t "${L[@]}" 2>&1); case "$r" in ok*) echo "$r"; pass=$((pass+1));; skip*) echo "$r";; *) bad "$t: decompiler"; echo "$r" | tail -25;; esac
done
"$BIN" rust "$BIN" > /dev/null 2>&1 && bad "claimed a C++ program is Rust" || ok "a C++ program is not taken for Rust"
head -c 3000 "$W/bin" > "$W/cut"; "$BIN" rust "$W/cut" > /dev/null 2>&1; [ $? = 2 ] && ok "a cut-off file is refused" || bad "a cut-off file"
echo "rust: $pass passed, $fail failed"; [ $fail = 0 ]
