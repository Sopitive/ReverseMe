#!/usr/bin/env bash
# tests/classes.sh [path/to/reverseme] -- the class association layer (`class`, `classes --members`, src/cls, docs/release/CLASSES.md)
# on tests/classes_target/cls.cpp, built with MSVC /GR (RTTI) and /GR- (none); the PDB gives the ground truth.
#   1. the RTTI view of `class` / `classes` is untouched; `func` shows the inferred class, `--no-class` hides it
#   2. RTTI classes: constructors, destructors, deleting destructors, virtual slots (override / new), thunks, methods, bases
#   3. a build WITHOUT RTTI: classes found by their constructors, with the base-constructor chain
#   4. precision / recall against the PDB names (`class infer --eval`), and the hold-out form
#   5. define / assign / unassign / rename / delete: persistence, last write wins, yours beats the inference, undo (--forget), dry-run
#   6. `class infer` proposals and --apply (idempotent, never touches yours), `func` / `callers` / `explain` class lines
#   7. export / import round trip, rm-import-v1 `classes` section, a store with class lines still loads (names stats)
#   8. SQL tables class_defs / class_members and the view class_methods_v
# Skips (exit 0) when no MSVC wrapper (RM_MSVC_CL, default ~/tools/msvc/cl.sh) exists. No game data is used.
# Scratch store/cache under $RM_TEST_SCRATCH (default ~/.cache/reverseme-classes/test); the real store is never touched.
set -u
ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
B="$(cd "$(dirname "${1:-$ROOT/build/reverseme}")" && pwd)/$(basename "${1:-$ROOT/build/reverseme}")"
CL="${RM_MSVC_CL:-$HOME/tools/msvc/cl.sh}"
[ -x "$CL" ] || { echo "SKIP  no MSVC wrapper ($CL)"; exit 0; }
command -v llvm-pdbutil > /dev/null || { echo "SKIP  no llvm-pdbutil"; exit 0; }
FAIL=0; PASS=0
fail() { printf 'FAIL  %s\n' "$*"; FAIL=$((FAIL + 1)); }
ok()   { printf 'ok    %s\n' "$*"; PASS=$((PASS + 1)); }
W="${RM_TEST_SCRATCH:-$HOME/.cache/reverseme-classes/test}"
mkdir -p "$W/store/.reverseme" "$W/trash"
if [ ! -f "$W/build/cls.dll" ] || [ ! -f "$W/build/cls_nrtti.truth.json" ] || [ "$ROOT/tests/classes_target/cls.cpp" -nt "$W/build/cls.dll" ]; then
  RM_MSVC="$CL" bash "$ROOT/tests/classes_target/build.sh" "$W/build" > "$W/build.log" 2>&1 || true
fi
[ -f "$W/build/cls.dll" ] && [ -f "$W/build/cls_nrtti.dll" ] || { echo "SKIP  MSVC could not build the target (see $W/build.log)"; exit 0; }
# a fresh store + cache for every run (the old ones are moved aside, never deleted)
STAMP="$(date +%s)-$$"
for d in annot annot2 annot_names cache; do [ -d "$W/$d" ] && mv "$W/$d" "$W/trash/$d.$STAMP"; mkdir -p "$W/$d"; done
printf 'cls.dll\t%s\ncls_nrtti.dll\t%s\n' "$W/build/cls.dll" "$W/build/cls_nrtti.dll" > "$W/store/.reverseme/dllpaths.txt"
export REVERSEME_ROOT="$W/store" REVERSEME_ANNOT_DIR="$W/annot" REVERSEME_CACHE_DIR="$W/cache" REVERSEME_NO_PREFETCH=1 REVERSEME_QUIET_NAMES=1
unset REVERSEME_PROFILE REVERSEME_SIGDIR REVERSEME_DLL_ROOTS
M=cls.dll; N=cls_nrtti.dll
PY="python3 -I"
# rva of a decorated name in the PDB truth: rv <truth> <decorated> -> 0x...
rv() { $PY - "$W/build/$1.truth.json" "$2" <<'PYEOF'
import json, sys
t = json.load(open(sys.argv[1]))
for k, v in t.items():
    if sys.argv[2] in v: print(k); break
else: sys.exit(1)
PYEOF
}
# j <json file> <python expression over d> -> exit 0 when true
j() { $PY - "$1" "$2" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1]))
sys.exit(0 if eval(sys.argv[2]) else 1)
PYEOF
}
chk() { if j "$2" "$3"; then ok "$1"; else fail "$1  [$3]"; fi; }
hx() { printf '0x%X' "$((16#${1#0x}))"; }

CTOR_B=$(rv cls '??0Base@@QEAA@XZ'); CTOR_D=$(rv cls '??0Derived@@QEAA@XZ'); CTOR_M=$(rv cls '??0Multi@@QEAA@XZ'); CTOR_O=$(rv cls '??0Other@@QEAA@XZ')
DTOR_B=$(rv cls '??1Base@@UEAA@XZ'); DTOR_D=$(rv cls '??1Derived@@UEAA@XZ')
DEL_B=$(rv cls '??_GBase@@UEAAPEAXI@Z'); DEL_D=$(rv cls '??_GDerived@@UEAAPEAXI@Z'); DEL_M=$(rv cls '??_GMulti@@UEAAPEAXI@Z'); THUNK_M=$(rv cls '??_EMulti@@WBI@EAAPEAXI@Z')
F_B=$(rv cls '?f@Base@@UEAAHXZ'); F_D=$(rv cls '?f@Derived@@UEAAHXZ'); G_B=$(rv cls '?g@Base@@UEAAHXZ'); H_D=$(rv cls '?h@Derived@@UEAAHXZ'); H_M=$(rv cls '?h@Multi@@UEAAHXZ'); RUN_M=$(rv cls '?run@Multi@@UEAAXXZ')
GET_B=$(rv cls '?get@Base@@QEAAHXZ'); HELP_B=$(rv cls '?helper@Base@@QEAAHH@Z'); STEP2_D=$(rv cls '?step2@Derived@@QEAAHXZ'); INIT_P=$(rv cls '?init@Plain@@QEAAXH@Z'); SUM_P=$(rv cls '?sum@Plain@@QEAAHXZ')
[ -n "$CTOR_D" ] && [ -n "$STEP2_D" ] || { echo "SKIP  the PDB truth lacks the expected symbols"; exit 0; }

# ---- 1. the RTTI view is untouched; the inferred class line of `func` ------------------------------
"$B" class $M Derived > "$W/rtti1.txt" 2> /dev/null; "$B" classes $M > "$W/rtti2.txt" 2> /dev/null
head -1 "$W/rtti1.txt" | grep -q '^struct Derived : Base' && grep -q 'vtable 0x' "$W/rtti1.txt" && grep -q 'marks: inherited' "$W/rtti1.txt" && ok "class <m> <C>: the original RTTI view" || fail "class <m> <C> RTTI view changed: $(head -2 "$W/rtti1.txt")"
grep -q '^  struct Derived ' "$W/rtti2.txt" && grep -q 'RTTI class(es)' "$W/rtti2.txt" && ok "classes <m>: the original RTTI list" || fail "classes <m> list changed"
if [ -n "${RM_BASE_BIN:-}" ] && [ -x "${RM_BASE_BIN:-}" ]; then
  for a in "class $M Derived" "class $M Multi --json" "classes $M" "classes $M --json" "func $M $CTOR_D" "func $M $STEP2_D --types"; do
    "$B" $a > "$W/n.out" 2> /dev/null; "$RM_BASE_BIN" $a > "$W/b.out" 2> /dev/null
    cmp -s "$W/n.out" "$W/b.out" && ok "byte-identical to the previous build: $a" || fail "output differs from the previous build: $a"
  done
fi
"$B" func $M $CTOR_D > "$W/f0.txt" 2> /dev/null; "$B" func $M $CTOR_D --no-class > "$W/f0n.txt" 2> /dev/null
grep -q '^// class Derived : Base  (ctor)' "$W/f0.txt" && ok "func: the inferred class line" || fail "func printed no class line for a constructor"
grep -q '^// class ' "$W/f0n.txt" && fail "--no-class printed a class line" || ok "func --no-class: none"

# ---- 2. RTTI classes -----------------------------------------------------------------------------------------------
"$B" classes $M --members --json > "$W/classes.json" 2> "$W/err.txt" || fail "classes --members failed: $(tail -2 "$W/err.txt")"
chk "classes --members: the four fixture classes, RTTI, with bases" "$W/classes.json" \
    "{c['name']: c for c in d['classes']}['Derived']['bases'] == ['Base'] and {c['name']: c for c in d['classes']}['Multi']['bases'] == ['Derived', 'Other'] and all({c['name']: c for c in d['classes']}[n]['source'] == 'rtti' for n in ('Base','Derived','Multi','Other'))"
chk "classes --members: member counts (Derived: ctor 1, dtor 1, virtual 3 incl. the deleting dtor)" "$W/classes.json" \
    "{c['name']: c for c in d['classes']}['Derived']['ctors'] == 1 and {c['name']: c for c in d['classes']}['Derived']['dtors'] == 1 and {c['name']: c for c in d['classes']}['Derived']['virtual'] == 3"
"$B" class $M Derived --methods --json > "$W/derived.json" 2> /dev/null
chk "Derived: constructor = the PDB's ??0Derived (ctor-scan, high)" "$W/derived.json" \
    "[m for m in d['ctors'] if m['fn'] == '$(hx $CTOR_D)' and m['role'] == 'ctor' and m['source'] == 'ctor-scan' and m['confidence'] == 'high']"
chk "Derived: destructor = ??1Derived, deleting destructor = ??_GDerived in slot 0" "$W/derived.json" \
    "[m for m in d['dtors'] if m['fn'] == '$(hx $DTOR_D)' and m['role'] == 'dtor'] and [m for m in d['methods'] if m['fn'] == '$(hx $DEL_D)' and m['role'] == 'deleting-dtor' and m['slot'] == 0 and m['override'] == 'override']"
chk "Derived: f overrides slot 1, h is a new slot 3 (rtti, high)" "$W/derived.json" \
    "[m for m in d['methods'] if m['fn'] == '$(hx $F_D)' and m['slot'] == 1 and m['override'] == 'override' and m['source'] == 'rtti'] and [m for m in d['methods'] if m['fn'] == '$(hx $H_D)' and m['slot'] == 3 and m['override'] == 'new']"
chk "Derived: step2 (called with this by its members) is a Derived method" "$W/derived.json" \
    "[m for m in d['methods'] if m['fn'] == '$(hx $STEP2_D)' and m['role'] == 'method' and m['source'] in ('call', 'this-type')]"
"$B" class $M Base --methods --json > "$W/base.json" 2> /dev/null
chk "Base: get and helper (only Base's field is touched) go to Base, not to Derived which calls them" "$W/base.json" \
    "[m for m in d['methods'] if m['fn'] == '$(hx $GET_B)' and m['role'] == 'method'] and [m for m in d['methods'] if m['fn'] == '$(hx $HELP_B)' and m['role'] == 'method']"
chk "Base: deleting dtor ??_GBase, virtual f and g" "$W/base.json" \
    "[m for m in d['methods'] if m['fn'] == '$(hx $DEL_B)' and m['role'] == 'deleting-dtor'] and [m for m in d['methods'] if m['fn'] == '$(hx $F_B)' and m['slot'] == 1] and [m for m in d['methods'] if m['fn'] == '$(hx $G_B)' and m['slot'] == 2]"
"$B" class $M Multi --methods --tree --json > "$W/multi.json" 2> /dev/null
chk "Multi: bases Derived + Other, two vtables, this-adjusting thunk ??_EMulti@@WBI, run + h overrides" "$W/multi.json" \
    "d['bases'] == ['Derived', 'Other'] and len(d['vtables']) == 2 and [m for m in d['methods'] if m['fn'] == '$(hx $THUNK_M)' and m['role'] == 'thunk'] and [m for m in d['methods'] if m['fn'] == '$(hx $RUN_M)' and m['role'] == 'virtual'] and [m for m in d['methods'] if m['fn'] == '$(hx $H_M)' and m['override'] == 'override']"
chk "Multi: the inlined destructor is not mistaken for Derived's (no dtor member)" "$W/multi.json" "not [m for m in d['dtors'] if m['fn'] == '$(hx $DTOR_D)']"
chk "Multi --tree: ancestors Derived, Base; no derived classes" "$W/multi.json" "d['tree']['ancestors'] == ['Derived', 'Base'] and d['tree']['root']['derived'] == []"
"$B" class $M Derived --ctors > "$W/ctors.txt" 2> /dev/null
grep -q "constructors (1)" "$W/ctors.txt" && grep -q "$(printf '0x1800%05X' "$((16#${CTOR_D#0x}))")" "$W/ctors.txt" && ok "--ctors (text): one candidate at the PDB address" || fail "--ctors text: $(tail -3 "$W/ctors.txt")"
"$B" class $M Derived --layout --json > "$W/layout.json" 2> /dev/null
chk "Derived --layout: the field b at +0x10 is written by the constructor and read by f/step2; a at +0x8 is Base's" "$W/layout.json" \
    "[f for f in d['layout']['fields'] if f['offset'] == 16 and f['writes'] >= 1 and f['reads'] >= 1] and [f for f in d['layout']['fields'] if f['offset'] == 8]"

# ---- 3. a build WITHOUT RTTI: classes found by their constructors ----------------------------------------------------
NCTOR_B=$(rv cls_nrtti '??0Base@@QEAA@XZ'); NCTOR_D=$(rv cls_nrtti '??0Derived@@QEAA@XZ'); NCTOR_O=$(rv cls_nrtti '??0Other@@QEAA@XZ'); NCTOR_M=$(rv cls_nrtti '??0Multi@@QEAA@XZ')
NDEL_D=$(rv cls_nrtti '??_GDerived@@UEAAPEAXI@Z'); NSTEP2=$(rv cls_nrtti '?step2@Derived@@QEAAHXZ')
"$B" classes $N --members --json > "$W/ncls.json" 2> /dev/null
chk "no RTTI: four classes found by their constructors (source ctor-scan), named cls_<vtable>" "$W/ncls.json" \
    "len([c for c in d['classes'] if c['source'] == 'ctor-scan' and c['name'].startswith('cls_')]) == 4"
cat > "$W/by_ctor.py" <<'PYEOF'
import json, sys
d = json.load(open(sys.argv[1])); want = sys.argv[2]
for c in d['classes']:
    if c['source'] != 'ctor-scan': continue
    print(c['name'], 'ctors', c['ctors'], 'bases', ','.join(c['bases']))
PYEOF
find_cls() { # find_cls <ctor rva>: the discovered class whose constructor list holds it
  local c; for c in $($PY -c "import json; print(' '.join(c['name'] for c in json.load(open('$W/ncls.json'))['classes'] if c['source'] == 'ctor-scan'))"); do
    "$B" class $N "$c" --ctors --json 2> /dev/null | $PY -c "import json,sys; d=json.load(sys.stdin); sys.exit(0 if any(m['fn'] == '$(hx $1)' for m in d['ctors']) else 1)" && { echo "$c"; return; }
  done; }
CB=$(find_cls "$NCTOR_B"); CD=$(find_cls "$NCTOR_D"); CO=$(find_cls "$NCTOR_O"); CM=$(find_cls "$NCTOR_M")
[ -n "$CB" ] && [ -n "$CD" ] && [ "$CB" != "$CD" ] && ok "no RTTI: the constructors of Base ($CB), Derived ($CD), Other, Multi each belong to a class of their own" || fail "no RTTI: ctor classes ($CB $CD $CO $CM)"
"$B" class $N "$CD" --json > "$W/ncd.json" 2> /dev/null
chk "no RTTI: the base-constructor chain makes the Derived class derive from the Base class" "$W/ncd.json" "d['bases'] == ['$CB']"
"$B" class $N "$CM" --json > "$W/ncm.json" 2> /dev/null
chk "no RTTI: the Multi class derives from the Derived class" "$W/ncm.json" "'$CD' in d['bases']"
"$B" class $N "$CD" --methods --json > "$W/ncd2.json" 2> /dev/null
chk "no RTTI: the deleting destructor and the virtual slots of the Derived class" "$W/ncd2.json" \
    "[m for m in d['methods'] if m['fn'] == '$(hx $NDEL_D)' and m['role'] == 'deleting-dtor'] and len([m for m in d['methods'] if m['role'] == 'virtual']) >= 2"
chk "no RTTI: step2 is a method of the Derived class (called with this)" "$W/ncd2.json" "[m for m in d['methods'] if m['fn'] == '$(hx $NSTEP2)']"

# ---- 4. precision / recall against the PDB -----------------------------------------------------------------------------
mkdir -p "$W/annot_names"       # the PDB names live in a store of their own so the other sections see an unnamed module
REVERSEME_ANNOT_DIR="$W/annot_names" "$B" names $M import --from file "$W/build/cls.truth.json.names.json" > "$W/imp.txt" 2>&1 || true
export REVERSEME_ANNOT_DIR_SAVED="$REVERSEME_ANNOT_DIR"; export REVERSEME_ANNOT_DIR="$W/annot_names"
"$B" class infer $M --eval --json > "$W/eval.json" 2> "$W/err.txt" || fail "class infer --eval failed: $(tail -2 "$W/err.txt")"
chk "eval: every fixture function the inference placed is in the right class; the only misses are the CRT's std:: destructors that store a base vtable (precision >= 90%)" "$W/eval.json" \
    "d['overall']['covered'] >= 20 and d['overall']['precision'] >= 90.0 and all(m.split(' named ')[1].startswith('std::') for m in d['misses'])"
chk "eval: it places most of the truth (recall >= 60%: the Plain class has no vtable and stays out)" "$W/eval.json" "d['overall']['recall'] >= 60.0"
"$B" class infer $M --eval --holdout --json > "$W/eval2.json" 2> /dev/null
chk "eval --holdout: the same with half the names as seeds" "$W/eval2.json" "d['overall']['precision'] >= 90.0 and all(m.split(' named ')[1].startswith('std::') for m in d['misses'])"
"$B" classes $M --members --json > "$W/named.json" 2> /dev/null
chk "names: Plain (no vtable, no constructor) exists only through its Class::method names (source name, high)" "$W/named.json" "[c for c in d['classes'] if c['name'] == 'Plain' and c['source'] == 'name']"
export REVERSEME_ANNOT_DIR="$REVERSEME_ANNOT_DIR_SAVED"

# ---- 5. what you decide: define / assign / unassign / rename / delete --------------------------------------------------
STORE="$W/annot/$(ls "$W/annot" 2>/dev/null | head -1)"
"$B" class define $M Plain --base Base --size 0x10 --note "no vtable" --dry-run > "$W/dry.txt" 2>&1
grep -q 'would define' "$W/dry.txt" && ! ls "$W"/annot/*.jsonl > /dev/null 2>&1 && ok "define --dry-run prints and writes nothing" || fail "define --dry-run wrote or printed wrongly: $(cat "$W/dry.txt")"
"$B" class define $M Plain --base Base --size 0x10 --note "no vtable" --json > "$W/def.json" 2> /dev/null
chk "define: json answers" "$W/def.json" "d['ok'] and d['op'] == 'define' and not d['existed']"
STORE="$(ls "$W"/annot/*.jsonl | head -1)"
grep -q '"kind":"class"' "$STORE" && ! grep -q '"rva"' "$STORE" && ok "the store line is a class record with no rva key (older readers skip it)" || fail "class record shape in the store"
"$B" class assign $M "$INIT_P,$SUM_P" Plain --role method --json > "$W/as1.json" 2> /dev/null
chk "assign: two plain functions into Plain, 'previous' is empty" "$W/as1.json" "d['ok'] and len(d['assigned']) == 2 and d['assigned'][0]['previous'] == [] and not d['created_class']"
"$B" class $M Plain --methods --json > "$W/plain.json" 2> /dev/null
chk "Plain: derives from Base, size 0x10, both methods are yours" "$W/plain.json" \
    "d['bases'] == ['Base'] and d['size'] == 16 and len(d['methods']) == 2 and all(m['user'] and m['source'] == 'user' for m in d['methods'])"
"$B" func $M $INIT_P > "$W/f1.txt" 2> /dev/null
head -1 "$W/f1.txt" | grep -q '^// class Plain : Base  (method)  ; 2 methods, 0 virtual   \[user\]' && ok "func: the class line appears once the store has the class" || fail "func class line: $(head -2 "$W/f1.txt")"
"$B" func $M $INIT_P --types > "$W/f1t.txt" 2> /dev/null
grep -q 'Plain \*a1' "$W/f1t.txt" && ok "func --types: this is a Plain * (the class layer seeds the type DB)" || fail "func --types: $(grep -n 'a1' "$W/f1t.txt" | head -2)"
"$B" func $M $INIT_P --no-class 2> /dev/null | grep -q '^// class ' && fail "--no-class still prints the class line" || ok "func --no-class hides it"
"$B" class $M Plain --methods --json > /dev/null 2>&1; "$B" callers $M $(hx $INIT_P) --json 2> /dev/null > "$W/callers.json"; chk "callers --json: the root carries the class" "$W/callers.json" "d['fn']['class'] == 'Plain (method)'"
"$B" explain $M $INIT_P 2> /dev/null | grep -q '^CLASS  Plain (method)' && ok "explain: CLASS line" || fail "explain CLASS line"
# yours beats the inference: put Derived::f into another class, then back
"$B" class assign $M "$F_D" Elsewhere --role virtual:1 --json > "$W/as2.json" 2> /dev/null
chk "assign of an RTTI virtual elsewhere: previous says it was Derived's automatic guess" "$W/as2.json" "d['created_class'] and d['assigned'][0]['previous'][0]['class'] == 'Derived' and not d['assigned'][0]['previous'][0]['user']"
"$B" class $M Derived --methods --json > "$W/d2.json" 2> /dev/null
chk "Derived no longer lists f (yours wins) ..." "$W/d2.json" "not [m for m in d['methods'] if m['fn'] == '$(hx $F_D)']"
"$B" class $M Derived --methods --all --json > "$W/d3.json" 2> /dev/null
chk "... --all shows the overridden guess, marked shadowed" "$W/d3.json" "[m for m in d['methods'] if m['fn'] == '$(hx $F_D)' and m['shadowed']]"
"$B" class infer $M --apply --json > "$W/inf1.json" 2> /dev/null
"$B" class $M Derived --methods --json > "$W/d4.json" 2> /dev/null
chk "class infer --apply does not take f back from you" "$W/d4.json" "not [m for m in d['methods'] if m['fn'] == '$(hx $F_D)']"
"$B" class unassign $M "$F_D" Elsewhere --forget --json > "$W/un1.json" 2> /dev/null
"$B" class $M Derived --methods --json > "$W/d5.json" 2> /dev/null
chk "unassign --forget (the undo): the automatic guess applies again" "$W/d5.json" "[m for m in d['methods'] if m['fn'] == '$(hx $F_D)' and not m['user']]"
"$B" class unassign $M "$G_B" Base --json > "$W/un2.json" 2> /dev/null
"$B" class infer $M --apply --json > "$W/inf2.json" 2> /dev/null
"$B" class $M Base --methods --json > "$W/b2.json" 2> /dev/null
chk "unassign (reject): Base::g stays out even after another infer --apply" "$W/b2.json" "not [m for m in d['methods'] if m['fn'] == '$(hx $G_B)']"
"$B" class assign $M "$G_B" Base --json > /dev/null 2>&1
"$B" class $M Base --methods --json > "$W/b3.json" 2> /dev/null
chk "assign again: yours shows regardless of the rejection (last write wins)" "$W/b3.json" "[m for m in d['methods'] if m['fn'] == '$(hx $G_B)' and m['user']]"
# rename + --rename
"$B" class assign $M "$CTOR_O" Other --role ctor --rename --json > "$W/as3.json" 2> /dev/null
chk "assign --rename: the constructor is named Other::Other" "$W/as3.json" "d['renamed'][0]['name'] == 'Other::Other' and d['renamed'][0]['previous'] == ''"
"$B" class assign $M "$STEP2_D" Derived --rename --name step_two --json > "$W/as4.json" 2> /dev/null
chk "assign --rename --name: Derived::step_two" "$W/as4.json" "d['renamed'][0]['name'] == 'Derived::step_two'"
"$B" class rename $M Plain Simple --rename-members --json > "$W/rn.json" 2> /dev/null
"$B" class $M Simple --methods --json > "$W/simple.json" 2> /dev/null
chk "rename: Plain is now Simple with both methods" "$W/simple.json" "d['name'] == 'Simple' and len(d['methods']) == 2"
"$B" class $M Plain > /dev/null 2>&1; [ $? -eq 4 ] && ok "the old name is gone (exit 4)" || fail "old class name still resolves"
"$B" class delete $M Simple --json > "$W/del.json" 2> /dev/null
"$B" class $M Simple > /dev/null 2>&1; [ $? -eq 4 ] && ok "delete: the class is gone" || fail "deleted class still resolves"
"$B" class assign $M > /dev/null 2>&1; [ $? -ne 0 ] && ok "usage error exits non-zero" || fail "usage error exit"
"$B" class $M NoSuchClass > /dev/null 2> "$W/err.txt"; [ $? -eq 4 ] && grep -q "no class\|no RTTI class" "$W/err.txt" && ok "unknown class: exit 4 with a message" || fail "unknown class handling"

# ---- 6. class infer: proposals, --apply, idempotence -----------------------------------------------------------------
"$B" class infer $N --json --all > "$W/prop1.json" 2> /dev/null
chk "infer (no RTTI build): proposals list classes and members, nothing applied" "$W/prop1.json" "not d['applied'] and d['summary']['classes'] >= 4 and d['summary']['members'] > 10 and d['summary']['status'].get('new', 0) > 10"
"$B" class infer $N --apply --json > "$W/prop2.json" 2> /dev/null
chk "infer --apply writes the new proposals (by=infer)" "$W/prop2.json" "d['applied'] and d['wrote'] > 10"
"$B" class infer $N --apply --json > "$W/prop3.json" 2> /dev/null
chk "infer --apply again writes nothing (idempotent)" "$W/prop3.json" "d['wrote'] == 0"
grep -q '"by":"infer"' "$(ls "$W"/annot/*.jsonl | head -1)" && ok "applied records carry by=infer" || fail "by=infer missing in the store"
"$B" func $N $NCTOR_D > "$W/f2.txt" 2> /dev/null
head -1 "$W/f2.txt" | grep -q "^// class $CD : $CB  (ctor)" && ok "func (no RTTI): // class $CD : $CB  (ctor) from the applied inference" || fail "func header after apply: $(head -1 "$W/f2.txt")"
"$B" func $N $NSTEP2 --class-context > "$W/f3.txt" 2> /dev/null
grep -q '^//   methods:' "$W/f3.txt" && grep -q '<- this function' "$W/f3.txt" && ok "func --class-context lists the sibling methods" || fail "--class-context"

# ---- 7. export / import ------------------------------------------------------------------------------------------------
"$B" class export $M --out "$W/exp1.json" > /dev/null 2>&1
chk "export: rm-classes-v1 with the build's sha, classes[].methods[]" "$W/exp1.json" "d['format'] == 'rm-classes-v1' and len(d['input_sha256']) == 64 and [c for c in d['classes'] if c['name'] == 'Elsewhere' or c['name'] == 'Other']"
mkdir -p "$W/annot2"; REVERSEME_ANNOT_DIR="$W/annot2" "$B" class import $M "$W/exp1.json" --json > "$W/imp1.json" 2> /dev/null
chk "import into an empty store: classes and members written" "$W/imp1.json" "d['ok'] and d['classes'] > 0 and d['members'] > 0"
REVERSEME_ANNOT_DIR="$W/annot2" "$B" class import $M "$W/exp1.json" --json > "$W/imp2.json" 2> /dev/null
chk "import again: nothing new (idempotent)" "$W/imp2.json" "d['classes'] == 0 and d['members'] == 0 and d['kept'] > 0"
REVERSEME_ANNOT_DIR="$W/annot2" "$B" class export $M --out "$W/exp2.json" > /dev/null 2>&1
$PY - "$W/exp1.json" "$W/exp2.json" <<'PYEOF' && ok "export -> import -> export round trip is identical" || fail "export/import round trip differs"
import json, sys
def norm(p):
    d = json.load(open(p))
    return sorted((c['name'], tuple(c['bases']), tuple(c['vtables']), c['size'], tuple(sorted((m['rva'], m['role'], m['slot']) for m in c['methods']))) for c in d['classes'])
sys.exit(0 if norm(sys.argv[1]) == norm(sys.argv[2]) else 1)
PYEOF
cat > "$W/ida_classes.json" <<PYEOF
{"format": "rm-import-v1", "tool": "ida", "module": "$M", "input_sha256": "0000000000000000000000000000000000000000000000000000000000000000", "parts": ["classes"],
 "classes": [{"name": "IdaThing", "bases": ["Base"], "vtables": ["$(hx $CTOR_B)"], "methods": [{"start": "$GET_B", "role": "method"}, {"start": "$CTOR_O", "kind": "ctor", "name": "IdaThing::IdaThing"}]}]}
PYEOF
REVERSEME_ANNOT_DIR="$W/annot2" "$B" class import $M "$W/ida_classes.json" > /dev/null 2> "$W/err.txt"; [ $? -eq 5 ] && ok "import of a file for another build is refused (exit 5)" || fail "import sha check"
REVERSEME_ANNOT_DIR="$W/annot2" "$B" class import $M "$W/ida_classes.json" --force --by ida --json > "$W/imp3.json" 2> /dev/null
chk "import --force of an IDA-style classes section lands as yours (by=ida)" "$W/imp3.json" "d['ok'] and d['classes'] == 1 and d['members'] == 2"
REVERSEME_ANNOT_DIR="$W/annot2" "$B" class IdaThing --methods --json 2>/dev/null | head -c 0; REVERSEME_ANNOT_DIR="$W/annot2" "$B" class $M IdaThing --methods --json > "$W/ida.json" 2> /dev/null
chk "imported class: base, two methods, role ctor kept" "$W/ida.json" "d['bases'] == ['Base'] and len(d['methods']) == 2 and [m for m in d['methods'] if m['role'] == 'ctor']"
# a store with class lines still loads for everything else (names are untouched by them)
"$B" names $M stats > "$W/ns.txt" 2>&1; grep -q "store file" "$W/ns.txt" && ok "names stats reads a store that holds class records" || fail "names stats on a store with class records"
if [ -n "${RM_BASE_BIN:-}" ] && [ -x "${RM_BASE_BIN:-}" ]; then
  "$RM_BASE_BIN" names $M stats > "$W/ns0.txt" 2>&1 && grep -q "store file" "$W/ns0.txt" && ok "the previous build reads the same store (class lines skipped)" || fail "previous build cannot read the store"
  "$RM_BASE_BIN" func $M $CTOR_D > "$W/f0b.txt" 2> /dev/null; [ -s "$W/f0b.txt" ] && ok "the previous build decompiles from the same store" || fail "previous build func"
fi

# ---- 8. SQL -----------------------------------------------------------------------------------------------------------
"$B" sql $M "SELECT class, role FROM class_members WHERE func = $(( 16#${CTOR_D#0x} )) AND shadowed = 0" --json > "$W/sql1.json" 2> /dev/null
chk "sql: class_members holds the Derived constructor" "$W/sql1.json" "(d['rows'] if isinstance(d, dict) else d) and (d['rows'] if isinstance(d, dict) else d)[0]['class'] == 'Derived'"
"$B" sql $M "SELECT name, source, bases FROM class_defs WHERE name = 'Multi'" --json > "$W/sql2.json" 2> /dev/null
chk "sql: class_defs has Multi with its bases" "$W/sql2.json" "(d['rows'] if isinstance(d, dict) else d)[0]['bases'] == 'Derived,Other'"
"$B" sql $M "SELECT count(*) AS n FROM class_methods_v WHERE class = 'Derived'" --json > "$W/sql3.json" 2> /dev/null
chk "sql: class_methods_v joins the function names" "$W/sql3.json" "(d['rows'] if isinstance(d, dict) else d)[0]['n'] >= 5"

echo
echo "tests/classes.sh: $PASS passed, $FAIL failed"
exit "$FAIL"
