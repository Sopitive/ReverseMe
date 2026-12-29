# IDA TIL type serialization — reverse-engineered format (IDA 9.3)

Reverse-engineered from `ida.dll` (IDA Professional 9.3) by decompiling it with ReverseMe itself, to
complete the native IDB reader (`src/import/IdbTypes.cpp`) so it needs **no IDA runtime dependency**. Validate
any implementation against the idalib-imported layouts in the annotation store (e.g. `RUNTIME_FUNCTION` must
come out 12 bytes: 3 × `uint32_t` at +0/+4/+8).

## Call chain (from `deserialize_tinfo`, ida.dll+0xE1800)
```
deserialize_tinfo            0xE1800   thin wrapper
  sub_1000CF4A0              0xCF4A0   per-type dispatch (reads first byte, base_t = b & 0xF)
    sub_1000CE570            0xCE570   the type-string parser; switch on (base_t - 0xA):
        case 0 = BT_PTR, case 1 = BT_ARRAY, case 2 = BT_FUNC, case 3 = BT_COMPLEX (struct/union/enum)
      sub_100191310          0x191310  the struct MEMBER loop (called from case 3)
        sub_100185CC0        0x185CC0  per-member "extra" block (read only when struct flag 0x200)
          sub_10025F730      0x25F730  a "typed value" reader (see below)
          sub_100190BD0      ...       nested type ref (for member-type codes 8 / 0xB)
        sub_1000D71F0        0xD71F0   TAH attribute reader (shared by ptr/struct/member)
        sub_10025F810        0x25F810  == our dt() varint exactly  (v&0x80 ? (v&0x7F)|(next<<7) : v) - 1
```

## Varint readers (confirmed identical to ours)
- `sub_10025F810` == `TR::dt()`  — 1 or 2 byte LEB, returns value-1.
- `sub_1000D71F0` (TAH): if first byte != 0xFE, `flags = ((b&1)|(b>>3&6))+1` (our `type_attr` tmp). If first
  byte == 0xFE, read a 7-bit LEB from the following bytes → `flags`. Then `pos` advances; if `flags & 0x10`
  (TAH_HASATTRS) a `cnt`-length attribute list follows (len/value pairs). `flags & 0xF` = a size nibble
  stored at `a1[71]`; `flags & 0xF0` = the high flags (`0x80` = TAPTR_SHIFTED).

## Pointer (BT_PTR, case 0)
```
BT_PTR byte
if (byte & 0x30) == 0x30 (BTMT_CLOSURE):  closure byte (0 = error, 0xFF = a type ref, else a 1-byte id)
if next == 0xFE:  TAH -> ptr flags   (0x80 high bit = SHIFTED)
<pointed-to type>                    (recursive sub_1000CF4A0)
if SHIFTED (flags & 0x80):  <parent type> (recursive) + <delta> (sub_10025F6E0, not yet decoded)
```
NOTE: `RUNTIME_FUNCTION`'s members decode with TAH flags 0x20 (a PTR32, 4-byte), NOT 0x80 — so the trailing
bytes there are member-EXTRA (below), not a shift spec. ptr32 must be SIZED as 4 bytes, not 8.

## Struct member loop (sub_100191310), per member, from the MAIN type stream:
1. `<member type>`  (sub_1000CF4A0, recursive)
2. if struct-flag `0x200`:  `sub_100185CC0` — the member "extra" block:
   - `sub_10025F730(stream, &out)`: read a code `v3` (LEB). cases 0 / 0x201 / 0x401 are special; default
     reads one byte per set bit of `(v3-1)` into a value. (For `RUNTIME_FUNCTION` member extra `02 09 ...`:
     v3=2 → (v3-1)=1, bit0 set → read 1 byte `09`.)
   - then `switch (out & 0xF)`: codes 8 / 0xB read a nested type (`sub_100190BD0`) for bitfield/complex members.
3. [conditional] member TAH: `sub_1000D71F0(stream, ...)`.
4. if struct-flag `0x400` and NOT `0x200`:  `sub_10025F730(stream, ...)` (member value/offset).

Member NAMES and comments come from SEPARATE streams (a7 / a8 in sub_100191310), NOT the type bytes — our
reader already takes names from the `fields` blob, so only the main-stream extras above are missing.

## Struct header (case 3)
`BT_COMPLEX byte` → `sub_10025F620(&stream, &prop)` reads the N word (member count = N>>3, low 3 = align) →
if next is a TAH-like byte, read the struct-level TAH into the struct flags (`0x200` / `0x400` gate the member
extras above). Then `sub_100191310` reads the members.

## sub_10025F730 (decoded) — the "typed value" reader
`code = dt()`. Specials: 0 → none; 0x201 → 0xFFFFFFFF; 0x401 → -1. Default: `(code-1)` is an 8-bit mask of
WHICH of up to 8 bytes to read; for each set bit i read one byte into byte-lane i of a u64 `v5` (`v8 += 8`,
stop at 64). Result `= (code-1 & 0x100) ? ~v5 : v5`. So code 2 → mask 1 → read ONE byte.

## sub_100190BD0 (decoded) — nested complex-type ref
Consumes a type only if `first & 0xF == 0xD` (BT_COMPLEX): optional N-word (sub_10025F620) + the type name
(sub_10018EEC0). Returns 0 (consumes nothing) otherwise — so a `0x59` byte is NOT a nested type here.

## RESOLVED — exact readers (ported verbatim into `src/import/IdbTypes.cpp`)
`RUNTIME_FUNCTION` type string is `0D 19 F1 80 04` (header) + three 10-byte members. Header: `0D`=struct,
N-word `19`→dt 0x18 (mc=3, declAlign none), struct TAH `F1 80 04` → `type_attr` val `0x208` → **flag 0x200**.
Each member = `0A FE 20 01 02 09 <delta> 01 81 08`:
- `0A FE 20 01` — a `BT_PTR` whose TAH `FE 20` has TAPTR_PTR32 (`val&0x60==0x20`) → the member is a **4-byte**
  pointer (RVA), pointed-to `01`. (PTR64 is 0x40 → 8 bytes; absent → natural word size.)
- `02 09 …` — the member-"extra" block, read by `sub_100185CC0` only because the struct TAH set flag 0x200.

`sub_10025F730` ("typed value", our `TR::read_tv`): first byte `v3`; if high bit set read a 2nd, `v3=(b2<<7)|(b1&0x7F)`
(NO `-1`). Specials `0`→none(false), `0x201`→0xFFFFFFFF, `0x401`→-1. Otherwise `(v3-1)` is an 8-bit mask: read one
byte per set bit into byte-lane i; bit 0x100 of `(v3-1)` ⇒ complement. `02 09` → code 2, mask 1 → one byte `09`.

`sub_10025F6E0` (shift delta, `TR::read_de`): de()-style 6-bit-group LEB.

`sub_100185CC0` (`memberExtra`): `code = read_tv`; then `switch(code & 0xF)`: 0–7 nothing; 8/0xB a nested complex
type ref (+ `read_tv` for 0xB); **9** `read_de` (delta) + two `read_tv` (parent type refs); 0xA/0xC `read_de`;
default = IDA `__debugbreak` (undecodable). Tail: if `code & 0x1000`, three more `read_de`. For member value
`0x09` the tail is skipped (`0x09 & 0x1000 == 0`), so the extra is `02 09`(2)+`59`(1)+`01`(1)+`81 08`(2) = 6, and
`0A FE 20 01`(4)+6 = the **10** bytes exactly. Struct flag 0x400 (without a per-member 0x200) instead carries one
explicit member offset via `read_tv` per member.

## Validation (landed)
Ported into `decode`/`memberExtra`/`typeMetrics`. On `1.3528.0.0-halo3.dll.i64`: structs deferred as "member size
unresolved" **1639 → 1186** (453 recovered). The 10 leaf structs the extra resolves (RUNTIME_FUNCTION, UNWIND_*,
FuncInfo, UnwindMapEntry, IPtoStateMap, TryBlockMapEntry, HandlerType, TypeDescriptor, C_SCOPE_TABLE) all match
the known Windows x64 layouts; their correct sizes cascade through `typeMetrics` to ~444 embedding/templated
structs. Spot-checked 6 cascade-recovered structs (s_observer_globals 3920, c_simulation_entity_database 57376,
s_synchronization_globals 3320, s_global_preferences 185808, c_giant_mixing_board 596,
c_load_game_details_screen_message 3328) — all byte-exact vs idalib. `reach_tag_test.exe.i64`: 171/171, 0 deferred
(no regression). The decode-time full-consumption gate (DecodeStruct: `ts.pos != typeInfo.size()`) still defers any
struct whose extra we can't fully account for, so no desynced layout lands.

NOTE (pre-existing, out of scope): ~240 non-0x200/0x400 structs (e.g. Havok base classes like `c_capsule_shape`,
`c_behavior_state`) decode to a size the native reader and idalib disagree on. These are unaffected by the
member-extra/ptr32 work (sflags=0, no PTR32 members); the divergence predates it and is worth a separate look.
