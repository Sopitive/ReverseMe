#pragma once
// ---------------------------------------------------------------------------
// TagDefs.h  --  `tagdefs`: Blam tag-definition recovery from a tool build
//
// WHY THIS EXISTS
//   reach_tag_test.exe (and every other Blam tool build) links the complete
//   reflection data the tag editor runs on: every tag group, its block tree,
//   and for every struct the field list with names, types and a compiled-in
//   element size. Nothing in this tool read it. Field offsets for .mvar
//   records, scenario palettes and object structures were re-derived by hand,
//   one `fieldio` at a time, while the answer sat in .data with the compiler's
//   own `sizeof(struct …)` assertion string next to it.
//
// WHAT IS READ (all verified by hand on reach_tag_test.exe, 2026-09-22)
//   tag_group        { char* name; u16 version; u16 flags; tag group; tag parent;
//                      u32 _; c_block_object* block; … }
//   c_block_object   { void* vtable; tag_block_definition* def; … }      (group.block)
//   block definition { char* name; char* name2; u32 max_count; u32 _;
//                      char* max_count_name; field_set* fields; … }
//                    -- the object form (group.block->def) carries a vtable and 0x18 bytes
//                       in front of the same five words
//   field_set        { char* name; char* name2; char* source; u64 _; u8 guid[16];
//                      tag_field* fields; u32 element_size; u32 _; char* sizeof_string; … }
//   tag_field        { u32 type; u32 _; char* name; void* definition; u64 extra; }  (0x20)
//   enum/flags def   { char* name; u32 count; u32 _; char** names; … }
//   type names       char* tag_field_type_names[63], index == type   (in .data)
//
// SIZES ARE NOT HARDCODED. Value types (angle, real point 3d, …) have sizes
// that follow from their names; pointer-bearing types (tag reference, block,
// data, …) differ between the x64 runtime and the cache layout, so they are
// SOLVED from the field sets themselves: every field set states its own
// element size, and a set whose only unknown is one type gives that type's
// size exactly. The solve runs to a fixed point and every field set is then
// re-summed; a mismatch is printed, never absorbed.
// ---------------------------------------------------------------------------

#include <string>
#include <vector>
#include <map>
#include <set>
#include <functional>
#include <cstdint>
#include <cstdio>
#include <cstring>

namespace tagdefs {

struct Reader {
    const std::vector<uint8_t>& img; const std::vector<ExSec>& secs; uint64_t base;
    const std::map<uint32_t, std::string>& strAt;
    Reader(const std::vector<uint8_t>& i, const std::vector<ExSec>& s, uint64_t b, const std::map<uint32_t, std::string>& sa)
        : img(i), secs(s), base(b), strAt(sa) {}
    const ExSec* sec(uint32_t rva, uint32_t n) const {
        for (auto& s : secs) if (rva >= s.va && rva + n <= s.va + s.rs && s.rp + (rva - s.va) + n <= img.size()) return &s;
        return nullptr; }
    bool isData(uint32_t rva) const { const ExSec* s = sec(rva, 1); return s && !(s->ch & 0x20000000u); }
    bool isExec(uint32_t rva) const { const ExSec* s = sec(rva, 1); return s && (s->ch & 0x20000000u); }
    bool q(uint32_t rva, uint64_t& v) const { const ExSec* s = sec(rva, 8); if (!s) return false; std::memcpy(&v, &img[s->rp + (rva - s->va)], 8); return true; }
    bool d(uint32_t rva, uint32_t& v) const { const ExSec* s = sec(rva, 4); if (!s) return false; std::memcpy(&v, &img[s->rp + (rva - s->va)], 4); return true; }
    // a qword that is an in-image pointer -> rva, else false
    bool ptr(uint32_t rva, uint32_t& out) const { uint64_t v; if (!q(rva, v) || v < base || v - base > 0x7FFFFFFFu) return false; out = (uint32_t)(v - base); return sec(out, 1) != nullptr; }
    // Read a C string straight from the image. The analyzer's string scan has a
    // minimum length, so "x", "id", "type" were invisible through strAt -- and a
    // field set whose FIRST field is named like that failed the array probe.
    std::string str(uint32_t rva) const {
        const ExSec* s = sec(rva, 1); if (!s) return "";
        size_t o = s->rp + (rva - s->va), end = (std::min)(img.size(), (size_t)(s->rp + s->rs));
        std::string out;
        for (size_t i = o; i < end && out.size() < 512; ++i) { unsigned char c = img[i]; if (!c) return out; if (c < 0x20 || c > 0x7E) return ""; out += (char)c; }
        return "";
    }
    bool strp(uint32_t rva, std::string& out) const { uint32_t p; if (!ptr(rva, p)) return false; out = str(p); return !out.empty(); }
};

// --- the type table --------------------------------------------------------
enum : uint32_t { T_BLOCK = 41, T_PAD = 53, T_USELESS_PAD = 54, T_SKIP = 55, T_EXPLANATION = 56, T_CUSTOM = 57,
                  T_STRUCT = 58, T_ARRAY = 59, T_TERMINATOR = 62, T_COUNT = 63 };

// Sizes that follow from the type's name alone. -1 == must be solved.
inline int KnownSize(uint32_t t) {
    static const int k[T_COUNT] = {
        32, 256, 4, 4, 1, 2, 4, 8, 4, 4,          // string, long string, string id, old string id, char/short/long/int64, angle, tag
        1, 2, 4, 4, 2, 1,                          // char/short/long enum, long/word/byte flags
        4, 8, 4, 4,                                // point 2d, rectangle 2d, rgb, argb
        4, 4, 4, 8, 12, 8, 12, 16, 8, 12, 12, 16,  // real .. real plane 3d
        12, 16, 12, 16,                            // real rgb/argb/hsv/ahsv
        4, 8, 8, 8,                                // short int bounds, angle bounds, real bounds, fraction bounds
        -1, -1,                                    // 40 tag reference, 41 block            (solved)
        4, 2, 1, 1, 1, 2, 2, 4, 4,                 // 42-50 block flags / block index variants
        -1, -1,                                    // 51 data, 52 vertex buffer              (solved)
        0, 0, 0,                                   // 53 pad, 54 useless pad, 55 skip        (definition = byte count)
        0, 0,                                      // 56 explanation, 57 custom
        0, 0,                                      // 58 struct, 59 array                     (recursive)
        -1, -1,                                    // 60 pageable resource, 61 api interop   (solved)
        0 };                                       // 62 terminator
    return t < T_COUNT ? k[t] : -1;
}

struct Field { uint32_t rva = 0, type = 0, def = 0; std::string name; uint64_t extra = 0; };

// Blam field names carry editor markup: "position:degrees#help text{alt name}^*!".
// ':' units, '#' help, '{' alternate, and trailing '^' (tag ref) '*' (read-only)
// '!' (changed) flags. The bare name is what a struct member should be called.
inline void SplitName(const std::string& raw, std::string& name, std::string& units, std::string& help) {
    name = raw; units.clear(); help.clear();
    size_t h = name.find('#'); if (h != std::string::npos) { help = name.substr(h + 1); name.erase(h); }
    size_t a = name.find('{'); if (a != std::string::npos) name.erase(a);
    size_t u = name.find(':'); if (u != std::string::npos) { units = name.substr(u + 1); name.erase(u); }
    while (!name.empty() && (name.back() == '^' || name.back() == '*' || name.back() == '!' || name.back() == ' ')) name.pop_back();
    size_t hb = help.find('{'); if (hb != std::string::npos) help.erase(hb);
}
struct FieldSet { uint32_t rva = 0, fields = 0, size = 0; std::string name, source, sizeofStr; std::vector<Field> f; };
struct Block { uint32_t rva = 0, maxCount = 0, fieldSet = 0; std::string name, maxName; };
struct Group { uint32_t rva = 0, blockObj = 0, blockDef = 0; std::string name; uint32_t tag = 0, parent = 0; uint16_t version = 0, flags = 0; };

struct Model {
    std::vector<std::string> typeNames;
    std::vector<Group> groups;
    std::map<uint32_t, FieldSet> fieldSets;     // by rva
    std::map<uint32_t, Block> blocks;           // by plain-definition rva
    int solved[T_COUNT]; int solvedBy[T_COUNT];
    std::map<uint32_t, int> tableSize;          // type -> size read from tag_field_definitions (authoritative when present)
    std::map<uint32_t, uint32_t> derivedSize;   // runtime-defined field set -> size solved from a parent
    std::map<uint32_t, uint32_t> rootLink;      // block def -> static field set matched by its sizeof string
    std::vector<std::string> notes;
    Model() { for (int i = 0; i < (int)T_COUNT; ++i) { solved[i] = KnownSize((uint32_t)i); solvedBy[i] = 0; } }
};

inline std::string Fourcc(uint32_t v) {
    char b[5] = { (char)(v >> 24), (char)(v >> 16), (char)(v >> 8), (char)v, 0 };
    for (char& c : b) if (c && (c < 0x20 || c > 0x7E)) c = '?';
    return b;
}

// --- discovery ---------------------------------------------------------------

// tag_field_definitions[63]: stride 16, the byte size of each type at +0. This
// is the table the engine's own tag_field_type_size() indexes (emulated with
// tools/emu.py to confirm), so when it is present its sizes are authoritative
// and the solver below becomes a cross-check. Found by content: the sizes of
// the five types nobody could get wrong.
inline bool FindSizeTable(const Reader& R, Model& M, uint32_t& tableRva) {
    for (auto& s : R.secs) {
        if (s.ch & 0x20000000u) continue;
        for (uint32_t off = 0; off + 16 * T_COUNT <= s.rs; off += 8) {
            uint32_t rva = s.va + off, v0, v1, v2, v8, v24;
            if (!R.d(rva, v0) || v0 != 32 || !R.d(rva + 16, v1) || v1 != 256 || !R.d(rva + 32, v2) || v2 != 4) continue;
            if (!R.d(rva + 16 * 8, v8) || v8 != 4 || !R.d(rva + 16 * 24, v24) || v24 != 12) continue;
            bool sane = true; for (uint32_t t = 0; t < T_COUNT && sane; ++t) { uint32_t v; if (!R.d(rva + 16 * t, v) || v > 4096) sane = false; }
            if (!sane) continue;
            tableRva = rva;
            for (uint32_t t = 0; t < T_COUNT; ++t) { uint32_t v; R.d(rva + 16 * t, v);
                if (t == T_PAD || t == T_USELESS_PAD || t == T_SKIP || t == T_STRUCT || t == T_ARRAY) continue;   // definition-driven
                M.tableSize[t] = (int)v; if (KnownSize(t) < 0) { M.solved[t] = (int)v; M.solvedBy[t] = 0; } }
            return true;
        }
    }
    return false;
}


// The type-name table: 63 consecutive char* whose targets are exactly the
// names we know at index 0, 8 and 24. Found by its content, not an address.
inline bool FindTypeNames(const Reader& R, Model& M, uint32_t& tableRva) {
    for (auto& s : R.secs) {
        if (s.ch & 0x20000000u) continue;
        for (uint32_t off = 0; off + 8 * 25 <= s.rs; off += 8) {
            uint32_t rva = s.va + off; std::string a, b, c;
            if (!R.strp(rva, a) || a != "string") continue;
            if (!R.strp(rva + 8 * 8, b) || b != "angle") continue;
            if (!R.strp(rva + 8 * 24, c) || c != "real point 3d") continue;
            M.typeNames.assign(T_COUNT, "");
            for (uint32_t i = 0; i < T_COUNT; ++i) { std::string n; if (R.strp(rva + 8 * i, n)) M.typeNames[i] = n; }
            // names shorter than the string scan's minimum are not in strAt
            static const char* kShort[T_COUNT] = { 0 }; (void)kShort;
            if (M.typeNames[9].empty())  M.typeNames[9]  = "tag";
            if (M.typeNames[53].empty()) M.typeNames[53] = "pad";
            for (uint32_t i = 0; i < T_COUNT; ++i) if (M.typeNames[i].empty()) M.typeNames[i] = "type" + std::to_string(i);
            tableRva = rva; return true;
        }
    }
    return false;
}

// A field's name may be EMPTY ("" -- language_pack_definition's first two int64s
// are unnamed), so the probe accepts a name pointer that is null or lands in a
// data section, and requires the second entry to be plausible as well.
inline bool LooksLikeFieldArray(const Reader& R, uint32_t rva) {
    auto entry = [&](uint32_t e) { uint32_t t; uint64_t np;
        if (!R.d(e, t) || t >= T_COUNT || !R.q(e + 8, np)) return false;
        if (t == T_TERMINATOR) return true;
        return np == 0 || (np >= R.base && R.isData((uint32_t)(np - R.base))); };
    if (!entry(rva)) return false;
    uint32_t t; R.d(rva, t); if (t == T_TERMINATOR) return true;
    return entry(rva + 0x20);
}
inline bool LooksLikeFieldSet(const Reader& R, uint32_t rva) {
    std::string n, n2, src; uint32_t fields, sz; uint64_t fq;
    if (!R.strp(rva, n) || !R.d(rva + 0x38, sz) || sz >= 0x100000) return false;
    if (R.ptr(rva + 0x30, fields)) return R.isData(fields) && LooksLikeFieldArray(R, fields);
    // header with a NULL field list: name, name2, source path -- a struct whose field
    // list is built at runtime (derived tag groups: biped/vehicle/... assemble
    // object + unit + own fields in code; name2 is then e.g. "biped_group")
    return R.q(rva + 0x30, fq) && fq == 0 && R.strp(rva + 8, n2) && R.strp(rva + 0x10, src) && src.find(':') != std::string::npos;
}
inline bool LooksLikeBlockDef(const Reader& R, uint32_t rva, uint32_t& fieldSet) {
    std::string n; return R.strp(rva, n) && R.ptr(rva + 0x20, fieldSet) && LooksLikeFieldSet(R, fieldSet);
}

// A struct field's definition IS a field set. An array field's definition is a
// small header that points at one (probed), with a count word before the pointer.
inline bool StructFieldSet(const Reader& R, const Field& f, uint32_t& fsRva, uint32_t& viaDelta) {
    if (LooksLikeFieldSet(R, f.def)) { fsRva = f.def; viaDelta = 0; return true; }
    for (uint32_t d : { 0x20u, 0x18u, 0x28u, 0x10u, 0x30u, 0x8u }) { uint32_t p;
        if (R.ptr(f.def + d, p) && LooksLikeFieldSet(R, p)) { fsRva = p; viaDelta = d; return true; } }
    return false;
}

inline const FieldSet& LoadFieldSet(const Reader& R, Model& M, uint32_t rva) {
    auto it = M.fieldSets.find(rva); if (it != M.fieldSets.end()) return it->second;
    FieldSet fs; fs.rva = rva; R.strp(rva, fs.name); R.strp(rva + 0x10, fs.source); R.ptr(rva + 0x30, fs.fields); R.d(rva + 0x38, fs.size); R.strp(rva + 0x40, fs.sizeofStr);
    for (uint32_t p = fs.fields, n = 0; fs.fields && n < 4096; p += 0x20, ++n) {
        Field f; f.rva = p; if (!R.d(p, f.type) || f.type >= T_COUNT) break;
        uint64_t np = 0, dv = 0, ex = 0; R.q(p + 8, np); R.q(p + 0x10, dv); R.q(p + 0x18, ex);
        // Some lists end without a terminator and run into zero fill. A `string`
        // (type 0) with no name, no definition and nothing after it is that fill,
        // not a 32-byte field; two sets over-summed by exactly those phantoms.
        if (n && f.type == 0 && !np && !dv && !ex) break;
        R.strp(p + 8, f.name);
        if (dv >= R.base && dv - R.base < 0x7FFFFFFFu) f.def = (uint32_t)(dv - R.base); else f.def = (uint32_t)dv;   // pad/skip carry a count here
        R.q(p + 0x18, f.extra);
        fs.f.push_back(f);
        if (f.type == T_TERMINATOR) break;
    }
    return M.fieldSets.emplace(rva, fs).first->second;
}

inline const Block* LoadBlock(const Reader& R, Model& M, uint32_t defRva) {
    auto it = M.blocks.find(defRva); if (it != M.blocks.end()) return &it->second;
    Block b; b.rva = defRva; uint32_t fsRva;
    if (!LooksLikeBlockDef(R, defRva, fsRva)) return nullptr;
    R.strp(defRva, b.name); R.d(defRva + 0x10, b.maxCount); R.strp(defRva + 0x18, b.maxName); b.fieldSet = fsRva;
    LoadFieldSet(R, M, fsRva);
    return &M.blocks.emplace(defRva, b).first->second;
}

// tag_group structs are found by shape: an identifier-string name pointer, a
// printable fourcc at +0xC, a fourcc or NONE at +0x10, and a block object at
// +0x18 whose second word is a block definition (after its vtable + 0x18).
inline void FindGroups(const Reader& R, Model& M) {
    auto ident = [](const std::string& s) { if (s.empty() || s.size() > 64) return false;
        for (unsigned char c : s) if (!(isalnum(c) || c == '_')) return false; return isalpha((unsigned char)s[0]) || s[0] == '_'; };
    auto printable4 = [](uint32_t v) { for (int i = 0; i < 4; ++i) { unsigned char c = (unsigned char)(v >> (8 * i)); if (c < 0x20 || c > 0x7E) return false; } return true; };
    for (auto& s : R.secs) {
        if (s.ch & 0x20000000u) continue;
        for (uint32_t off = 0; off + 0x28 <= s.rs; off += 8) {
            uint32_t rva = s.va + off; std::string name; uint32_t tag, parent, obj, def, fsRva; uint64_t vt;
            if (!R.strp(rva, name) || !ident(name)) continue;
            if (!R.d(rva + 0xC, tag) || !printable4(tag)) continue;
            if (!R.d(rva + 0x10, parent) || !(parent == 0xFFFFFFFFu || printable4(parent))) continue;
            // +0x18 is a runtime c_tag_block object (vtable + BSS pointers); +0x20 is the
            // plain tag_block_definition whose field set is the group's root struct
            // (scenario -> "scenario_struct_definition", 0x858 bytes = sizeof(struct scenario)).
            R.ptr(rva + 0x18, obj); (void)vt; (void)def;
            uint32_t plain; if (!R.ptr(rva + 0x20, plain) || !LooksLikeBlockDef(R, plain, fsRva)) continue;
            Group g; g.rva = rva; g.name = name; g.tag = tag; g.parent = parent; g.blockObj = obj; g.blockDef = plain;
            uint32_t vf; R.d(rva + 8, vf); g.version = (uint16_t)vf; g.flags = (uint16_t)(vf >> 16);
            LoadBlock(R, M, plain);
            M.groups.push_back(g);
        }
    }
}

// Derived tag groups (biped : unit : object, vehicle, projectile, damage effect …)
// have a root field set with NO static field list -- the tool assembles it at
// run time -- but their fields ARE static, in a field set the group struct never
// points at. The compiler left the link: that set's +0x40 string is
// "sizeof(struct _biped_definition)". Every field-set header in the image is
// scanned once and a root with no list is matched to the set whose sizeof
// string names the group; the match is printed as such, never silently.
// A group's OWN fields: its root field set when that has a static list, else the
// tag_field[] the compiler laid out immediately after the block definition
// (+0x28) -- biped's begins with the custom "$$$ BIPED $$$" marker the block
// definition's +0x30 word also points at. That array has no header and states
// no size; the synthetic field set says so in its sizeof string.
inline uint32_t OwnFields(const Reader& R, Model& M, const Group& g) {
    const Block& b = M.blocks[g.blockDef];
    const FieldSet& fs = LoadFieldSet(R, M, b.fieldSet);
    if (fs.fields) return b.fieldSet;
    uint32_t arr = g.blockDef + 0x28;
    if (!LooksLikeFieldArray(R, arr)) return b.fieldSet;
    auto it = M.fieldSets.find(arr); if (it != M.fieldSets.end()) return arr;
    FieldSet syn; syn.rva = arr; syn.fields = arr; syn.name = fs.name.empty() ? g.name : fs.name; syn.source = fs.source;
    syn.sizeofStr = "(inline field array after the block definition; size computed from the fields, not stated)";
    for (uint32_t p = arr, n = 0; n < 4096; p += 0x20, ++n) {
        Field f; f.rva = p; if (!R.d(p, f.type) || f.type >= T_COUNT) break;
        uint64_t np = 0, dv = 0; R.q(p + 8, np); R.q(p + 0x10, dv); R.q(p + 0x18, f.extra);
        if (n && f.type == 0 && !np && !dv && !f.extra) break;
        R.strp(p + 8, f.name);
        if (dv >= R.base && dv - R.base < 0x7FFFFFFFu) f.def = (uint32_t)(dv - R.base); else f.def = (uint32_t)dv;
        syn.f.push_back(f); if (f.type == T_TERMINATOR) break;
    }
    M.fieldSets[arr] = syn;
    return arr;
}

// Parent chain, root first: biped -> [object, unit, biped]. The tag's layout is
// these groups' own fields concatenated in that order (weapon = object 360 +
// item 156 + weapon 692 = 1208 = 0x4B8, the size every community plugin lists).
inline std::vector<const Group*> Chain(const Model& M, const Group& g) {
    std::vector<const Group*> chain; const Group* cur = &g; std::set<uint32_t> seen;
    while (cur && seen.insert(cur->rva).second) { chain.push_back(cur);
        if (cur->parent == 0xFFFFFFFFu) break; const Group* nxt = nullptr;
        for (auto& o : M.groups) if (o.tag == cur->parent) { nxt = &o; break; }
        cur = nxt; }
    std::reverse(chain.begin(), chain.end()); return chain;
}

inline void LinkRuntimeRoots(const Reader& R, Model& M) {
    std::vector<uint32_t> all;
    for (auto& s : R.secs) {
        if (s.ch & 0x20000000u) continue;
        for (uint32_t off = 0; off + 0x48 <= s.rs; off += 8) {
            uint32_t rva = s.va + off; std::string so; uint32_t fields;
            if (!R.strp(rva + 0x40, so) || so.compare(0, 7, "sizeof(") != 0) continue;
            if (!R.ptr(rva + 0x30, fields) || !LooksLikeFieldSet(R, rva)) continue;
            all.push_back(rva);
        }
    }
    for (auto& g : M.groups) {
        const FieldSet& root = M.fieldSets[M.blocks[g.blockDef].fieldSet];
        if (root.fields) continue;
        std::string want1 = "sizeof(struct _" + g.name + "_definition)", want2 = "sizeof(struct " + g.name + "_definition)";
        for (uint32_t fsRva : all) { std::string so; R.strp(fsRva + 0x40, so);
            if (so == want1 || so == want2) { M.rootLink[g.blockDef] = fsRva; LoadFieldSet(R, M, fsRva); break; } }
    }
}

// Walk every field set reachable from the groups (blocks, structs, arrays) so
// the solver sees the whole corpus, not only top-level blocks.
inline void LoadReachable(const Reader& R, Model& M) {
    std::vector<uint32_t> todo; for (auto& g : M.groups) todo.push_back(OwnFields(R, M, g));
    std::set<uint32_t> seen;
    while (!todo.empty()) {
        uint32_t fsRva = todo.back(); todo.pop_back();
        if (!seen.insert(fsRva).second) continue;
        const FieldSet& fs = LoadFieldSet(R, M, fsRva);
        for (auto& f : fs.f) {
            if (f.type == T_BLOCK) { if (const Block* b = LoadBlock(R, M, f.def)) todo.push_back(b->fieldSet); }
            else if (f.type == T_STRUCT || f.type == T_ARRAY) { uint32_t p, d; if (StructFieldSet(R, f, p, d)) todo.push_back(p); }
        }
    }
}

// --- sizes -----------------------------------------------------------------
// Struct field size = its field set's element size; array = count * element.
inline bool StructSize(const Reader& R, Model& M, const Field& f, uint32_t& out) {
    uint32_t fsRva, d;
    if (!StructFieldSet(R, f, fsRva, d)) return false;
    const FieldSet& fs = LoadFieldSet(R, M, fsRva);
    if (!fs.fields) {
        // runtime-defined: no static list, size not stated. A parent set with
        // this as its only unknown determines it (see Solve); until then, unknown.
        auto it = M.derivedSize.find(fsRva); if (it == M.derivedSize.end()) return false;
        out = it->second;
    } else out = fs.size;
    if (f.type == T_ARRAY) {
        uint32_t cnt = 0; for (uint32_t c : { 0x8u, 0x10u, 0x18u }) { uint32_t v; if (c < d && R.d(f.def + c, v) && v > 0 && v < 4096) { cnt = v; break; } }
        if (!cnt) return false; out *= cnt;
    }
    return true;
}

inline bool FieldSize(const Reader& R, Model& M, const Field& f, uint32_t& out) {
    switch (f.type) {
        case T_PAD: case T_SKIP: out = f.def; return true;
        // useless_pad exists in the tag-file layout only; the element size a field
        // set states is the cache layout, where it is stripped. Every one of the
        // 13 over-summing sets was off by exactly its useless_pad count.
        case T_USELESS_PAD: out = 0; return true;
        case T_STRUCT: case T_ARRAY: return StructSize(R, M, f, out);
        default: if (M.solved[f.type] >= 0) { out = (uint32_t)M.solved[f.type]; return true; } return false;
    }
}

struct Diag { std::map<uint32_t, int> unsizedByType; std::vector<std::string> unsizedExamples, mismatches; };
inline Diag Diagnose(const Reader& R, Model& M) {
    Diag D;
    for (auto& kv : M.fieldSets) { auto& fs = kv.second; if (!fs.size) continue; uint32_t sum = 0; bool ok = true;
        for (auto& f : fs.f) { if (f.type == T_TERMINATOR) break; uint32_t sz; if (!FieldSize(R, M, f, sz)) { ok = false; ++D.unsizedByType[f.type];
                if (D.unsizedExamples.size() < 6) { char b[200]; snprintf(b, sizeof b, "%s: field '%s' type %u (%s) definition at +0x%X", fs.name.c_str(), f.name.c_str(), f.type, M.typeNames[f.type].c_str(), f.def); D.unsizedExamples.push_back(b); } }
            else sum += sz; }
        if (ok && sum != fs.size) { char b[200]; snprintf(b, sizeof b, "%s (+0x%X): fields sum to %u, element size says %u", fs.name.c_str(), fs.rva, sum, fs.size); D.mismatches.push_back(b); } }
    return D;
}

inline void Solve(const Reader& R, Model& M) {
    for (int round = 0; round < 16; ++round) {
        bool progress = false;
        for (auto& kv : M.fieldSets) {
            const FieldSet& fs = kv.second; if (!fs.size) continue;
            uint32_t known = 0; int unknownType = -1, unknownCount = 0; bool bad = false; uint32_t unknownFs = 0;
            for (auto& f : fs.f) { uint32_t sz;
                if (FieldSize(R, M, f, sz)) known += sz;
                else if (f.type == T_STRUCT) { uint32_t p, d;                       // a runtime-defined struct is an unknown too
                    if (!StructFieldSet(R, f, p, d) || (unknownFs && unknownFs != p) || unknownType != -1) { bad = true; break; }
                    unknownFs = p; ++unknownCount; }
                else if (f.type == T_ARRAY) { bad = true; break; }
                else { if (unknownFs) { bad = true; break; } if (unknownType == -1) unknownType = (int)f.type; else if (unknownType != (int)f.type) { bad = true; break; } ++unknownCount; } }
            if (bad || (unknownType < 0 && !unknownFs) || !unknownCount) continue;
            if (fs.size < known || (fs.size - known) % unknownCount) continue;
            int sz = (int)((fs.size - known) / unknownCount);
            if (unknownFs) {
                auto it = M.derivedSize.find(unknownFs);
                if (it == M.derivedSize.end()) { M.derivedSize[unknownFs] = (uint32_t)sz; progress = true; }
                else if (it->second != (uint32_t)sz) { char b[200]; snprintf(b, sizeof b, "runtime struct %s: %s says %d bytes, %u elsewhere", M.fieldSets[unknownFs].name.c_str(), fs.name.c_str(), sz, it->second); M.notes.push_back(b); }
                continue;
            }
            if (M.solved[unknownType] < 0) { M.solved[unknownType] = sz; M.solvedBy[unknownType] = 1; progress = true; }
            else if (M.solved[unknownType] == sz) ++M.solvedBy[unknownType];
            else if (M.tableSize.count(unknownType)) { char b[200]; snprintf(b, sizeof b, "field set %s implies %s=%d but tag_field_definitions says %d — the set, not the table, is suspect", fs.name.c_str(), M.typeNames[unknownType].c_str(), sz, M.solved[unknownType]); M.notes.push_back(b); }
            else { char b[200]; snprintf(b, sizeof b, "type %u (%s): field set %s says %d bytes, %d elsewhere", unknownType, M.typeNames[unknownType].c_str(), fs.name.c_str(), sz, M.solved[unknownType]); M.notes.push_back(b); }
        }
        if (!progress) break;
    }
}

// --- output ----------------------------------------------------------------
inline void PrintFieldSet(const Reader& R, Model& M, const FieldSet& fs, int indent, std::set<uint32_t>& shown, int depth, FILE* out, uint32_t base = 0) {
    uint32_t off = base; bool exact = true; const bool stated = fs.size != 0 || fs.sizeofStr.compare(0, 1, "(") != 0;
    fprintf(out, "%*sstruct %s  // %u bytes%s%s\n", indent, "", fs.name.c_str(), fs.size,
            fs.sizeofStr.empty() ? "" : ("  " + fs.sizeofStr).c_str(), shown.count(fs.rva) ? "  (see above)" : "");
    if (shown.count(fs.rva)) return;
    if (!fs.fields) { uint32_t tag; R.d(fs.rva + 0x50, tag); auto ds = M.derivedSize.find(fs.rva);
        fprintf(out, "%*s  (no static field list: a runtime-defined struct%s%s; %s)\n", indent, "",
                tag && tag != 0xFFFFFFFFu ? ", tag '" : "", tag && tag != 0xFFFFFFFFu ? (Fourcc(tag) + "'").c_str() : "",
                ds != M.derivedSize.end() ? ("size " + std::to_string(ds->second) + " bytes, solved from its parent's element size").c_str() : "size not in the reflection data");
        shown.insert(fs.rva); return; }
    shown.insert(fs.rva);
    for (auto& f : fs.f) {
        if (f.type == T_TERMINATOR) break;
        uint32_t sz = 0; bool ok = FieldSize(R, M, f, sz);
        if (f.type == T_EXPLANATION) { fprintf(out, "%*s        // -- %s\n", indent, "", f.name.c_str()); continue; }
        char offs[16]; snprintf(offs, sizeof offs, exact ? "+0x%03X" : "+?%03X", off);
        std::string tn = f.type < M.typeNames.size() ? M.typeNames[f.type] : "?";
        std::string extra;
        if (f.type == T_BLOCK) { auto it = M.blocks.find(f.def); if (it != M.blocks.end()) extra = " -> " + it->second.name + " [max " + std::to_string(it->second.maxCount) + "]"; }
        else if ((f.type >= 10 && f.type <= 15) && f.def) { std::string en; uint32_t cnt; if (R.strp(f.def, en) && R.d(f.def + 8, cnt)) extra = " -> " + en + " (" + std::to_string(cnt) + ")"; }
        std::string nm, units, help; SplitName(f.name, nm, units, help);
        fprintf(out, "%*s  %s  %-26s %s%s%s%s%s\n", indent, "", offs, tn.c_str(), nm.c_str(),
                units.empty() ? "" : (" [" + units + "]").c_str(), extra.c_str(),
                help.empty() ? "" : ("   // " + help).c_str(), ok ? "" : "   !! size unknown");
        if (!ok) exact = false; else off += sz;
        if (f.type == T_BLOCK && depth < 12) { auto it = M.blocks.find(f.def); if (it != M.blocks.end()) PrintFieldSet(R, M, M.fieldSets[it->second.fieldSet], indent + 4, shown, depth + 1, out); }
        else if ((f.type == T_STRUCT || f.type == T_ARRAY) && depth < 12) { uint32_t p, d; if (StructFieldSet(R, f, p, d)) PrintFieldSet(R, M, LoadFieldSet(R, M, p), indent + 4, shown, depth + 1, out); }
    }
    if (stated && exact && off - base != fs.size) fprintf(out, "%*s  !! fields sum to %u but the field set says %u -- a type size above is wrong\n", indent, "", off - base, fs.size);
    if (!stated) fprintf(out, "%*s  // %u bytes computed from the fields (no stated size)\n", indent, "", off - base);
}

// A segment's size for composition. A field set that STATES its element size is
// believed (unit says 868 even though two joke-named struct fields inside it
// cannot be sized); only a synthetic inline array has to be summed.
inline bool SetSize(const Reader& R, Model& M, const FieldSet& fs, uint32_t& out) {
    const bool stated = fs.size != 0 || fs.sizeofStr.compare(0, 1, "(") != 0;
    if (stated && fs.size) { out = fs.size; return true; }
    // a header with no list and no inline array: the group's own fields were not
    // found statically -- that is unknown, not zero
    if (!fs.fields || fs.f.empty()) return false;
    out = 0; for (auto& f : fs.f) { if (f.type == T_TERMINATOR) break; uint32_t sz; if (!FieldSize(R, M, f, sz)) return false; out += sz; } return true;
}

} // namespace tagdefs
