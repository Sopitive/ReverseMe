#pragma once
// ---------------------------------------------------------------------------
// IndirectEdges.h -- the INDIRECT half of the call graph  (index region IndRec)
//
// CallGraph.h holds direct `call imm` / tail-`jmp imm` edges. Everything that
// dispatches through memory was invisible to callers/callees/xref/callpath. This
// computes it once, at index time, as labelled edges of five kinds:
//
//   K_VTSLOT  data edge: RTTI vtable V slot i holds F          ("vtable c_foo::vf5")
//   K_VCALL   call site `call [r+off]` whose vtable is known locally: the vtable was
//             stored to the object in the same function (`lea rax, c_foo::vftable;
//             mov [rsp+X], rax ... mov rax, [rsp+X]; call [rax+28h]`), or loaded
//             straight from a lea'd vtable.  Exact.        ("vcall slot 0x28 via c_foo")
//   K_VCAND   call site `call [[this]+off]` in a method of class C whose `this` was not
//             retyped: the candidate set = slot off of C and of every class derived
//             from C (non-virtual inheritance, at C's subobject). Bounded (kMaxCand
//             distinct targets, else nothing is recorded) and always shown as a candidate.
//   K_TABLE   a function references (lea / mov / call [rip+X]) a function-pointer
//             table: the table start -> every entry, a cell -> that entry.
//   K_ADDR    a function takes the address of another function (lea / mov imm64).
//   K_DATAPTR data edge: an 8-byte pointer to F stored in data, outside RTTI vtables (every
//             cell of every fn-ptr table run, referenced from code or not). src = 0,
//             site = the cell, aux = the run's first cell, slot = index in the run. The
//             SQL `xrefs` table's data_ptr rows are these records.
//
// What is NOT here: calls through pointers loaded from heap structures, arguments
// or globals written at run time (no points-to analysis), virtual calls whose
// object type is unknown (only their slot is in the SP_VSLOT trait), and tables
// that are not runs of plain 8-byte function pointers (records interleaving
// strings and handlers are `dataxref`'s job).
//
// Needs ExSec, capstone and clsm::Model (ClassModel.h, included before this).
// ---------------------------------------------------------------------------
#include "platform_compat.h"
#define REVERSEME_BINCACHE_IMPL 1
#include "BinaryCache.h"
#include <capstone/capstone.h>
#include <unordered_map>
#include <unordered_set>
#include <map>
#include <set>
#include <vector>
#include <string>
#include <thread>
#include <atomic>
#include <algorithm>
#include <cstring>

namespace iedge {

enum Kind : uint16_t { K_NONE = 0, K_VCALL = 1, K_VCAND = 2, K_TABLE = 3, K_ADDR = 4, K_VTSLOT = 5, K_DATAPTR = 6 };
static const int kKinds = 7;
static const size_t kMaxCand = 16;        // distinct candidate targets per virtual call site
static const uint32_t kMaxTable = 256;    // entries linked from one reference to a table start
static const uint32_t kStubShare = 64;    // a fn in more vtables than this is a stub (purecall, nullsub)

using Rec = bincache::IndRec;

inline const char* KindName(uint16_t k) {
    switch (k) { case K_VCALL: return "vcall"; case K_VCAND: return "vcall-candidate"; case K_TABLE: return "fnptr-table";
                 case K_ADDR: return "address-taken"; case K_VTSLOT: return "vtable-slot"; case K_DATAPTR: return "data_ptr"; default: return "?"; }
}
// Kinds that are calls (walked by calltree/callpath); the others are references.
inline bool IsCallKind(uint16_t k) { return k == K_VCALL || k == K_VCAND || k == K_TABLE; }

struct Table { uint32_t rva = 0, n = 0; };

// Module-wide facts every per-function analysis reads (immutable after Build).
struct Module {
    uint64_t base = 0;
    const std::vector<uint8_t>* img = nullptr;
    const std::vector<ExSec>* secs = nullptr;
    std::vector<uint32_t> fnStarts;                         // sorted
    clsm::Model cm;
    std::unordered_map<uint32_t, std::string> vtClass;      // RTTI vtable rva -> class display name
    std::unordered_map<uint32_t, uint32_t> vtSlots, vtOff;  // -> slot count, subobject offset
    std::unordered_map<uint32_t, uint32_t> vtShare;         // fn -> number of RTTI vtables holding it
    std::map<uint32_t, Table> tables;                       // table start -> table
    std::unordered_map<uint32_t, std::string> thisClass;    // method -> class whose `this` it receives
    std::unordered_map<std::string, std::vector<std::pair<uint32_t, std::string>>> family;  // class -> (vt, class) at its subobject

    const ExSec* secOf(uint32_t r) const {
        for (auto& s : *secs) if (r >= s.va && r < s.va + (std::max)(s.vs, s.rs)) return &s; return nullptr; }
    bool rdq(uint32_t r, uint64_t& q) const {
        const ExSec* s = secOf(r); if (!s) return false; uint32_t o = r - s->va; if (o + 8 > s->rs) return false;
        size_t fo = (size_t)s->rp + o; if (fo + 8 > img->size()) return false; memcpy(&q, &(*img)[fo], 8); return true; }
    bool isExec(uint32_t r) const { const ExSec* s = secOf(r); return s && (s->ch & 0x20000000u); }
    bool isRoData(uint32_t r) const { const ExSec* s = secOf(r); return s && !(s->ch & 0x20000000u) && !(s->ch & 0x80000000u); }
    bool isFn(uint32_t r) const { return std::binary_search(fnStarts.begin(), fnStarts.end(), r); }
    // the function a code pointer in data names (0 = not a function start)
    uint32_t fnPtrAt(uint32_t r) const { uint64_t q = 0; if (!rdq(r, q) || q < base || q - base > 0xFFFFFFFFull) return 0;
        uint32_t f = (uint32_t)(q - base); return isFn(f) ? f : 0; }
    // a vtable the analysis may dereference: RTTI, or read-only data whose first qword is code
    bool isVtable(uint32_t r) const {
        if (vtClass.count(r)) return true;
        uint64_t q = 0; return isRoData(r) && rdq(r, q) && q >= base && isExec((uint32_t)(q - base)); }
    // the table holding cell r: (table, entry index); nullptr when r is not a cell
    const Table* tableAt(uint32_t r, uint32_t& idx) const {
        auto it = tables.upper_bound(r); if (it == tables.begin()) return nullptr; --it;
        const Table& t = it->second; if (r >= t.rva + 8 * t.n || ((r - t.rva) & 7)) return nullptr;
        idx = (r - t.rva) / 8; return &t; }
    std::string vtLabel(uint32_t vt) const {
        auto it = vtClass.find(vt); if (it != vtClass.end()) return it->second;
        char b[32]; snprintf(b, sizeof b, "vtbl_%llX", (unsigned long long)(base + vt)); return b; }

    void Build(const std::vector<uint8_t>& im, const std::vector<ExSec>& ss, uint64_t imageBase, std::vector<uint32_t> starts);
};

} // namespace iedge

namespace iedge {

inline void Module::Build(const std::vector<uint8_t>& im, const std::vector<ExSec>& ss, uint64_t imageBase, std::vector<uint32_t> starts) {
    img = &im; secs = &ss; base = imageBase;
    std::sort(starts.begin(), starts.end()); starts.erase(std::unique(starts.begin(), starts.end()), starts.end());
    fnStarts = std::move(starts);
    cm.build(im, ss, imageBase);
    std::vector<std::pair<uint32_t, uint32_t>> vtRanges;                     // [vt-8, end) of every RTTI vtable
    std::unordered_map<uint32_t, std::set<std::string>> prim;               // fn -> classes holding it at subobject 0
    std::unordered_set<uint32_t> secondary;                                 // fns in a secondary vtable
    for (auto& kv : cm.byName) for (auto& v : kv.second.vts) {
        vtClass[v.rva] = kv.first; vtSlots[v.rva] = v.slots; vtOff[v.rva] = v.offset;
        vtRanges.push_back({ v.rva - 8, v.rva + 8 * v.slots });
        for (uint32_t f : v.fns) { ++vtShare[f]; if (v.offset == 0) prim[f].insert(kv.first); else secondary.insert(f); }
    }
    std::sort(vtRanges.begin(), vtRanges.end());
    auto inVt = [&](uint32_t r) { auto it = std::upper_bound(vtRanges.begin(), vtRanges.end(), std::make_pair(r, 0xFFFFFFFFu));
        return it != vtRanges.begin() && r < std::prev(it)->second; };
    // function-pointer tables: maximal runs of 8-byte function pointers outside RTTI vtables
    for (auto& s : ss) {
        if (s.ch & 0x20000000u) continue;
        uint32_t end = s.va + (std::min)(s.rs, (std::max)(s.vs, s.rs));
        Table cur;
        for (uint32_t r = (s.va + 7) & ~7u; r + 8 <= end; r += 8) {
            uint32_t f = inVt(r) ? 0 : fnPtrAt(r);
            if (f) { if (!cur.n) cur.rva = r; ++cur.n; continue; }
            if (cur.n) { tables[cur.rva] = cur; cur = Table(); }
        }
        if (cur.n) tables[cur.rva] = cur;
    }
    // `this` typing: a method that sits only in subobject-0 vtables of one lineage receives a C*
    for (auto& kv : prim) {
        uint32_t f = kv.first; if (secondary.count(f) || vtShare[f] > kStubShare) continue;
        for (auto& c : kv.second) {
            bool root = true;
            for (auto& d : kv.second) { if (d == c) continue; const clsm::Cls* dc = cm.find(d); bool has = false;
                if (dc) for (auto& b : dc->bases) if (b.name == c && b.pdisp == -1) { has = true; break; }
                if (!has) { root = false; break; } }
            if (root) { thisClass[f] = c; break; }
        }
    }
    // the vtables a C* may point at: C's own and every (non-virtually) derived class's at C's subobject
    for (auto& kv : thisClass) {
        const std::string& c = kv.second; if (family.count(c)) continue;
        auto& fam = family[c];
        const clsm::Cls* cc = cm.find(c); if (!cc) continue;
        for (auto& v : cc->vts) if (v.offset == 0) { fam.push_back({ v.rva, c }); break; }
        std::vector<std::string> work(cc->derived.begin(), cc->derived.end()); std::set<std::string> seen;
        while (!work.empty() && seen.size() < 4096) {
            std::string d = work.back(); work.pop_back(); if (!seen.insert(d).second) continue;
            const clsm::Cls* dc = cm.find(d); if (!dc) continue;
            for (auto& x : dc->derived) work.push_back(x);
            const clsm::Base* bb = nullptr; for (auto& b : dc->bases) if (b.name == c) { bb = &b; break; }
            if (!bb || bb->pdisp != -1) continue;                   // virtual base: offset unknown statically
            for (auto& v : dc->vts) if (v.offset == bb->mdisp) { fam.push_back({ v.rva, d }); break; }
        }
    }
}

} // namespace iedge

namespace iedge {
// "vcall slot 0x28 via c_foo", "vtable c_foo::vf5", "fnptr table 0x141234560 [3]", "address taken"
// `cls` maps a vtable rva to its class ("" = not an RTTI vtable).
template <class ClsFn>
inline std::string Label(const Rec& r, uint64_t base, ClsFn cls) {
    char b[320]; std::string c = (r.kind == K_VCALL || r.kind == K_VCAND || r.kind == K_VTSLOT) ? cls(r.aux) : std::string();
    if (c.empty()) { char t[32]; snprintf(t, sizeof t, "vtbl_%llX", (unsigned long long)(base + r.aux)); c = t; }
    switch (r.kind) {
    case K_VTSLOT: snprintf(b, sizeof b, "vtable %s::vf%u", c.c_str(), r.slot); break;
    case K_VCALL:  snprintf(b, sizeof b, "vcall slot 0x%X via %s", r.slot * 8u, c.c_str()); break;
    case K_VCAND:  snprintf(b, sizeof b, "vcall slot 0x%X candidate: %s::vf%u (this-typed)", r.slot * 8u, c.c_str(), r.slot); break;
    case K_TABLE:  snprintf(b, sizeof b, "fnptr table 0x%llX [%u]", (unsigned long long)(base + r.aux), r.slot); break;
    case K_ADDR:   snprintf(b, sizeof b, "address taken"); break;
    case K_DATAPTR: snprintf(b, sizeof b, "data_ptr: table 0x%llX [%u] cell 0x%llX", (unsigned long long)(base + r.aux), r.slot,
                             (unsigned long long)(base + r.site)); break;
    default:       snprintf(b, sizeof b, "?"); }
    return b;
}
} // namespace iedge
