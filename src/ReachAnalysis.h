#pragma once
#include "platform_compat.h"   // F1 shim: fixed-width ints + <cstdint>/<cstdio>/<cstring>/<cstdlib> (LLP64/wchar landmines)
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
// ---------------------------------------------------------------------------
// reach / diffreach — HONEST reachability analysis.
//
// The bug this exists to kill: people ran `ripxref <fn>`, saw "0 referencing
// site(s)", and concluded the function was orphaned/stripped. That inference is
// wrong. A function with zero DIRECT callers can still be dispatched through a
// vtable slot, a jump/handler table, or a function-pointer array, and it can be
// reached through a tail-jump thunk. Two functions in HaloSimulation prove it:
// 0x55C720 (0 direct xrefs, runs every frame) and 0x51EA50 (0 direct xrefs,
// slot vt+0xA0 of the vtable at 0x8C15C8).
//
// So `reach` gathers three independent kinds of evidence and never converts the
// absence of one of them into a claim of deadness:
//   1. direct call/jmp xrefs
//   2. address-taken occurrences in data (with the containing table inferred,
//      and whether any CODE references that table)
//   3. tail-jump / thunk aliases that land on the target
// and prints one of four verdicts, of which only the weakest is "likely cut" —
// and even that one is explicitly labelled LIKELY, never "proven dead".
//
// Included from Cli.cpp after PeGeom/LoadPeGeom/LoadProjectLabels/JsonEsc.
// ---------------------------------------------------------------------------

namespace reachpp {

// ---- result model (mirrors the JSON schema 1:1) ----
struct Site {
    uint32_t rva = 0;          // the referencing instruction
    uint32_t fnRva = 0;        // containing function (0 = none known)
    std::string fnName;
    std::string kind;          // "call" | "jmp" | "lea" | mnemonic
    std::string text;          // disassembly text
};

struct AddrTaken {
    uint32_t at = 0;           // rva of the stored pointer
    std::string section;
    bool isRva32 = false;      // 4-byte RVA table entry rather than an 8-byte VA
    bool tableInferred = false;
    uint32_t tableBase = 0;    // start of the boundary-delimited code-pointer run
    uint32_t tableEnd = 0;     // one past the last slot
    uint32_t slotOff = 0;      // at - tableBase
    // How the base was established. "rtti" / "code-ref" / "analyzer" are hard evidence; "run-start"
    // means we only saw where the contiguous pointer run began, so the base (and therefore the slot
    // index) may be too low if an earlier RTTI-stripped table is packed immediately before this one.
    std::string baseEvidence;
    uint32_t runBase = 0, runEnd = 0;   // the unsplit contiguous code-pointer run, for context
    std::vector<Site> tableRefs;   // CODE that references the table
};

// Verdict codes double as process exit codes (documented in --help).
enum Verdict { V_DIRECT = 0, V_ERROR = 1, V_INDIRECT = 2, V_TAKEN_ONLY = 3, V_NONE = 4 };

static const char* VerdictName(int v) {
    switch (v) {
        case V_DIRECT:     return "REACHABLE-DIRECT";
        case V_INDIRECT:   return "REACHABLE-INDIRECT";
        case V_TAKEN_ONLY: return "ADDRESS-TAKEN-ONLY";
        case V_NONE:       return "NO-STATIC-REFERENCES";
        default:           return "ERROR";
    }
}

struct Result {
    std::string target;        // as typed
    uint32_t rva = 0;
    std::string name;
    bool ok = false;
    std::string error;
    std::vector<Site> direct;
    std::vector<AddrTaken> taken;
    std::vector<Site> aliases;         // thunks/tail-jumps that land here
    std::vector<Site> aliasCallers;    // direct callers OF those thunks
    int verdict = V_ERROR;
    std::string confidence;            // high | medium | low
    std::string note;                  // one-line caveat, always present
};

// ---- the shared, build-once index ----
struct DirectRef { uint32_t target, site; bool isJmp; };
struct DataRef   { uint32_t target, site; };   // rip-relative reference into a data section

struct Ctx {
    PeGeom g;
    std::map<uint32_t, std::string> names;
    std::map<std::string, uint32_t> byName;                    // lowercased
    std::vector<std::pair<uint32_t, uint32_t>> fns;            // sorted [begin,end)
    std::vector<DirectRef> direct;                             // sorted by target
    std::vector<DataRef> dataRefs;                             // sorted by target
    std::map<uint32_t, std::string> siteText;                  // site rva -> disasm (only for recorded sites)
    std::vector<std::pair<uint32_t, uint32_t>> unwind;         // unwind-info blobs to ignore in data scans
    std::set<uint32_t> vtableStarts;                           // known table starts (RTTI/analyzer discovered)
    bool built = false;

    const ExSec* secOf(uint32_t r) const { return g.secOf(r); }
    bool isCode(uint32_t r) const { const ExSec* s = g.secOf(r); return s && (s->ch & 0x20000000u); }
    bool rdU64(uint32_t r, uint64_t& q) const {
        long long fo = g.fileOffOf(r);
        if (fo < 0 || (size_t)fo + 8 > g.img.size()) return false;
        memcpy(&q, &g.img[(size_t)fo], 8); return true;
    }
    // Is this rva an in-image pointer slot whose value points at code?
    bool slotIsCodePtr(uint32_t r, uint32_t* outTarget = nullptr) const {
        uint64_t q; if (!rdU64(r, q)) return false;
        if (q < g.base || q >= g.base + 0x100000000ULL) return false;
        uint32_t t = (uint32_t)(q - g.base);
        if (!isCode(t)) return false;
        if (outTarget) *outTarget = t;
        return true;
    }
    std::pair<uint32_t, uint32_t> containing(uint32_t r) const {
        size_t lo = 0, hi = fns.size();
        while (lo < hi) { size_t m = (lo + hi) / 2; if (fns[m].first <= r) lo = m + 1; else hi = m; }
        if (lo == 0) return { 0, 0 };
        auto& f = fns[lo - 1];
        return (r < f.second) ? f : std::pair<uint32_t, uint32_t>{ 0, 0 };
    }
    std::string nameOf(uint32_t b) const {
        auto it = names.find(b);
        if (it != names.end() && !it->second.empty()) return it->second;
        char t[32]; std::snprintf(t, sizeof t, "sub_%llX", (unsigned long long)(g.base + b));
        return t;
    }
    bool inUnwind(uint32_t r) const {
        for (auto& p : unwind) if (r >= p.first && r < p.second) return true;
        return false;
    }
};

// Fill Site's containing-function/name fields.
static Site MakeSite(const Ctx& c, uint32_t rva, const char* kind) {
    Site s; s.rva = rva; s.kind = kind ? kind : "";
    auto f = c.containing(rva);
    // The analyzer's function list is not exhaustive. When it has no answer, fall back to
    // .pdata exactly as fieldwrite/fieldread/guards/callsites do. Without this, `reach`
    // printed `in (no function)+0x0` for +0x521BCC while `guards` and `callsites` -- which
    // enumerate the SAME sites from the SAME index -- correctly named sub_180521950. Users
    // pivot between these verbs constantly; disagreeing about who owns an address is a bug.
    if (!f.first) {
        std::vector<decpp::Sec> ds; for (auto& x : c.g.secs) ds.push_back({ x.va, x.vs, x.rp, x.rs, x.ch });
        uint32_t lo = 0, hi = 0;
        if (decpp::pdataBounds(c.g.img, ds, rva, lo, hi) && hi > lo) f = { lo, hi };
    }
    s.fnRva = f.first;
    s.fnName = f.first ? c.nameOf(f.first) : "(no function)";
    auto it = c.siteText.find(rva);
    if (it != c.siteText.end()) s.text = it->second;
    return s;
}

// Merge .pdata RUNTIME_FUNCTION ranges with the analyzer's function list: neither alone
// covers all code, and a missed range is exactly how a real xref becomes a false "0 sites".
static void CollectCodeRanges(const Ctx& c, const std::vector<uint8_t>& img,
                              std::vector<std::pair<uint32_t, uint32_t>>& merged) {
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    std::vector<decpp::Sec> ds;
    for (auto& s : c.g.secs) ds.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    size_t pdOff = 0, nent = 0;
    if (decpp::pdataArray(img, ds, pdOff, nent))
        for (size_t i = 0; i < nent; ++i) {
            uint32_t b, e;
            memcpy(&b, &img[pdOff + i * 12], 4);
            memcpy(&e, &img[pdOff + i * 12 + 4], 4);
            if (e > b) ranges.push_back({ b, e });
        }
    for (auto& f : c.fns) if (f.second > f.first) ranges.push_back(f);
    std::sort(ranges.begin(), ranges.end());
    for (auto& r : ranges) {
        if (!merged.empty() && r.first <= merged.back().second) {
            if (r.second > merged.back().second) merged.back().second = r.second;
        } else merged.push_back(r);
    }
}

// Build the whole-image index: one capstone pass over every code range, recording
// (a) direct call/jmp immediate targets and (b) rip-relative references into data.
// Both are needed for EVERY target, so batch mode pays for this exactly once.
static bool BuildCtx(Ctx& c, std::string& err) {
    if (c.built) return true;
    std::string pe = WideToUtf8(c.g.path);
    NativeAnalyze::Report rep; std::string e2;
    NativeAnalyze::Analyze(pe, rep, e2);   // best effort: naming + extra ranges
    for (auto& fe : rep.functions) {
        if (!fe.name.empty()) c.names[fe.beginRva] = fe.name;
        if (fe.endRva > fe.beginRva) c.fns.push_back({ fe.beginRva, fe.endRva });
    }
    { std::map<uint32_t, std::string> proj;
      LoadProjectLabels(c.g.moduleName, c.g.path, c.g.base, proj);
      for (auto& kv : proj) c.names[kv.first] = kv.second; }
    // Vtable starts from the existing (RTTI-aware) detector. Used purely as table BOUNDARIES:
    // .rdata packs vtables back-to-back with no gap, so a raw code-pointer run happily spans a
    // dozen unrelated classes and reports a meaningless slot index.
    { std::vector<NativeAnalyze::VtableHit> vts; std::string ve;
      if (NativeAnalyze::FindVtables(pe, 2, vts, ve))
          for (auto& v : vts) c.vtableStarts.insert(v.rva); }
    std::sort(c.fns.begin(), c.fns.end());
    for (auto& kv : c.names) {
        std::string l = rmnames::Bare(kv.second);
        for (auto& ch : l) ch = (char)tolower((unsigned char)ch);
        c.byName[l] = kv.first;
    }

    // unwind-info blobs: they embed .text RVAs that masquerade as dispatch entries
    {
        auto rva2off = [&](uint32_t r) -> long long { return c.g.fileOffOf(r); };
        uint32_t e_lfanew = 0;
        if (c.g.img.size() > 0x40) memcpy(&e_lfanew, &c.g.img[0x3C], 4);
        if (e_lfanew && (size_t)e_lfanew + 0x18 + 2 <= c.g.img.size()) {
            uint16_t magic = 0; memcpy(&magic, &c.g.img[e_lfanew + 0x18], 2);
            uint32_t dirOff = e_lfanew + 0x18 + (magic == 0x20B ? 112 : 96);
            uint32_t excRva = 0, excSz = 0;
            if ((size_t)dirOff + 3 * 8 + 8 <= c.g.img.size()) {
                memcpy(&excRva, &c.g.img[dirOff + 3 * 8], 4);
                memcpy(&excSz, &c.g.img[dirOff + 3 * 8 + 4], 4);
            }
            long long po = excRva ? rva2off(excRva) : -1;
            if (po >= 0) {
                uint32_t n = excSz / 12;
                for (uint32_t i = 0; i < n && (size_t)po + (size_t)i * 12 + 12 <= c.g.img.size(); ++i) {
                    uint32_t uw = 0; memcpy(&uw, &c.g.img[po + (size_t)i * 12 + 8], 4);
                    if (uw) c.unwind.push_back({ uw, uw + 0x40 });
                }
            }
        }
    }

    std::vector<std::pair<uint32_t, uint32_t>> code;
    CollectCodeRanges(c, c.g.img, code);

    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { err = "capstone init failed"; return false; }
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    for (auto& r : code) {
        uint32_t b = r.first, e = r.second;
        if (e <= b) continue;
        if (e - b > 0x40000) e = b + 0x40000;
        const ExSec* s = c.secOf(b);
        if (!s || !(s->ch & 0x20000000u)) continue;
        uint32_t off = b - s->va; if (off >= s->rs) continue;
        size_t fo = (size_t)s->rp + off;
        size_t clen = (std::min)((size_t)(e - b), (size_t)(s->rs - off));
        if (fo + clen > c.g.img.size()) clen = c.g.img.size() - fo;
        cs_insn* ins = nullptr;
        size_t n = cs_disasm(h, c.g.img.data() + fo, clen, c.g.base + b, 0, &ins);
        for (size_t i = 0; i < n; ++i) {
            cs_insn& in = ins[i];
            if (!in.detail) continue;
            cs_x86& d = in.detail->x86;
            uint32_t site = (uint32_t)(in.address - c.g.base);
            if ((in.id == X86_INS_CALL || in.id == X86_INS_JMP) && d.op_count >= 1 &&
                d.operands[0].type == X86_OP_IMM) {
                uint64_t t = (uint64_t)d.operands[0].imm;
                if (t >= c.g.base && t < c.g.base + 0x100000000ULL)
                    c.direct.push_back({ (uint32_t)(t - c.g.base), site, in.id == X86_INS_JMP });
            }
            for (int k = 0; k < d.op_count; ++k) {
                cs_x86_op& op = d.operands[k];
                if (op.type != X86_OP_MEM) continue;
                if (op.mem.base != X86_REG_RIP || op.mem.index != X86_REG_INVALID) continue;
                uint64_t t = in.address + in.size + op.mem.disp;
                if (t < c.g.base || t >= c.g.base + 0x100000000ULL) continue;
                uint32_t tr = (uint32_t)(t - c.g.base);
                if (c.isCode(tr)) continue;                 // code-to-code rip refs aren't table loads
                c.dataRefs.push_back({ tr, site });
            }
        }
        if (n) cs_free(ins, n);
    }
    cs_close(&h);
    std::sort(c.direct.begin(), c.direct.end(), [](const DirectRef& a, const DirectRef& b) {
        return a.target != b.target ? a.target < b.target : a.site < b.site; });
    std::sort(c.dataRefs.begin(), c.dataRefs.end(), [](const DataRef& a, const DataRef& b) {
        return a.target != b.target ? a.target < b.target : a.site < b.site; });
    c.built = true;
    return true;
}

// Disassemble one instruction at `rva` for display text (sites are few, so this is cheap).
static std::string DisasmAt(const Ctx& c, uint32_t rva) {
    long long fo = c.g.fileOffOf(rva);
    if (fo < 0) return "";
    size_t len = (std::min)((size_t)16, c.g.img.size() - (size_t)fo);
    csh h = 0;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return "";
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(h, c.g.img.data() + (size_t)fo, len, c.g.base + rva, 1, &ins);
    std::string out;
    if (n) { out = std::string(ins[0].mnemonic) + " " + ins[0].op_str; cs_free(ins, n); }
    cs_close(&h);
    return out;
}

static std::vector<DirectRef> DirectTo(const Ctx& c, uint32_t target) {
    std::vector<DirectRef> out;
    auto lo = std::lower_bound(c.direct.begin(), c.direct.end(), target,
        [](const DirectRef& a, uint32_t t) { return a.target < t; });
    for (auto it = lo; it != c.direct.end() && it->target == target; ++it) out.push_back(*it);
    return out;
}

// Code sites referencing anything in [lo,hi).
static std::vector<uint32_t> CodeRefsInRange(const Ctx& c, uint32_t lo, uint32_t hi) {
    std::vector<uint32_t> out;
    auto it = std::lower_bound(c.dataRefs.begin(), c.dataRefs.end(), lo,
        [](const DataRef& a, uint32_t t) { return a.target < t; });
    for (; it != c.dataRefs.end() && it->target < hi; ++it) out.push_back(it->site);
    std::sort(out.begin(), out.end());
    out.erase(std::unique(out.begin(), out.end()), out.end());
    return out;
}

// Is `r` the start of an MSVC vtable? vtable[-1] is a self-referential CompleteObjectLocator.
// This is the one hard boundary marker available in .rdata, and it is what stops a run of
// back-to-back vtables from being reported as a single 337-slot "table".
static bool HasRttiCol(const Ctx& c, uint32_t r) {
    if (r < 8) return false;
    uint64_t colVA; if (!c.rdU64(r - 8, colVA)) return false;
    if (colVA < c.g.base || colVA >= c.g.base + 0x100000000ULL) return false;
    uint32_t col = (uint32_t)(colVA - c.g.base);
    const ExSec* cs = c.secOf(col);
    if (!cs || (cs->ch & 0x20000000u)) return false;
    long long fo = c.g.fileOffOf(col);
    if (fo < 0 || (size_t)fo + 0x18 > c.g.img.size()) return false;
    uint32_t sig, self;
    memcpy(&sig, &c.g.img[(size_t)fo], 4);
    memcpy(&self, &c.g.img[(size_t)fo + 0x14], 4);
    return sig == 1 && self == col;               // x64 COL, self-referential
}

// (forward use of CodeRefsInRange, defined above)
// Infer the function-pointer table containing `at`.
//
// Start from the maximal contiguous run of code-pointer qwords around `at` — that is a
// vtable / dispatch array / fn-ptr array. But .rdata packs such tables back-to-back with no
// gap, so the raw run can span many unrelated vtables and report a meaningless slot index.
// Split the run at every genuine table START inside it, where "start" means either
//   - code takes its address (a rip-relative reference: that IS the vtable install), or
//   - it carries an MSVC RTTI COL at [-8].
// The reported table is then the boundary-delimited window containing `at`, which is what
// produces the numbers a human quotes (e.g. "slot vt+0xA0 of the vtable at 0x8C15C8").
static void InferTable(const Ctx& c, AddrTaken& a) {
    if (a.isRva32) return;                        // 4-byte RVA tables: no qword run to walk
    if (a.at & 7) return;                         // unaligned: not a pointer table slot
    uint32_t b = a.at, e = a.at + 8;
    const ExSec* s0 = c.secOf(a.at);
    uint32_t secLo = s0 ? s0->va : 0, secHi = s0 ? s0->va + (std::max)(s0->vs, s0->rs) : 0;
    for (uint32_t k = 0; k < 8192 && b >= secLo + 8; ++k) {
        if (!c.slotIsCodePtr(b - 8)) break;
        b -= 8;
    }
    for (uint32_t k = 0; k < 8192 && e + 8 <= secHi; ++k) {
        if (!c.slotIsCodePtr(e)) break;
        e += 8;
    }
    // Narrow [b,e) to the boundary-delimited sub-table containing `at`, recording WHY the base
    // was chosen so a caller can tell a hard boundary from a mere run start.
    a.runBase = b; a.runEnd = e;
    uint32_t lo = b, hi = e; std::string why = "run-start";
    for (uint32_t r = b; r < e; r += 8) {
        const char* ev = nullptr;
        if (HasRttiCol(c, r)) ev = "rtti";
        else if (c.vtableStarts.count(r)) ev = "analyzer";
        else if (!CodeRefsInRange(c, r, r + 8).empty()) ev = "code-ref";
        else if (r == b) ev = "run-start";
        if (!ev) continue;
        if (r <= a.at) { lo = r; why = ev; }
        else { hi = r; break; }
    }
    a.tableInferred = true;
    a.tableBase = lo; a.tableEnd = hi; a.slotOff = a.at - lo; a.baseEvidence = why;
}

// A thunk alias: a `jmp target` that IS (or starts) a tiny function of its own, so the
// real entry point callers use is the alias, not the target.
static bool IsThunkSite(const Ctx& c, uint32_t site, uint32_t& aliasFn) {
    auto f = c.containing(site);
    if (!f.first) return false;
    if (f.first == site) { aliasFn = f.first; return true; }             // fn body starts with the jmp
    if (f.second - f.first <= 0x20) { aliasFn = f.first; return true; }  // tiny stub
    return false;
}

// The analysis proper.
static Result Analyze(const Ctx& c, uint32_t rva, const std::string& asTyped) {
    Result r;
    r.target = asTyped; r.rva = rva; r.ok = true;
    r.name = c.nameOf(rva);

    // 1. direct call/jmp
    for (auto& d : DirectTo(c, rva)) {
        Site s = MakeSite(c, d.site, d.isJmp ? "jmp" : "call");
        s.text = DisasmAt(c, d.site);
        r.direct.push_back(s);
        uint32_t aliasFn = 0;
        if (d.isJmp && IsThunkSite(c, d.site, aliasFn) && aliasFn != rva) {
            Site a = MakeSite(c, aliasFn, "thunk");
            a.text = DisasmAt(c, d.site);
            r.aliases.push_back(a);
            for (auto& ad : DirectTo(c, aliasFn)) {
                Site as = MakeSite(c, ad.site, ad.isJmp ? "jmp" : "call");
                as.text = DisasmAt(c, ad.site);
                r.aliasCallers.push_back(as);
            }
        }
    }

    // 2. address-taken in data (8-byte VA, and 4-byte RVA table entries)
    uint64_t wantVA = c.g.base + rva;
    for (auto& s : c.g.secs) {
        if (s.ch & 0x20000000u) continue;                 // data sections only
        if (s.rp >= c.g.img.size()) continue;
        if (strstr(s.name, "pdata") || strstr(s.name, "xdata")) continue;
        size_t start = s.rp, end = s.rp + (std::min)((size_t)s.rs, c.g.img.size() - s.rp);
        for (size_t o = start; o + 4 <= end; ++o) {
            uint32_t hitRva = (uint32_t)(s.va + (o - s.rp));
            bool isRva32 = false, hit = false;
            if (o + 8 <= end) { uint64_t qw; memcpy(&qw, &c.g.img[o], 8); if (qw == wantVA) hit = true; }
            if (!hit) { uint32_t dw; memcpy(&dw, &c.g.img[o], 4); if (rva && dw == rva) { hit = true; isRva32 = true; } }
            if (!hit) continue;
            if (c.inUnwind(hitRva)) continue;             // unwind metadata, not a dispatch entry
            AddrTaken a; a.at = hitRva; a.section = s.name; a.isRva32 = isRva32;
            InferTable(c, a);
            uint32_t lo = a.tableInferred ? a.tableBase : hitRva;
            uint32_t hi = a.tableInferred ? a.tableEnd : hitRva + 8;
            // vtable installs reference the slot-0 address; RTTI COL sits at base-8, and some
            // code addresses the table through it, so include that qword in the search window.
            for (uint32_t site : CodeRefsInRange(c, lo >= 8 ? lo - 8 : lo, hi)) {
                Site st = MakeSite(c, site, "ref");
                st.text = DisasmAt(c, site);
                a.tableRefs.push_back(st);
                if (a.tableRefs.size() >= 32) break;
            }
            r.taken.push_back(a);
            if (r.taken.size() >= 64) break;
        }
    }

    // 3. verdict — the whole point: never infer deadness from missing direct xrefs
    bool anyTableRef = false;
    for (auto& a : r.taken) if (!a.tableRefs.empty()) anyTableRef = true;
    if (!r.direct.empty()) {
        r.verdict = V_DIRECT; r.confidence = "high";
        r.note = "has real call/jmp sites; reachable.";
    } else if (!r.aliasCallers.empty()) {
        r.verdict = V_DIRECT; r.confidence = "high";
        r.note = "reached through a tail-jump/thunk alias that itself has callers.";
    } else if (anyTableRef) {
        r.verdict = V_INDIRECT; r.confidence = "high";
        r.note = "no direct callers, but its address sits in a table that code loads; dispatched indirectly.";
    } else if (!r.taken.empty()) {
        r.verdict = V_TAKEN_ONLY; r.confidence = "low";
        r.note = "address is stored in a table, but no static code reference to that table was found. "
                 "INCONCLUSIVE, not dead: the table may be reached through a pointer chain, another table, "
                 "a relocation, or runtime-built state. Treat as LIKELY CUT only with live evidence.";
    } else {
        r.verdict = V_NONE; r.confidence = "medium";
        r.note = "no direct xrefs and no address-taken occurrence found. This is the strongest static "
                 "signal that the function was cut, but it is LIKELY, NOT PROVEN: exports, runtime-computed "
                 "addresses and data built at load time are invisible to a static scan.";
    }
    return r;
}

// ---- resolution of a <fn|rva> token ----
static bool ResolveTarget(const Ctx& c, const std::string& tok, uint32_t& rva, std::string& err) {
    // ONE resolver for every verb (Names.h): addresses, VAs, module+off, provider names
    // (project > store > export), name+0xOFF, and the synthetic sub_/FUN_/loc_/j_sub_ names
    // these verbs print themselves (copy-paste a name out of one report into the next).
    return rmnames::Resolve(rmnames::For(c.g.moduleName, c.g.path, c.g.base), tok, rva, err);
}

// ---- printers ----
static void PrintHuman(const Ctx& c, const Result& r) {
    uint64_t base = c.g.base;
    printf("// reach %s +0x%X (VA 0x%llX)  %s\n", c.g.moduleName.c_str(), r.rva,
           (unsigned long long)(base + r.rva), r.name.c_str());
    printf("direct call/jmp xrefs: %zu\n", r.direct.size());
    for (auto& s : r.direct)
        printf("  %-4s @ +0x%-7X in %s+0x%-5X   %s\n", s.kind.c_str(), s.rva,
               s.fnName.c_str(), s.fnRva ? s.rva - s.fnRva : 0, s.text.c_str());
    if (!r.aliases.empty()) {
        printf("tail-jump / thunk aliases: %zu\n", r.aliases.size());
        for (auto& s : r.aliases)
            printf("  alias %s+0x%X (%s)  %s\n", c.g.moduleName.c_str(), s.rva, s.fnName.c_str(), s.text.c_str());
        printf("  callers of those aliases: %zu\n", r.aliasCallers.size());
        for (auto& s : r.aliasCallers)
            printf("    %-4s @ +0x%-7X in %s\n", s.kind.c_str(), s.rva, s.fnName.c_str());
    }
    printf("address-taken in data: %zu occurrence(s)\n", r.taken.size());
    for (auto& a : r.taken) {
        printf("  %s @ +0x%X (%s)", a.isRva32 ? "rva32" : "qword", a.at, a.section.c_str());
        if (a.tableInferred) {
            uint32_t slots = (a.tableEnd - a.tableBase) / 8;
            printf("  table base +0x%X (VA 0x%llX), slot vt+0x%X of %u slot(s)  [base from: %s]",
                   a.tableBase, (unsigned long long)(base + a.tableBase), a.slotOff, slots,
                   a.baseEvidence.c_str());
        } else printf("  (no contiguous pointer table inferred)");
        printf("\n");
        if (a.baseEvidence == "run-start" && a.tableInferred)
            printf("      base is the start of a contiguous pointer run, NOT a proven table start: this .rdata\n"
                   "      region has no RTTI/code-ref boundary, so the real table may start later and the slot\n"
                   "      index be smaller. The run spans +0x%X..+0x%X.\n", a.runBase, a.runEnd);
        if (a.tableRefs.empty())
            printf("      no CODE references this %s statically.\n", a.tableInferred ? "table" : "location");
        else {
            printf("      %s referenced by %zu code site(s):\n", a.tableInferred ? "table" : "location",
                   a.tableRefs.size());
            for (auto& s : a.tableRefs)
                printf("        +0x%-7X in %s+0x%-5X  %s\n", s.rva, s.fnName.c_str(),
                       s.fnRva ? s.rva - s.fnRva : 0, s.text.c_str());
        }
    }
    printf("VERDICT: %s   (confidence: %s)\n", VerdictName(r.verdict), r.confidence.c_str());
    printf("//   %s\n", r.note.c_str());
    if (r.verdict == V_TAKEN_ONLY || r.verdict == V_NONE)
        printf("//   NOTE: \"no static reference\" is NOT proof of deadness. Confirm with a live hook before\n"
               "//   calling this function stripped/orphaned.\n");
}

static void JsonSites(std::ostringstream& o, const Ctx& c, const std::vector<Site>& v) {
    o << "[";
    for (size_t i = 0; i < v.size(); ++i) {
        char b[32]; std::snprintf(b, sizeof b, "0x%X", v[i].rva);
        char fb[32]; std::snprintf(fb, sizeof fb, "0x%X", v[i].fnRva);
        o << (i ? "," : "") << "{\"at\":\"" << b << "\",\"kind\":\"" << JsonEsc(v[i].kind)
          << "\",\"in\":\"" << JsonEsc(v[i].fnName) << "\",\"in_rva\":\"" << fb
          << "\",\"text\":\"" << JsonEsc(v[i].text) << "\"}";
    }
    o << "]";
}

static std::string ToJson(const Ctx& c, const Result& r) {
    std::ostringstream o;
    char rb[32]; std::snprintf(rb, sizeof rb, "0x%X", r.rva);
    char vb[32]; std::snprintf(vb, sizeof vb, "0x%llX", (unsigned long long)(c.g.base + r.rva));
    o << "{\"module\":\"" << JsonEsc(c.g.moduleName) << "\",\"target\":\"" << JsonEsc(r.target)
      << "\",\"rva\":\"" << rb << "\",\"va\":\"" << vb << "\",\"name\":\"" << JsonEsc(r.name) << "\",";
    if (!r.ok) { o << "\"ok\":false,\"error\":\"" << JsonEsc(r.error) << "\",\"verdict\":\"ERROR\",\"exit_code\":1}"; return o.str(); }
    o << "\"ok\":true,\"direct_xrefs\":" << r.direct.size() << ",\"direct_sites\":";
    JsonSites(o, c, r.direct);
    o << ",\"aliases\":"; JsonSites(o, c, r.aliases);
    o << ",\"alias_callers\":"; JsonSites(o, c, r.aliasCallers);
    o << ",\"address_taken\":[";
    for (size_t i = 0; i < r.taken.size(); ++i) {
        const AddrTaken& a = r.taken[i];
        char ab[32]; std::snprintf(ab, sizeof ab, "0x%X", a.at);
        o << (i ? "," : "") << "{\"at\":\"" << ab << "\",\"section\":\"" << JsonEsc(a.section)
          << "\",\"entry\":\"" << (a.isRva32 ? "rva32" : "qword") << "\"";
        if (a.tableInferred) {
            char tb[32]; std::snprintf(tb, sizeof tb, "0x%X", a.tableBase);
            char sb[32]; std::snprintf(sb, sizeof sb, "0x%X", a.slotOff);
            char rb2[32]; std::snprintf(rb2, sizeof rb2, "0x%X", a.runBase);
            char re2[32]; std::snprintf(re2, sizeof re2, "0x%X", a.runEnd);
            o << ",\"table_base\":\"" << tb << "\",\"table_slots\":" << (a.tableEnd - a.tableBase) / 8
              << ",\"slot_off\":\"" << sb << "\",\"table_base_evidence\":\"" << a.baseEvidence
              << "\",\"run_base\":\"" << rb2 << "\",\"run_end\":\"" << re2 << "\"";
        } else o << ",\"table_base\":null,\"table_base_evidence\":null";
        o << ",\"table_referenced_by\":[";
        for (size_t k = 0; k < a.tableRefs.size(); ++k) {
            char cb[32]; std::snprintf(cb, sizeof cb, "0x%X", a.tableRefs[k].rva);
            o << (k ? "," : "") << "\"" << cb << "\"";
        }
        o << "],\"table_referenced_by_sites\":"; JsonSites(o, c, a.tableRefs);
        o << "}";
    }
    o << "],\"verdict\":\"" << VerdictName(r.verdict) << "\",\"confidence\":\"" << r.confidence
      << "\",\"note\":\"" << JsonEsc(r.note) << "\",\"exit_code\":" << r.verdict << "}";
    return o.str();
}

// ---- batch target list ----
static bool ReadBatchFile(const std::string& file, std::vector<std::string>& out, std::string& err) {
    std::ifstream f(file);
    if (!f) { err = "can't open batch file '" + file + "'"; return false; }
    std::string line;
    while (std::getline(f, line)) {
        std::string t = TrimCopy(line);
        if (t.empty() || t[0] == '#' || t.rfind("//", 0) == 0) continue;
        out.push_back(t);
    }
    return true;
}

static void SplitCommas(const std::string& s, std::vector<std::string>& out) {
    std::string cur;
    for (char ch : s) {
        if (ch == ',' || ch == ';') { std::string t = TrimCopy(cur); if (!t.empty()) out.push_back(t); cur.clear(); }
        else cur += ch;
    }
    std::string t = TrimCopy(cur);
    if (!t.empty()) out.push_back(t);
}

}   // namespace reachpp

// reach <module> <fn|rva> [--dll <path>] [--json]
// reach <module> --batch <file> | --batch-args a,b,c  [--dll <path>] [--json]
static int RunReach(int argc, char** argv) {
    std::string dllOverride, batchFile;
    std::vector<std::string> pos, batchArgs;
    bool json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--dll" && i + 1 < argc) dllOverride = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--batch" && i + 1 < argc) batchFile = argv[++i];
        else if ((a == "--batch-args" || a == "--batchargs") && i + 1 < argc) reachpp::SplitCommas(argv[++i], batchArgs);
        else pos.push_back(a);
    }
    if (batchFile.empty() && batchArgs.empty()) SplitCombinedModuleAddr(pos);  // accept `module+0xRVA`
    if (pos.empty() || (pos.size() < 2 && batchFile.empty() && batchArgs.empty())) {
        std::cerr << "usage: reverseme reach <module> <fn|rva> [--dll <path>] [--json]\n"
                     "       reverseme reach <module> --batch <file> [--dll <path>] [--json]\n"
                     "       reverseme reach <module> --batch-args a,b,c [--dll <path>] [--json]\n"
                     "exit codes: 0 REACHABLE-DIRECT, 2 REACHABLE-INDIRECT, 3 ADDRESS-TAKEN-ONLY,\n"
                     "            4 NO-STATIC-REFERENCES, 1 error (batch: 0 unless an error occurred)\n";
        return rmhelp::UsageHint("reach");
    }
    reachpp::Ctx c;
    if (!LoadPeGeom(pos[0], dllOverride, c.g)) return 1;
    std::string err;
    if (!reachpp::BuildCtx(c, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }

    std::vector<std::string> targets;
    if (!batchFile.empty() && !reachpp::ReadBatchFile(batchFile, targets, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
    for (auto& b : batchArgs) targets.push_back(b);
    bool batch = !targets.empty();
    if (!batch) targets.push_back(pos[1]);

    std::vector<reachpp::Result> results;
    bool anyError = false;
    for (auto& t : targets) {
        uint32_t rva = 0; std::string e;
        if (!reachpp::ResolveTarget(c, t, rva, e)) {
            reachpp::Result r; r.target = t; r.ok = false; r.error = e; r.verdict = reachpp::V_ERROR;
            results.push_back(r); anyError = true; continue;
        }
        results.push_back(reachpp::Analyze(c, rva, t));
    }

    if (json) {
        if (batch) {
            printf("{\"module\":\"%s\",\"count\":%zu,\"results\":[\n", JsonEsc(c.g.moduleName).c_str(), results.size());
            for (size_t i = 0; i < results.size(); ++i)
                printf("%s%s\n", reachpp::ToJson(c, results[i]).c_str(), i + 1 < results.size() ? "," : "");
            printf("]}\n");
        } else printf("%s\n", reachpp::ToJson(c, results[0]).c_str());
    } else if (batch) {
        printf("// reach %s — %zu target(s)\n", c.g.moduleName.c_str(), results.size());
        printf("%-22s %-10s %-7s %-8s %-22s %s\n", "target", "rva", "direct", "in-tbl", "verdict", "evidence");
        for (auto& r : results) {
            if (!r.ok) { printf("%-22s %-10s %-7s %-8s %-22s %s\n", r.target.c_str(), "-", "-", "-", "ERROR", r.error.c_str()); continue; }
            char rb[16]; std::snprintf(rb, sizeof rb, "0x%X", r.rva);
            char db[16]; std::snprintf(db, sizeof db, "%zu", r.direct.size());
            char tb[16]; std::snprintf(tb, sizeof tb, "%zu", r.taken.size());
            // Evidence column: the single most decisive fact, so the table reads at a glance.
            std::string ev;
            if (!r.direct.empty()) {
                char b[200];
                if (r.direct.size() > 1) std::snprintf(b, sizeof b, "called by %s (+%zu more)",
                                                       r.direct[0].fnName.c_str(), r.direct.size() - 1);
                else std::snprintf(b, sizeof b, "called by %s", r.direct[0].fnName.c_str());
                ev = b;
            }
            for (auto& a : r.taken) {
                if (!ev.empty()) break;                  // direct callers are the stronger evidence
                if (a.tableInferred) {
                    char b[128]; std::snprintf(b, sizeof b, "table 0x%X vt+0x%X%s%s", a.tableBase, a.slotOff,
                                              a.tableRefs.empty() ? " (unreferenced)" : " (referenced)",
                                              a.baseEvidence == "run-start" ? " base?" : "");
                    ev = b; break;
                }
            }
            printf("%-22s %-10s %-7s %-8s %-22s %s\n", r.target.c_str(), rb, db, tb,
                   reachpp::VerdictName(r.verdict), ev.c_str());
        }
        printf("// verdict legend: REACHABLE-DIRECT(0) REACHABLE-INDIRECT(2) ADDRESS-TAKEN-ONLY(3, inconclusive)\n"
               "//                 NO-STATIC-REFERENCES(4, LIKELY cut — not proven). Per-target detail: drop --batch.\n");
    } else {
        if (!results[0].ok) { std::cerr << "[ERROR] " << results[0].error << "\n"; return 1; }
        reachpp::PrintHuman(c, results[0]);
    }
    if (batch) return anyError ? 1 : 0;
    return results[0].ok ? results[0].verdict : 1;
}

// diffreach <moduleA> <moduleB> --batch <file> [--dll-a <p>] [--dll-b <p>] [--json]
// Batch entries: a NAME (resolved in each module independently) or an RVA PAIR "0xA:0xB"
// (also accepts "0xA=0xB" or "0xA 0xB"). Answers "what did build B strip out".
static int RunDiffReach(int argc, char** argv) {
    std::string dllA, dllB, batchFile; std::vector<std::string> pos, batchArgs; bool json = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if ((a == "--dll-a" || a == "--dlla") && i + 1 < argc) dllA = argv[++i];
        else if ((a == "--dll-b" || a == "--dllb") && i + 1 < argc) dllB = argv[++i];
        else if (a == "--json") json = true;
        else if (a == "--batch" && i + 1 < argc) batchFile = argv[++i];
        else if ((a == "--batch-args" || a == "--batchargs") && i + 1 < argc) reachpp::SplitCommas(argv[++i], batchArgs);
        else pos.push_back(a);
    }
    if (pos.size() < 2 || (batchFile.empty() && batchArgs.empty())) {
        std::cerr << "usage: reverseme diffreach <moduleA> <moduleB> --batch <file> | --batch-args a,b\n"
                     "                              [--dll-a <path>] [--dll-b <path>] [--json]\n"
                     "  batch entries: a function NAME, or an RVA pair \"0xA:0xB\" (A's rva : B's rva)\n";
        return rmhelp::UsageHint("diffreach");
    }
    reachpp::Ctx A, B; std::string err;
    { DllRecordGuard once;   // --dll-a/--dll-b are one-shot: analysed, never recorded in dllpaths.txt
      if (!LoadPeGeom(pos[0], dllA, A.g)) return 1;
      if (!LoadPeGeom(pos[1], dllB, B.g)) return 1; }
    if (!reachpp::BuildCtx(A, err)) { std::cerr << "[ERROR] A: " << err << "\n"; return 1; }
    if (!reachpp::BuildCtx(B, err)) { std::cerr << "[ERROR] B: " << err << "\n"; return 1; }

    std::vector<std::string> targets;
    if (!batchFile.empty() && !reachpp::ReadBatchFile(batchFile, targets, err)) { std::cerr << "[ERROR] " << err << "\n"; return 1; }
    for (auto& b : batchArgs) targets.push_back(b);

    struct Row { std::string target, ta, tb; reachpp::Result ra, rb; std::string status; };
    std::vector<Row> rows;
    for (auto& t : targets) {
        Row row; row.target = t;
        std::string ta = t, tb = t;
        size_t sep = t.find_first_of(":= \t");
        if (sep != std::string::npos) { ta = TrimCopy(t.substr(0, sep)); tb = TrimCopy(t.substr(sep + 1)); }
        row.ta = ta; row.tb = tb;
        uint32_t ra = 0, rb = 0; std::string ea, eb;
        bool oka = reachpp::ResolveTarget(A, ta, ra, ea);
        bool okb = reachpp::ResolveTarget(B, tb, rb, eb);
        if (oka) row.ra = reachpp::Analyze(A, ra, ta); else { row.ra.ok = false; row.ra.error = ea; row.ra.target = ta; }
        if (okb) row.rb = reachpp::Analyze(B, rb, tb); else { row.rb.ok = false; row.rb.error = eb; row.rb.target = tb; }
        bool liveA = oka && row.ra.verdict <= reachpp::V_INDIRECT && row.ra.verdict != reachpp::V_ERROR;
        bool liveB = okb && row.rb.verdict <= reachpp::V_INDIRECT && row.rb.verdict != reachpp::V_ERROR;
        if (!okb)            row.status = "ABSENT-IN-B";
        else if (!oka)       row.status = "ABSENT-IN-A";
        else if (liveA && !liveB) row.status = "STRIPPED-IN-B";
        else if (!liveA && liveB) row.status = "ADDED-IN-B";
        else if (liveA && liveB)  row.status = "REACHABLE-IN-BOTH";
        else                      row.status = "UNREFERENCED-IN-BOTH";
        rows.push_back(row);
    }
    if (json) {
        printf("{\"module_a\":\"%s\",\"module_b\":\"%s\",\"results\":[\n",
               JsonEsc(A.g.moduleName).c_str(), JsonEsc(B.g.moduleName).c_str());
        for (size_t i = 0; i < rows.size(); ++i)
            printf("{\"target\":\"%s\",\"status\":\"%s\",\"a\":%s,\"b\":%s}%s\n",
                   JsonEsc(rows[i].target).c_str(), rows[i].status.c_str(),
                   reachpp::ToJson(A, rows[i].ra).c_str(), reachpp::ToJson(B, rows[i].rb).c_str(),
                   i + 1 < rows.size() ? "," : "");
        printf("]}\n");
        return 0;
    }
    printf("// diffreach  A=%s  B=%s  (%zu target(s))\n", A.g.moduleName.c_str(), B.g.moduleName.c_str(), rows.size());
    printf("%-24s %-22s %-22s %s\n", "target", "verdict in A", "verdict in B", "status");
    for (auto& r : rows)
        printf("%-24s %-22s %-22s %s\n", r.target.c_str(),
               r.ra.ok ? reachpp::VerdictName(r.ra.verdict) : "ABSENT",
               r.rb.ok ? reachpp::VerdictName(r.rb.verdict) : "ABSENT", r.status.c_str());
    printf("//   STRIPPED-IN-B = statically reachable in A, not in B. Verify LIKELY-cut rows live before acting.\n");
    return 0;
}
