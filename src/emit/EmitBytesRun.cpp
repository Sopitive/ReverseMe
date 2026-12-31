// EmitBytesRun.cpp — `emit --bytes*`: selection, EH policy, analysis, and the report.
#include "EmitBytes.h"
#include "EmitUtil.h"
#include "dc/Image.h"
#include "dc/Lift.h"
#include <memory>

namespace emitall {

namespace {

std::string HexS(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

size_t FnSize(const dc::Image& im, const FnExtent& f) {
    auto fr = im.fragmentsOf(f.begin);
    if (fr.empty()) return f.end - f.begin;
    size_t n = 0; for (auto& [b, e] : fr) n += e - b;
    return n;
}

} // namespace

// Measures every function's unwind data and adds the functions the policy picks to plan.why.
void EhSurvey(const Ctx& c, const dc::Image& im, EhScanner& eh, const std::string& policy, BytesPlan& plan, bool print) {
    size_t n = 0, handler = 0, cxx = 0, cxxCatch = 0, cxxClean = 0, seh = 0, sehExc = 0, sehFin = 0, gsOnly = 0, unk = 0;
    size_t bCatch = 0, bAll = 0, nCatch = 0, nAll = 0, bTotal = 0;
    for (auto& f : c.functions) {
        EhCount e = eh.classify(f.begin);
        plan.eh[f.begin] = e;
        size_t sz = FnSize(im, f);
        bTotal += sz; ++n;
        if (!e.handler && e.gs) ++gsOnly;
        if (e.handler) ++handler;
        if (e.cxx) { ++cxx; if (e.cxxCatch) ++cxxCatch; else if (e.cxxCleanup) ++cxxClean; }
        if (e.seh) { ++seh; if (e.sehExcept) ++sehExc; else if (e.sehFinally) ++sehFin; }
        if (e.unknown) ++unk;
        bool isCatch = e.cxxCatch || e.sehExcept;
        if (isCatch) { ++nCatch; bCatch += sz; }
        if (e.handler) { ++nAll; bAll += sz; }
        if ((policy == "catch" && isCatch) || (policy == "all" && e.handler)) plan.why[f.begin] += (plan.why[f.begin].empty() ? "" : ";") + std::string(isCatch ? "eh:catch" : "eh:handler");
    }
    if (!print) return;
    printf("  exception handling (%zu functions, %zu code bytes):\n", n, bTotal);
    printf("    with a language handler %zu: C++ %zu (try/catch %zu, unwind actions only %zu, other %zu), SEH %zu (__except %zu, __finally/fault only %zu, other %zu),\n"
           "      unidentified %zu;  /GS cookie check only %zu\n", handler, cxx, cxxCatch, cxxClean, cxx - cxxCatch - cxxClean, seh, sehExc, sehFin, seh - sehExc - sehFin, unk, gsOnly);
    printf("    --bytes-eh none: 0 functions, 0 B;  catch: %zu functions, %zu B;  all: %zu functions, %zu B\n", nCatch, bCatch, nAll, bAll);
}

// delay-load machinery (the linker's under /DELAYLOAD): a stub becomes `jmp [__imp_X]`, the shared helper is not emitted.
// Returns true when r is one of them. Functions that were not decompiled (a sample run) are classified here.
static bool DelayLoadPiece(Model& m, BytesPlan& plan, uint32_t r) {
    std::string why = m.excluded.count(r) ? m.excluded[r] : NonCFunction(*m.im, r);
    if (why.rfind("delay-load import stub", 0) == 0) { plan.delayStubs[r] = r + 7 + (int32_t)m.im->u32(r + 3); m.excluded[r] = why; m.byteFns.insert(r); return true; }
    // a plain import thunk `jmp [slot]`: the LINKER's (an import called without dllimport gets one from the import library) --
    // not emitted, not original bytes; its name is an /alternatename for the import's own (EmitLink)
    if (why.rfind("import stub:", 0) == 0) { plan.linkerMade.insert(r); m.excluded[r] = why; return true; }
    if (why.rfind("control-flow guard's", 0) == 0) { plan.linkerMade.insert(r); m.excluded[r] = why; return true; }   // rm_support.S's
    if (why.rfind("delay-load __tailMerge", 0) == 0) { plan.linkerMade.insert(r); m.excluded[r] = why; return true; }
    return false;
}

// Re-runs the analysis for what the tree needs and has no definition for: functions the C side calls or points at
// that were not decompiled (failed, timed out, outside a sample) or that no function list covers.
size_t ExtendBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh) {
    size_t added = DataPointerTargets(m, c, plan);
    if (added) AnalyzeBytes(m, c, plan, eh);
    for (auto& [r, b] : plan.blobs) if (b.errors.empty() && !m.byteFns.count(r)) { m.byteFns.insert(r); if (m.fns.count(r)) { m.keptFns[r] = m.fns[r]; m.fns.erase(r); } m.excluded[r] = "original machine code (--bytes: " + b.why + "); see bytes.json"; }
    for (int round = 0; round < 8; ++round) {
        std::vector<uint32_t> need;
        for (uint32_t r : m.codeRefs)
            if (!m.fns.count(r) && !m.excluded.count(r) && !plan.blobs.count(r) && m.im->isExec(r) && !m.im->iat.count(r) && r >= 0x1000) need.push_back(r);
        for (uint32_t r : need) DelayLoadPiece(m, plan, r);
        need.erase(std::remove_if(need.begin(), need.end(), [&](uint32_t r) { return plan.delayStubs.count(r) || plan.linkerMade.count(r); }), need.end());
        if (need.empty()) break;
        for (uint32_t r : need) {
            auto fr = m.im->pdataAt(r);
            uint32_t owner = fr ? fr->root : 0;
            if (!owner) { for (auto& f : c.functions) if (r >= f.begin && r < f.end) { owner = f.begin; break; } }
            // a place inside a C function that the C only reads -- never calls -- is a table in its code (MSVC puts a switch's
            // index / jump table after the function): constant data, copied under its name, and the function stays C
            if (owner && owner != r && m.fns.count(owner)) {
                // only an INDEXED READ (`(char *)sub_X + i`) makes it a table; a call, a returned or stored address (an EH
                // continuation `return (_UNKNOWN *)sub_X;`), an RVA in arithmetic -- any other use is code and stays one
                char nm[32]; int nl = snprintf(nm, sizeof nm, "sub_%llX", (unsigned long long)(c.base + r));
                bool called = false, read = false;
                for (auto& [fr, f] : m.fns) {
                    for (size_t q = f.raw.find(nm); q != std::string::npos; q = f.raw.find(nm, q + nl)) {
                        char nx = q + nl < f.raw.size() ? f.raw[q + nl] : 0;
                        if (isalnum((unsigned char)nx) || nx == '_') continue;
                        bool idx = q >= 9 && f.raw.compare(q - 9, 9, "(char *)") == 0 ? false : (q >= 8 && f.raw.compare(q - 8, 8, "(char *)") == 0);
                        if (idx && f.raw.compare(q + nl, 3, " + ") == 0) read = true; else called = true;
                    }
                    if (called) break;
                }
                if (!read) called = true;
                if (!called) {
                    const dc::RuntimeFn* pr = m.im->pdataAt(owner);
                    uint32_t end = pr && pr->end > r ? pr->end : r + 256;
                    uint32_t nb = m.im->nextPdataBegin(r);
                    if (nb && nb > r && nb < end) end = nb;
                    if (end - r > 4096) end = r + 4096;
                    m.codeTables[r] = end; m.excluded[r] = "a table inside " + HexS(c.base + owner) + "'s code: a read-only copy in rm_support.S";
                    continue;
                }
            }
            if (owner && owner != r) { plan.aliases[r] = owner; m.byteFns.insert(r); plan.why.emplace(owner, "mid-target:C"); m.excluded[r] = "inside " + HexS(c.base + owner) + ": an alias in bytes.S"; continue; }
            plan.why[r] = "undefined";
        }
        size_t before = plan.blobs.size();
        AnalyzeBytes(m, c, plan, eh);
        for (auto it = plan.blobs.begin(); it != plan.blobs.end();) {
            if (it->second.errors.empty()) { ++it; continue; }
            fprintf(stderr, "[bytes] 0x%llX stays undefined: %s\n", (unsigned long long)(c.base + it->first), it->second.errors[0].c_str());
            plan.failed.push_back({ it->first, it->second.errors[0] });
            for (uint32_t pb : it->second.pieces) plan.pieces.erase(pb);
            plan.why.erase(it->first);
            m.excluded[it->first] = "undefined and not byte-copyable: " + it->second.errors[0];
            it = plan.blobs.erase(it);
        }
        for (auto& [r, b] : plan.blobs) {
            m.byteFns.insert(r);
            if (m.fns.count(r)) { m.keptFns[r] = m.fns[r]; m.fns.erase(r); }
            else if (m.excluded.count(r)) continue;
            m.excluded[r] = "original machine code (--bytes: " + b.why + "); see bytes.json";
        }
        if (plan.blobs.size() == before) break;
        added += plan.blobs.size() - before;
    }
    return added;
}

// Analyse `need` as bytes and move every blob that builds from the C side to m.byteFns (a failed one stays C, logged).
static size_t CommitBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh, std::map<uint32_t, std::string>& need) {
    size_t added = 0;
    for (auto it = need.begin(); it != need.end();) { if (plan.blobs.count(it->first) || m.byteFns.count(it->first)) it = need.erase(it); else ++it; }
    if (need.empty()) return 0;
    for (auto& [r, why] : need) plan.why[r] += (plan.why[r].empty() ? "" : ";") + why;
    AnalyzeBytes(m, c, plan, eh);
    for (auto it = plan.blobs.begin(); it != plan.blobs.end();) {
        if (it->second.errors.empty()) { ++it; continue; }
        fprintf(stderr, "[bytes] 0x%llX stays C: %s\n", (unsigned long long)(c.base + it->first), it->second.errors[0].c_str());
        plan.failed.push_back({ it->first, it->second.errors[0] });
        for (uint32_t pb : it->second.pieces) plan.pieces.erase(pb);
        plan.why.erase(it->first);
        it = plan.blobs.erase(it);
    }
    for (auto& [r, b] : plan.blobs) {
        if (m.byteFns.count(r)) continue;
        m.byteFns.insert(r); ++added;
        if (m.fns.count(r)) { m.keptFns[r] = m.fns[r]; m.fns.erase(r); }
        m.excluded[r] = "original machine code (--bytes: " + b.why + "); see bytes.json";
    }
    return added;
}

// xmm1-xmm3 interfaces C cannot carry (HvaFunctions). A real __vectorcall HVA (XMMatrixMultiply: a matrix in and out in
// xmm0-xmm3) is typed by dc as `__rm_hvaN __vectorcall` and stays C; what is left is a /GL convention handing back a float in
// xmm1 BESIDE an rax result (PropagateActionToChildren, sub_18038FA34): that function and its C callers stay original
// machine code; ContractBytes closes the rest.
size_t HvaBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh) {
    auto need = HvaFunctions(m, c);
    auto all = need;
    size_t added = CommitBytes(m, c, plan, eh, need);
    m.hvaLeft.clear();
    for (auto& [r, why] : all) if (m.fns.count(r)) m.hvaLeft[r] = why;
    if (added) printf("  bytes: %zu function(s) kept as original machine code for an xmm1+ result C cannot type (not an HVA)\n", added);
    return added;
}

// Original machine code that relies on a callee keeping a volatile register (ContractCallees) takes that callee as
// bytes too, to a fixpoint: a recompiled callee keeps only the x64 ABI. Returns the number of functions added.
size_t ContractBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh) {
    size_t added = 0;
    std::set<uint32_t> done;
    for (int round = 0; round < 16; ++round) {
        std::set<uint32_t> callers;
        for (uint32_t r : m.byteFns) if (!done.count(r)) callers.insert(r);
        if (callers.empty()) break;
        done.insert(callers.begin(), callers.end());
        auto need = ContractCallees(m, c, callers);
        size_t got = CommitBytes(m, c, plan, eh, need);
        if (!got) break;
        added += got;
    }
    if (added) printf("  bytes: %zu callee(s) kept as original machine code for a register contract with original code\n", added);
    return added;
}

bool PrepareBytes(Model& m, const Ctx& c, const Options& o, BytesPlan& plan, std::unique_ptr<EhScanner>& eh) {
    plan.on = true;
    if (!m.im) { fprintf(stderr, "[ERROR] --bytes: no image\n"); return false; }
    BytesSelect s;
    s.all = o.bytesAll; s.list = o.bytesList; s.equiv = o.bytesEquiv; s.ledger = o.bytesLedger; s.classes = o.bytesClass; s.eh = o.bytesEh;
    std::string err;
    if (!SelectBytes(c, s, plan.why, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return false; }
    if (!o.noBytesPrimitives) {
        std::map<uint32_t, std::string> prim;
        // (MSVC builds the CRT's start-up and helpers from their C like the rest, whether the user named them or not: its own
        // epilogues and handlers call the ones of its library. clang's target keeps the original's code)
        SelectPrimitives(c, *m.im, m.pe.ok && !m.msvc ? m.pe.entry : 0, o.bytesPrimitives, prim, {}, !m.msvc);
        for (auto& [r, w] : prim) plan.why[r] += (plan.why[r].empty() ? "" : ";") + w;
    }
    eh = std::make_unique<EhScanner>(*m.im, c);
    EhSurvey(c, *m.im, *eh, o.bytesEh, plan, true);
    for (auto& [r, st] : m.status) if (st.status != "ok" && !m.fns.count(r) && !m.excluded.count(r)) plan.why[r] += (plan.why[r].empty() ? "" : ";") + std::string("no-c:") + st.status;
    // delay-load machinery is the linker's (/DELAYLOAD): a stub becomes `jmp [__imp_X]`, the shared helper is not emitted
    {   std::vector<uint32_t> cand; for (auto& [r, w] : plan.why) cand.push_back(r);
        for (auto& [r, w] : m.excluded) cand.push_back(r);
        for (uint32_t r : cand) DelayLoadPiece(m, plan, r); }
    for (auto& [r, why] : m.excluded) if (why.find(": part of the C of ") != std::string::npos) plan.linkerMade.insert(r);   // cl makes it from its function's try statement (Model::load)
    for (auto& [r, why] : m.excluded) if (dc::IsChkstk(*m.im, r)) plan.linkerMade.insert(r);   // rm_support.S's __chkstk serves every caller
    for (auto& [r, slot] : plan.delayStubs) plan.why.erase(r);
    for (uint32_t r : plan.linkerMade) plan.why.erase(r);
    for (auto& [r, why] : m.excluded)
        if (!plan.delayStubs.count(r) && !plan.linkerMade.count(r)) plan.why[r] += (plan.why[r].empty() ? "" : ";") + std::string("omitted");
    for (auto& [r, f] : m.fns)
        if (!(m.msvc ? MsvcLeftOut(f.raw) : UncompilableAnyTarget(f.raw)).empty()) plan.why[r] += (plan.why[r].empty() ? "" : ";") + std::string(m.msvc ? "omitted-msvc" : "omitted-uncompilable");
    AnalyzeBytes(m, c, plan, *eh);
    for (auto it = plan.blobs.begin(); it != plan.blobs.end();) {
        if (it->second.errors.empty()) { ++it; continue; }
        fprintf(stderr, "[bytes] 0x%llX stays %s: %s\n", (unsigned long long)(c.base + it->first), m.fns.count(it->first) ? "C" : "omitted", it->second.errors[0].c_str());
        plan.failed.push_back({ it->first, it->second.errors[0] });
        for (uint32_t pb : it->second.pieces) plan.pieces.erase(pb);
        plan.why.erase(it->first);
        it = plan.blobs.erase(it);
    }
    for (auto& [r, b] : plan.blobs) {
        auto f = m.fns.find(r);
        m.byteFns.insert(r);
        if (f != m.fns.end()) { m.keptFns[r] = f->second; m.fns.erase(f); m.excluded[r] = "original machine code (--bytes: " + b.why + "); see bytes.json"; }
        else if (m.excluded.count(r)) m.excluded[r] += "; original machine code in bytes.S";
    }
    return true;
}

} // namespace emitall
