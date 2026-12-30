#pragma once
// sql/Scan.h -- per-SITE references for the `xrefs` / `string_refs` tables of `reverseme db`.
//
// The index (BinaryCache.h) keeps a SET of call targets per function, not the sites. This
// pass re-decodes every indexed range exactly as ScanFnTraits does (same range clipping,
// one cs_disasm over the whole range with detail on, stopping where capstone stops), so the
// call + tail rows it produces per function are the index's SP_CALL span site by site.
// Build.h checks that equality and falls back to the index's edge (src_rva NULL) for any
// target this pass did not reproduce, so `callers` and the table can never disagree.
//
// Included by Cli.cpp through sql/SqlDb.h (uses ExSec, fieldpp::*, idx::JobsDefault).
#include <capstone/capstone.h>
#include <atomic>
#include <thread>
#include <unordered_set>
#include <vector>

namespace sqlscan {

enum Kind : uint8_t { K_CALL = 0, K_TAIL, K_JUMP, K_READ, K_WRITE, K_LEA };
inline const char* KindName(uint8_t k) {
    static const char* const n[] = { "call", "tail", "jump", "data_read", "data_write", "addr_taken" };
    return k < 6 ? n[k] : "?";
}

struct Row { uint32_t site, dst; uint8_t kind; };
struct Fn {
    uint32_t begin = 0, end = 0;
    std::vector<Row> rows;
    uint32_t blocks = 0;
    bool importThunk = false;     // the only real instruction is `jmp [iat slot]`
};

// What a RIP-relative target is: data (non-executable section) or an IAT slot (import_refs).
struct Classifier {
    std::vector<std::pair<uint32_t, uint32_t>> data;   // [va, va+max(vs,rs)) of non-exec sections
    std::unordered_set<uint32_t> iat;
    bool isData(uint32_t r) const {
        for (auto& d : data) if (r >= d.first && r < d.second) return true;
        return false; }
};

// One range, decoded like ScanFnTraits (Cli.cpp): any difference there must be mirrored here.
inline void ScanRange(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                      const Classifier& C, Fn& f) {
    const uint32_t b = f.begin, e = f.end;
    const ExSec* sec = nullptr;
    for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs; if (b >= s.va && b < s.va + vs) { sec = &s; break; } }
    if (!sec || !(sec->ch & 0x20000000u)) return;
    uint32_t off = b - sec->va; if (off >= sec->rs) return;
    size_t fo = (size_t)sec->rp + off;
    size_t clen = (std::min)((size_t)(e - b), (size_t)(sec->rs - off));
    if (fo + clen > img.size()) clen = img.size() > fo ? img.size() - fo : 0;
    if (!clen) return;
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(h, img.data() + fo, clen, base + b, 0, &ins);
    std::vector<uint32_t> starts, leaders; starts.reserve(n); leaders.push_back(b);
    size_t real = 0; bool firstJmpIat = false;
    for (size_t i = 0; i < n; ++i) {
        cs_insn& in = ins[i]; const uint32_t at = (uint32_t)(in.address - base);
        starts.push_back(at);
        if (in.id != X86_INS_NOP && in.id != X86_INS_INT3) ++real;
        if (!in.detail) continue;
        cs_x86& d = in.detail->x86;
        const bool jcc = fieldpp::isJcc(in.id);
        const bool imm0 = d.op_count >= 1 && d.operands[0].type == X86_OP_IMM;
        if (imm0 && (in.id == X86_INS_CALL || in.id == X86_INS_JMP || jcc)) {
            uint64_t tva = (uint64_t)d.operands[0].imm; uint32_t t = (uint32_t)(tva - base);
            bool inside = tva >= base + b && tva < base + e;
            if (in.id == X86_INS_CALL) f.rows.push_back({ at, t, K_CALL });
            else if (!inside) f.rows.push_back({ at, t, in.id == X86_INS_JMP ? K_TAIL : K_JUMP });
            else leaders.push_back(t);
        }
        if (in.id == X86_INS_JMP || jcc || in.id == X86_INS_RET) leaders.push_back(at + in.size);
        for (int k = 0; k < d.op_count; ++k) {
            const cs_x86_op& op = d.operands[k];
            if (op.type != X86_OP_MEM || op.mem.base != X86_REG_RIP) continue;
            uint32_t t = (uint32_t)((in.address + in.size + (int64_t)op.mem.disp) - base);
            if (C.iat.count(t)) { if (in.id == X86_INS_JMP && real == 1) firstJmpIat = true; continue; }
            if (!C.isData(t)) continue;
            if (in.id == X86_INS_LEA) { f.rows.push_back({ at, t, K_LEA }); continue; }
            bool r = false, w = false; fieldpp::memAccessFlags(in, op, k, r, w);
            if (in.id == X86_INS_CALL || in.id == X86_INS_JMP) r = true;
            if (r || !w) f.rows.push_back({ at, t, K_READ });
            if (w) f.rows.push_back({ at, t, K_WRITE });
        }
    }
    f.importThunk = real == 1 && firstJmpIat;
    std::sort(leaders.begin(), leaders.end()); leaders.erase(std::unique(leaders.begin(), leaders.end()), leaders.end());
    for (uint32_t l : leaders) if (std::binary_search(starts.begin(), starts.end(), l)) ++f.blocks;
    if (n) cs_free(ins, n);
}

// All ranges, J threads (one capstone handle each). false = capstone would not open.
inline bool ScanAll(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                    const Classifier& C, std::vector<Fn>& fns, int jobs) {
    std::atomic<size_t> next{ 0 }; std::atomic<bool> ok{ true };
    auto worker = [&] {
        csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { ok = false; return; }
        cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
        for (size_t i; (i = next.fetch_add(1)) < fns.size(); ) ScanRange(h, img, secs, base, C, fns[i]);
        cs_close(&h); };
    std::vector<std::thread> th; for (int j = 1; j < jobs; ++j) th.emplace_back(worker);
    worker(); for (auto& t : th) t.join();
    return ok;
}

} // namespace sqlscan
