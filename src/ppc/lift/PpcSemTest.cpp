#include "PpcSemTest.h"
#include "../PpcFmt.h"
#include "PpcEval.h"
#include "PpcLifter.h"
#include "PpcUc.h"
#include <cmath>
#include <cstdio>
#include <cstring>
#include <map>
#include <set>

namespace ppc {
namespace lift {

using namespace dc;

namespace {

const uint64_t kData = 0x10000000, kDataSize = 0x40000, kBase = 0x10020000, kCode = 0x82000000;
const unsigned kSlots = 4096;   // every run gets its own code page: Unicorn keeps translated blocks of rewritten code
struct Rng { uint64_t s; uint64_t next() { s ^= s << 13; s ^= s >> 7; s ^= s << 17; return s; } };
uint8_t Init(uint64_t a) { uint64_t x = a * 0x9E3779B97F4A7C15ull; x ^= x >> 29; return (uint8_t)(x >> 7); }

uint64_t RandGpr(Rng& r) {
    switch (r.next() % 6) {
    case 0: return r.next() % 40;
    case 1: return (uint64_t)-(int64_t)(r.next() % 40);
    case 2: return r.next();
    case 3: return r.next() & 0xFFFFFFFFull;
    case 4: return (uint64_t)(int64_t)(int32_t)(uint32_t)r.next();
    default: return 1ull << (r.next() % 64);
    }
}
double RandD(Rng& r) { return ((double)(int64_t)(r.next() % 2000001) - 1000000.0) / 64.0 + 0.125; }
uint64_t Bits(double d) { uint64_t v; memcpy(&v, &d, 8); return v; }

struct Initial { uint64_t gpr[32], fpr[32], lr, ctr; bool cr[32], ca; };

// the instruction's registers -> patch the initial state so memory accesses land in the mapped data region
bool Prepare(const Insn& in, Initial& s, Rng& r) {
    if (in.cls == IC::Load || in.cls == IC::Store) {
        const Operand& m = in.ops[in.nops - 1];
        MemInfo mi = MemInfoOf(in);
        if ((m.k == OK::MemX && m.idx == 1) || (mi.update && (m.base == 1 || in.ops[0].reg == 1))) return false;
        if (m.base == 1) { s.gpr[1] = kBase; return true; }
        if (!strcmp(in.mnem, "lmw") || !strcmp(in.mnem, "stmw")) return false;
        if (m.base != 0xFF && m.base != 1) s.gpr[m.base] = kBase;
        if (m.k == OK::MemX) { if (m.idx == m.base) return false; s.gpr[m.idx] = (uint64_t)(int64_t)((int)(r.next() % 0x6000) - 0x3000); }
        if (mi.update && (m.base == 0xFF || (in.cls == IC::Load && m.base == in.ops[0].reg))) return false;
        if (mi.reserve || mi.vec) return false;
    }
    return true;
}


// One PPC64 core. An exception poisons it for XER access, so a faulting instruction gets a core of its own (old cores are leaked on
// purpose: closing a core breaks the next one).
struct Machine {
    const uc::Api& U = uc::GetApi();
    void* uc = nullptr;
    std::vector<uint8_t> init; unsigned slot = 0;
    Machine() : init(kDataSize) { for (uint64_t i = 0; i < kDataSize; i++) init[i] = Init(kData + i); }
    bool fresh(std::string& err) {
        uc = uc::NewEngine(err);
        if (!uc) return false;
        U.mem_map(uc, kData, kDataSize, uc::PROT_ALL); U.mem_map(uc, kCode, 0x1000 * kSlots, uc::PROT_ALL);
        return true;
    }
    // [mtxer rS] insn [mfxer rS] (xer) or just insn; false when the core raised an exception
    bool run(uint32_t w, const Initial& s, bool xer, unsigned S) {
        uint32_t code[3] = { Bswap32(0x7C0103A6u | S << 21), Bswap32(w), Bswap32(0x7C0102A6u | S << 21) };
        uint32_t one = Bswap32(w);
        uint64_t at = kCode + 0x1000ull * (slot++ % kSlots);
        U.mem_write(uc, kData, init.data(), init.size());
        U.mem_write(uc, at, xer ? (void*)code : (void*)&one, xer ? 12 : 4);
        for (int i = 0; i < 32; i++) { U.reg_write(uc, uc::R_R0 + i, &s.gpr[i]); U.reg_write(uc, uc::R_FPR0 + i, &s.fpr[i]); }
        if (xer) { uint64_t scr = s.ca ? 0x20000000ull : 0; U.reg_write(uc, uc::R_R0 + S, &scr); }
        uint64_t cr = 0; for (int i = 0; i < 32; i++) if (s.cr[i]) cr |= 1ull << (31 - i);
        U.reg_write(uc, uc::R_CR, &cr); U.reg_write(uc, uc::R_LR, &s.lr); U.reg_write(uc, uc::R_CTR, &s.ctr);
        return U.emu_start(uc, at, at + (xer ? 12 : 4), 0, xer ? 3 : 1) == 0;
    }
    uint64_t reg(int id) { uint64_t v = 0; U.reg_read(uc, id, &v); return v; }
};

}  // namespace

int RunSemTest(const SemTestOpts& o, std::string& why) {
    std::string err;
    if (!uc::GetApi().ok) { why = uc::GetApi().why; return -1; }
    Machine M, probe;
    if (!M.fresh(err) || !probe.fresh(err)) { why = err; return -1; }
    static const Analysis A; static dc::Image im; im.base = kCode;
    Env env; env.A = &A; env.im = &im;
    Rng rng{ o.seed * 0x2545F4914F6CDD1Dull + 1 };
    int mism = 0; long compared = 0, skipped = 0;
    std::map<std::string, std::pair<long, long>> per;      // mnemonic -> (compared, mismatched)
    std::map<std::string, std::string> unmodelled, faults;
    for (int op = 1; op < OPC__COUNT; op++) {
        uint32_t mask, match; if (!OpcEncoding((Opc)op, &mask, &match)) continue;
        if (!o.only.empty() && ("," + o.only + ",").find(std::string(",") + OpcName((Opc)op) + ",") == std::string::npos) continue;
        std::vector<uint32_t> ws;
        if (!o.corpus.empty()) { std::set<uint32_t> seen; for (uint32_t cw : o.corpus) { if ((cw & mask) != match) continue; if (Decode(cw, 0).opc != (Opc)op) continue; if (seen.insert(cw).second && (int)ws.size() < o.words) ws.push_back(cw); } }
        else for (int t = 0; t < o.words; t++) ws.push_back(match | ((uint32_t)rng.next() & ~mask));
        bool probed = false;
        for (uint32_t w0 : ws) for (int t = 0; t < o.trials; t++) {
            uint32_t w = w0;
            Insn in = Decode(w, (uint32_t)kCode);
            if (!in.valid() || in.opc != (Opc)op) continue;
            if (in.cls == IC::Branch || in.cls == IC::Vector) goto next_op;
            if (in.opc == OPC_mfspr || in.opc == OPC_mtspr || in.opc == OPC_mftb) {
                uint32_t spr = (rng.next() & 1) ? 8 : 9;                  // lr / ctr
                w = (w & ~(0x3FFu << 11)) | (((spr & 31) << 5 | spr >> 5) << 11);
                in = Decode(w, (uint32_t)kCode);
                if (in.opc == OPC_mftb) continue;
            }
            Initial s;
            // Unicorn's PPC64 core runs in 32-bit ("narrow") mode: compare widths, carries and CR0 only agree with 64-bit mode
            // when every operand is a sign-extended 32-bit value; the "wide" trials therefore skip CR and CA
            bool clean = rng.next() & 1;
            for (int i = 0; i < 32; i++) {
                s.gpr[i] = RandGpr(rng); if (clean) s.gpr[i] = (uint64_t)(int64_t)(int32_t)(uint32_t)s.gpr[i];
                s.fpr[i] = Bits(RandD(rng)); s.cr[i] = rng.next() & 1;
            }
            s.lr = RandGpr(rng); s.ctr = RandGpr(rng); s.ca = rng.next() & 1;
            if (!Prepare(in, s, rng)) continue;
            if (in.opc == OPC_mfocrf || in.opc == OPC_mtocrf) { w = (w & ~(0xFFu << 12)) | (1u << (12 + rng.next() % 8)); in = Decode(w, (uint32_t)kCode); }
            if (in.opc == OPC_slwx || in.opc == OPC_srwx || in.opc == OPC_srawx) s.gpr[in.ops[2].reg] = rng.next() % 32;
            if (in.opc == OPC_sldx || in.opc == OPC_srdx || in.opc == OPC_sradx) s.gpr[in.ops[2].reg] = rng.next() % 64;
            // IR side
            Function fn; Lifter L(env, fn);
            for (int i = 0; i < 32; i++) { L.gpr(i); L.fpr(i); }
            L.liftOne(in);
            EvalState st; st.memInit = Init; st.stackBase = s.gpr[1];
            for (int i = 0; i < 32; i++) { st.val[{ (int)LocKind::PGpr, i }] = s.gpr[i]; st.val[{ (int)LocKind::PFpr, i }] = s.fpr[i]; st.val[{ (int)LocKind::PCr, i }] = s.cr[i]; }
            st.val[{ (int)LocKind::PSpr, 8 }] = s.lr; st.val[{ (int)LocKind::PSpr, 9 }] = s.ctr; st.val[{ (int)LocKind::PSpr, 0x100 }] = s.ca;
            ExecStmts(fn, st, L.stmts);
            if (st.unsupported) { skipped++; unmodelled[in.mnem] = st.why; goto next_op; }
            if (!probed) {                                              // does the core accept this instruction at all?
                probed = true;
                if (!probe.run(w, s, false, 0)) { faults[in.mnem] = Format(in); skipped++; if (!probe.fresh(err)) { why = err; return -1; } goto next_op; }
            }
            bool used[32] = {}; used[1] = true;
            for (int k = 0; k < in.nops; k++) { const Operand& op = in.ops[k];
                if (op.k == OK::Gpr) used[op.reg] = true;
                if ((op.k == OK::Mem || op.k == OK::MemX) && op.base != 0xFF) used[op.base] = true;
                if (op.k == OK::MemX) used[op.idx] = true; }
            unsigned S = 0; while (S < 32 && used[S]) S++;
            if (S >= 32) continue;
            if (!M.run(w, s, true, S)) { skipped++; faults[in.mnem] = Format(in); if (!M.fresh(err)) { why = err; return -1; } goto next_op; }
            // compare
            std::string diff;
            bool lowOnly = !strcmp(in.mnem, "mulhw") || !strcmp(in.mnem, "mulhwu") || !strcmp(in.mnem, "divw") || !strcmp(in.mnem, "divwu");
            bool skipCa = !clean;
            uint32_t skipBits = 0;                                              // CR bits that depend on the machine word size
            bool isCmp = in.opc == OPC_cmp || in.opc == OPC_cmpl || in.opc == OPC_cmpi || in.opc == OPC_cmpli;
            if (isCmp && !clean) skipBits |= 0xFu << (4 * in.ops[0].reg);
            if (in.rc && !clean) skipBits |= 0xFu;
            if (in.rc && clean && in.nops && in.ops[0].k == OK::Gpr) {         // CR0 reflects the low word in narrow mode
                uint64_t rd = M.reg(uc::R_R0 + in.ops[0].reg);
                if ((uint64_t)(int64_t)(int32_t)rd != rd) skipBits |= 0xFu;
            }
            auto cmp = [&](const char* what, int idx, uint64_t mine, uint64_t hw, bool isUndef, bool isFp = false) {
                if (isUndef) return;
                if (isFp && std::isnan(*(double*)&mine) && std::isnan(*(double*)&hw)) return;
                if (mine != hw) { char b[96]; snprintf(b, sizeof b, " %s%d: lifted %016llX machine %016llX;", what, idx, (unsigned long long)mine, (unsigned long long)hw); diff += b; }
            };
            for (int i = 0; i < 32; i++) {
                if ((unsigned)i == S) continue;
                uint64_t g = M.reg(uc::R_R0 + i), f = M.reg(uc::R_FPR0 + i);
                auto kg = std::make_pair((int)LocKind::PGpr, (int64_t)i), kf = std::make_pair((int)LocKind::PFpr, (int64_t)i);
                bool lo = lowOnly && in.nops && in.ops[0].reg == (unsigned)i;
                cmp("r", i, lo ? (uint32_t)st.val[kg] : st.val[kg], lo ? (uint32_t)g : g, st.undef[kg]); cmp("f", i, st.val[kf], f, st.undef[kf], true);
            }
            uint64_t crh = M.reg(uc::R_CR), lr = M.reg(uc::R_LR), ctr = M.reg(uc::R_CTR), xr = M.reg(uc::R_R0 + S);
            for (int i = 0; i < 32; i++) { auto k = std::make_pair((int)LocKind::PCr, (int64_t)i); cmp("cr", i, st.val[k] & 1, (crh >> (31 - i)) & 1, st.undef[k] || ((skipBits >> i) & 1)); }
            auto kl = std::make_pair((int)LocKind::PSpr, (int64_t)8), kc = std::make_pair((int)LocKind::PSpr, (int64_t)9), ka = std::make_pair((int)LocKind::PSpr, (int64_t)0x100);
            cmp("lr", 0, st.val[kl], lr, st.undef[kl]); cmp("ctr", 0, st.val[kc], ctr, st.undef[kc]); cmp("ca", 0, st.val[ka] & 1, (xr >> 29) & 1, st.undef[ka] || skipCa);
            std::vector<uint8_t> after(kDataSize); M.U.mem_read(M.uc, kData, after.data(), after.size());
            for (uint64_t i = 0; i < kDataSize && diff.size() < 400; i++) {
                auto it = st.mem.find(kData + i);
                uint8_t want = it != st.mem.end() ? it->second : M.init[i];
                if (after[i] != want) { char b[64]; snprintf(b, sizeof b, " mem[%llX]: lifted %02X machine %02X;", (unsigned long long)(kData + i), want, after[i]); diff += b; break; }
            }
            compared++; per[in.mnem].first++;
            if (!diff.empty()) {
                mism++; per[in.mnem].second++;
                if (per[in.mnem].second <= 2) {
                    std::string ins;
                    for (int k = 0; k < in.nops; k++) {
                        const Operand& op = in.ops[k]; char b[64];
                        if (op.k == OK::Gpr) { snprintf(b, sizeof b, " r%u=%llX", op.reg, (unsigned long long)s.gpr[op.reg]); ins += b; }
                        if ((op.k == OK::Mem || op.k == OK::MemX) && op.base != 0xFF) { snprintf(b, sizeof b, " base r%u=%llX", op.base, (unsigned long long)s.gpr[op.base]); ins += b; }
                        if (op.k == OK::MemX) { snprintf(b, sizeof b, " idx r%u=%llX", op.idx, (unsigned long long)s.gpr[op.idx]); ins += b; }
                    }
                    printf("MISMATCH %08X %s   [%s clean=%d ca=%d]   %s\n", w, Format(in).c_str(), ins.c_str(), (int)clean, (int)s.ca, diff.c_str());
                }
            }
        }
        next_op:;
    }
    printf("// ppc semtest: %ld instruction instance(s) compared against Unicorn (PPC64 big-endian, POWER7 model, 32-bit mode), %d mismatch(es), %ld skipped, %zu mnemonic(s) not modelled, %zu the core faults on\n",
           compared, mism, skipped, unmodelled.size(), faults.size());
    for (auto& kv : per) if (o.verbose || kv.second.second) printf("  %-10s %6ld compared %4ld mismatched\n", kv.first.c_str(), kv.second.first, kv.second.second);
    if (o.verbose) { for (auto& kv : unmodelled) printf("  not modelled: %s (%s)\n", kv.first.c_str(), kv.second.c_str());
                     for (auto& kv : faults) printf("  core fault: %s (%s)\n", kv.first.c_str(), kv.second.c_str()); }
    return mism;
}

}  // namespace lift
}  // namespace ppc
