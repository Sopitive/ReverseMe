// EmitBehave.cpp -- `reverseme behavecmp`: does each rebuilt function DO what the original does?
//
// bytecmp says which rebuilt functions are byte-identical (or differ only in registers). Most of the rest differ in
// scheduling, register choice or block order and still behave exactly like the original. This verb links every such
// function's object code at the original function's address (its relocations resolved through the tree's syms.tsv to
// the same functions, globals and imports the original uses) and runs both under dc's seeded machine world
// (dc/Sem.h SemCheckRebuilt): same entry registers, same memory, calls recorded instead of executed. A function whose
// outcome, return value, calls (with the arguments each callee reads) and memory writes agree on every seed
// "behaves the same"; rows.json gets `"behave": "ok" | "differs" | "uncheckable"` and `"behave_why"`.
#include "EmitAll.h"
#include "EmitUtil.h"
#include "dc/Bridge.h"
#include "dc/Sem.h"
#define REVERSEME_BINCACHE_IMPL
#include "BinaryCache.h"
#include "sha256.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <atomic>
#include <new>
#include <cstring>
#include <deque>
#include <chrono>
#include <charconv>
#include <filesystem>
#include <map>
#include <set>
#include <thread>
#include <unordered_map>
#ifndef _WIN32
#include <fcntl.h>
#include <sys/file.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <unistd.h>
#endif

#ifndef _WIN32
extern char** environ;
#endif

namespace emitall {
namespace fs = std::filesystem;

std::string ReadAll(const fs::path& p);
bool WriteAll(const fs::path& p, const std::string& s);
std::vector<std::string> Lines(const std::string& s);
std::string JsonEsc(const std::string& s);

namespace {

struct CSym { std::string name; uint32_t value = 0; int sec = 0; uint16_t type = 0; uint8_t cls = 0; };
struct CRel { uint32_t off = 0, sym = 0; uint16_t type = 0; };
struct CSec { std::string name; uint32_t size = 0, raw = 0, ch = 0; std::vector<CRel> rel; };
struct Coff { std::string d; std::vector<CSec> secs; std::vector<CSym> syms; };   // syms indexed by symbol-table index

bool ParseCoff(Coff& c) {
    const std::string& d = c.d;
    if (d.size() < 20) return false;
    auto u16 = [&](size_t o) { uint16_t v; memcpy(&v, d.data() + o, 2); return v; };
    auto u32 = [&](size_t o) { uint32_t v; memcpy(&v, d.data() + o, 4); return v; };
    uint16_t nsec = u16(2), opt = u16(16);
    uint32_t symoff = u32(8), nsym = u32(12);
    size_t strtab = (size_t)symoff + (size_t)nsym * 18;
    if (strtab > d.size()) return false;
    for (uint16_t i = 0; i < nsec; ++i) {
        size_t o = 20 + opt + (size_t)i * 40;
        if (o + 40 > d.size()) return false;
        CSec s; s.name.assign(d.data() + o, strnlen(d.data() + o, 8));
        s.size = u32(o + 16); s.raw = u32(o + 20); uint32_t relp = u32(o + 24); uint16_t nrel = u16(o + 32); s.ch = u32(o + 36);
        for (uint16_t k = 0; k < nrel; ++k) { size_t r = relp + (size_t)k * 10; if (r + 10 > d.size()) break; s.rel.push_back({ u32(r), u32(r + 4), u16(r + 8) }); }
        c.secs.push_back(std::move(s));
    }
    c.syms.resize(nsym);
    for (uint32_t i = 0; i < nsym; ++i) {
        size_t o = symoff + (size_t)i * 18;
        CSym s;
        if (u32(o) == 0) { uint32_t so = u32(o + 4); if (strtab + so < d.size()) s.name = std::string(d.data() + strtab + so); }
        else s.name.assign(d.data() + o, strnlen(d.data() + o, 8));
        s.value = u32(o + 8); s.sec = (int16_t)u16(o + 12); s.type = u16(o + 14); s.cls = (uint8_t)d[o + 16];
        uint8_t naux = (uint8_t)d[o + 17];
        c.syms[i] = s;
        i += naux;
    }
    return true;
}

struct Item { uint64_t va = 0; std::string name; uint32_t orig = 0; size_t obj = 0; int sec = -1; };

struct Module { uint64_t base = 0; uint32_t tlsIndexRva = 0, sizeOfImage = 0; };

bool ReadModule(const std::string& pePath, Module& m) {
    std::string b = ReadAll(fs::path(pePath));
    if (b.size() < 0x400) return false;
    uint32_t e; memcpy(&e, b.data() + 0x3C, 4);
    if ((size_t)e + 0x108 > b.size()) return false;
    size_t opt = e + 24;
    memcpy(&m.base, b.data() + opt + 24, 8);
    memcpy(&m.sizeOfImage, b.data() + opt + 56, 4);
    uint32_t tlsRva, tlsSize; memcpy(&tlsRva, b.data() + opt + 112 + 9 * 8, 4); memcpy(&tlsSize, b.data() + opt + 112 + 9 * 8 + 4, 4);
    if (tlsRva && tlsSize >= 24) {   // the TLS directory's AddressOfIndex (a VA) through the section table
        uint16_t ns; memcpy(&ns, b.data() + e + 6, 2); uint16_t osz; memcpy(&osz, b.data() + e + 20, 2);
        for (uint16_t i = 0; i < ns; ++i) {
            size_t s = opt + osz + (size_t)i * 40;
            uint32_t vs, va, rs, ra; memcpy(&vs, b.data() + s + 8, 4); memcpy(&va, b.data() + s + 12, 4); memcpy(&rs, b.data() + s + 16, 4); memcpy(&ra, b.data() + s + 20, 4);
            if (tlsRva >= va && tlsRva < va + std::max(vs, rs) && ra + (tlsRva - va) + 24 <= b.size()) {
                uint64_t ai; memcpy(&ai, b.data() + ra + (tlsRva - va) + 16, 8);
                if (ai >= m.base) m.tlsIndexRva = (uint32_t)(ai - m.base);
            }
        }
    }
    return true;
}

// Link one function section at its original address: the section, then every local section it references (transitively),
// with each relocation resolved to the original's address for that symbol. False (why) when a symbol has no address.
bool Link(const Coff& c, int fsec, uint64_t va0, const Module& m, const std::unordered_map<std::string, uint32_t>& syms, const std::set<uint32_t>& funcStarts,
          std::vector<uint8_t>& out, uint32_t& codeLen, std::vector<uint32_t>& thunkOffs, std::string& why, std::set<uint64_t>* sameObj = nullptr, std::vector<uint32_t>* outJumps = nullptr) {
    std::map<int, uint64_t> place;   // section -> VA
    std::vector<int> order{ fsec };
    place[fsec] = va0;
    uint64_t cur = va0 + c.secs[fsec].size;
    auto align = [](const CSec& s) { uint32_t a = (s.ch >> 20) & 0xF; return a ? 1u << (a - 1) : 16u; };
    auto ext = [&](const CSym& s, uint64_t& v) -> bool {
        auto it = syms.find(s.name);
        if (it == syms.end()) it = syms.find(CoffSourceName(s.name));
        if (it != syms.end()) { v = m.base + it->second; return true; }
        if (s.name == "__ImageBase") { v = m.base; return true; }
        if (s.name == "_tls_index" && m.tlsIndexRva) { v = m.base + m.tlsIndexRva; return true; }
        if (s.name.compare(0, 7, "rm_tls_") == 0) {   // rm_tls_<cell>_<offset>: the variable's offset in the TLS block (SECREL)
            size_t u = s.name.rfind('_');
            v = u > 7 && s.name.find('_', 7) == u ? strtoull(s.name.c_str() + u + 1, nullptr, 16) : 0;
            return true;
        }
        return false;
    };
    std::map<std::string, uint64_t> thunks;   // import X called directly: the linker's `jmp [__imp_X]`, synthesized here
    auto thunkOf = [&](const CSym& s, uint64_t& v) -> bool {
        auto t = thunks.find(s.name); if (t != thunks.end()) { v = t->second; return true; }
        return false;
    };
    for (size_t k = 0; k < order.size(); ++k) {
        for (const CRel& r : c.secs[order[k]].rel) {
            if (r.sym >= c.syms.size()) { why = "bad relocation"; return false; }
            const CSym& s = c.syms[r.sym];
            uint64_t v;
            if (ext(s, v)) { if (sameObj && s.sec > 0 && (s.type >> 4) == 2) sameObj->insert(v); continue; }   // a function cl compiled in THIS object
            if (thunkOf(s, v)) continue;
            if (s.sec <= 0 && syms.count("__imp_" + s.name)) { thunks[s.name] = 0; continue; }
            if (s.sec > 0 && (size_t)s.sec <= c.secs.size() && !place.count(s.sec - 1)) {
                const CSec& t = c.secs[s.sec - 1];
                uint32_t a = align(t);
                cur = (cur + a - 1) & ~(uint64_t)(a - 1);
                place[s.sec - 1] = cur; order.push_back(s.sec - 1); cur += t.size;
            } else if (s.sec <= 0) { why = "no address for " + s.name; return false; }
        }
    }
    // a synthesized thunk must not sit where a function starts: the layout can run over the next function, and a call
    // to that function would then look like a call through the thunk
    for (auto& [nm, at] : thunks) {
        cur = (cur + 15) & ~(uint64_t)15;
        while (funcStarts.count((uint32_t)(cur - m.base)) || funcStarts.count((uint32_t)(cur - m.base) + 1)) cur += 16;
        at = cur; cur += 6;
    }
    out.assign((size_t)(cur - va0), 0);
    for (auto& [nm, at] : thunks) {
        uint64_t slot = m.base + syms.at("__imp_" + nm);
        int32_t disp = (int32_t)((int64_t)slot - (int64_t)(at + 6));
        uint8_t* p = out.data() + (at - va0); p[0] = 0xFF; p[1] = 0x25; memcpy(p + 2, &disp, 4);
        thunkOffs.push_back((uint32_t)(at - va0));
    }
    for (int si : order) {
        const CSec& s = c.secs[si];
        if (!(s.ch & 0x80) && s.raw && (size_t)s.raw + s.size <= c.d.size()) memcpy(out.data() + (place[si] - va0), c.d.data() + s.raw, s.size);
    }
    for (int si : order) {
        const CSec& s = c.secs[si];
        for (const CRel& r : s.rel) {
            const CSym& y = c.syms[r.sym];
            uint64_t t;
            if (!ext(y, t) && !thunkOf(y, t)) t = place.at(y.sec - 1) + y.value;
            size_t at = (size_t)(place[si] - va0) + r.off;
            uint64_t P = place[si] + r.off;
            if (at + 4 > out.size()) { why = "relocation outside its section"; return false; }
            int32_t a32; memcpy(&a32, out.data() + at, 4);
            switch (r.type) {
            case 0x1: { if (at + 8 > out.size()) { why = "relocation outside its section"; return false; } int64_t a; memcpy(&a, out.data() + at, 8); uint64_t v = t + a; memcpy(out.data() + at, &v, 8); break; }
            case 0x2: { uint32_t v = (uint32_t)(t + a32); memcpy(out.data() + at, &v, 4); break; }
            case 0x3: { uint32_t v = (uint32_t)(t - m.base + a32); memcpy(out.data() + at, &v, 4); break; }
            case 0x4: case 0x5: case 0x6: case 0x7: case 0x8: case 0x9: {
                int64_t v = (int64_t)(t + a32) - (int64_t)(P + 4 + (r.type - 4));
                if (v != (int32_t)v) { why = "rel32 out of range for " + y.name; return false; }
                int32_t w = (int32_t)v; memcpy(out.data() + at, &w, 4);
                // `jmp f` to another function (a tail call): the rebuilt code may lie over f
                uint64_t real;   // (one of the module's own functions, not a helper compiled beside this one and placed after it)
                if (outJumps && si == fsec && r.off && out[at - 1] == 0xE9 && y.sec - 1 != fsec && ext(y, real)) outJumps->push_back((uint32_t)(at - 1));
                break; }
            case 0xB: { uint32_t v = (uint32_t)(t + a32); memcpy(out.data() + at, &v, 4); break; }   // SECREL: TLS offsets (rm_tls_*)
            default: why = "relocation type " + std::to_string(r.type); return false;
            }
        }
    }
    codeLen = c.secs[fsec].size;
    return true;
}


// ---- structural sameness: decided from the linked bytes, before any emulation ------------------------------------
// The original image's bytes of a function (file-backed sections; what the linked rebuild is compared with).
struct OrigImage {
    std::string b; uint64_t base = 0;
    struct S { uint32_t vs, va, rs, ra; };
    std::vector<S> secs;
    bool load(const std::string& path) {
        b = ReadAll(path);
        if (b.size() < 0x40) return false;
        uint32_t e; memcpy(&e, b.data() + 0x3C, 4);
        if ((size_t)e + 0x108 > b.size()) return false;
        uint16_t nsec, osz; memcpy(&nsec, b.data() + e + 6, 2); memcpy(&osz, b.data() + e + 20, 2);
        memcpy(&base, b.data() + e + 24 + 24, 8);
        for (int i = 0; i < nsec; ++i) { S x; memcpy(&x, b.data() + e + 24 + osz + 40 * i + 8, 16); secs.push_back(x); }
        return true;
    }
    std::string at(uint32_t rva, uint32_t n) const {
        for (auto& x : secs)
            if (rva >= x.va && rva < x.va + std::max(x.vs, x.rs)) {
                uint32_t o = rva - x.va;
                std::string r = o < x.rs ? b.substr((size_t)x.ra + o, std::min<uint32_t>(n, x.rs - o)) : std::string();
                r.resize(n, '\0'); return r;
            }
        return {};
    }
};

// A register's 64-bit family (al/ax/eax/rax -> rax; xmm/ymm n -> xmm n), and whether a renaming may move it: only the
// callee-saved registers (rbx rbp rsi rdi r12-r15 xmm6-15), which the function saves and restores itself, so no caller
// can tell which one holds what. Everything else -- arguments, return, scratch (a caller of original code may rely on
// r10/r11/xmm4-5 surviving), rsp, rip -- must be the same register on both sides.
struct RegFam { std::string fam; bool free = false; };
RegFam FamilyOf(csh cs, unsigned r) {
    const char* n0 = cs_reg_name(cs, r); std::string n = n0 ? n0 : "";
    static const std::map<std::string, std::string> legacy{
        {"al","rax"},{"ah","ah"},{"ax","rax"},{"eax","rax"},{"rax","rax"}, {"bl","rbx"},{"bh","bh"},{"bx","rbx"},{"ebx","rbx"},{"rbx","rbx"},
        {"cl","rcx"},{"ch","ch"},{"cx","rcx"},{"ecx","rcx"},{"rcx","rcx"}, {"dl","rdx"},{"dh","dh"},{"dx","rdx"},{"edx","rdx"},{"rdx","rdx"},
        {"sil","rsi"},{"si","rsi"},{"esi","rsi"},{"rsi","rsi"}, {"dil","rdi"},{"di","rdi"},{"edi","rdi"},{"rdi","rdi"},
        {"bpl","rbp"},{"bp","rbp"},{"ebp","rbp"},{"rbp","rbp"}, {"spl","rsp"},{"sp","rsp"},{"esp","rsp"},{"rsp","rsp"} };
    std::string f = n;
    auto it = legacy.find(n);
    if (it != legacy.end()) f = it->second;
    else if (n.size() > 1 && n[0] == 'r' && isdigit((unsigned char)n[1])) { size_t k = 1; while (k < n.size() && isdigit((unsigned char)n[k])) ++k; f = n.substr(0, k); }
    else if (n.size() > 3 && (n[0] == 'x' || n[0] == 'y' || n[0] == 'z') && n.compare(1, 2, "mm") == 0) f = "xmm" + n.substr(3);
    static const std::set<std::string> callee{ "rbx","rbp","rsi","rdi","r12","r13","r14","r15",
        "xmm6","xmm7","xmm8","xmm9","xmm10","xmm11","xmm12","xmm13","xmm14","xmm15" };
    return { f, callee.count(f) != 0 };
}

// "identical": the rebuilt function, linked at the original address, IS the original's bytes.
// "renamed":  same instructions in the same order, every call / jump / RIP-relative address resolving to the same
//             place (branches inside the function: the same instruction), immediates and displacements equal, and the
//             registers equal up to a one-to-one renaming of callee-saved registers.
// "" otherwise (why says where it first parts), and the function is emulated.
std::string Structural(const std::string& orig, const uint8_t* neu, uint32_t nlen, uint64_t va, std::string& why) {
    if (orig.size() == nlen && memcmp(orig.data(), neu, nlen) == 0) return "identical";
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return {};
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn *ia = nullptr, *ib = nullptr;
    size_t na = cs_disasm(cs, (const uint8_t*)orig.data(), orig.size(), va, 0, &ia);
    size_t nb = cs_disasm(cs, neu, nlen, va, 0, &ib);
    std::string verdict;
    auto fail = [&](size_t k, const char* what) {
        char t[256];
        snprintf(t, sizeof t, "insn %zu: %s (original `%s %s` vs rebuilt `%s %s`)", k, what, k < na ? ia[k].mnemonic : "-", k < na ? ia[k].op_str : "",
                 k < nb ? ib[k].mnemonic : "-", k < nb ? ib[k].op_str : "");
        why = t;
    };
    if (na != nb || na == 0) { char t[96]; snprintf(t, sizeof t, "%zu vs %zu instructions", na, nb); why = t; }
    else {
        std::map<uint64_t, size_t> idxA, idxB;
        for (size_t k = 0; k < na; ++k) { idxA[ia[k].address] = k; idxB[ib[k].address] = k; }
        uint64_t endA = va + orig.size(), endB = va + nlen;
        std::map<std::string, std::string> fwd, back;
        auto sameReg = [&](unsigned a, unsigned b) -> bool {
            if (a == 0 || b == 0) return a == b;
            RegFam fa = FamilyOf(cs, a), fb = FamilyOf(cs, b);
            if (!fa.free || !fb.free) return fa.fam == fb.fam;
            auto f = fwd.find(fa.fam), g = back.find(fb.fam);
            if (f == fwd.end() && g == back.end()) { fwd[fa.fam] = fb.fam; back[fb.fam] = fa.fam; return true; }
            return f != fwd.end() && g != back.end() && f->second == fb.fam && g->second == fa.fam;
        };
        // a resolved address: inside the function -> its instruction index, else the address itself
        auto place = [&](uint64_t t, bool a) -> std::pair<int, uint64_t> {
            const auto& ix = a ? idxA : idxB; uint64_t end = a ? endA : endB;
            if (t >= va && t < end) { auto it = ix.find(t); return { 1, it == ix.end() ? ~0ull : it->second }; }
            return { 0, t };
        };
        size_t k = 0;
        for (; k < na; ++k) {
            const cs_insn &x = ia[k], &y = ib[k];
            if (x.id != y.id) { fail(k, "different instruction"); break; }
            const cs_x86 &dx = x.detail->x86, &dy = y.detail->x86;
            if (dx.op_count != dy.op_count) { fail(k, "operand count"); break; }
            bool bad = false;
            for (int o = 0; o < dx.op_count && !bad; ++o) {
                const cs_x86_op &p = dx.operands[o], &q = dy.operands[o];
                if (p.type != q.type || p.size != q.size) { fail(k, "operand kind/size"); bad = true; break; }
                if (p.type == X86_OP_REG) { if (!sameReg(p.reg, q.reg)) { fail(k, "register (not a consistent callee-saved renaming)"); bad = true; } }
                else if (p.type == X86_OP_IMM) {
                    bool br = cs_insn_group(cs, &x, CS_GRP_JUMP) || cs_insn_group(cs, &x, CS_GRP_CALL);
                    if (br ? place((uint64_t)p.imm, true) != place((uint64_t)q.imm, false) : p.imm != q.imm) { fail(k, br ? "branch/call target" : "immediate"); bad = true; }
                } else if (p.type == X86_OP_MEM) {
                    if (p.mem.segment != q.mem.segment || p.mem.scale != q.mem.scale) { fail(k, "memory operand form"); bad = true; break; }
                    if (p.mem.base == X86_REG_RIP || q.mem.base == X86_REG_RIP) {
                        if (p.mem.base != q.mem.base || p.mem.index != q.mem.index) { fail(k, "memory operand form"); bad = true; break; }
                        if (place(x.address + x.size + p.mem.disp, true) != place(y.address + y.size + q.mem.disp, false)) { fail(k, "RIP-relative address (a different global or table)"); bad = true; }
                    } else if (p.mem.disp != q.mem.disp || !sameReg(p.mem.base, q.mem.base) || !sameReg(p.mem.index, q.mem.index)) { fail(k, "memory operand (base/index/displacement)"); bad = true; }
                }
            }
            if (bad) break;
        }
        if (k == na) verdict = "renamed";
    }
    if (na) cs_free(ia, na);
    if (nb) cs_free(ib, nb);
    cs_close(&cs);
    return verdict;
}


// "0x1809A1234" in a divergence -> "0x1809A1234 <dword_1809A1230+0x4>": every image address named from syms.tsv
std::string NameAddresses(const std::string& w, uint64_t base, uint32_t size, const std::map<uint32_t, std::string>& byRva) {
    std::string o; o.reserve(w.size() + 64);
    for (size_t i = 0; i < w.size();) {
        if (w.compare(i, 2, "0x") == 0) {
            size_t j = i + 2; while (j < w.size() && isxdigit((unsigned char)w[j])) ++j;
            o.append(w, i, j - i);
            uint64_t v = j > i + 2 && j - i <= 18 ? strtoull(w.c_str() + i + 2, nullptr, 16) : 0;
            if (v >= base && v < base + size) {
                auto it = byRva.upper_bound((uint32_t)(v - base));
                if (it != byRva.begin()) {
                    --it;
                    uint32_t off = (uint32_t)(v - base) - it->first;
                    if (off < 0x10000) { char t[32]; snprintf(t, sizeof t, off ? "+0x%X" : "", off); o += " <" + it->second + t + ">"; }
                }
            }
            i = j; continue;
        }
        o += w[i++];
    }
    return o;
}

} // namespace

// What a behaviour check needs from the tree and the original: the module, every symbol's original address (syms.tsv +
// externs.h / link.rsp aliases), the function starts, names for addresses, the original image's bytes.
struct BehaveEnv { std::string pePath; Module m; std::unordered_map<std::string, uint32_t> syms; std::set<uint32_t> funcStarts; std::map<uint32_t, std::string> byRva; OrigImage oimg; class VerdictCache* cache = nullptr; };

// Verdicts of earlier checks, by the CONTENT of what was checked: the linked rebuilt bytes with the local data they use, the original
// function, the settings, and the checker itself. A rebuild of a whole tree runs only the functions whose code changed; an
// interrupted run goes on where it stopped; recomp1 and the GUI's Recheck share it, whichever folder the code was built in.
// <cache>/<sha16>.behave: a header line, then `key \t code \t why` lines, appended as each check ends.
class VerdictCache {
public:
    // Bump when Link, Structural or the meaning of a verdict changes (src/dc is covered by its own content hash).
    static constexpr const char* kVersion = "3";
    VerdictCache(const std::string& pePath, const std::set<uint32_t>& funcStarts, const std::map<uint64_t, std::string>& memBuiltins) {
        for (char** e = environ; e && *e; ++e)   // a debugging switch changes what is computed: neither read nor write
            for (const char* k : { "REVERSEME_DC_", "REVERSEME_SEM_", "RM_BEHAVE_" }) if (strncmp(*e, k, strlen(k)) == 0) return;
        std::string hex = rm_sha256_hex_file(pePath.c_str());
        if (hex.size() != 64) return;
        std::string tree = hex;
        for (uint32_t f : funcStarts) tree += "," + std::to_string(f);
        for (auto& [va, n] : memBuiltins) tree += ";" + std::to_string(va) + n;
        tree_ = digest(tree);
        bincache::EnsureCacheDir();
        path_ = bincache::BinCacheDir(hex) + "/" + hex.substr(0, 16) + ".behave";
        const std::string head = std::string("behave ") + kVersion + " " + dcbridge::DcSourceStamp();
        std::string all = ReadAll(path_);
        if (all.compare(0, head.size() + 1, head + "\n") != 0) { if (!WriteAll(path_, head + "\n")) path_.clear(); return; }
        for (auto& l : Lines(all)) {
            size_t a = l.find('\t'), b = a == std::string::npos ? a : l.find('\t', a + 1);
            if (a != 32 || b == std::string::npos) continue;
            seen_[l.substr(0, 32)] = { atoi(l.c_str() + a + 1), l.substr(b + 1) };
        }
    }
    std::string key(uint32_t rva, uint32_t origLen, const std::vector<uint8_t>& bytes, uint32_t codeLen, const std::vector<uint32_t>& thunks,
                    const std::set<uint64_t>& sameObj, int seeds, uint64_t maxSteps) const {
        if (path_.empty()) return {};
        std::string t = tree_;
        auto num = [&](uint64_t v) { t.append((const char*)&v, 8); };
        num(rva); num(origLen); num(codeLen); num((uint64_t)seeds); num(maxSteps);
        num(thunks.size()); for (uint32_t x : thunks) num(x);
        num(sameObj.size()); for (uint64_t x : sameObj) num(x);
        num(bytes.size()); t.append((const char*)bytes.data(), bytes.size());
        return digest(t);
    }
    bool get(const std::string& k, int& code, std::string& why) const {
        auto it = k.empty() ? seen_.end() : seen_.find(k);
        if (it == seen_.end()) return false;
        code = it->second.first; why = it->second.second; return true;
    }
    void put(const std::string& k, int code, const std::string& why) {
        if (k.empty() || path_.empty()) return;
        // (what went wrong in the machinery, not in the function, is tried again next time)
        if (code == 2 && (why.find("uc_open") != std::string::npos || why.find("unicorn") != std::string::npos || why.compare(0, 11, "load failed") == 0)) return;
        std::string l = k + "\t" + std::to_string(code) + "\t" + why;
        for (size_t i = k.size() + 3; i < l.size(); ++i) if (l[i] == '\n' || l[i] == '\t') l[i] = ' ';
        l += '\n';
        if (FILE* f = fopen(path_.c_str(), "ab")) { setvbuf(f, nullptr, _IOFBF, l.size() + 1); fwrite(l.data(), 1, l.size(), f); fclose(f); }   // one write: workers append side by side
        seen_[k] = { code, why };
    }
    size_t size() const { return seen_.size(); }
private:
    static std::string digest(const std::string& t) {
        rm_sha256_ctx c; uint8_t d[32]; rm_sha256_init(&c); rm_sha256_update(&c, t.data(), t.size()); rm_sha256_final(&c, d);
        std::string h; char b[3]; for (int i = 0; i < 16; ++i) { snprintf(b, sizeof b, "%02x", d[i]); h += b; } return h;
    }
    std::string path_, tree_;
    std::unordered_map<std::string, std::pair<int, std::string>> seen_;
};

bool LoadBehaveEnv(const std::string& pePath, const fs::path& emit, BehaveEnv& env) {
    env.pePath = pePath;
    Module& m = env.m; auto& syms = env.syms; auto& funcStarts = env.funcStarts; auto& byRva = env.byRva;
    if (!ReadModule(pePath, m)) { fprintf(stderr, "[ERROR] behavecmp: cannot read %s\n", pePath.c_str()); return false; }
    for (auto& l : Lines(ReadAll(emit / "syms.tsv"))) {
        if (l.empty() || l[0] == '#') continue;
        size_t t1 = l.find('\t'); if (t1 == std::string::npos) continue;
        uint32_t rva = (uint32_t)strtoul(l.c_str() + t1 + 1, nullptr, 0);
        syms[l.substr(0, t1)] = rva;
        if (l.find("\tfunc", t1) != std::string::npos) funcStarts.insert(rva);
    }
    if (syms.empty()) { fprintf(stderr, "[ERROR] behavecmp: %s has no syms.tsv (an emit tree)\n", emit.string().c_str()); return false; }
    {   // the CRT's in-image memset / memcpy / memmove (`memset_18078932A`): run like the imports of those names (SemEmu memOp)
        std::map<uint64_t, std::string> mb;
        for (auto& [nm, r] : syms)
            for (const char* b : { "memset", "memcpy", "memmove" }) {
                size_t n = strlen(b);
                if (nm.compare(0, n, b) == 0 && (nm.size() == n || (nm[n] == '_' && nm.size() == n + 10 && nm.find_first_not_of("0123456789ABCDEF", n + 1) == std::string::npos)))
                    mb[m.base + r] = b;
            }
        dc::SetSemMemBuiltins(mb);
        env.cache = new VerdictCache(pePath, funcStarts, mb);   // (as long as the process: workers and recomp1 --serve use it)
    }
      // for naming addresses in a divergence (first name per address)
    auto generic = [](const std::string& n) { for (const char* p : { "sub_", "unk_", "byte_", "word_", "dword_", "qword_", "off_", "flt_", "dbl_", "xmmword_" }) if (n.compare(0, strlen(p), p) == 0) return true; return false; };
    for (auto& [nm, r] : syms) if (nm.compare(0, 6, "__imp_") != 0) { auto it = byRva.find(r); if (it == byRva.end() || (generic(it->second) && !generic(nm))) byRva[r] = nm; }
    {   // externs.h: `/alternatename:A=B` aliases (CRT renames, __security_cookie) and `not emitted: 0xVA -- NAME` (__chkstk)
        std::vector<std::pair<std::string, std::string>> alias;
        for (const char* f : { "externs.h", "link.rsp" })
            for (auto& l : Lines(ReadAll(emit / f))) {
                for (size_t p = l.find("/alternatename:"); p != std::string::npos; p = l.find("/alternatename:", p + 1)) {
                    size_t a = p + 15, eq = l.find('=', a);
                    if (eq == std::string::npos) break;
                    size_t e = eq + 1; while (e < l.size() && (isalnum((unsigned char)l[e]) || l[e] == '_' || l[e] == '@' || l[e] == '?' || l[e] == '$')) ++e;
                    alias.push_back({ l.substr(a, eq - a), l.substr(eq + 1, e - eq - 1) });
                }
                size_t n = l.find("/* not emitted: 0x");
                if (n != std::string::npos) {
                    uint64_t va = strtoull(l.c_str() + n + 16, nullptr, 16);
                    size_t d = l.find(" -- ", n), c = d == std::string::npos ? d : l.find_first_of(": ", d + 4);
                    if (d != std::string::npos && c != std::string::npos && va > m.base) syms.emplace(l.substr(d + 4, c - d - 4), (uint32_t)(va - m.base));
                }
            }
        for (int pass = 0; pass < 3; ++pass)
            for (auto& [a, b] : alias) {
                if (!syms.count(a)) { auto it = syms.find(b); if (it != syms.end()) syms[a] = it->second; }
                // an alias of an import (`_setjmp=__intrinsic_setjmp`): its __imp_ slot, so a direct call gets a thunk
                if (!syms.count("__imp_" + a)) { auto it = syms.find("__imp_" + b); if (it != syms.end()) syms["__imp_" + a] = it->second; }
            }
    }
    if (!env.oimg.load(pePath)) { fprintf(stderr, "[ERROR] behavecmp: cannot read %s\n", pePath.c_str()); return false; }
    return true;
}

// One function of an object (symbol `sym`), linked at the original's `va`, run against the original's `origLen` bytes.
// 0 behaves the same, 1 differs, 2 not checkable; why: the detail (as behavecmp's rows). The symbol may be a renamed
// copy (recomp1's name__c<k>): it is placed at va, so its recursive calls land on itself.
BehaveEnv* OpenBehaveEnv(const std::string& pePath, const fs::path& emit) {
    std::string why;
    if (!dc::SemEmuAvailable(why)) { fprintf(stderr, "[ERROR] behavecmp: %s\n", why.c_str()); return nullptr; }
    auto* e = new BehaveEnv();
    if (!LoadBehaveEnv(pePath, emit, *e)) { delete e; return nullptr; }
    dcbridge::SetCompilable(true);   // the summaries emit printed the C from
    return e;
}
void CloseBehaveEnv(BehaveEnv* e) { if (e) delete e->cache; delete e; }

// The structural check alone (link, then compare with the original): settles a rebuild that is the original's bytes or
// the same instructions with callee-saved registers renamed, without the emulator or the original's callee summaries.
// An earlier check of the same code settles it too. 0 / 1 / 2: settled (as BehaveOne), -1: needs the emulated check.
int BehaveQuick(BehaveEnv& env, const std::string& objData, const std::string& sym, uint64_t va, uint32_t origLen, int seeds, std::string& why) {
    Coff c; c.d = objData;
    if (!ParseCoff(c)) { why = "cannot read the object"; return 2; }
    int sec = -1;
    for (auto& s : c.syms) if ((s.name == sym || CoffSourceName(s.name) == sym) && s.sec > 0 && s.value == 0 && (c.secs[s.sec - 1].ch & 0x20)) { sec = s.sec - 1; break; }
    if (sec < 0) { why = "no function " + sym + " in the object"; return 2; }
    uint32_t rva = (uint32_t)(va - env.m.base);
    bool added = env.syms.emplace(sym, rva).second;
    std::vector<uint8_t> bytes; uint32_t codeLen = 0; std::vector<uint32_t> thunkOffs; std::set<uint64_t> sameObj;
    int code = -1;
    if (!Link(c, sec, va, env.m, env.syms, env.funcStarts, bytes, codeLen, thunkOffs, why, &sameObj)) code = 2;
    else {
        std::string swhy, st = Structural(env.oimg.at(rva, origLen), bytes.data(), codeLen, va, swhy);
        if (!st.empty()) { code = 0; why = st == "identical" ? "STRUCT identical" : "STRUCT renamed"; }
        else if (env.cache->get(env.cache->key(rva, origLen, bytes, codeLen, thunkOffs, sameObj, seeds, dc::SemOptions{}.maxSteps), code, why)) {
            if (code == 1) why = NameAddresses(why, env.m.base, env.m.sizeOfImage, env.byRva);
        }
    }
    if (added) env.syms.erase(sym);
    return code;
}

int BehaveOne(BehaveEnv& env, const std::string& objData, const std::string& sym, uint64_t va, uint32_t origLen, int seeds, std::string& why) {
    Coff c; c.d = objData;
    if (!ParseCoff(c)) { why = "cannot read the object"; return 2; }
    int sec = -1;
    for (auto& s : c.syms) if ((s.name == sym || CoffSourceName(s.name) == sym) && s.sec > 0 && s.value == 0 && (c.secs[s.sec - 1].ch & 0x20)) { sec = s.sec - 1; break; }
    if (sec < 0) { why = "no function " + sym + " in the object"; return 2; }
    uint32_t rva = (uint32_t)(va - env.m.base);
    bool added = env.syms.emplace(sym, rva).second;
    std::vector<uint8_t> bytes; uint32_t codeLen = 0; std::vector<uint32_t> thunkOffs, outJumps; std::set<uint64_t> sameObj;
    int code;
    if (!Link(c, sec, va, env.m, env.syms, env.funcStarts, bytes, codeLen, thunkOffs, why, &sameObj, &outJumps)) code = 2;
    else {
        std::string swhy, st = Structural(env.oimg.at(rva, origLen), bytes.data(), codeLen, va, swhy);
        if (!st.empty()) { code = 0; why = st == "identical" ? "STRUCT identical" : "STRUCT renamed"; }
        else {
            auto t0 = std::chrono::steady_clock::now();
            code = dcbridge::BehaveCheck(env.pePath, rva, origLen, bytes, codeLen, thunkOffs, seeds, why, &env.funcStarts, &sameObj, dc::SemOptions{}.maxSteps, &outJumps);
            env.cache->put(env.cache->key(rva, origLen, bytes, codeLen, thunkOffs, sameObj, seeds, dc::SemOptions{}.maxSteps), code, why);
            if (getenv("REVERSEME_BEHAVE_TIME")) fprintf(stderr, "[behave] check %.2f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        }
    }
    if (added) env.syms.erase(sym);
    if (code == 1) why = NameAddresses(why, env.m.base, env.m.sizeOfImage, env.byRva);
    return code;
}

// Workers for a CPU-bound check: three quarters of the threads, so the desktop stays usable, at about 0.5 GB of free memory each.
static int DefaultJobs() {
    int n = std::max(2, (int)std::thread::hardware_concurrency() * 3 / 4);
#ifdef __linux__
    for (auto& l : Lines(ReadAll("/proc/meminfo"))) if (l.compare(0, 13, "MemAvailable:") == 0) n = std::min<int>(n, (int)std::max(1L, atol(l.c_str() + 13) / (512 * 1024)));
#endif
    return std::min(n, 32);
}

int RunBehaveVerb(const std::string& pePath, const std::string& module, int argc, char** argv) {
    if (argc < 5) { fprintf(stderr, "usage: reverseme behavecmp <module> <emit dir> <obj dir> [--rows rows.json] [--jobs N] [--seeds N] [--max-steps N] [--all] [--missing] [--fresh] [--baseline OLD/rows.json]\n"); return 1; }
    fs::path emit = argv[3], objDir = argv[4];
    fs::path rowsPath = objDir.parent_path() / "rows.json";
    int jobs = DefaultJobs(), seeds = 8; bool all = false, missing = false, fresh = false;   // --missing: only rows with no behaviour result yet
    uint64_t maxSteps = dc::SemOptions{}.maxSteps;
    fs::path baseline;   // --baseline OLD/rows.json: a function that was exact or behaved there and differs now fails the run (exit 4)
    for (int i = 5; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--rows" && i + 1 < argc) rowsPath = argv[++i];
        else if ((a == "--jobs" || a == "-j") && i + 1 < argc) jobs = std::max(1, atoi(argv[++i]));
        else if (a == "--seeds" && i + 1 < argc) seeds = std::max(1, atoi(argv[++i]));
        else if (a == "--max-steps") {
            const char* value = i + 1 < argc ? argv[++i] : "";
            const char* end = value + strlen(value);
            auto parsed = std::from_chars(value, end, maxSteps);
            if (parsed.ec != std::errc{} || parsed.ptr != end || !maxSteps) {
                fprintf(stderr, "[ERROR] --max-steps requires a positive integer\n");
                return 2;
            }
        }
        else if (a == "--all") all = true;
        else if (a == "--missing") missing = true;
        else if (a == "--fresh") fresh = true;
        else if (a == "--baseline" && i + 1 < argc) baseline = argv[++i];
    }
    if (!baseline.empty() && !fs::exists(baseline)) { fprintf(stderr, "[ERROR] behavecmp: no baseline %s\n", baseline.string().c_str()); return 2; }
    {   // no emulator, no check: say so (every row "uncheckable" would read as a result)
        std::string why;
        if (!dc::SemEmuAvailable(why)) { fprintf(stderr, "[ERROR] behavecmp: %s\n", why.c_str()); return 3; }
    }
    BehaveEnv env;
    if (!LoadBehaveEnv(pePath, emit, env)) return 2;
    Module& m = env.m; auto& syms = env.syms; auto& funcStarts = env.funcStarts; auto& byRva = env.byRva;
    // rows.json (bytecmp): one object per line
    std::string rowText = ReadAll(rowsPath);
    if (rowText.find("\"va\":") != std::string::npos && rowText.find("\"va\": ") == std::string::npos) {   // written compactly (the app does): one row a line, `"key": value`
        std::string t; t.reserve(rowText.size() + rowText.size() / 4);
        bool str = false;
        for (size_t i = 0; i < rowText.size(); ++i) {
            const char c = rowText[i];
            t += c;
            if (str) { if (c == '\\' && i + 1 < rowText.size()) t += rowText[++i]; else if (c == '"') str = false; continue; }
            if (c == '"') str = true;
            else if (c == ':') t += ' ';
            else if (c == ',') t += i && rowText[i - 1] == '}' ? '\n' : ' ';
            else if (c == '[') t += '\n';
        }
        rowText = t;
    }
    std::vector<std::string> rowLines = Lines(rowText);
    if (rowLines.empty()) { fprintf(stderr, "[ERROR] behavecmp: no rows in %s (run bytecmp first)\n", rowsPath.string().c_str()); return 2; }
    auto field = [](const std::string& l, const char* k) -> std::string {
        std::string key = std::string("\"") + k + "\": ";
        size_t p = l.find(key); if (p == std::string::npos) return {};
        p += key.size();
        if (l[p] == '"') { size_t e = l.find('"', p + 1); return l.substr(p + 1, e - p - 1); }
        size_t e = l.find_first_of(",}", p); return l.substr(p, e - p);
    };
    std::unordered_map<std::string, Item> want;   // function name -> item
    for (auto& l : rowLines) {
        std::string va = field(l, "va"); if (va.empty()) continue;
        if (!all && field(l, "exact") == "true") continue;
        if (missing && l.find("\"behave\":") != std::string::npos) continue;
        Item it; it.va = strtoull(va.c_str(), nullptr, 10); it.name = field(l, "name"); it.orig = (uint32_t)strtoul(field(l, "orig").c_str(), nullptr, 10);
        want[it.name] = it;
    }
    std::vector<fs::path> objs;
    for (auto& e : fs::directory_iterator(objDir)) if (e.path().extension() == ".obj" || e.path().extension() == ".o") objs.push_back(e.path());
    std::sort(objs.begin(), objs.end());
    std::vector<Item> items;
    for (size_t oi = 0; oi < objs.size(); ++oi) {
        Coff c; c.d = ReadAll(objs[oi]);
        if (!ParseCoff(c)) continue;
        for (auto& s : c.syms) {
            if (s.sec <= 0 || s.value != 0 || (s.type >> 4) != 2 || (s.cls != 2 && s.cls != 3)) continue;
            auto w = want.find(CoffSourceName(s.name));
            if (w == want.end() || !(c.secs[s.sec - 1].ch & 0x20)) continue;
            Item it = w->second; it.obj = oi; it.sec = s.sec - 1;
            items.push_back(it);
        }
    }
    if (want.empty() && !missing && rowText.find("\"exact\": false") != std::string::npos) { fprintf(stderr, "[ERROR] behavecmp: cannot read the rows of %s\n", rowsPath.string().c_str()); return 2; }
    OrigImage& oimg = env.oimg;
    fprintf(stderr, "[behave] %zu functions to run against the original (%d seeds each, %d jobs, %llu instructions per run)\n", items.size(), seeds, jobs, (unsigned long long)maxSteps);
    // results: va -> (code, why); workers write `va\tcode\twhy` lines, the parent merges
    std::map<uint64_t, std::pair<int, std::string>> res;
    // a worker takes the next chunk of items from a shared counter, writes `S va` before each check and `R va code why`
    // after it (flushed): a worker that crashes loses nothing but the item it died on (`S` without `R`), which is
    // reported as not checkable, and a fresh worker carries on with the queue
    struct Shared {
        std::atomic<size_t> next{ 0 }, reused{ 0 }, same{ 0 }, partial{ 0 }, differs{ 0 }, uncheckable{ 0 };
    };
    auto partialPass = [](int code, const std::string& why) {
        if (code != 0 || why.compare(0, 6, "STRUCT") == 0) return false;
        size_t end = why.find("% of the original");
        size_t start = end == std::string::npos ? end : why.rfind(' ', end);
        int coverage = end == std::string::npos ? 100 : atoi(why.c_str() + (start == std::string::npos ? 0 : start + 1));
        return coverage < 50 || atoi(why.c_str()) < 4;
    };
    auto report = [&](size_t same, size_t partial, size_t differs, size_t uncheckable) {
        fprintf(stderr, "[behave-results] %zu %zu %zu %zu %zu\n", items.size(), same, partial, differs, uncheckable);
    };
    auto reportShared = [&](const Shared& sh) {
        report(sh.same.load(), sh.partial.load(), sh.differs.load(), sh.uncheckable.load());
    };
    // Two passes over the queue. The first settles what needs no emulator: code that cannot be linked, the original's bytes, registers
    // renamed one-to-one, and code an earlier run checked. It leaves the rest (`N index`) to the second, which runs them.
    std::vector<size_t> queue;   // indices into items
    auto work = [&](Shared* sh, FILE* out, bool run, bool stream) {
        size_t lastObj = (size_t)-1; Coff c;
        for (;;) {
            size_t q = sh->next.fetch_add(1);
            if (q >= queue.size()) break;
            const Item& it = items[queue[q]];
            fprintf(out, "S\t%llu\n", (unsigned long long)it.va); fflush(out);
            if (it.obj != lastObj) { c = Coff(); c.d = ReadAll(objs[it.obj]); ParseCoff(c); lastObj = it.obj; }
            std::vector<uint8_t> bytes; uint32_t codeLen = 0; std::vector<uint32_t> thunkOffs, outJumps; std::string why;
            int code;
            std::set<uint64_t> sameObj;   // callees cl compiled in the same object: it knows their register use (it may keep rdx across them)
            if (!Link(c, it.sec, it.va, m, syms, funcStarts, bytes, codeLen, thunkOffs, why, &sameObj, &outJumps)) code = 2;
            else {
                std::string key = env.cache->key((uint32_t)(it.va - m.base), it.orig, bytes, codeLen, thunkOffs, sameObj, seeds, maxSteps);
                if (run) {
                    code = dcbridge::BehaveCheck(pePath, (uint32_t)(it.va - m.base), it.orig, bytes, codeLen, thunkOffs, seeds, why, &funcStarts, &sameObj, maxSteps, &outJumps);
                    env.cache->put(key, code, why);
                } else {
                    std::string swhy;
                    std::string st = Structural(oimg.at((uint32_t)(it.va - m.base), it.orig), bytes.data(), codeLen, it.va, swhy);
                    if (!st.empty()) { code = 0; why = st == "identical" ? "STRUCT identical: the linked rebuild is the original's bytes"
                                                                          : "STRUCT renamed: same instructions and targets, callee-saved registers renamed one-to-one"; }
                    else if (!fresh && env.cache->get(key, code, why)) ++sh->reused;
                    else { fprintf(out, "N\t%zu\n", queue[q]); fflush(out); continue; }
                }
            }
            if (code == 1) why = NameAddresses(why, m.base, m.sizeOfImage, byRva);
            for (auto& ch : why) if (ch == '\t' || ch == '\n') ch = ' ';
            fprintf(out, "R\t%llu\t%d\t%s\n", (unsigned long long)it.va, code, why.c_str()); fflush(out);
            if (code == 1) ++sh->differs;
            else if (code != 0) ++sh->uncheckable;
            else if (partialPass(code, why)) ++sh->partial;
            else ++sh->same;
            if (stream && (q == 0 || (q + 1) % 100 == 0)) reportShared(*sh);
        }
    };
    std::sort(items.begin(), items.end(), [](const Item& a, const Item& b) { return a.obj < b.obj || (a.obj == b.obj && a.va < b.va); });
    dcbridge::SetCompilable(true);   // the summaries emit printed the C from
#ifndef _WIN32
    // one check per folder at a time: two would rewrite the same rows.json from different builds
    fs::path lockPath = objDir.parent_path() / "behave.lock";
    int lockFd = open(lockPath.string().c_str(), O_CREAT | O_RDWR, 0644);
    if (lockFd >= 0 && flock(lockFd, LOCK_EX | LOCK_NB) != 0) {
        fprintf(stderr, "[ERROR] behavecmp: another behaviour check is running on %s; wait for it to finish\n", objDir.parent_path().string().c_str());
        return 4;
    }
#endif
#ifndef _WIN32
    if (lockFd >= 0) for (auto& e : fs::directory_iterator(objDir.parent_path())) {   // what a killed run left (we hold the lock)
        std::string n = e.path().filename().string();
        if (n.compare(0, 7, "behave.") == 0 && n.find(".part") != std::string::npos) { std::error_code ec; fs::remove(e.path(), ec); }
    }
    Shared* sh = (Shared*)mmap(nullptr, sizeof(Shared), PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (sh == MAP_FAILED) { fprintf(stderr, "[ERROR] behavecmp: mmap failed\n"); return 2; }
    new (sh) Shared();
#else
    Shared* sh = new Shared();
#endif
    std::set<uint64_t> started;
    std::vector<size_t> rest;   // what the first pass left to run
    auto collect = [&](const std::vector<fs::path>& parts) {
        for (auto& p : parts) {
            uint64_t last = 0;
            for (auto& l : Lines(ReadAll(p))) {
                if (l.compare(0, 2, "S\t") == 0) { last = strtoull(l.c_str() + 2, nullptr, 10); started.insert(last); continue; }
                if (l.compare(0, 2, "N\t") == 0) { rest.push_back((size_t)strtoull(l.c_str() + 2, nullptr, 10)); started.erase(last); continue; }
                if (l.compare(0, 2, "R\t") != 0) continue;
                size_t t1 = l.find('\t', 2), t2 = t1 == std::string::npos ? t1 : l.find('\t', t1 + 1);
                if (t2 == std::string::npos) continue;
                uint64_t va = strtoull(l.c_str() + 2, nullptr, 10); int code = atoi(l.c_str() + t1 + 1);
                res[va] = { code, l.substr(t2 + 1) };
            }
            std::error_code ec; fs::remove(p, ec);
        }
    };
    auto pass = [&](bool run) {
        std::vector<fs::path> parts;
        sh->next = 0;
        const auto t0 = std::chrono::steady_clock::now();
#ifndef _WIN32
        size_t crashes = 0;
        int live = 0;
        auto spawn = [&]() {
            fs::path part = objDir.parent_path() / ("behave." + std::to_string((long)getpid()) + (run ? ".r" : ".q") + ".part" + std::to_string(parts.size()));
            parts.push_back(part);
            pid_t p = fork();
            if (p == 0) {
                FILE* f = fopen(part.string().c_str(), "w");
                if (!f) _exit(3);
                work(sh, f, run, false);
                fclose(f);
                _exit(0);
            }
            if (p > 0) ++live;
        };
        for (int k = 0; k < jobs && (size_t)k < std::max<size_t>(1, queue.size()); ++k) spawn();
        const size_t before = sh->same.load() + sh->partial.load() + sh->differs.load() + sh->uncheckable.load();
        size_t shown = (size_t)-1;
        auto shownAt = t0 - std::chrono::seconds(10);
        while (live > 0) {
            int st = 0;
            pid_t p = waitpid(-1, &st, WNOHANG);
            if (p > 0) {
                --live;
                bool bad = !WIFEXITED(st) || WEXITSTATUS(st) != 0;
                if (bad) {
                    ++crashes;
                    if (crashes <= 200 && sh->next.load() < queue.size() + (size_t)jobs) spawn();   // the queue may still hold work
                }
                continue;
            }
            size_t d = sh->same.load() + sh->partial.load() + sh->differs.load() + sh->uncheckable.load();
            const auto now = std::chrono::steady_clock::now();
            if (d != shown && now - shownAt >= std::chrono::milliseconds(500)) {
                shown = d; shownAt = now;
                reportShared(*sh);
                const double el = std::chrono::duration<double>(now - t0).count(); const size_t done = d - before;
                std::string eta;
                if (run && el > 3 && done >= 20) {
                    long left = (long)((double)(queue.size() - std::min(done, queue.size())) * el / (double)done);
                    char b[64]; if (left >= 90) snprintf(b, sizeof b, ", about %ld min left", (left + 30) / 60); else snprintf(b, sizeof b, ", about %ld s left", left);
                    eta = b;
                }
                fprintf(stderr, "[behave] %zu/%zu functions checked%s\n", d, items.size(), eta.c_str());
            }
            usleep(20000);
        }
        if (crashes) fprintf(stderr, "[behave] %zu worker crash(es): the function each died on is reported as not checkable\n", crashes);
#else
        fs::path part = objDir.parent_path() / "behave.part0";
        parts.push_back(part);
        FILE* f = fopen(part.string().c_str(), "w");
        if (f) { work(sh, f, run, true); fclose(f); }
#endif
        collect(parts);
        if (getenv("REVERSEME_BEHAVE_TIME")) fprintf(stderr, "[behave] %s pass %.2f s\n", run ? "emulated" : "quick", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
    };
    queue.resize(items.size()); for (size_t i = 0; i < items.size(); ++i) queue[i] = i;
    pass(false);
    std::sort(rest.begin(), rest.end());
    const size_t reused = sh->reused.load(), quick = items.size() - rest.size() - reused;
    fprintf(stderr, "[behave] %zu settled without running, %zu unchanged since an earlier check, %zu to run\n", quick, reused, rest.size());
    if (!rest.empty()) {
        // The original's callee summaries, settled once across workers and saved: the check workers inherit them, and the next run
        // loads them (each worker used to settle its own, on every run: most of the time of a check).
        std::vector<uint32_t> rvas; for (size_t i : rest) rvas.push_back((uint32_t)(items[i].va - m.base));
        std::sort(rvas.begin(), rvas.end()); rvas.erase(std::unique(rvas.begin(), rvas.end()), rvas.end());
        auto t0 = std::chrono::steady_clock::now();
        fprintf(stderr, "[behave] analysing the functions the original calls (saved: once per binary)\n");
        dc::SetWarmProgress(true);
        dcbridge::WarmSummaries(pePath, rvas, std::max(jobs, 2), true);
        dc::SetWarmProgress(false);
        std::string perr; dcbridge::BehavePrepare(pePath, perr);   // (the image copy and the module scan: shared by the workers too)
        if (getenv("REVERSEME_BEHAVE_TIME")) fprintf(stderr, "[behave] callees %.2f s\n", std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
        queue = rest;
        pass(true);
    }
#ifndef _WIN32
    munmap(sh, sizeof(Shared));
#else
    delete sh;
#endif
    std::map<std::string, int> whyCount;
    size_t ok = 0, bad = 0, unk = 0, partial = 0;
    for (uint64_t va : started) if (!res.count(va)) { res[va] = { 2, "the checker crashed on this function" }; fprintf(stderr, "[behave] crashed on 0x%llX\n", (unsigned long long)va); }
    for (auto& [va, cr] : res) {
        int code = cr.first; const std::string& w = cr.second;
        if (partialPass(code, w)) ++partial;
        (code == 0 ? ok : code == 1 ? bad : unk)++;
        if (code == 2) { size_t c2 = w.find(" for "); if (c2 == std::string::npos) c2 = w.find(':'); whyCount[w.substr(0, std::min(w.size(), c2 == std::string::npos ? (size_t)60 : c2))]++; }
    }
    report(ok - partial, partial, bad, unk);
    // rows.json with the behaviour fields (replaced when present)
    std::string outj;
    for (auto& l : rowLines) {
        if (l.empty()) continue;
        std::string line = l;
        std::string va = field(line, "va");
        auto it = va.empty() ? res.end() : res.find(strtoull(va.c_str(), nullptr, 10));
        if (it != res.end()) {   // only a row checked in this run is replaced: the others keep their earlier result
            size_t b = line.find(", \"behave\":"); if (b != std::string::npos) { size_t e = line.rfind('}'); line = line.substr(0, b) + line.substr(e); }
            size_t e = line.rfind('}');
            // "ok" needs at least half of the original's instructions run: a pass where the seeds all took one early
            // exit says little about the rest ("partial": behaves the same as far as it was run)
            int cov = -1; { size_t c = it->second.second.find("% of the original"); if (c != std::string::npos) { size_t b2 = it->second.second.rfind(' ', c); cov = atoi(it->second.second.c_str() + (b2 == std::string::npos ? 0 : b2 + 1)); } }
            // ...and at least 4 compared worlds (seeds where the original touched the null page or compared a NaN do not count)
            int nseeds = atoi(it->second.second.c_str());
            bool structural = it->second.second.compare(0, 6, "STRUCT") == 0;
            const char* v = it->second.first == 0 ? (partialPass(0, it->second.second) ? "partial" : "ok") : it->second.first == 1 ? "differs" : "uncheckable";
            // the numbers of an ok in their own fields (db --import-bytecmp: bytecmp.behave_cov / _seeds / _stubs)
            std::string nums;
            if (!structural) nums += ", \"behave_max_steps\": " + std::to_string(maxSteps);
            if (it->second.first == 0 && !structural) {
                const std::string& w = it->second.second; size_t st = w.find(" callee(s) stubbed");
                if (cov >= 0) nums += ", \"behave_cov\": " + std::to_string(cov);
                nums += ", \"behave_seeds\": " + std::to_string(nseeds);
                if (st != std::string::npos) { size_t b2 = w.rfind(' ', st - 1); nums += ", \"behave_stubs\": " + std::to_string(atoi(w.c_str() + (b2 == std::string::npos ? 0 : b2 + 1))); }
            }
            line = line.substr(0, e) + ", \"behave\": \"" + v + "\", \"behave_why\": \"" + JsonEsc(it->second.second) + "\"" + nums + line.substr(e);
        }
        outj += line; outj += '\n';
    }
    if (!WriteAll(rowsPath, outj)) { fprintf(stderr, "[ERROR] behavecmp: cannot write %s\n", rowsPath.string().c_str()); return 2; }
    printf("behaviour checked: %zu functions (%s)\n", items.size(), module.c_str());
    if (reused) printf("  unchanged since an earlier check (result reused): %zu\n", reused);
    printf("behaves the same: %zu\n  of which less than half of the original ran (\"partial\", still to review): %zu\ndiffers: %zu\nnot checkable: %zu\n", ok, partial, bad, unk);
    std::vector<std::pair<int, std::string>> top; for (auto& [w, n] : whyCount) top.push_back({ n, w });
    std::sort(top.rbegin(), top.rend());
    for (size_t i = 0; i < top.size() && i < 8; ++i) printf("  not checkable: %5d  %s\n", top[i].first, top[i].second.c_str());
    printf("rows: %s\n", rowsPath.string().c_str());
    if (!baseline.empty()) {
        // the regression gate: a function the baseline had right (byte-exact, exact but for relocations, or behaving
        // the same) that now differs. A dc change that breaks working functions stops here, before anything launches
        std::unordered_map<std::string, std::string> was;   // va -> what the baseline had
        for (auto& l : Lines(ReadAll(baseline))) {
            std::string va = field(l, "va"); if (va.empty()) continue;
            std::string b = field(l, "behave");
            if (field(l, "exact") == "true") was[va] = "byte-exact";
            else if (field(l, "exact_reloc") == "true") was[va] = "exact but for relocations";
            else if (b == "ok" || b == "partial") was[va] = "behaved the same (" + b + ")";
        }
        size_t reg = 0;
        for (auto& l : Lines(outj)) {
            if (field(l, "behave") != "differs") continue;
            auto w = was.find(field(l, "va")); if (w == was.end()) continue;
            if (++reg <= 20) printf("REGRESSION %s (0x%llX): %s in the baseline, now differs: %s\n", field(l, "name").c_str(),
                                    (unsigned long long)strtoull(field(l, "va").c_str(), nullptr, 10), w->second.c_str(), field(l, "behave_why").c_str());
        }
        if (reg) { printf("regressions against %s: %zu\n", baseline.string().c_str(), reg); return 4; }
        printf("regressions against %s: none\n", baseline.string().c_str());
    }
    return 0;
}

} // namespace emitall
