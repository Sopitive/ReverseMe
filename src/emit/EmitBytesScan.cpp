// EmitBytesScan.cpp — turns a selected function into a blob: its pieces (.pdata ranges), the fields
// of each piece that name something outside it (capstone: branch and RIP-relative operands, base
// relocations, image-relative jump table operands), the jump tables it owns, and its unwind data.
#include "EmitBytes.h"
#include "dc/Image.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <cstring>
#include <functional>
#include <unordered_set>

namespace emitall {

namespace {

std::string HexS(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }

// the base relocation table: rva -> type (10 = DIR64, 3 = HIGHLOW)
std::vector<std::pair<uint32_t, uint8_t>> ReadRelocs(const dc::Image& im) {
    std::vector<std::pair<uint32_t, uint8_t>> out;
    uint32_t e = im.u32(0x3C), opt = e + 24;
    uint32_t nd = im.u32(opt + 108);
    if (nd <= 5) return out;
    uint32_t va = im.u32(opt + 112 + 5 * 8), sz = im.u32(opt + 112 + 5 * 8 + 4);
    for (uint32_t o = 0; o + 8 <= sz && im.valid(va + o, 8);) {
        uint32_t page = im.u32(va + o), blk = im.u32(va + o + 4);
        if (blk < 8) break;
        for (uint32_t k = 8; k + 2 <= blk; k += 2) {
            uint16_t w = im.u16(va + o + k);
            if ((w >> 12) == 10 || (w >> 12) == 3) out.push_back({ page + (w & 0xFFF), (uint8_t)(w >> 12) });
        }
        o += blk;
    }
    std::sort(out.begin(), out.end());
    return out;
}

struct JtRef { uint32_t table = 0; int scale = 0; int64_t bound = -1; uint32_t fieldRva = 0; };

// general-purpose register index (0..15) of a capstone register, -1 for anything else
int GprOf(unsigned r) {
    static int map[X86_REG_ENDING]; static bool init = false;
    if (!init) {
        for (int& v : map) v = -1;
        const x86_reg r64[16] = { X86_REG_RAX, X86_REG_RCX, X86_REG_RDX, X86_REG_RBX, X86_REG_RSP, X86_REG_RBP, X86_REG_RSI, X86_REG_RDI, X86_REG_R8, X86_REG_R9, X86_REG_R10, X86_REG_R11, X86_REG_R12, X86_REG_R13, X86_REG_R14, X86_REG_R15 };
        const x86_reg r32[16] = { X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX, X86_REG_ESP, X86_REG_EBP, X86_REG_ESI, X86_REG_EDI, X86_REG_R8D, X86_REG_R9D, X86_REG_R10D, X86_REG_R11D, X86_REG_R12D, X86_REG_R13D, X86_REG_R14D, X86_REG_R15D };
        const x86_reg r16[16] = { X86_REG_AX, X86_REG_CX, X86_REG_DX, X86_REG_BX, X86_REG_SP, X86_REG_BP, X86_REG_SI, X86_REG_DI, X86_REG_R8W, X86_REG_R9W, X86_REG_R10W, X86_REG_R11W, X86_REG_R12W, X86_REG_R13W, X86_REG_R14W, X86_REG_R15W };
        const x86_reg r8[16] = { X86_REG_AL, X86_REG_CL, X86_REG_DL, X86_REG_BL, X86_REG_SPL, X86_REG_BPL, X86_REG_SIL, X86_REG_DIL, X86_REG_R8B, X86_REG_R9B, X86_REG_R10B, X86_REG_R11B, X86_REG_R12B, X86_REG_R13B, X86_REG_R14B, X86_REG_R15B };
        for (int i = 0; i < 16; ++i) map[r64[i]] = map[r32[i]] = map[r16[i]] = map[r8[i]] = i;
        init = true;
    }
    return r < X86_REG_ENDING ? map[r] : -1;
}

// `[base + disp32]` whose disp32 may be an image-relative address: kept until the base register is known
struct Cand { int pi = 0; uint32_t insn = 0, field = 0, target = 0; int base = -1, index = -1, scale = 0; uint8_t acc = 1; };
// one decoded instruction, for the linear register tracking
struct Dec { int pi = 0; uint32_t off = 0; uint16_t wr = 0; int ibLea = -1; bool call = false; };

struct Ctx2 {
    const dc::Image& im;
    const emitall::Ctx& c;
    BytesPlan& plan;
    Blob& blob;
    csh cs;
    std::vector<Piece*> pcs;                      // this blob's code pieces
    std::vector<std::vector<uint8_t>> cov;        // 0 undecoded, 1 insn start, 2 insn body
    std::vector<uint32_t> work;                   // rvas to decode from
    std::vector<JtRef> jts;
    std::set<uint32_t> jtDone;
    std::vector<Cand> cands;
    std::vector<Dec> decs;
    std::set<std::pair<int, uint32_t>> tabFix;    // (piece, offset) of jump table entries already given a fixup
    std::set<uint32_t> dataRefs;                  // addresses inside the pieces that code reads as data (constants, index tables)
    int pieceAt(uint32_t r) const {
        for (size_t i = 0; i < pcs.size(); ++i) if (r >= pcs[i]->rva && r < pcs[i]->rva + pcs[i]->size) return (int)i;
        return -1;
    }
};

void Count(Ctx2& x, Piece& p, Fixup f) { ++x.plan.fixes[f.what]; p.fix.push_back(f); }

// One decoded instruction: its outside references become fixups. jt, when non-null, receives a
// jump-table operand. Returns false (err set) for an operand a byte copy cannot keep valid.
bool HandleInsn(Ctx2& x, int pi, const cs_insn& in, std::vector<Fixup>& out, JtRef* jt, std::string& err) {
    Piece& p = *x.pcs[pi];
    const cs_x86& d = in.detail->x86;
    uint32_t off = (uint32_t)(in.address - x.c.base) - p.rva;
    // capstone reports disp_size 2 for a 66-prefixed word operation (`and word ptr [rip+x], 0`); 64-bit addressing has no disp16
    const int dsz = d.encoding.disp_size == 2 ? 4 : d.encoding.disp_size;
    bool call = in.id == X86_INS_CALL, jmp = in.id == X86_INS_JMP, jcc = !jmp && cs_insn_group(x.cs, &in, CS_GRP_JUMP);
    for (int i = 0; i < d.op_count; ++i) {
        const cs_x86_op& op = d.operands[i];
        if (op.type == X86_OP_IMM && (call || jmp || jcc)) {
            uint32_t t = (uint32_t)(op.imm - x.c.base);
            if (op.imm < (int64_t)x.c.base || t >= x.im.sizeOfImage) { err = "branch at 0x" + HexS(p.rva + off) + " leaves the image (data decoded as code?)"; return false; }
            if (x.pieceAt(t) == pi) continue;                       // inside this piece: the displacement stays
            if (d.encoding.imm_size != 4) {   // a short branch keeps its distance only if the target is placed next to this piece
                if (!x.im.isExec(t)) { err = "short branch at 0x" + HexS(p.rva + off) + " leaves its piece"; return false; }
                x.plan.adj.insert({ p.rva, t }); continue;
            }
            Fixup f; f.off = off + d.encoding.imm_offset; f.kind = FixKind::Rel32; f.trail = 0; f.target = t;
            f.what = call ? kCall : jmp ? kJmp : kJcc;
            out.push_back(f);
        } else if (op.type == X86_OP_MEM) {
            if (op.mem.base == X86_REG_RIP && dsz == 4) {
                uint64_t tv = in.address + in.size + d.disp;
                if (tv < x.c.base || tv - x.c.base >= x.im.sizeOfImage) { err = "operand at 0x" + HexS(p.rva + off) + " leaves the image (data decoded as code?)"; return false; }
                uint32_t t = (uint32_t)(tv - x.c.base);
                if (x.pieceAt(t) == pi) { if (!call && !jmp && !jcc) x.dataRefs.insert(t); continue; }
                Fixup f; f.off = off + d.encoding.disp_offset; f.kind = FixKind::Rel32;
                f.trail = (uint8_t)(in.size - (d.encoding.disp_offset + 4)); f.target = t;
                f.what = x.im.isExec(t) ? kRipCode : kRipData; f.acc = (uint8_t)std::max<int>(1, op.size);
                out.push_back(f);
            } else if (jt && dsz == 4 && op.mem.base != X86_REG_INVALID && d.disp > 0x1000 && d.disp < (int64_t)x.im.sizeOfImage) {
                uint32_t t = (uint32_t)d.disp;
                const dc::Section* sec = x.im.sectionOf(t);
                if (!sec) continue;
                if (op.mem.index != X86_REG_INVALID && op.mem.scale == 4 && !sec->write() && x.pieceAt(x.im.u32(t)) >= 0) {
                    Fixup f; f.off = off + d.encoding.disp_offset; f.kind = FixKind::Imgrel32; f.target = t; f.what = kImgrel;
                    out.push_back(f);                           // a table of this function's labels (MSVC: base + index*4 + table rva)
                    jt->table = t; jt->scale = 4; jt->fieldRva = p.rva + f.off;
                } else if (op.mem.index != X86_REG_INVALID && x.pieceAt(t) >= 0) {   // (any piece of this blob: they move together)
                    // An indexed displacement INTO this piece's own bytes is an image-base-relative reference to one of its
                    // tables -- MSVC's two-level switch reads a byte index table first (`movzx eax, byte [rcx + rax +
                    // 4BA6C4h]`, then `[rcx + rax*4 + 4BA68Ch]`). Nothing else uses a code RVA as a displacement, so it
                    // is fixed up without proving the base register: the linear register tracking loses `lea rcx,
                    // [__ImageBase]` across the branches before a switch, and the index table then kept the original's
                    // RVA -- the rebuild read a byte of other code as the case and jumped to __ImageBase + 0xC7000000.
                    Fixup f; f.off = off + d.encoding.disp_offset; f.kind = FixKind::Imgrel32; f.target = t; f.what = kImgrel;
                    f.acc = (uint8_t)std::max<int>(1, op.size);
                    out.push_back(f);
                    x.dataRefs.insert(t);
                } else {
                    Cand cd; cd.pi = pi; cd.insn = off; cd.field = off + d.encoding.disp_offset; cd.target = t; cd.base = GprOf(op.mem.base);
                    cd.index = op.mem.index != X86_REG_INVALID ? GprOf(op.mem.index) : -1; cd.scale = op.mem.scale; cd.acc = (uint8_t)std::max<int>(1, op.size);
                    x.cands.push_back(cd);
                }
            }
        }
    }
    return true;
}


bool Padding(const uint8_t* b, uint32_t n) {
    for (uint32_t i = 0; i < n; ++i) if (b[i] != 0xCC && b[i] != 0x90 && b[i] != 0x00) return false;
    return true;
}

// Follow control flow from x.work; every decoded instruction's fixups go to its piece.
void Walk(Ctx2& x) {
    cs_insn* ci = cs_malloc(x.cs);
    while (!x.work.empty()) {
        uint32_t r = x.work.back(); x.work.pop_back();
        int64_t lastCmp = -1;
        for (;;) {
            int pi = x.pieceAt(r);
            if (pi < 0) break;
            Piece& p = *x.pcs[pi];
            auto& cv = x.cov[pi];
            uint32_t o = r - p.rva;
            if (cv[o]) break;
            const uint8_t* bp = x.im.ptr(r); size_t left = p.size - o; uint64_t addr = x.c.base + r;
            if (!cs_disasm_iter(x.cs, &bp, &left, &addr, ci)) break;
            for (uint32_t k = 0; k < ci->size && o + k < p.size; ++k) if (!cv[o + k]) cv[o + k] = k ? 2 : 1;
            std::vector<Fixup> fx; std::string err; JtRef jr;
            if (!HandleInsn(x, pi, *ci, fx, &jr, err)) x.blob.errors.push_back(err);
            for (auto& f : fx) Count(x, p, f);
            if (jr.table) { jr.bound = lastCmp; x.jts.push_back(jr); }
            const cs_x86& d = ci->detail->x86;
            {   // for the linear register tracking (IbPass)
                Dec dd; dd.pi = pi; dd.off = o; dd.call = ci->id == X86_INS_CALL;
                cs_regs rr, rw; uint8_t nr = 0, nw = 0;
                if (cs_regs_access(x.cs, ci, rr, &nr, rw, &nw) == CS_ERR_OK)
                    for (int k = 0; k < nw; ++k) if (int g = GprOf(rw[k]); g >= 0) dd.wr |= (uint16_t)(1u << g);
                if (ci->id == X86_INS_LEA && d.op_count == 2 && d.operands[0].type == X86_OP_REG && d.operands[1].type == X86_OP_MEM &&
                    d.operands[1].mem.base == X86_REG_RIP && (uint32_t)(ci->address + ci->size + d.disp - x.c.base) < 0x1000)
                    dd.ibLea = GprOf(d.operands[0].reg);
                x.decs.push_back(dd);
            }
            if (ci->id == X86_INS_CMP && d.op_count == 2 && d.operands[1].type == X86_OP_IMM) lastCmp = d.operands[1].imm;
            if (ci->id == X86_INS_RET || ci->id == X86_INS_INT3 || ci->id == X86_INS_UD2 || ci->id == X86_INS_HLT) break;
            bool br = ci->id == X86_INS_CALL || cs_insn_group(x.cs, ci, CS_GRP_JUMP);
            if (br && d.op_count == 1 && d.operands[0].type == X86_OP_IMM) {
                uint32_t t = (uint32_t)(d.operands[0].imm - x.c.base);
                if (x.pieceAt(t) >= 0) x.work.push_back(t);
                if (ci->id == X86_INS_JMP) break;
            } else if (ci->id == X86_INS_JMP) break;         // jmp reg / jmp [mem]: tables are handled afterwards
            r += ci->size;
        }
    }
    cs_free(ci, 1);
}

// jump tables seen by Walk -> data pieces; their entries are new code to walk
bool Tables(Ctx2& x) {
    bool more = false;
    std::vector<uint32_t> starts;
    for (auto& j : x.jts) starts.push_back(j.table);
    std::sort(starts.begin(), starts.end()); starts.erase(std::unique(starts.begin(), starts.end()), starts.end());
    for (auto& j : x.jts) {
        if (!x.jtDone.insert(j.table).second) continue;
        auto nx = std::upper_bound(starts.begin(), starts.end(), j.table);
        uint32_t limit = nx == starts.end() ? 0xFFFFFFFFu : *nx;
        const dc::Section* s = x.im.sectionOf(j.table);
        uint32_t secEnd = s ? s->va + std::max(s->vsize, s->rawsize) : j.table;
        std::string err;
        if (j.scale == 4) {
            int where = x.pieceAt(j.table);
            uint32_t n = 0, lim = std::min(limit, secEnd);
            if (where >= 0) lim = std::min(lim, x.pcs[where]->rva + x.pcs[where]->size);
            while (n < 65536 && j.table + n * 4 + 4 <= lim && x.pieceAt(x.im.u32(j.table + n * 4)) >= 0) ++n;
            if (!n) continue;
            x.dataRefs.insert(j.table);
            if (where >= 0) {   // the table sits inside the function (MSVC /O1 puts switch tables in .text): its entries are fields of the piece
                Piece& pc = *x.pcs[where];
                {   // flow ran into the table (after a call that never returns): what was decoded from its bytes is not code
                    uint32_t lo = j.table - pc.rva, hi = lo + n * 4;
                    for (auto& f : pc.fix) if (f.off + 4 > lo && f.off < hi && f.what != kJumpTable) --x.plan.fixes[f.what];
                    pc.fix.erase(std::remove_if(pc.fix.begin(), pc.fix.end(), [&](const Fixup& f) { return f.off + 4 > lo && f.off < hi && f.what != kJumpTable; }), pc.fix.end());
                }
                for (uint32_t i = 0; i < n; ++i) {
                    uint32_t e = x.im.u32(j.table + i * 4);
                    Fixup f; f.off = j.table - pc.rva + i * 4; f.kind = FixKind::Imgrel32; f.target = e; f.what = kJumpTable;
                    if (x.tabFix.insert({ where, f.off }).second) Count(x, pc, f);   // an earlier table may have run on into this one
                    x.work.push_back(e);
                    for (uint32_t k = 0; k < 4; ++k) x.cov[where][f.off + k] = 3;
                }
            } else {
                Piece t = MakeDataPiece(j.table, n * 4, "jumptable", ".rdata");
                for (uint32_t i = 0; i < n; ++i) {
                    uint32_t e = x.im.u32(j.table + i * 4);
                    Fixup f; f.off = i * 4; f.kind = FixKind::Imgrel32; f.target = e; f.what = kJumpTable;
                    t.fix.push_back(f); ++x.plan.fixes[kJumpTable]; x.work.push_back(e);
                }
                if (!AddDataPiece(x.plan, std::move(t), err)) x.blob.errors.push_back(err);
            }
        }
        more = true;
    }
    return more;
}

// `[base + disp32]` where base was loaded with the image base (`lea r8, __ImageBase`): disp32 is an RVA
void IbPass(Ctx2& x) {
    std::sort(x.decs.begin(), x.decs.end(), [](const Dec& a, const Dec& b) { return a.pi != b.pi ? a.pi < b.pi : a.off < b.off; });
    std::sort(x.cands.begin(), x.cands.end(), [](const Cand& a, const Cand& b) { return a.pi != b.pi ? a.pi < b.pi : a.insn < b.insn; });
    size_t k0 = 0; uint16_t ib = 0; int cur = -1;
    std::set<std::pair<int, uint32_t>> done;
    for (const Dec& d : x.decs) {
        if (d.pi != cur) { cur = d.pi; ib = 0; }
        while (k0 < x.cands.size() && (x.cands[k0].pi < d.pi || (x.cands[k0].pi == d.pi && x.cands[k0].insn < d.off))) ++k0;
        for (size_t k = k0; k < x.cands.size() && x.cands[k].pi == d.pi && x.cands[k].insn == d.off; ++k) {
            const Cand& c = x.cands[k];
            bool hit = (c.base >= 0 && (ib >> c.base & 1)) || (c.index >= 0 && c.scale == 1 && (ib >> c.index & 1));
            if (!hit || !done.insert({ d.pi, c.field }).second) continue;
            Fixup f; f.off = c.field; f.kind = FixKind::Imgrel32; f.target = c.target; f.what = kImgrel; f.acc = c.acc;
            Count(x, *x.pcs[d.pi], f);
            if (x.pieceAt(c.target) >= 0) x.dataRefs.insert(c.target);
        }
        ib &= (uint16_t)~d.wr;
        if (d.call) ib &= (uint16_t)~0x0F07u;     // rax rcx rdx r8-r11 do not survive a call
        if (d.ibLea >= 0) ib |= (uint16_t)(1u << d.ibLea);
    }
}

// bytes no path reached: decode them as code when that tiles the gap exactly, else leave them raw
void Gaps(Ctx2& x) {
    cs_insn* ci = cs_malloc(x.cs);
    for (size_t pi = 0; pi < x.pcs.size(); ++pi) {
        Piece& p = *x.pcs[pi]; auto& cv = x.cov[pi];
        for (uint32_t a = 0; a < p.size;) {
            if (cv[a]) { ++a; continue; }
            uint32_t b = a; while (b < p.size && !cv[b]) ++b;
            uint32_t dr = b;   // data the code reads starts here: nothing past it is decoded as code
            for (auto it = x.dataRefs.lower_bound(p.rva + a); it != x.dataRefs.end() && *it < p.rva + b; ++it) { dr = *it - p.rva; break; }
            uint32_t full = b; b = dr;
            if (b > a && !Padding(x.im.ptr(p.rva + a), b - a)) {
                std::vector<Fixup> tmp; bool ok = true; uint32_t o = a;
                const uint8_t* bp = x.im.ptr(p.rva + a); size_t left = b - a; uint64_t addr = x.c.base + p.rva + a;
                while (ok && o < b) {
                    if (!cs_disasm_iter(x.cs, &bp, &left, &addr, ci)) { ok = false; break; }
                    std::string e; if (!HandleInsn(x, (int)pi, *ci, tmp, nullptr, e)) ok = false;
                    o += ci->size;
                }
                if (ok && o == b) { for (auto& f : tmp) Count(x, p, f); }
                else p.raw.push_back({ a, b - a });
            }
            if (full > b) p.raw.push_back({ b, full - b });
            a = full;
        }
    }
    cs_free(ci, 1);
}


// the function (root rva) that holds an address: .pdata (with chunks) first, then the function list
uint32_t OwnerOf(const dc::Image& im, const Ctx& c, uint32_t r) {
    if (const dc::RuntimeFn* rf = im.pdataAt(r)) return rf->root;
    auto it = std::upper_bound(c.functions.begin(), c.functions.end(), r, [](uint32_t v, const FnExtent& f) { return v < f.begin; });
    if (it != c.functions.begin()) { --it; if (r >= it->begin && r < it->end) return it->begin; }
    return 0;
}

// End of the code reached from `root` when no function list covers it (a leaf helper without .pdata)
uint32_t OrphanEnd(const dc::Image& im, const Ctx& c, uint32_t root) {
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return root;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* ci = cs_malloc(cs);
    std::set<uint32_t> seen; std::vector<uint32_t> work{ root };
    uint32_t end = root;
    auto stop = [&](uint32_t r) {
        if (r < root || r >= root + 0x4000 || !im.isExec(r)) return true;
        if (r != root && (im.pdataAt(r) || std::binary_search(c.functions.begin(), c.functions.end(), FnExtent{ r, 0 }, [](const FnExtent& a, const FnExtent& b) { return a.begin < b.begin; }))) return true;
        return false;
    };
    while (!work.empty()) {
        uint32_t r = work.back(); work.pop_back();
        while (!stop(r) && seen.insert(r).second) {
            const uint8_t* bp = im.ptr(r); size_t left = std::min<size_t>(15, im.img.size() - r); uint64_t addr = c.base + r;
            if (!cs_disasm_iter(cs, &bp, &left, &addr, ci)) break;
            end = std::max(end, r + ci->size);
            if (ci->id == X86_INS_RET || ci->id == X86_INS_INT3 || ci->id == X86_INS_UD2 || ci->id == X86_INS_HLT) break;
            const cs_x86& d = ci->detail->x86;
            if ((ci->id == X86_INS_JMP || cs_insn_group(cs, ci, CS_GRP_JUMP)) && d.op_count == 1 && d.operands[0].type == X86_OP_IMM) {
                work.push_back((uint32_t)(d.operands[0].imm - c.base));
                if (ci->id == X86_INS_JMP) break;
            } else if (ci->id == X86_INS_JMP) break;
            r += ci->size;
        }
    }
    cs_free(ci, 1); cs_close(&cs);
    return end;
}

const char* const kWhatNames[kWhatN] = { "call", "jmp", "jcc", "rip_data", "rip_code", "imgrel", "abs64", "unwind", "eh_table", "jump_table" };

uint8_t FixWidth(const Fixup& f) { return f.kind == FixKind::Abs64 ? 8 : 4; }

// One function -> pieces, fixups and unwind data. Dependencies (other functions it cannot do without)
// are added to deps.
void BuildBlob(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh, uint32_t root, const std::vector<std::pair<uint32_t, uint8_t>>& relocs,
               std::set<uint32_t>& deps, std::map<uint32_t, std::string>& depWhy) {
    const dc::Image& im = *m.im;
    Blob& b = plan.blobs[root];
    b.root = root; b.why = plan.why[root];
    std::vector<std::pair<uint32_t, uint32_t>> ext = im.fragmentsOf(root);
    if (ext.empty()) {
        auto it = std::lower_bound(c.functions.begin(), c.functions.end(), root, [](const FnExtent& f, uint32_t v) { return f.begin < v; });
        uint32_t end = it != c.functions.end() && it->begin == root ? it->end : 0;
        if (!end && !im.pdataAt(root) && im.isExec(root)) { end = OrphanEnd(im, c, root); if (end > root) plan.orphanEnd[root] = end; }
        if (end <= root) { b.errors.push_back("not a function entry"); return; }
        ext.push_back({ root, end });
    }
    std::sort(ext.begin(), ext.end());
    std::stable_partition(ext.begin(), ext.end(), [&](auto& e) { return e.first == root; });   // the entry first
    std::vector<uint32_t> entries;
    for (auto& [pb, pe] : ext) {
        if (plan.pieces.count(pb)) { b.errors.push_back("piece 0x" + HexS(pb) + " is already taken"); continue; }
        Piece p; p.rva = pb; p.size = pe - pb; p.code = true; p.root = root;
        const dc::RuntimeFn* rf = im.pdataAt(pb);
        if (rf && rf->begin == pb && rf->unwind) { p.pdata = true; p.unwind = rf->unwind; }
        plan.pieces[pb] = p; b.pieces.push_back(pb); b.bytes += p.size;
    }
    for (uint32_t pb : b.pieces) {
        Piece& p = plan.pieces[pb];
        std::string err;
        if (p.pdata && !eh.unwindPieces(p.unwind, plan, entries, err)) b.errors.push_back(err);
    }
    Ctx2 x{ im, c, plan, b, 0, {}, {}, {}, {}, {} };
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &x.cs) != CS_ERR_OK) { b.errors.push_back("capstone"); return; }
    cs_option(x.cs, CS_OPT_DETAIL, CS_OPT_ON);
    for (uint32_t pb : b.pieces) { Piece* p = &plan.pieces[pb]; x.pcs.push_back(p); x.cov.emplace_back(p->size, 0); x.work.push_back(pb); }
    for (uint32_t t : entries) {
        if (x.pieceAt(t) >= 0) x.work.push_back(t);
        else {
            uint32_t r = OwnerOf(im, c, t);
            if (!r) r = t;   // code no function list and no .pdata covers: a helper entered from the EH tables
            if (r != root) { deps.insert(r); depWhy[r] = "eh-funclet:" + HexS(c.base + root); }
        }
    }
    Walk(x);
    while (Tables(x)) Walk(x);
    IbPass(x);
    Gaps(x);
    for (size_t i = 0; i < x.pcs.size(); ++i) {   // relocated 64-bit pointers
        Piece& p = *x.pcs[i];
        auto it = std::lower_bound(relocs.begin(), relocs.end(), std::make_pair(p.rva, (uint8_t)0));
        for (; it != relocs.end() && it->first < p.rva + p.size; ++it) {
            if (it->second != 10) continue;
            uint32_t off = it->first - p.rva;
            if (off + 8 > p.size) { b.errors.push_back("a relocation straddles the end of piece 0x" + HexS(p.rva)); continue; }
            uint64_t v = im.u64(it->first);
            if (v < c.base || v - c.base >= im.sizeOfImage) { b.errors.push_back("relocated pointer 0x" + HexS(it->first) + " leaves the image"); continue; }
            Fixup f; f.off = off; f.kind = FixKind::Abs64; f.target = (uint32_t)(v - c.base); f.what = kAbs64;
            Count(x, p, f);
        }
    }
    for (Piece* p : x.pcs) {
        std::sort(p->fix.begin(), p->fix.end(), [](const Fixup& a, const Fixup& z) { return a.off < z.off; });
        for (size_t k = 1; k < p->fix.size(); ++k)
            if (p->fix[k - 1].off + FixWidth(p->fix[k - 1]) > p->fix[k].off) b.errors.push_back("overlapping fixups at 0x" + HexS(p->rva + p->fix[k].off) + " (" + kWhatNames[p->fix[k - 1].what] + " / " + kWhatNames[p->fix[k].what] + ")");
        for (auto& f : p->fix) {   // a target in the middle of another function needs that function's bytes too
            if (f.kind == FixKind::Abs64 && !im.isExec(f.target)) continue;
            if (f.kind != FixKind::Abs64 && f.what != kCall && f.what != kJmp && f.what != kJcc && f.what != kRipCode) continue;
            if (x.pieceAt(f.target) >= 0 || !im.isExec(f.target)) continue;
            uint32_t r = OwnerOf(im, c, f.target);
            if (!r) { deps.insert(f.target); depWhy[f.target] = "orphan:" + HexS(c.base + root); }
            else if (r != f.target && r != root) { deps.insert(r); depWhy[r] = "mid-target:" + HexS(c.base + root); }
        }
    }
    for (auto& [a, t] : plan.adj) {   // short branches: the target's function must be a blob too, and sit next to the branch
        if (plan.pieces.count(a) == 0 || plan.pieces[a].root != root || x.pieceAt(t) >= 0) continue;
        uint32_t r = OwnerOf(im, c, t);
        if (!r) r = t;
        if (r != root) { deps.insert(r); depWhy[r] = "short-branch:" + HexS(c.base + root); }
    }
    cs_close(&x.cs);
}

} // namespace

std::vector<std::vector<uint32_t>> PieceGroups(const BytesPlan& plan) {
    std::map<uint32_t, uint32_t> par;
    for (auto& [r, p] : plan.pieces) if (p.code) par[r] = r;
    std::function<uint32_t(uint32_t)> find = [&](uint32_t a) { return par[a] == a ? a : par[a] = find(par[a]); };
    for (auto& [a, t] : plan.adj) {
        auto q = plan.pieces.upper_bound(t);
        if (q == plan.pieces.begin() || !par.count(a)) continue;
        --q;
        if (!q->second.code || t >= q->first + q->second.size) continue;
        par[find(a)] = find(q->first);
    }
    // A group is laid out over its original span, so every code piece inside that span belongs to it: a function
    // that .pdata splits into a head and chunks FALLS THROUGH from the head into the next chunk with no branch edge,
    // and without this the writer filled the gap with the raw original bytes (rel32 calls left unrelocated, landing
    // mid-instruction in some other function of the rebuilt image) while the chunk was emitted again on its own.
    {
        std::map<uint32_t, std::pair<uint32_t, uint32_t>> span;   // group root -> [lo, hi)
        for (auto& [r, p] : plan.pieces) {
            if (!p.code) continue;
            auto [it, fresh] = span.emplace(find(r), std::make_pair(r, r + p.size));
            if (!fresh) { it->second.first = std::min(it->second.first, r); it->second.second = std::max(it->second.second, r + p.size); }
        }
        std::vector<std::tuple<uint32_t, uint32_t, uint32_t>> iv;   // (lo, hi, root), swept in address order
        for (auto& [k, sp] : span) iv.emplace_back(sp.first, sp.second, k);
        std::sort(iv.begin(), iv.end());
        uint32_t hi = 0, cur = 0; bool have = false;
        for (auto& [lo, h, k] : iv) {
            if (have && lo <= hi) { par[find(k)] = find(cur); hi = std::max(hi, h); }   // overlaps or touches: one layout
            else { cur = k; hi = h; have = true; }
        }
    }
    std::map<uint32_t, std::vector<uint32_t>> g;
    for (auto& [r, p] : plan.pieces) if (p.code) g[find(r)].push_back(r);
    std::vector<std::vector<uint32_t>> out;
    for (auto& [k, v] : g) { std::sort(v.begin(), v.end()); out.push_back(v); }
    std::sort(out.begin(), out.end());
    return out;
}

namespace {

// A group's members must be contiguous but for padding: functions that sit in a gap come along
std::set<uint32_t> GapOwners(const Model& m, const Ctx& c, const BytesPlan& plan, std::map<uint32_t, std::string>& why) {
    std::set<uint32_t> deps;
    const dc::Image& im = *m.im;
    for (auto& grp : PieceGroups(plan)) {
        for (size_t i = 1; i < grp.size(); ++i) {
            const Piece& a = plan.pieces.at(grp[i - 1]);
            uint32_t lo = a.rva + a.size, hi = grp[i];
            if (hi <= lo || Padding(im.ptr(lo), hi - lo)) continue;
            for (auto& f : c.functions) if (f.begin >= lo && f.begin < hi && !plan.pieces.count(f.begin)) { deps.insert(f.begin); why[f.begin] = "between-short-branch:" + HexS(c.base + a.root); }
            for (uint32_t r = lo; r < hi; ++r) if (const dc::RuntimeFn* rf = im.pdataAt(r)) { if (rf->root && !plan.pieces.count(rf->root)) { deps.insert(rf->root); why[rf->root] = "between-short-branch:" + HexS(c.base + a.root); } r = rf->end - 1; }
        }
    }
    return deps;
}

} // namespace

// Code that data points at (vtables, callback tables, registered handlers) and no function list covers, or the middle
// of a function the C side would leave: bytes. Returns how many functions it adds.
size_t DataPointerTargets(Model& m, const Ctx& c, BytesPlan& plan) {
    const dc::Image& im = *m.im;
    size_t added = 0;
    for (uint32_t site : m.pe.reloc64) {
        if (im.isExec(site) || !im.valid(site, 8)) continue;
        uint64_t v = im.u64(site);
        if (v < c.base || v - c.base >= im.sizeOfImage) continue;
        uint32_t t = (uint32_t)(v - c.base);
        if (!im.isExec(t)) continue;
        uint32_t o = OwnerOf(im, c, t);
        if (o == t || plan.blobs.count(o ? o : t)) { if (o == t) m.codeRefs.insert(t); continue; }
        uint32_t r = o ? o : t;
        if (m.fns.count(r) == 0 && o) continue;   // owner is not ours (not decompiled): leave
        std::string& w = plan.why[r];
        if (w.find("data-pointer") == std::string::npos) { w += (w.empty() ? "" : ";") + std::string("data-pointer"); ++added; }
        m.codeRefs.insert(t);
    }
    return added;
}

void AnalyzeBytes(Model& m, const Ctx& c, BytesPlan& plan, EhScanner& eh) {
    const dc::Image& im = *m.im;
    auto relocs = ReadRelocs(im);
    std::set<uint32_t> todo;
    for (auto& [r, w] : plan.why) todo.insert(r);
    std::map<uint32_t, std::string> depWhy;
    for (;;) {
        while (!todo.empty()) {
            uint32_t r = *todo.begin(); todo.erase(todo.begin());
            if (plan.blobs.count(r)) continue;
            std::set<uint32_t> deps;
            BuildBlob(m, c, plan, eh, r, relocs, deps, depWhy);
            for (uint32_t d : deps) if (!plan.blobs.count(d)) { plan.why.emplace(d, "dep:" + depWhy[d]); todo.insert(d); }
        }
        for (uint32_t d : GapOwners(m, c, plan, depWhy)) if (!plan.blobs.count(d)) { plan.why.emplace(d, "dep:" + depWhy[d]); todo.insert(d); }
        if (todo.empty()) break;
    }
    // outside targets: functions the C world must name, data it must define
    std::unordered_set<uint32_t> slots;
    for (auto& i : m.pe.imports) slots.insert(i.slot);
    for (auto& [pr, p] : plan.pieces) {
        for (auto& f : p.fix) {
            auto q = plan.pieces.upper_bound(f.target);
            if (q != plan.pieces.begin() && std::prev(q)->second.size && (f.target < std::prev(q)->first + std::prev(q)->second.size ||
                (f.target == std::prev(q)->first + std::prev(q)->second.size && (f.endRef || f.kind != FixKind::Rel32)))) continue;
            if (f.target < 0x1000 || im.iat.count(f.target)) continue;
            if (slots.count(f.target)) continue;       // IAT and delay IAT slots: `__imp_X`
            if (im.isExec(f.target)) plan.codeTargets.insert(f.target);
            else { uint8_t& a = plan.dataTargets[f.target]; a = std::max<uint8_t>(a, f.acc ? f.acc : 1); }
        }
    }
    for (uint32_t t : plan.funcEntries) plan.codeTargets.insert(t);
    for (auto& [r, b] : plan.blobs) plan.codeTargets.insert(r);   // every blob's entry has the name both worlds use (data pointers name them)
    for (uint32_t t : plan.codeTargets) m.codeRefs.insert(t);
    for (auto& [t, a] : plan.dataTargets) {
        auto it = m.data.find(t);
        if (it != m.data.end()) continue;   // the C text defines this object; bytes.S just names an address in it
        DataRef d; d.maxSize = a; m.data[t] = d; m.weakData.insert(t);   // no bareAddr: the C text may type the object
    }
}

} // namespace emitall
