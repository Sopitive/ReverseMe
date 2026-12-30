#pragma once
#include "platform_compat.h"
// ---------------------------------------------------------------------------
// FieldIo.h  --  `fieldread` / `fieldio`: who CONSUMES a struct field, and what
//                do they do with the value.
//
// WHY THIS EXISTS
//   `fieldwrite` answers "who PRODUCES object+0xOFF". It has no dual, and that is
//   the expensive half of the blind spot: when a producer populates state
//   correctly (every write happens, every host-side indicator is green) but the
//   consumer never acts on it, the bug is on the READ side. You need to know who
//   loads the field AND what the loaded value gates.
//
//   So a bare list of read sites is not enough. For every read this reports what
//   HAPPENS to the value next:
//     -> branch        it is tested/compared and controls a jump (predicate +
//                      BOTH targets + whether taken skips forward or loops)
//     -> arg N of call it is passed to a call (callee named when resolvable)
//     -> stored to X   it is copied somewhere (out-params called out)
//     -> returned      it reaches rax at a ret
//     -> unknown       we could not tell. This is a first-class answer.
//
// CORRECTNESS RULES BAKED IN (a past decoder bug silently dropped branch
// instructions and inverted a control-flow reading; that must not recur):
//   * Everything is decoded from RAW BYTES. When capstone cannot decode a byte we
//     RESYNC one byte forward and keep going, and we COUNT the skipped bytes and
//     surface them. We never silently stop at the first bad byte.
//   * Code the scan never looked at is reported as `uncovered_code_bytes`, so
//     "0 hits" is distinguishable from "0 hits in the 92% we scanned".
//   * Every hit carries its raw bytes. A hit we cannot show bytes for is not
//     reported.
//   * The value-follower stops at unconditional jmp/ret rather than walking into
//     code that is not a successor, and says "unknown" instead of guessing.
//
// Included from Cli.cpp AFTER: ExSec/LoadPeImage, JsonEsc, RvaScope, RegMatches,
// decpp (DecompPostProcess.h) and capstone.
// ---------------------------------------------------------------------------

namespace fieldpp {

// ---------------------------------------------------------------------------
// register canonicalisation
// ---------------------------------------------------------------------------

// ---------------------------------------------------------------------------
// decoding from raw bytes, with explicit resync accounting
// ---------------------------------------------------------------------------

// A decoded byte range. `ins[i].detail` points into `det`, so the whole listing
// stays addressable after cs_free.
struct Decoded {
    std::vector<cs_insn>   ins;
    std::vector<cs_detail> det;
    uint64_t skippedBytes = 0;    // bytes capstone refused; we stepped over them
    uint32_t gaps = 0;            // number of distinct resync events
};

// Decode [lo,hi) of the image. On an undecodable byte, advance ONE byte and
// retry, counting the skip. Never returns silently short: `skippedBytes`+
// decoded size always tiles the requested range.
inline bool decodeRange(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                        uint64_t base, uint32_t lo, uint32_t hi, Decoded& out) {
    const ExSec* s = nullptr;
    for (auto& x : secs) if (lo >= x.va && lo < x.va + (std::max)(x.vs, x.rs)) { s = &x; break; }
    if (!s || !(s->ch & 0x20000000u)) return false;          // not executable
    uint32_t off = lo - s->va; if (off >= s->rs) return false;   // no file backing
    size_t fo = (size_t)s->rp + off;
    size_t want = (size_t)(hi - lo);
    if (want > (size_t)(s->rs - off)) want = (size_t)(s->rs - off);
    if (fo + want > img.size()) want = img.size() - fo;
    if (!want) return false;

    size_t cur = 0;
    while (cur < want) {
        cs_insn* buf = nullptr;
        size_t n = cs_disasm(h, img.data() + fo + cur, want - cur, base + lo + cur, 0, &buf);
        if (n) {
            for (size_t i = 0; i < n; ++i) {
                out.det.push_back(*buf[i].detail);
                out.ins.push_back(buf[i]);
            }
            size_t consumed = (size_t)(buf[n - 1].address + buf[n - 1].size - (base + lo + cur));
            cs_free(buf, n);
            cur += consumed;
            if (cur >= want) break;
            // capstone stopped early => the next byte is undecodable. Step over it.
            ++out.gaps; ++out.skippedBytes; ++cur;
        } else {
            if (buf) cs_free(buf, n);
            ++out.gaps; ++out.skippedBytes; ++cur;
        }
    }
    for (size_t i = 0; i < out.ins.size(); ++i) out.ins[i].detail = &out.det[i];
    return true;
}

// ---------------------------------------------------------------------------
// desync recovery: a byte prefilter + multi-anchor consensus decode
// ---------------------------------------------------------------------------
//
// A linear decode of a function that embeds a jump table (MSVC puts the table
// INSIDE .text) desyncs at the table and can walk past real instructions on the
// far side. That is exactly the failure class that once caused a control-flow
// reading to come out backwards, so it is not acceptable to just let the scan
// miss them.
//
// Recovery is byte-driven and evidence-based, never a guess:
//   1. PREFILTER. The displacement appears literally in the encoding of any
//      instruction that uses it (disp8 or disp32). Scan the raw bytes for those
//      encodings. This is cheap and cannot be desynced.
//   2. CONSENSUS. For each candidate byte position, try decoding from several
//      earlier anchors (1..15 bytes back). If a decode lands EXACTLY on the
//      candidate position and produces an instruction whose memory operand
//      really carries that displacement, the instruction is real. Requiring the
//      decode to start earlier and tile onto the candidate is what makes this
//      evidence rather than a guess.
//   3. Anything the prefilter flagged that no anchor could explain is COUNTED
//      and surfaced as `unresolvedCandidates`, never dropped in silence.

// Every little-endian byte encoding the displacement can take in a ModRM operand.
inline std::vector<std::vector<uint8_t>> dispEncodings(int64_t disp) {
    std::vector<std::vector<uint8_t>> out;
    if (disp >= -128 && disp <= 127) out.push_back({ (uint8_t)(int8_t)disp });          // disp8
    if (disp >= INT32_MIN && disp <= INT32_MAX) {                                        // disp32
        int32_t v = (int32_t)disp;
        out.push_back({ (uint8_t)(v & 0xFF), (uint8_t)((v >> 8) & 0xFF), (uint8_t)((v >> 16) & 0xFF), (uint8_t)((v >> 24) & 0xFF) });
    }
    return out;
}

// Does instruction `in` carry a register-based memory operand at displacement
// `disp`, encoded starting at file-relative byte `dispAt` within the insn?
inline bool insnCarriesDisp(const cs_insn& in, int64_t disp) {
    const cs_x86& x = in.detail->x86;
    for (int k = 0; k < x.op_count; ++k) {
        const cs_x86_op& op = x.operands[k];
        if (op.type != X86_OP_MEM) continue;
        if (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_INVALID) continue;
        if ((int64_t)op.mem.disp == disp) return true;
    }
    return false;
}

// Try to decode a real instruction that STARTS at rva `at`, by anchoring the
// decode 1..15 bytes earlier and requiring it to tile exactly onto `at`. Returns
// true and fills `out` when at least one anchor agrees and the instruction
// carries the displacement.
inline bool consensusDecodeAt(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                              uint64_t base, uint32_t at, int64_t disp, cs_insn& out, int& agreeing) {
    const ExSec* s = nullptr;
    for (auto& x : secs) if (at >= x.va && at < x.va + (std::max)(x.vs, x.rs)) { s = &x; break; }
    if (!s || !(s->ch & 0x20000000u)) return false;
    agreeing = 0; bool have = false;
    for (int back = 0; back <= 15; ++back) {
        if ((uint32_t)back > at - s->va) break;
        uint32_t start = at - back;
        uint32_t off = start - s->va; if (off >= s->rs) continue;
        size_t fo = (size_t)s->rp + off;
        size_t avail = (std::min)((size_t)64, (size_t)(s->rs - off));
        if (fo + avail > img.size()) avail = img.size() - fo;
        if (!avail) continue;
        cs_insn* buf = nullptr;
        size_t n = cs_disasm(h, img.data() + fo, avail, base + start, 0, &buf);
        if (!n) { if (buf) cs_free(buf, n); continue; }
        for (size_t i = 0; i < n; ++i) {
            if (buf[i].address != base + at) continue;
            if (insnCarriesDisp(buf[i], disp)) { ++agreeing; if (!have) { out = buf[i]; have = true; } }
            break;
        }
        cs_free(buf, n);
    }
    return have;
}


// ---------------------------------------------------------------------------
// result model
// ---------------------------------------------------------------------------

struct Consumer {
    std::string kind;      // "branch" | "arg" | "store" | "return" | "rmw" | "flags" | "unknown"
    std::string text;      // human-readable one-liner
    // structured detail (JSON); empty where not applicable
    std::string predicate; // "test byte ptr [r13+0x4330], 1 ; jne"
    uint64_t    taken = 0, notTaken = 0;
    int         argIndex = 0;
    std::string target;    // callee name / store destination
    uint32_t    at = 0;    // rva of the consuming instruction
};

struct Hit {
    uint32_t    rva = 0;
    uint32_t    fnRva = 0;
    std::string fnName;
    uint32_t    fnOff = 0;
    std::string fnHow;     // how the owner was attributed: analyzer|pdata|scope|nearest|none
    std::string kind;      // "read" | "write" | "rw" | "addr"
    unsigned    size = 0;  // access width in bytes (0 for lea)
    std::string text;      // "mov eax, dword ptr [rcx + 0x88]"
    std::string bytes;     // "8b 81 88 00 00 00"   (never empty: no bytes => no hit)
    std::string baseReg;   // canonical base register name
    // True only when the base really is a frame base: rsp always, rbp ONLY in a function
    // whose UNWIND_INFO declares rbp as the frame register.
    bool        stackBased = false;
    // Set when the base is rbp but there is no readable .pdata/UNWIND_INFO for the owner,
    // so whether it is a frame local is genuinely UNKNOWN. Reported as unknown, not guessed.
    bool        frameBaseUnknown = false;
    // True when the linear decode desynced past this instruction and the byte
    // prefilter + consensus decode recovered it. Such a hit is REAL (its bytes are
    // shown) but has no trustworthy successor stream, so its consumer is "unknown".
    bool        recovered = false;
    int         consensusAnchors = 0;   // how many independent decode anchors agreed
    // MATERIALISED INDEX (--materialised). `mov eax,0x30 ; mov [rdi+rax],rbx` writes
    // object+0x30, but the instruction's displacement is LITERALLY 0, so no
    // displacement-keyed search can ever match it. When the offset arrives through a
    // register instead of the encoding, the hit is INFERRED, not read off the operand,
    // and is reported separately with the instruction that materialised the constant.
    bool        materialised = false;
    uint32_t    matAt = 0;              // rva of the `mov reg, imm` that produced the offset
    std::string matReg, matText, matBytes;
    std::string matRole;                // "index" | "base"
    std::vector<Consumer> consumers;
};

struct ScanOptions {
    int64_t  disp = 0;
    // Additional displacements naming the SAME storage (--also / --rebased). The
    // same field is routinely reached at a second displacement through a
    // sub-object pointer (`lea rcx,[obj+K]` then `[rcx+DISP-K]`) or from a table
    // base vs its first element. Matching only one displacement reports the other
    // writers as absent, which reads as proof and is not.
    std::vector<int64_t> altDisps;
    bool matchesDisp(int64_t d) const {
        if (d == disp) return true;
        for (int64_t a : altDisps) if (d == a) return true;
        return false;
    }
    int      wantSize = 0;        // 0 = any
    std::string baseReg;          // "" = any
    bool     haveVal = false;     // --val, writers only
    long long wantVal = 0;
    bool     wantReads = true;
    bool     wantWrites = false;
    bool     includeLea = true;   // report `lea reg,[base+disp]` as kind "addr"
    bool     includeStack = true; // rsp/rbp-based accesses (frame locals) still listed, but tagged
    int      followIns = 40;      // value-follow budget, instructions
    int      followBlocks = 6;    // value-follow budget, basic-block boundaries crossed
    int      maxHits = 0;         // 0 = unlimited
    // --materialised: also match accesses whose offset is carried in a REGISTER rather
    // than encoded in the instruction (`mov eax,0x30 ; mov [rdi+rax],rbx`). These have
    // displacement literally 0 and are invisible to every displacement search, which is
    // how a player-datum allocator hunt came back empty. Off by default because the hits
    // are INFERRED and must never be silently mixed with literal ones.
    bool     materialised = false;
    int      matWindow = 16;      // instructions between the `mov reg,imm` and the use
    // Oracle filled in by scan(): 1 = rbp IS the frame pointer of the function containing
    // this rva, 0 = it is not (so `[rbp+disp]` is a real struct field), -1/unset = unknown.
    // Without it, `[rbp+disp]` gets called a frame local in code MSVC compiled with the
    // frame pointer omitted, which is most optimised x64 code.
    std::function<int(uint32_t)> rbpFrameAt;
};

struct ScanResult {
    std::vector<Hit> hits;
    bool     capped = false;
    uint64_t skippedBytes = 0;
    uint32_t gaps = 0;
    uint64_t scannedBytes = 0;
    uint64_t execBytes = 0;       // total file-backed executable bytes in the image
    uint64_t uncoveredBytes = 0;  // exec bytes no code range covered (honest coverage report)
    int      stackHits = 0;       // hits on a REAL frame base (rsp, or rbp where UNWIND_INFO says so)
    int      recovered = 0;       // hits the linear decode desynced past, recovered by consensus
    int      materialised = 0;    // hits whose offset arrived in a register (--materialised)
    uint64_t matConstants = 0;    // `mov reg, <wanted disp>` sites seen (with or without a use)
    uint64_t matNoUse = 0;        // ...of which no memory use of that register was found in window
    uint64_t candidates = 0;      // byte-prefilter candidate positions examined
    uint64_t unresolvedCandidates = 0;  // candidates no decode could explain (reported, never hidden)
    uint64_t overlapRejected = 0;       // candidate starts strictly inside an already-decoded instruction
};

// ---------------------------------------------------------------------------
// helpers shared by the scanner
// ---------------------------------------------------------------------------

inline std::string hexBytes(const cs_insn& in) {
    std::string s; char b[4];
    for (uint16_t i = 0; i < in.size; ++i) { std::snprintf(b, sizeof b, "%02x", in.bytes[i]); if (i) s += ' '; s += b; }
    return s;
}
inline std::string insText(const cs_insn& in) {
    std::string s = in.mnemonic; if (in.op_str[0]) { s += ' '; s += in.op_str; } return s;
}
// Render a memory operand the way a reader wants to see a destination: "[r8]",
// "[rcx + 0x88]", "[rbx + rax*4 + 0x30]".
inline std::string memDesc(csh h, const cs_x86_op& op) {
    std::string s = "[";
    if (op.mem.base != X86_REG_INVALID) { const char* n = cs_reg_name(h, op.mem.base); s += n ? n : "?"; }
    if (op.mem.index != X86_REG_INVALID) {
        const char* n = cs_reg_name(h, op.mem.index);
        if (s.size() > 1) s += " + ";
        s += n ? n : "?"; char b[8]; std::snprintf(b, sizeof b, "*%u", op.mem.scale); s += b;
    }
    if (op.mem.disp) {
        char b[32];
        if (op.mem.disp < 0) std::snprintf(b, sizeof b, " - 0x%llX", (unsigned long long)(-(long long)op.mem.disp));
        else                 std::snprintf(b, sizeof b, " + 0x%llX", (unsigned long long)op.mem.disp);
        if (s.size() == 1) std::snprintf(b, sizeof b, "0x%llX", (unsigned long long)op.mem.disp);
        s += b;
    }
    return s + "]";
}

// ---------------------------------------------------------------------------
// the value follower
// ---------------------------------------------------------------------------

// Follow the register loaded by insn `idx` forward through the decoded listing and
// classify what consumes it. Deliberately conservative:
//   * stops at an unconditional jmp / ret / int3 rather than walking into code
//     that is not a successor of this instruction
//   * stops when the taint set empties (the value was overwritten)
//   * attributes a Jcc to a compare ONLY when that compare is the instruction
//     that last wrote the flags -- this is what stops a predicate being read
//     backwards
//   * emits "unknown" (with a reason) rather than inventing a consumer
inline std::vector<Consumer> followValue(csh h, const Decoded& d, size_t idx, uint64_t base,
                                         const std::set<int>& seed, const ScanOptions& o,
                                         const std::function<std::string(uint32_t)>& nameOfRva,
                                         const std::function<bool(size_t,int)>& regIsPristineArg) {
    std::vector<Consumer> out;
    std::set<int> taint = seed;
    // A compare/test that involved the tracked value and currently owns the flags.
    bool haveCmp = false; size_t cmpIdx = 0; std::string cmpText;
    size_t flagOwner = (size_t)-1;                     // index of the last flag-writing insn
    int blocks = 0; std::string stopReason = "budget exhausted";
    // Seeded from the read itself when the read IS the flag setter (test/cmp [f],imm).
    {
        const cs_insn& in = d.ins[idx];
        const cs_x86& x = in.detail->x86;
        if (x.eflags & (X86_EFLAGS_MODIFY_ZF | X86_EFLAGS_MODIFY_CF | X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_OF)) {
            haveCmp = true; cmpIdx = idx; cmpText = insText(in); flagOwner = idx;
        }
    }
    size_t j = idx + 1;
    for (int steps = 0; j < d.ins.size() && steps < o.followIns; ++j, ++steps) {
        const cs_insn& in = d.ins[j];
        const cs_x86& x = in.detail->x86;

        // --- conditional branch: does it test our value? ---
        if (isJcc(in.id)) {
            if (haveCmp && flagOwner == cmpIdx && x.op_count >= 1 && x.operands[0].type == X86_OP_IMM) {
                uint64_t tk = (uint64_t)x.operands[0].imm, nt = in.address + in.size;
                Consumer c; c.kind = "branch"; c.at = (uint32_t)(in.address - base);
                c.predicate = cmpText + " ; " + in.mnemonic;
                c.taken = tk; c.notTaken = nt;
                char b[352];
                long long delta = (long long)tk - (long long)(in.address + in.size);
                std::snprintf(b, sizeof b, "%s ; %s %s0x%llX  ->  taken 0x%llX (%s), else 0x%llX",
                    cmpText.c_str(), in.mnemonic,
                    delta >= 0 ? "+" : "-", (unsigned long long)(delta >= 0 ? delta : -delta),
                    (unsigned long long)tk,
                    delta >= 0 ? "skips forward" : "loops back",
                    (unsigned long long)nt);
                c.text = b; out.push_back(c);
            }
            ++blocks; if (blocks > o.followBlocks) { stopReason = "basic-block budget exhausted"; break; }
            haveCmp = false;
            continue;
        }
        // --- flag consumers other than a jump ---
        if ((isSetcc(in.id) || isCmovcc(in.id)) && haveCmp && flagOwner == cmpIdx) {
            Consumer c; c.kind = "flags"; c.at = (uint32_t)(in.address - base);
            c.text = cmpText + " ; " + insText(in) + "  (conditional value select, no jump)";
            c.predicate = cmpText + " ; " + in.mnemonic;
            out.push_back(c);
            // cmovcc's destination now conditionally carries the value: keep tracking it.
            if (isCmovcc(in.id) && x.op_count >= 1 && x.operands[0].type == X86_OP_REG) {
                int di = gpIndex(x.operands[0].reg); if (di >= 0) taint.insert(di);
            }
            continue;
        }
        // --- call: is the value an argument? ---
        if (in.id == X86_INS_CALL) {
            std::string callee = "(indirect)";
            if (x.op_count >= 1 && x.operands[0].type == X86_OP_IMM)
                callee = nameOfRva((uint32_t)((uint64_t)x.operands[0].imm - base));
            else if (x.op_count >= 1 && x.operands[0].type == X86_OP_MEM)
                callee = "unresolved indirect " + memDesc(h, x.operands[0]);
            for (int gp : {1, 2, 8, 9}) {
                if (!taint.count(gp)) continue;
                Consumer c; c.kind = "arg"; c.at = (uint32_t)(in.address - base);
                c.argIndex = argSlotOf(gp); c.target = callee;
                char b[320];
                std::snprintf(b, sizeof b, "arg %d (%s) of call %s", c.argIndex, gpName(gp), callee.c_str());
                c.text = b; out.push_back(c);
            }
            for (int k = 0; k < 16; ++k) if (isVolatileGp(k)) taint.erase(k);
            haveCmp = false; flagOwner = (size_t)-1;
            if (taint.empty()) { stopReason = "value lives only in volatile registers, destroyed by the call"; ++j; break; }
            continue;
        }
        // --- return ---
        if (in.id == X86_INS_RET || in.id == X86_INS_RETF || in.id == X86_INS_RETFQ) {
            if (taint.count(0)) {
                Consumer c; c.kind = "return"; c.at = (uint32_t)(in.address - base);
                c.text = "returned (value is in rax at ret)"; out.push_back(c);
            }
            stopReason = "ret"; ++j; break;
        }
        // --- unconditional transfer: do NOT walk into a non-successor ---
        if (in.id == X86_INS_JMP || in.id == X86_INS_INT3 || in.id == X86_INS_UD2) {
            stopReason = (in.id == X86_INS_JMP) ? "unconditional jmp (linear successor is not a control-flow successor)"
                                                : "trap/undefined instruction";
            ++j; break;
        }

        // --- memory store of the tracked value ---
        bool consumedHere = false;
        for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type != X86_OP_MEM || op.mem.base == X86_REG_RIP) continue;
            bool w = (op.access & CS_AC_WRITE) != 0 || (op.access == 0 && k == 0 && in.id == X86_INS_MOV);
            if (!w) continue;
            bool srcTainted = false;
            for (int m = 0; m < x.op_count; ++m)
                if (m != k && x.operands[m].type == X86_OP_REG && taint.count(gpIndex(x.operands[m].reg))) srcTainted = true;
            if (!srcTainted) continue;
            Consumer c; c.kind = "store"; c.at = (uint32_t)(in.address - base);
            c.target = memDesc(h, op);
            int bgp = gpIndex(op.mem.base);
            std::string note;
            if (bgp >= 0 && argSlotOf(bgp) && regIsPristineArg(j, bgp)) {
                char nb[80]; std::snprintf(nb, sizeof nb, "  (OUT-PARAMETER: arg %d, %s, never reassigned)", argSlotOf(bgp), gpName(bgp));
                note = nb;
            } else if (bgp == 4) note = "  (stack local)";
            else if (bgp == 5) {
                // Same rule as the hit classifier: rbp is a frame base only where the
                // function's UNWIND_INFO declares it one. Saying "stack local" about a
                // frame-pointer-omitted function contradicts fieldwrite on the same insn.
                const int fr = o.rbpFrameAt ? o.rbpFrameAt(c.at) : -1;
                if (fr == 1)      note = "  (stack local)";
                else if (fr == 0) note = "  (rbp is NOT this function's frame pointer here — a struct field, not a local)";
                else              note = "  (rbp-based; no unwind info for this function, so frame-local vs struct field is UNKNOWN)";
            }
            c.text = "stored to " + c.target + note; out.push_back(c);
            consumedHere = true;
        }

        // --- flag-setting compare involving the tracked value ---
        bool writesFlags = (x.eflags & (X86_EFLAGS_MODIFY_ZF | X86_EFLAGS_MODIFY_CF | X86_EFLAGS_MODIFY_SF | X86_EFLAGS_MODIFY_OF)) != 0;
        bool touchesTaint = false;
        for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type == X86_OP_REG && taint.count(gpIndex(op.reg))) touchesTaint = true;
            if (op.type == X86_OP_MEM && (taint.count(gpIndex(op.mem.base)) || taint.count(gpIndex(op.mem.index)))) touchesTaint = true;
        }
        if (writesFlags) {
            if (touchesTaint) { haveCmp = true; cmpIdx = j; cmpText = insText(in); flagOwner = j; }
            else { haveCmp = false; flagOwner = j; }
        }

        // --- propagate / kill ---
        // A reg-to-reg move of the tracked value extends the taint set. Anything
        // else that writes a tracked register kills it (unless the write is a
        // derivation such as `sub ecx,1` in a value ladder, where the SOURCE is
        // the tracked register itself).
        for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type != X86_OP_REG || !(op.access & CS_AC_WRITE)) continue;
            int di = gpIndex(op.reg); if (di < 0) continue;
            bool srcTainted = false;
            for (int m = 0; m < x.op_count; ++m)
                if (m != k && x.operands[m].type == X86_OP_REG && taint.count(gpIndex(x.operands[m].reg))) srcTainted = true;
            bool derivesFromSelf = (op.access & CS_AC_READ) && taint.count(di);
            if (srcTainted || derivesFromSelf) taint.insert(di);
            else taint.erase(di);
        }
        if (taint.empty() && !consumedHere) { stopReason = "value overwritten"; ++j; break; }
        if (taint.empty()) { stopReason = "value overwritten after being consumed"; ++j; break; }
    }
    // Value ladder: two or more distinct predicates on the same (derived) value.
    int branches = 0; for (auto& c : out) if (c.kind == "branch") ++branches;
    if (branches >= 2) {
        Consumer c; c.kind = "ladder";
        char b[160]; std::snprintf(b, sizeof b, "value ladder: %d predicates test this value (switch/if-else chain above)", branches);
        c.text = b; out.push_back(c);
    }
    if (out.empty()) {
        Consumer c; c.kind = "unknown";
        c.text = "unknown -- no consumer observed before the follower stopped (" + stopReason + ")";
        out.push_back(c);
    }
    return out;
}

// ---------------------------------------------------------------------------
// the scan
// ---------------------------------------------------------------------------

// Merge a set of [lo,hi) ranges in place.
inline void mergeRanges(std::vector<std::pair<uint32_t, uint32_t>>& r) {
    if (r.empty()) return;
    std::sort(r.begin(), r.end());
    std::vector<std::pair<uint32_t, uint32_t>> m; m.push_back(r[0]);
    for (size_t i = 1; i < r.size(); ++i) {
        if (r[i].first <= m.back().second) { if (r[i].second > m.back().second) m.back().second = r[i].second; }
        else m.push_back(r[i]);
    }
    r.swap(m);
}

// Build the code ranges to scan: every analyzer function UNION every .pdata
// RUNTIME_FUNCTION, UNION any explicitly requested scope range.
//
// The union of the first two is not enough on its own. A short leaf function
// (no prologue => no unwind data) that the analyzer also missed belongs to
// neither set: `fieldread ... --in 0x51CC40` would then scan 0 bytes of the very
// function the user named and report "0 hits", which is the exact class of
// silent miss this verb exists to prevent. So when the caller asked for a
// specific region we scan that region verbatim, and whatever the union does NOT
// cover is reported as `uncovered_code_bytes` rather than hidden.
inline void collectCodeRanges(const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                              const NativeAnalyze::Report& rep, const RvaScope& scope,
                              std::vector<std::pair<uint32_t, uint32_t>>& out,
                              uint64_t& execBytes) {
    execBytes = 0;
    for (auto& s : secs) if (s.ch & 0x20000000u) execBytes += s.rs;

    // An explicit --in / --range is a deliberate narrowing: honour it verbatim and
    // do not sweep the rest of the image (that is also what keeps a scoped query
    // on a 67 MB binary fast).
    if (!scope.ranges.empty()) {
        // Only ranges that OVERLAP the scope. Collecting every function here and merging
        // made `fieldio --in <fn>` decode the whole binary (4.6 s for one 1.5 KB function).
        auto overlaps = [&](uint32_t b, uint32_t e) { for (auto& r : scope.ranges) if (b < r.second && r.first < e) return true; return false; };
        for (auto& fe : rep.functions) if (fe.endRva > fe.beginRva && fe.endRva - fe.beginRva <= 0x40000 && overlaps(fe.beginRva, fe.endRva)) out.push_back({ fe.beginRva, fe.endRva });
        std::vector<decpp::Sec> dsecs; for (auto& s : secs) dsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
        size_t pdOff = 0, nent = 0;
        if (decpp::pdataArray(img, dsecs, pdOff, nent))
            for (size_t i = 0; i < nent; ++i) {
                uint32_t b = 0, e = 0;
                std::memcpy(&b, &img[pdOff + i * 12], 4); std::memcpy(&e, &img[pdOff + i * 12 + 4], 4);
                if (e > b && e - b <= 0x40000 && overlaps(b, e)) out.push_back({ b, e });
            }
        for (auto& r : scope.ranges) if (r.second > r.first) out.push_back(r);
        mergeRanges(out);
        return;
    }

    // UNSCOPED: sweep every executable byte.
    //
    // Gating the disassembly on `analyzer functions UNION .pdata` left ~392 KB of
    // the CE sim DLL (5%) never examined, so a field access in a leaf function
    // with no unwind data was invisible. This is the same defect class already
    // fixed in ripxref, and it is proven to matter -- the `lea rcx,[rip+..]` at
    // MCC+0x1E4C4C lives in exactly such a gap. .pdata and the analyzer's function
    // list are still used, but for ATTRIBUTION only (resolveOwner), never to
    // decide what gets decoded.
    //
    // Swept in WINDOWS, for two reasons:
    //   * memory. Each range is decoded into one Decoded holding a cs_detail per
    //     instruction (~1.5 KB each). A whole 7.9 MB section in one call would be
    //     multiple GB; 64 KB keeps a window well under the largest single range
    //     the old function-based path already produced (0x40000).
    //   * the windows OVERLAP by kOverlap bytes. An instruction straddling a seam
    //     would otherwise be chopped, and a chopped decode is exactly how a REX
    //     prefix gets dropped and a qword store is reported as a dword. The
    //     following window re-decodes the seam with a proper run-up; duplicate
    //     hits from the overlap are removed by RVA downstream.
    const uint32_t kWin = 64u * 1024u;
    const uint32_t kOverlap = 64u;          // > max x86 instruction length (15)
    for (auto& s : secs) {
        if (!(s.ch & 0x20000000u) || !s.rs) continue;
        for (uint32_t p = 0; p < s.rs; p += kWin) {
            uint32_t lo = s.va + p;
            uint64_t hi64 = (uint64_t) s.va + (uint64_t) p + kWin + kOverlap;
            uint64_t cap  = (uint64_t) s.va + s.rs;
            uint32_t hi = (uint32_t)(hi64 < cap ? hi64 : cap);
            if (hi > lo) out.push_back({ lo, hi });
        }
    }
    // Deliberately NOT merged: merging would collapse the windows back into one
    // range per section and reinstate the memory blow-up the windowing avoids.
}

// ---------------------------------------------------------------------------
// Is RBP this function's FRAME POINTER, or just another pointer register?
//
// x64 MSVC omits the frame pointer by default, so in optimised code rbp is an
// ordinary callee-saved GPR and routinely holds a `this`/session pointer. Calling
// every `[rbp + disp]` a frame local made fieldread stamp "FRAME LOCAL" on genuine
// struct-field reads — and disagree with fieldwrite about the same instruction in
// the same function. That is exactly the "confidently wrong" failure this tool
// refuses to ship.
//
// This is not a heuristic: UNWIND_INFO records it. Byte +3 of a function's
// UNWIND_INFO is `FrameRegister:4 | FrameOffset:4`; FrameRegister == 0 means "no
// frame pointer", 5 means RBP. CHAININFO entries (flags bit 0x4) forward to the
// primary's UNWIND_INFO.
//
// Returns the frame register number, or -1 when there is no readable .pdata entry.
// -1 is UNKNOWN and must never be reported as either answer.
inline int unwindFrameRegister(const std::vector<uint8_t>& img,
                               const std::vector<decpp::Sec>& dsecs, uint32_t rva) {
    size_t pdOff = 0, nent = 0;
    if (!decpp::pdataArray(img, dsecs, pdOff, nent) || !nent) return -1;
    auto beg = [&](size_t i) { uint32_t v; std::memcpy(&v, &img[pdOff + i * 12], 4); return v; };
    auto end = [&](size_t i) { uint32_t v; std::memcpy(&v, &img[pdOff + i * 12 + 4], 4); return v; };
    size_t lo = 0, hi = nent, idx = nent;
    while (lo < hi) { size_t mid = (lo + hi) / 2; uint32_t b = beg(mid);
        if (rva < b) hi = mid; else if (rva >= end(mid)) lo = mid + 1; else { idx = mid; break; } }
    if (idx == nent) return -1;
    uint32_t u = 0; std::memcpy(&u, &img[pdOff + idx * 12 + 8], 4);
    for (int guard = 0; guard < 8; ++guard) {
        long long off = decpp::rvaToOff(dsecs, u);
        if (off < 0 || (size_t)off + 4 > img.size()) return -1;
        const uint8_t verFlags = img[(size_t)off];
        const uint8_t codes    = img[(size_t)off + 2];
        if (((verFlags >> 3) & 0x1F) & 0x4) {                       // UNW_FLAG_CHAININFO
            const size_t chain = (size_t)off + 4 + ((size_t)((codes + 1u) & ~1u)) * 2u;
            if (chain + 12 > img.size()) return -1;
            std::memcpy(&u, &img[chain + 8], 4);                    // chained entry's UnwindData
            continue;
        }
        return (int)(img[(size_t)off + 3] & 0x0F);
    }
    return -1;
}

inline ScanResult scan(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                       uint64_t base, const NativeAnalyze::Report& rep, const RvaScope& scope,
                       const ScanOptions& o,
                       const std::function<std::string(uint32_t)>& nameOfRva,
                       const std::function<Owner(uint32_t)>& containing) {
    ScanResult res;
    std::vector<std::pair<uint32_t, uint32_t>> ranges;
    collectCodeRanges(img, secs, rep, scope, ranges, res.execBytes);
    // Coverage must be measured on the UNION of the ranges. The sweep windows
    // overlap, so summing their lengths would over-count and could only ever
    // flatter the number -- merge a copy and measure that.
    std::vector<std::pair<uint32_t, uint32_t>> mergedRanges = ranges;
    mergeRanges(mergedRanges);
    if (scope.ranges.empty()) {
        uint64_t covered = 0;
        for (auto& r : mergedRanges) covered += (r.second - r.first);
        res.uncoveredBytes = res.execBytes > covered ? res.execBytes - covered : 0;
    } else {
        // SCOPED query. The meaningful coverage question is "did we disassemble
        // the region you asked about", not "did we disassemble the image" -- the
        // scan loop deliberately skips everything outside the scope, so the
        // image-wide figure claimed 95% coverage for a run that looked at one
        // function. Measure the intersection of what we scan with what was asked.
        std::vector<std::pair<uint32_t, uint32_t>> want = scope.ranges;
        mergeRanges(want);
        uint64_t wantBytes = 0, gotBytes = 0;
        for (auto& w : want) {
            wantBytes += (w.second - w.first);
            for (auto& r : mergedRanges) {
                uint32_t lo = r.first > w.first ? r.first : w.first;
                uint32_t hi = r.second < w.second ? r.second : w.second;
                if (hi > lo) gotBytes += (hi - lo);
            }
        }
        res.execBytes = wantBytes;
        res.uncoveredBytes = wantBytes > gotBytes ? wantBytes - gotBytes : 0;
    }

    // Per-function "is rbp the frame pointer?" oracle, memoised by owner rva.
    // 1 = yes, 0 = no (rbp is an ordinary pointer register), -1 = unknown.
    std::vector<decpp::Sec> frDsecs;
    for (auto& s : secs) frDsecs.push_back({ s.va, 0u, s.rp, s.rs, s.ch });
    auto frMemo = std::make_shared<std::map<uint32_t, int>>();
    std::function<int(uint32_t)> rbpFrameAt = [&img, frDsecs, frMemo](uint32_t r) -> int {
        auto it = frMemo->find(r);
        if (it != frMemo->end()) return it->second;
        int fr = unwindFrameRegister(img, frDsecs, r);
        int v = (fr < 0) ? -1 : (fr == 5 ? 1 : 0);
        (*frMemo)[r] = v;
        return v;
    };
    // Local copy so the consumer pass (followValue) can consult the same oracle.
    ScanOptions optsFV = o;
    optsFV.rbpFrameAt = rbpFrameAt;

    // Classify one instruction against the requested field. Shared by the linear
    // pass and the desync-recovery pass so a recovered hit is filtered, sized and
    // labelled by EXACTLY the same rules as a normally decoded one. `ctx`/`ctxIdx`
    // supply the decoded stream for the value-follower; when they are null the hit
    // is reported without a consumer classification (the caller supplies an honest
    // "unknown" instead of a guess).
    // `matGp >= 0` switches the operand test from "the encoded displacement is the one we
    // want" to "this operand is addressed through the register that was just loaded with
    // the displacement we want" -- the materialised-index case. Everything downstream
    // (access classification, size/value/base filters, owner attribution, value follow)
    // is deliberately IDENTICAL, so an inferred hit is judged by exactly the same rules
    // as a literal one and differs only in how it was found.
    auto buildHit = [&](const cs_insn& in, Hit& hh, const Decoded* ctx, size_t ctxIdx,
                        int matGp = -1) -> bool {
        const cs_x86& x = in.detail->x86;
        uint32_t rva = (uint32_t)(in.address - base);
        if (!scope.contains(rva)) return false;
        for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type != X86_OP_MEM) continue;
            if (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_INVALID) continue;  // register-based only
            // Which register holds the OBJECT pointer. Normally the operand's base; in the
            // materialised case the constant lives in one of the two registers and the object
            // is the other one, whichever way the assembler encoded `[obj+off]`.
            unsigned objReg = op.mem.base;
            if (matGp >= 0) {
                bool bIsConst = (gpIndex(op.mem.base) == matGp);
                bool iIsConst = (op.mem.index != X86_REG_INVALID && gpIndex(op.mem.index) == matGp && op.mem.scale == 1);
                if (bIsConst == iIsConst) continue;            // neither, or the same register twice
                // A non-zero literal displacement means the operand ALREADY carries an offset of
                // its own, so the register contributes a SECOND term and the access is not this
                // field. Only a bare `[obj + constReg]` is unambiguous.
                if (op.mem.disp != 0) continue;
                if (bIsConst) {
                    if (op.mem.index == X86_REG_INVALID) continue;   // `[constReg]` alone is absolute, not a field
                    if (op.mem.scale != 1) continue;                 // `[const + i*4]` is a table index, not this offset
                    objReg = op.mem.index;
                } else {
                    if (op.mem.base == X86_REG_INVALID) continue;
                }
            }
            else if (!o.matchesDisp((int64_t)op.mem.disp)) continue;
            if (!o.baseReg.empty() && !RegMatches(h, objReg, o.baseReg)) continue;

            bool reads = false, writes = false;
            bool isLea = (in.id == X86_INS_LEA);
            if (!isLea) memAccessFlags(in, op, k, reads, writes);

            std::string kind;
            if (isLea)                kind = "addr";
            else if (reads && writes) kind = "rw";
            else if (writes)          kind = "write";
            else if (reads)           kind = "read";
            else continue;

            if (kind == "addr" && !o.includeLea) continue;
            if (kind == "read"  && !o.wantReads) continue;
            if (kind == "write" && !o.wantWrites) continue;
            if (kind == "rw"    && !o.wantReads && !o.wantWrites) continue;
            if (kind == "addr"  && !o.wantReads) continue;   // address-of belongs with the consumer view
            if (o.wantSize && !isLea && op.size != (uint8_t)o.wantSize) continue;
            if (o.haveVal) {                                  // --val: writers of an immediate
                bool ok = false;
                for (int m = 0; m < x.op_count; ++m)
                    if (x.operands[m].type == X86_OP_IMM && (long long)x.operands[m].imm == o.wantVal) { ok = true; break; }
                if (!ok) continue;
            }
            int bgp = gpIndex(objReg);
            // rsp is always a frame base. rbp is a frame base ONLY where the function's
            // UNWIND_INFO says so — otherwise it is an ordinary callee-saved pointer and
            // `[rbp + disp]` is a genuine struct field, not a local.
            const int rbpFrame = (bgp == 5) ? (rbpFrameAt ? rbpFrameAt(rva) : -1) : 0;
            const bool frameBased = (bgp == 4) || (bgp == 5 && rbpFrame == 1);
            if (frameBased && !o.includeStack) continue;

            hh.rva = rva; hh.kind = kind; hh.size = isLea ? 0u : op.size;
            hh.text = insText(in); hh.bytes = hexBytes(in);
            if (hh.bytes.empty()) continue;                   // never report a hit we cannot show bytes for
            { const char* bn = cs_reg_name(h, objReg); hh.baseReg = bn ? bn : "?"; }
            hh.stackBased = frameBased;
            hh.frameBaseUnknown = (bgp == 5 && rbpFrame < 0);
            auto f = containing(rva);
            hh.fnRva = f.begin; hh.fnName = f.begin ? nameOfRva(f.begin) : "(no function)";
            hh.fnOff = f.begin ? rva - f.begin : 0;
            hh.fnHow = f.how ? f.how : "none";

            if (kind == "rw") {
                Consumer c; c.kind = "rmw"; c.at = rva;
                c.text = "read-modify-write: this instruction both reads and rewrites the field in place";
                hh.consumers.push_back(c);
            }
            if (ctx && (kind == "read" || kind == "rw" || kind == "addr")) {
                std::set<int> seed;
                for (int m = 0; m < x.op_count; ++m)
                    if (x.operands[m].type == X86_OP_REG && (x.operands[m].access & CS_AC_WRITE)) {
                        int di = gpIndex(x.operands[m].reg); if (di >= 0) seed.insert(di);
                    }
                // Which incoming argument registers are still pristine here? Used to
                // name an out-parameter store honestly (`[r8]` is arg 3 only if r8 was
                // never reassigned since function entry).
                auto pristineArg = [&](size_t upTo, int gp) -> bool {
                    for (size_t k2 = 0; k2 < upTo && k2 < ctx->ins.size(); ++k2) {
                        const cs_x86& xx = ctx->ins[k2].detail->x86;
                        if (ctx->ins[k2].id == X86_INS_CALL && isVolatileGp(gp)) return false;
                        for (int m = 0; m < xx.op_count; ++m)
                            if (xx.operands[m].type == X86_OP_REG && (xx.operands[m].access & CS_AC_WRITE) && gpIndex(xx.operands[m].reg) == gp) return false;
                    }
                    return true;
                };
                // A seedless read (e.g. `test [f],imm`) still gets its branch
                // classification: followValue seeds the flag state from the read itself.
                auto more = followValue(h, *ctx, ctxIdx, base, seed, optsFV, nameOfRva, pristineArg);
                for (auto& c : more) if (!(c.kind == "unknown" && !hh.consumers.empty())) hh.consumers.push_back(c);
            }
            return true;
        }
        return false;
    };

    // The unscoped sweep uses OVERLAPPING windows so no instruction is chopped at
    // a seam, which means the seam bytes get decoded twice. Report each site once.
    std::set<uint32_t> seenHitRva;
    // Bytes actually covered by the scan, counted once even where windows overlap.
    std::set<std::pair<uint32_t, uint32_t>> scannedSpans;
    for (auto& r : ranges) {
        if (res.capped) break;
        if (!scope.overlaps(r.first, r.second)) continue;
        Decoded d;
        if (!decodeRange(h, img, secs, base, r.first, r.second, d)) continue;
        scannedSpans.insert(r);
        res.skippedBytes += d.skippedBytes; res.gaps += d.gaps;

        for (size_t i = 0; i < d.ins.size() && !res.capped; ++i) {
            Hit hh;
            if (!buildHit(d.ins[i], hh, &d, i)) continue;
            if (!seenHitRva.insert(hh.rva).second) continue;   // overlap duplicate
            if (hh.stackBased) ++res.stackHits;
            res.hits.push_back(hh);
            if (o.maxHits > 0 && (int)res.hits.size() >= o.maxHits) res.capped = true;
        }

        // ---- MATERIALISED INDEX PASS (--materialised) --------------------------
        // `mov eax,0x30 ; mov [rdi+rax],rbx` accesses object+0x30 with the instruction's
        // displacement LITERALLY 0. No displacement-keyed search can match it, and the
        // existing --auto-alias does not help (it harvests `lea` bases, a different
        // idiom). So find the constant in a register and follow it to its use.
        if (o.materialised && !res.capped) {
            for (size_t i = 0; i < d.ins.size() && !res.capped; ++i) {
                const cs_insn& mi = d.ins[i];
                if (mi.id != X86_INS_MOV || !mi.detail) continue;
                const cs_x86& mx = mi.detail->x86;
                if (mx.op_count != 2) continue;
                if (mx.operands[0].type != X86_OP_REG || mx.operands[1].type != X86_OP_IMM) continue;
                int gp = gpIndex(mx.operands[0].reg);
                if (gp < 0 || isStackBase(gp)) continue;
                if (!o.matchesDisp((int64_t)mx.operands[1].imm)) continue;
                if (!scope.contains((uint32_t)(mi.address - base))) continue;
                ++res.matConstants;

                bool usedSomewhere = false;
                for (size_t j = i + 1; j < d.ins.size() && (int)(j - i) <= o.matWindow; ++j) {
                    const cs_insn& in = d.ins[j];
                    if (!in.detail) break;
                    const cs_x86& x = in.detail->x86;
                    // A call destroys a volatile register: past it the constant is gone and
                    // anything we matched would be a different value entirely.
                    if (in.id == X86_INS_CALL && isVolatileGp(gp)) break;
                    Hit hh;
                    // `usedSomewhere` must reflect that the register WAS used to
                    // address memory, independently of whether an overlapping
                    // sweep window already reported this exact site -- otherwise
                    // a seam duplicate would inflate the matNoUse tally.
                    bool matched = buildHit(in, hh, &d, j, gp);
                    if (matched) usedSomewhere = true;
                    if (matched && seenHitRva.insert(hh.rva).second) {
                        hh.materialised = true;
                        hh.matAt   = (uint32_t)(mi.address - base);
                        hh.matReg  = gpName(gp);
                        hh.matText = insText(mi);
                        hh.matBytes = hexBytes(mi);
                        hh.matRole = (gpIndex(x.operands[0].type == X86_OP_MEM ? x.operands[0].mem.index
                                                                              : X86_REG_INVALID) == gp) ? "index" : "index/base";
                        if (hh.stackBased) ++res.stackHits;
                        ++res.materialised;
                        res.hits.push_back(hh);
                        if (o.maxHits > 0 && (int)res.hits.size() >= o.maxHits) { res.capped = true; break; }
                    }
                    // The register being redefined ends the window: a later `[obj+reg]` is a
                    // different offset, and reporting it here would be a fabrication.
                    bool redef = false;
                    for (int k = 0; k < x.op_count; ++k)
                        if (x.operands[k].type == X86_OP_REG && (x.operands[k].access & CS_AC_WRITE) &&
                            gpIndex(x.operands[k].reg) == gp) redef = true;
                    if (redef) break;
                }
                if (!usedSomewhere) ++res.matNoUse;
            }
        }
    }
    // scannedBytes is the UNION of the windows we actually decoded. Summing the
    // window lengths would double-count every overlap, i.e. the coverage figure
    // could only ever overstate itself -- the same "a number that cannot go down
    // is not a measurement" trap the ripxref banner had.
    {
        std::vector<std::pair<uint32_t, uint32_t>> sp(scannedSpans.begin(), scannedSpans.end());
        mergeRanges(sp);
        for (auto& r : sp) res.scannedBytes += (r.second - r.first);
    }
    std::sort(res.hits.begin(), res.hits.end(), [](const Hit& a, const Hit& b) { return a.rva < b.rva; });

    // ---- desync recovery ----------------------------------------------------
    // The linear pass can miss a real instruction two ways: a function that embeds
    // a jump table desyncs the decode, and code outside every analyzed function /
    // .pdata entry is never decoded at all. Both are recovered here from RAW BYTES:
    // prefilter for the displacement encoding across the whole executable image,
    // then require a consensus decode to explain each candidate.
    //
    // Two guards keep this evidence-based rather than a guess:
    //   * OVERLAP REJECTION. A candidate whose start falls strictly inside an
    //     instruction we already decoded is a mis-decode, not a discovery. (Start
    //     one byte into `41 f6 85 ...` and you drop the REX prefix, yielding a
    //     plausible-looking `test [rbp+disp],1` that does not exist.) Those are
    //     dropped, and counted as `overlapRejected` so the number is visible.
    //   * LOCAL RE-DECODE. A surviving candidate is re-decoded forward from its own
    //     validated start, giving a real successor stream, so its consumers are
    //     classified normally instead of being written off as unknown.
    if (!res.capped) {
        std::set<uint32_t> have;
        // Byte extents of everything already decoded cleanly, for overlap rejection.
        std::map<uint32_t, uint32_t> extent;   // start -> end
        for (auto& x : res.hits) { have.insert(x.rva); }
        for (auto& r : ranges) {
            Decoded d; if (!decodeRange(h, img, secs, base, r.first, r.second, d)) continue;
            for (auto& in : d.ins) extent[(uint32_t)(in.address - base)] = (uint32_t)(in.address - base) + in.size;
        }
        auto overlapsKnown = [&](uint32_t at) -> bool {
            auto it = extent.upper_bound(at);
            if (it == extent.begin()) return false;
            --it; return at > it->first && at < it->second;      // strictly inside a decoded instruction
        };
        auto encs = dispEncodings(o.disp);
        std::vector<Hit> extra;
        for (auto& s : secs) {
            if (!(s.ch & 0x20000000u) || !s.rs) continue;
            if (!scope.overlaps(s.va, s.va + s.rs)) continue;
            size_t fo = s.rp, len = s.rs;
            if (fo + len > img.size()) len = img.size() > fo ? img.size() - fo : 0;
            for (auto& e : encs) {
                if (e.size() > len) continue;
                for (size_t p = 0; p + e.size() <= len; ++p) {
                    if (std::memcmp(&img[fo + p], e.data(), e.size()) != 0) continue;
                    uint32_t encRva = s.va + (uint32_t)p;
                    // Only positions the caller actually asked about. Without this a
                    // scoped query still counts thousands of `--in`-irrelevant byte
                    // coincidences elsewhere in .text as "unresolved", which is noise,
                    // not honesty.
                    if (!scope.contains(encRva) && !scope.contains(encRva > 10 ? encRva - 10 : 0)) continue;
                    // The displacement never sits at instruction byte 0: it follows
                    // opcode + ModRM (+ SIB). Walk plausible starts back from here.
                    ++res.candidates;
                    bool explained = false;
                    // WIDTH CORRECTNESS: pick the EARLIEST valid start, not the
                    // first one found.
                    //
                    // Several starts can decode "successfully" and all carry the
                    // same displacement, because dropping a legal prefix still
                    // leaves a legal instruction with the same ModRM:
                    //
                    //     48 89 81 00 73 05 00   mov QWORD ptr [rcx+0x57300], rax
                    //        89 81 00 73 05 00   mov DWORD ptr [rcx+0x57300], eax
                    //
                    // Scanning back 2,3,4,... and taking the first hit lands on the
                    // REX-less form and reports a 64-bit pointer store as a 32-bit
                    // store -- the WRONG FIELD WIDTH, silently. Collect every start
                    // that consensus-decodes, then drop any start that falls
                    // strictly inside another valid start's instruction extent
                    // (that start is a mis-decode of the longer one, by definition
                    // of an instruction boundary) and keep the earliest survivor.
                    struct StartCand { uint32_t at; uint32_t end; int agree; };
                    std::vector<StartCand> starts;
                    for (int back = 2; back <= 10; ++back) {
                        if ((size_t)back > p) break;
                        uint32_t at = encRva - back;
                        if (!scope.contains(at)) continue;
                        if (have.count(at)) { explained = true; break; }
                        if (overlapsKnown(at)) { ++res.overlapRejected; continue; }   // mis-decode of a known instruction
                        cs_insn ci{}; int agree = 0;
                        if (!consensusDecodeAt(h, img, secs, base, at, o.disp, ci, agree)) continue;
                        starts.push_back({ at, at + (uint32_t)ci.size, agree });
                    }
                    // Earliest start first, so the survivor we take is the one
                    // that owns the instruction boundary.
                    std::sort(starts.begin(), starts.end(),
                              [](const StartCand& a, const StartCand& b) { return a.at < b.at; });
                    for (size_t si = 0; si < starts.size() && !explained; ++si) {
                        bool swallowed = false;
                        for (size_t sj = 0; sj < starts.size(); ++sj) {
                            if (sj == si) continue;
                            if (starts[sj].at < starts[si].at && starts[si].at < starts[sj].end) {
                                swallowed = true; break;   // sj is the real instruction start
                            }
                        }
                        if (swallowed) { ++res.overlapRejected; continue; }
                        uint32_t at = starts[si].at;
                        cs_insn ci{}; int agree = 0;
                        if (!consensusDecodeAt(h, img, secs, base, at, o.disp, ci, agree)) continue;
                        // Re-decode forward from this validated start so the value
                        // follower sees a genuine successor stream.
                        Decoded loc;
                        uint32_t hi = at + 0x200; if (hi > s.va + s.rs) hi = s.va + s.rs;
                        bool haveCtx = decodeRange(h, img, secs, base, at, hi, loc) && !loc.ins.empty()
                                       && loc.ins[0].address == base + at;
                        Hit hh;
                        if (!buildHit(haveCtx ? loc.ins[0] : ci, hh, haveCtx ? &loc : nullptr, 0)) { explained = true; break; }
                        hh.recovered = true; hh.consensusAnchors = agree;
                        if (!haveCtx) {
                            Consumer c; c.kind = "unknown"; c.at = hh.rva;
                            c.text = "unknown -- recovered from raw bytes past a decoder desync; no reliable "
                                     "successor stream to follow the value through. Re-run with --range around "
                                     "this address for a clean local decode.";
                            hh.consumers.push_back(c);
                        }
                        extra.push_back(hh); have.insert(hh.rva); ++res.recovered; explained = true;
                    }
                    if (!explained) ++res.unresolvedCandidates;
                }
            }
        }
        for (auto& x : extra) { if (x.stackBased) ++res.stackHits; res.hits.push_back(x); }
        std::sort(res.hits.begin(), res.hits.end(), [](const Hit& a, const Hit& b) { return a.rva < b.rva; });
    }
    return res;
}

// ---------------------------------------------------------------------------
// cross-check self-test (validation requirement 4)
// ---------------------------------------------------------------------------
//
// Two independent checks:
//   A. FILTER CHECK. Re-walk the same decoded stream with a deliberately dumb
//      rule -- "any instruction with any register-based memory operand whose
//      displacement equals D" -- and assert the classified scan (reads UNION
//      writes UNION addr) contains every one of them. A miss here means the
//      access-classification logic dropped an instruction: hard FAIL.
//   B. COVERAGE CHECK. Linear-sweep every executable section independently of
//      the function partition and apply the same dumb rule. Anything found there
//      but not in the union is reported with its bytes. Because a linear sweep
//      can desync, these are reported as REVIEW items rather than failures, but
//      they are never hidden.
struct SelfTestResult {
    std::vector<std::string> naiveMissed;     // A: hard failures
    std::vector<std::string> sweepOnly;       // B: review items
    int naiveCount = 0, unionCount = 0, sweepCount = 0;
    uint64_t sweepSkippedBytes = 0;
    bool pass() const { return naiveMissed.empty(); }
};

inline SelfTestResult selfTest(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs,
                               uint64_t base, const NativeAnalyze::Report& rep, const RvaScope& scope,
                               int64_t disp, const std::set<uint32_t>& unionRvas) {
    SelfTestResult st; st.unionCount = (int)unionRvas.size();
    std::vector<std::pair<uint32_t, uint32_t>> ranges; uint64_t execBytes = 0;
    collectCodeRanges(img, secs, rep, scope, ranges, execBytes);
    auto mentions = [&](const cs_insn& in) -> bool {
        const cs_x86& x = in.detail->x86;
        for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type != X86_OP_MEM) continue;
            if (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_INVALID) continue;
            if ((int64_t)op.mem.disp == disp) return true;
        }
        return false;
    };
    // A -- same partition, dumb filter
    // The unscoped partition is now overlapping sweep windows, so a site in a seam
    // is visited twice. Count each RVA once or the cross-check reports a hit count
    // that disagrees with the scan for a reason that has nothing to do with the
    // filter it is supposed to be testing.
    std::set<uint32_t> naiveSeen;
    for (auto& r : ranges) {
        if (!scope.overlaps(r.first, r.second)) continue;
        Decoded d; if (!decodeRange(h, img, secs, base, r.first, r.second, d)) continue;
        for (auto& in : d.ins) {
            uint32_t rva = (uint32_t)(in.address - base);
            if (!scope.contains(rva)) continue;
            if (!mentions(in)) continue;
            if (!naiveSeen.insert(rva).second) continue;
            ++st.naiveCount;
            if (!unionRvas.count(rva)) {
                char b[400]; std::snprintf(b, sizeof b, "+0x%X  %s  [%s]", rva, insText(in).c_str(), hexBytes(in).c_str());
                st.naiveMissed.push_back(b);
            }
        }
    }
    // B -- independent linear sweep of every executable section
    for (auto& s : secs) {
        if (!(s.ch & 0x20000000u) || !s.rs) continue;
        Decoded d; if (!decodeRange(h, img, secs, base, s.va, s.va + s.rs, d)) continue;
        st.sweepSkippedBytes += d.skippedBytes;
        for (auto& in : d.ins) {
            uint32_t rva = (uint32_t)(in.address - base);
            if (!scope.contains(rva)) continue;
            if (!mentions(in)) continue;
            ++st.sweepCount;
            if (!unionRvas.count(rva)) {
                char b[400]; std::snprintf(b, sizeof b, "+0x%X  %s  [%s]", rva, insText(in).c_str(), hexBytes(in).c_str());
                st.sweepOnly.push_back(b);
            }
        }
    }
    return st;
}

} // namespace fieldpp
