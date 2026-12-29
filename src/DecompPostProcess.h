// DecompPostProcess.h — capstone-driven reconstruction passes that run on the decompiler's OUTPUT
// TEXT (UTF-8), shared by the GUI (main.cpp) and CLI (`func`). The decompiler-core .cpp is deleted,
// so these re-disassemble the function and fix/annotate what the core got wrong:
//   • RIP-relative refs   `(rip + 0xNNN)`  -> inlined "string" / g_<rva> global
//   • frame base          `mov rax,rsp`    -> rename phantom `retval_from_caller` to `stackbase`
//   • float compares      `(unsigned)?? <= ??` -> real `xmmA <= 0.001f` from comiss/ucomiss + jcc
//   • jump tables         `goto reg; // indirect` -> recovered `switch` case-target list
//   • parameters          dropped reg params on __chkstk frames -> recovered-signature comment
//   • data-vs-code gate   isLikelyCode(rva) — refuse to "decompile" non-executable bytes
//
// REQUIRES the including translation unit to have already #included capstone (any path) plus
// <string> <vector> <map> <set> <cstdint> <cstdio> <cstring> <algorithm>.
#pragma once

namespace decpp {

struct Sec { uint32_t va = 0, vsize = 0, rawptr = 0, rawsize = 0, chars = 0; };

inline uint32_t secSpan(const Sec& s) { return s.vsize > s.rawsize ? s.vsize : s.rawsize; }
inline const Sec* secOf(const std::vector<Sec>& secs, uint32_t rva) {
    for (auto& s : secs) if (rva >= s.va && rva < s.va + secSpan(s)) return &s;
    return nullptr;
}
inline long long rvaToOff(const std::vector<Sec>& secs, uint32_t rva) {
    const Sec* s = secOf(secs, rva);
    return s ? (long long)s->rawptr + (rva - s->va) : -1;
}
inline bool isExec(const std::vector<Sec>& secs, uint32_t rva) {
    const Sec* s = secOf(secs, rva);
    return s && (s->chars & 0x20000000);          // IMAGE_SCN_MEM_EXECUTE
}
// Data-vs-code gate: an address worth decompiling must live in an executable section.
inline bool isLikelyCode(const std::vector<Sec>& secs, uint32_t rva) { return isExec(secs, rva); }

// Coalesce MSVC split-.pdata unwind fragments into the TRUE function extent.
// One logical function can span several RUNTIME_FUNCTION entries — MSVC emits one per distinct
// register-save region (shrink-wrapping / funclets). The primary carries a real prologue; each
// continuation fragment carries UNW_FLAG_CHAININFO (0x4) and is contiguous with the previous. A
// decompiler that equates one RUNTIME_FUNCTION with one function truncates the body at the first
// fragment's end (dropping loops / jump tables / epilogue). Given `fnStart` (== a primary begin),
// returns the end RVA of the primary + its immediately-following CHAININFO chain, or 0 if it can't
// be determined (no .pdata, address not a primary start, headers unreadable). Never merges across a
// gap (padding => a genuine next function) or a non-chained entry.
// Locate the .pdata RUNTIME_FUNCTION array in `img`. Returns false if headers/dir are unreadable.
inline bool pdataArray(const std::vector<uint8_t>& img, const std::vector<Sec>& secs, size_t& pdOff, size_t& nent) {
    if (img.size() < 0x40) return false;
    uint32_t peoff; memcpy(&peoff, &img[0x3C], 4);
    if ((size_t)peoff + 0x18 + 2 > img.size()) return false;
    uint16_t magic; memcpy(&magic, &img[(size_t)peoff + 0x18], 2);
    uint32_t ddoff = (magic == 0x20B) ? 0x70u : 0x60u;              // data-dir offset in the optional header
    size_t expos = (size_t)peoff + 0x18 + ddoff + 3 * 8;           // data dir[3] = IMAGE_DIRECTORY_ENTRY_EXCEPTION
    if (expos + 8 > img.size()) return false;
    uint32_t exRva, exSize; memcpy(&exRva, &img[expos], 4); memcpy(&exSize, &img[expos + 4], 4);
    if (!exRva || exSize < 12) return false;
    long long o = rvaToOff(secs, exRva);
    if (o < 0 || (size_t)o + exSize > img.size()) return false;
    pdOff = (size_t)o; nent = exSize / 12; return true;
}

// Full .pdata bounds for the function CONTAINING `rva`: walks BACK through CHAININFO continuation
// fragments to the primary begin and FORWARD to the last contiguous CHAININFO end. This bounds a
// function regardless of the analysis DB (handles split/shrink-wrapped functions the .pdata splits
// into several RUNTIME_FUNCTIONs). Returns false if rva isn't covered by any entry.
inline bool pdataBounds(const std::vector<uint8_t>& img, const std::vector<Sec>& secs, uint32_t rva,
                        uint32_t& startOut, uint32_t& endOut) {
    size_t pdOff, nent; if (!pdataArray(img, secs, pdOff, nent) || !nent) return false;
    auto beg = [&](size_t i) { uint32_t v; memcpy(&v, &img[pdOff + i * 12], 4); return v; };
    auto end = [&](size_t i) { uint32_t v; memcpy(&v, &img[pdOff + i * 12 + 4], 4); return v; };
    auto chain = [&](size_t i) { long long uo = rvaToOff(secs, [&]{ uint32_t v; memcpy(&v, &img[pdOff + i * 12 + 8], 4); return v; }());
        return uo >= 0 && (size_t)uo < img.size() && (((img[(size_t)uo] >> 3) & 0x1F) & 0x4); };
    // binary search for the entry with begin <= rva < end (entries sorted ascending by begin)
    size_t lo = 0, hi = nent, idx = nent;
    while (lo < hi) { size_t mid = (lo + hi) / 2; uint32_t b = beg(mid);
        if (rva < b) hi = mid; else if (rva >= end(mid)) lo = mid + 1; else { idx = mid; break; } }
    if (idx == nent) return false;
    size_t p = idx; while (p > 0 && chain(p) && end(p - 1) == beg(p)) --p;   // back to the primary
    uint32_t e = end(p);
    for (size_t i = p + 1; i < nent; ++i) { if (beg(i) != e || !chain(i)) break; e = end(i); }
    startOut = beg(p); endOut = e; return true;
}

// Smallest .pdata BeginAddress strictly greater than `rva` (the next function start), or `fallback`
// if none. Used to cap a no-.pdata "leaf" function so a scan can't run into the next real function.
inline uint32_t nextPdataBegin(const std::vector<uint8_t>& img, const std::vector<Sec>& secs, uint32_t rva, uint32_t fallback) {
    size_t pdOff, nent; if (!pdataArray(img, secs, pdOff, nent) || !nent) return fallback;
    auto beg = [&](size_t i) { uint32_t v; memcpy(&v, &img[pdOff + i * 12], 4); return v; };
    size_t lo = 0, hi = nent;                              // first entry with begin > rva
    while (lo < hi) { size_t mid = (lo + hi) / 2; if (beg(mid) <= rva) lo = mid + 1; else hi = mid; }
    if (lo < nent) { uint32_t b = beg(lo); if (b > rva && b < fallback) return b; }
    return fallback;
}

// Coalesce split-.pdata fragments starting at a primary `fnStart`. Returns the extended end RVA, or 0
// when there's no continuation (so callers leave the decompiler's own auto-detected length alone).
inline uint32_t coalescePdataExtent(const std::vector<uint8_t>& img, const std::vector<Sec>& secs, uint32_t fnStart) {
    uint32_t s, e; if (!pdataBounds(img, secs, fnStart, s, e) || s != fnStart) return 0;
    size_t pdOff, nent; if (!pdataArray(img, secs, pdOff, nent)) return 0;
    // primary end = the first entry's end; return e only if the chain actually extended past it
    auto beg = [&](size_t i) { uint32_t v; memcpy(&v, &img[pdOff + i * 12], 4); return v; };
    auto end = [&](size_t i) { uint32_t v; memcpy(&v, &img[pdOff + i * 12 + 4], 4); return v; };
    size_t lo = 0, hi = nent, found = nent;
    while (lo < hi) { size_t mid = (lo + hi) / 2; uint32_t b = beg(mid); if (b == fnStart) { found = mid; break; } if (b < fnStart) lo = mid + 1; else hi = mid; }
    if (found == nent) return 0;
    return e > end(found) ? e : 0;
}

inline std::string readCStr(const std::vector<uint8_t>& img, size_t off) {
    size_t p = off, e = off;
    while (e < img.size() && img[e] && (e - p) < 200) {
        unsigned char c = img[e];
        if ((c < 0x20 || c > 0x7E) && c != '\t' && c != '\n' && c != '\r') return "";
        ++e;
    }
    if (e - p < 4 || e >= img.size() || img[e] != 0) return "";
    std::string lit = "\"";
    for (size_t i = p; i < e; ++i) { char c = (char)img[i];
        if (c == '\n') { lit += "\\n"; continue; } if (c == '\t') { lit += "\\t"; continue; }
        if (c == '\r') { lit += "\\r"; continue; } if (c == '"' || c == '\\') lit += '\\';
        lit += c; }
    return lit + "\"";
}
inline std::string readWStr(const std::vector<uint8_t>& img, size_t off) {
    size_t p = off, e = off; int chars = 0;
    while (e + 1 < img.size() && (e - p) < 400) {
        unsigned char lo = img[e], hi = img[e + 1];
        if (lo == 0 && hi == 0) break;
        if (hi != 0 || lo < 0x20 || lo > 0x7E) return "";
        ++chars; e += 2;
    }
    if (chars < 4 || !(e + 1 < img.size() && img[e] == 0 && img[e + 1] == 0)) return "";
    std::string lit = "L\"";
    for (size_t i = p; i < e; i += 2) { char c = (char)img[i]; if (c == '"' || c == '\\') lit += '\\'; lit += c; }
    return lit + "\"";
}
inline std::string classifyTarget(const std::vector<uint8_t>& img, const std::vector<Sec>& secs,
                                  uint32_t targetRva, bool genericGlobals) {
    const Sec* s = secOf(secs, targetRva);
    if (!s || (s->chars & 0x20000000)) return "";        // outside any section, or code
    long long off = rvaToOff(secs, targetRva);
    if (off >= 0 && (size_t)off < img.size()) {          // has file backing: try to read a literal
        std::string r = readCStr(img, (size_t)off); if (!r.empty()) return r;
        r = readWStr(img, (size_t)off);                if (!r.empty()) return r;
    }
    // Anonymous global (incl. .bss / virtual-only regions with no file bytes — item: "landed in a data
    // gap"): still resolve the ADDRESS so the reader sees g_<rva> instead of a raw (rip + disp).
    if (genericGlobals) { char b[24]; snprintf(b, sizeof b, "g_%X", targetRva); return b; }
    return "";
}

inline void replaceAll(std::string& s, const std::string& from, const std::string& to) {
    if (from.empty()) return; size_t p = 0;
    while ((p = s.find(from, p)) != std::string::npos) { s.replace(p, from.size(), to); p += to.size(); }
}

// Dump every memory-STORE in [fnStart,fnEnd): the destination (base+disp, or a resolved rip-global)
// and, where traceable, the concrete value written — an immediate, or the absolute address a source
// register was just `lea [rip+..]` / `mov imm`-loaded with. When a stored value is a data pointer,
// a one-level follow-through reads its first qword (reveals e.g. an embedded vtable). This turns a
// registry-init function's `[rcx+N] = &instance` assignments into a flat subtype→instance→vtable
// table without eyeballing the decompile. Native (capstone over the file image); no bridge, no attach.
inline std::vector<std::string> collectStores(const std::vector<uint8_t>& img, const std::vector<Sec>& secs,
                                              uint64_t imageBase, uint32_t fnStart, uint32_t fnEnd, bool stopAtRet = false) {
    std::vector<std::string> out;
    long long fo = rvaToOff(secs, fnStart);
    if (fo < 0 || fnEnd <= fnStart) return out;
    size_t n = (size_t)(fnEnd - fnStart);
    if ((size_t)fo + n > img.size()) n = img.size() - (size_t)fo;
    if (!n) return out;
    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return out;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* insn = nullptr;
    size_t count = cs_disasm(h, img.data() + (size_t)fo, n, imageBase + fnStart, 0, &insn);
    if (!count) { cs_close(&h); return out; }
    auto rn = [&](unsigned r) { const char* nm = cs_reg_name(h, r); return std::string(nm ? nm : "?"); };
    // Render an absolute VA with any string symbol + a one-level pointer follow-through (embedded vtable).
    auto fmtAddr = [&](uint64_t va) {
        char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)va); std::string s = b;
        uint32_t rva = (uint32_t)(va - imageBase);
        std::string sym = classifyTarget(img, secs, rva, false);        // string literal only (no g_)
        if (!sym.empty()) { if (sym.size() > 60) sym.resize(60); s += " \"" + sym + "\""; }
        long long o = rvaToOff(secs, rva); const Sec* sc = secOf(secs, rva);
        if (o >= 0 && (size_t)o + 8 <= img.size() && sc && !(sc->chars & 0x20000000)) {   // stored value is a data ptr
            uint64_t q; memcpy(&q, &img[(size_t)o], 8); uint32_t qr = (uint32_t)(q - imageBase); const Sec* qs = secOf(secs, qr);
            // [+0] is a valid in-image pointer -> reveal it. A polymorphic object's first qword is its
            // vtable pointer (lands in .rdata, a data section); label that so subtype->vtable is one hop.
            if (qs && q >= imageBase) { const char* kind = (qs->chars & 0x20000000) ? "code" : "vtable?";
                char c[64]; snprintf(c, sizeof c, " -> [+0]=0x%llX (%s)", (unsigned long long)q, kind); s += c; }
        }
        return s; };
    // Value in `reg` as of index `at`: scan back for its last definition (lea-rip / mov-imm / mov-rip-global).
    auto traceVal = [&](unsigned reg, size_t at) -> std::string {
        for (size_t j = at; j-- > 0; ) { if (!insn[j].detail) continue; const cs_x86& xj = insn[j].detail->x86;
            if (xj.op_count < 1 || xj.operands[0].type != X86_OP_REG || xj.operands[0].reg != reg) continue;
            if (insn[j].id == X86_INS_LEA && xj.operands[1].type == X86_OP_MEM && xj.operands[1].mem.base == X86_REG_RIP)
                return fmtAddr(insn[j].address + insn[j].size + (uint64_t)xj.operands[1].mem.disp);
            if (insn[j].id == X86_INS_MOV && xj.operands[1].type == X86_OP_IMM) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)xj.operands[1].imm); return b; }
            if (insn[j].id == X86_INS_MOV && xj.operands[1].type == X86_OP_MEM && xj.operands[1].mem.base == X86_REG_RIP) { char b[32]; snprintf(b, sizeof b, "[g_%X]", (uint32_t)((insn[j].address + insn[j].size + (uint64_t)xj.operands[1].mem.disp) - imageBase)); return b; }
            break;   // some other/computed def — fall through to the plain register name
        }
        return rn(reg); };
    for (size_t i = 0; i < count && out.size() < 2048; ++i) {
        if (!insn[i].detail) continue; const cs_x86& x = insn[i].detail->x86;
        bool isRet = (insn[i].id == X86_INS_RET);
        if (x.op_count < 1 || x.operands[0].type != X86_OP_MEM || !(x.operands[0].access & CS_AC_WRITE)) { if (stopAtRet && isRet) break; continue; }
        char head[80]; snprintf(head, sizeof head, "  +0x%04X  %s %s", (unsigned)(insn[i].address - imageBase - fnStart), insn[i].mnemonic, insn[i].op_str);
        std::string line = head, note;
        const cs_x86_op& d = x.operands[0];
        if (d.mem.base == X86_REG_RIP) note = "  ; -> " + fmtAddr(insn[i].address + insn[i].size + (uint64_t)d.mem.disp);   // store to a global
        if (x.op_count >= 2) { const cs_x86_op& sv = x.operands[1];
            if (sv.type == X86_OP_REG) { std::string v = traceVal(sv.reg, i); if (v != rn(sv.reg)) note += (note.empty() ? "  ; " : "   ") + rn(sv.reg) + " = " + v; }
        }
        out.push_back(line + note);
    }
    cs_free(insn, count); cs_close(&h);
    return out;
}

// arg-register group for param recovery: 0..3 = rcx/rdx/r8/r9, 4..7 = xmm0..3, -1 = other.
inline int argGroup(unsigned reg, int& width) {
    switch (reg) {
    case X86_REG_RCX: width = 8; return 0; case X86_REG_ECX: width = 4; return 0; case X86_REG_CX: width = 2; return 0; case X86_REG_CL: case X86_REG_CH: width = 1; return 0;
    case X86_REG_RDX: width = 8; return 1; case X86_REG_EDX: width = 4; return 1; case X86_REG_DX: width = 2; return 1; case X86_REG_DL: case X86_REG_DH: width = 1; return 1;
    case X86_REG_R8:  width = 8; return 2; case X86_REG_R8D: width = 4; return 2; case X86_REG_R8W: width = 2; return 2; case X86_REG_R8B: width = 1; return 2;
    case X86_REG_R9:  width = 8; return 3; case X86_REG_R9D: width = 4; return 3; case X86_REG_R9W: width = 2; return 3; case X86_REG_R9B: width = 1; return 3;
    case X86_REG_XMM0: width = 4; return 4; case X86_REG_XMM1: width = 4; return 5; case X86_REG_XMM2: width = 4; return 6; case X86_REG_XMM3: width = 4; return 7;
    default: width = 0; return -1;
    }
}

inline const char* floatPred(unsigned insnId) {   // jcc/setcc after comiss → float relation (a <op> b)
    switch (insnId) {
    case X86_INS_JA: case X86_INS_SETA:   return ">";
    case X86_INS_JAE: case X86_INS_SETAE: return ">=";
    case X86_INS_JB: case X86_INS_SETB:   return "<";
    case X86_INS_JBE: case X86_INS_SETBE: return "<=";
    case X86_INS_JE: case X86_INS_SETE:   return "==";
    case X86_INS_JNE: case X86_INS_SETNE: return "!=";
    default: return nullptr;
    }
}

// Which passes to run (the GUI keeps its own wstring rip/param passes, so it disables those here).
struct Opts { bool ripRefs = true, frameBase = true, floatCmp = true, jumpTable = true, params = true, genericGlobals = true; };

// Trace an xmm register back to the float constant it was loaded from (movss/movaps reg,[rip+const],
// following reg→reg copies). Returns "" if the register holds a computed value. Lets a float compare
// show `xmm4 <= 1e-05f` (the revealed epsilon) instead of the opaque `xmm4 <= xmm0`. Register-naming-safe:
// only resolves CONSTANTS (image-independent), never reg/memory exprs (whose names wouldn't match the pseudo-C).
inline std::string traceFloatConst(const cs_insn* insn, size_t idx, unsigned reg,
                                   const std::vector<Sec>& secs, const std::vector<uint8_t>& img,
                                   uint64_t imageBase, int depth) {
    if (depth > 3) return "";
    for (size_t j = idx; j-- > 0; ) {
        if (!insn[j].detail) continue;
        const cs_x86& xj = insn[j].detail->x86;
        if (xj.op_count < 1 || xj.operands[0].type != X86_OP_REG || xj.operands[0].reg != reg) continue;
        unsigned id = insn[j].id;
        if ((id == X86_INS_MOVSS || id == X86_INS_MOVAPS || id == X86_INS_MOVUPS || id == X86_INS_MOVD) && xj.op_count == 2) {
            const cs_x86_op& src = xj.operands[1];
            if (src.type == X86_OP_MEM && src.mem.base == X86_REG_RIP) {
                uint64_t tva = insn[j].address + insn[j].size + (uint64_t)src.mem.disp;
                long long off = rvaToOff(secs, (uint32_t)(tva - imageBase));
                if (off >= 0 && (size_t)off + 4 <= img.size()) { float fv; memcpy(&fv, &img[(size_t)off], 4);
                    char fb[32]; snprintf(fb, sizeof fb, "%gf", (double)fv); return fb; }
            } else if (src.type == X86_OP_REG) return traceFloatConst(insn, j, src.reg, secs, img, imageBase, depth + 1);
        }
        return "";   // defined by a computation — stop, keep the register name
    }
    return "";
}

// Follow a branch target to the handler it calls (the target block is typically `call H; jmp end`).
inline uint64_t followToHandler(const cs_insn* insn, size_t count, uint64_t targetVA) {
    for (size_t j = 0; j < count; ++j) {
        if (insn[j].address != targetVA) continue;
        for (size_t k = j; k < count && k < j + 3; ++k) {
            if (insn[k].id == X86_INS_CALL && insn[k].detail && insn[k].detail->x86.op_count >= 1
                && insn[k].detail->x86.operands[0].type == X86_OP_IMM) return (uint64_t)insn[k].detail->x86.operands[0].imm;
            if (insn[k].id == X86_INS_JMP || insn[k].id == X86_INS_RET) break;
        }
        return 0;
    }
    return 0;
}
// Recover a switch that MSVC lowered to a subtract/compare DECISION CHAIN (`sub R,1; je case; …`),
// which the decompiler tends to fragment + lose the selector across the destructive `sub`s. Rebuilds
// the case->handler map. `acc` (total subtracted along the fall-through path) resets at each new
// non-fall-through block (prev insn was an unconditional jmp/ret), so multi-range chains stay correct.
inline std::vector<std::pair<long, uint64_t>> collectDecisionCases(const cs_insn* insn, size_t count, unsigned& chainRegOut) {
    std::vector<std::pair<long, uint64_t>> cases;
    int acc = 0; long cmpK = 0; bool lastSub = false, lastCmp = false;
    unsigned chainReg = X86_REG_INVALID; bool prevUncond = false;
    auto stackReg = [](unsigned r) { return r == X86_REG_RSP || r == X86_REG_ESP || r == X86_REG_RBP || r == X86_REG_EBP; };
    for (size_t i = 0; i < count; ++i) {
        if (!insn[i].detail) { prevUncond = false; continue; }
        const cs_x86& x = insn[i].detail->x86; unsigned id = insn[i].id;
        if (prevUncond) acc = 0;
        prevUncond = (id == X86_INS_JMP || id == X86_INS_RET);
        bool regImm = (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_IMM);
        if (id == X86_INS_SUB && regImm && !stackReg(x.operands[0].reg)) {   // exclude `sub rsp,N` frame adjusts
            unsigned r = x.operands[0].reg; if (chainReg == X86_REG_INVALID) chainReg = r;
            if (r == chainReg) { acc += (int)x.operands[1].imm; lastSub = true; lastCmp = false; }
        } else if (id == X86_INS_CMP && regImm && !stackReg(x.operands[0].reg)) {
            unsigned r = x.operands[0].reg; if (chainReg == X86_REG_INVALID) chainReg = r;
            if (r == chainReg) { cmpK = (long)x.operands[1].imm; lastCmp = true; lastSub = false; }
        } else if (id == X86_INS_JE && x.op_count == 1 && x.operands[0].type == X86_OP_IMM && chainReg != X86_REG_INVALID) {
            long v = lastSub ? acc : (lastCmp ? acc + cmpK : -1);
            if (v > 0) { uint64_t h = followToHandler(insn, count, (uint64_t)x.operands[0].imm); if (h) cases.push_back({ v, h }); }
        } else if (id == X86_INS_JNE && lastCmp && chainReg != X86_REG_INVALID && i + 1 < count) {
            long v = acc + cmpK;                                   // `cmp R,K; jne default` — fall-through IS the case
            if (v > 0) { uint64_t h = followToHandler(insn, count, insn[i + 1].address); if (h) cases.push_back({ v, h }); }
        }
    }
    std::sort(cases.begin(), cases.end());
    cases.erase(std::unique(cases.begin(), cases.end()), cases.end());
    // A clean switch has ONE handler per case value; duplicate values mean we mis-read unrelated
    // cmp/je patterns (e.g. range checks) as a switch — reject so we neither annotate nor reconstruct.
    for (size_t i = 1; i < cases.size(); ++i) if (cases[i].first == cases[i - 1].first) { cases.clear(); break; }
    chainRegOut = chainReg;
    return cases;
}
inline std::string detectDecisionSwitch(const cs_insn* insn, size_t count) {
    unsigned cr; auto cases = collectDecisionCases(insn, count, cr);
    if (cases.size() < 3) return "";
    std::string note = "recovered switch (" + std::to_string(cases.size()) + " cases): ";
    for (size_t k = 0; k < cases.size(); ++k) { char b[40]; snprintf(b, sizeof b, "%s%ld -> sub_%llX", k ? ", " : "", cases[k].first, (unsigned long long)cases[k].second); note += b; }
    return note;
}

// Full reconstruction of a decision-chain switch FUNCTION: cases + selector + run-once guard + common
// convergence, all rendered as C from the machine code (call lines are extracted from the original text
// later). `ok` only when every piece is confidently recovered — else the caller keeps the raw body.
struct DSwitch {
    bool ok = false;
    std::vector<std::pair<long, uint64_t>> cases;
    std::string selector;    // e.g. "*(u32*)(p1)"
    std::string guard;       // e.g. "if (p1->field_0xB & 0x1) return 0;"   (may be empty)
    std::string converge;    // e.g. "p1->field_0xB |= 0x1;\n    return 1;" (may be empty)
    std::string callArg;     // recovered handler arg (e.g. "p1") when the object ptr provably flows in; else ""
    uint64_t    endVA = 0;   // one-past the last handler block (for locating the body-end to replace)
};
inline std::string dsField(long off) { char b[32]; snprintf(b, sizeof b, "p1->field_0x%lX", off); return b; }
inline DSwitch analyzeDecisionSwitch(csh h, const cs_insn* insn, size_t count) {
    DSwitch d;
    unsigned chainReg = X86_REG_INVALID;
    d.cases = collectDecisionCases(insn, count, chainReg);
    if (d.cases.size() < 3 || chainReg == X86_REG_INVALID) return d;

    // object aliases: rcx (p1) + any reg mov'd from an alias early
    std::set<unsigned> alias = { X86_REG_RCX };
    for (size_t i = 0; i < count && i < 14; ++i) { if (!insn[i].detail) continue; const cs_x86& x = insn[i].detail->x86;
        if (insn[i].id == X86_INS_MOV && x.op_count == 2 && x.operands[0].type == X86_OP_REG
            && x.operands[1].type == X86_OP_REG && alias.count(x.operands[1].reg)) alias.insert(x.operands[0].reg); }

    // arg recovery: if rcx (=p1, the object `this`) is NEVER overwritten anywhere in the dispatcher,
    // it flows unchanged into every handler call (x64 ABI: rcx = callee arg0). These are the common
    // `Object::Method(this)` handlers the compiler lowered to a decision chain — the args the raw
    // decompiler dropped as `(...)`. Only asserted when provable (no write to the rcx register family).
    { bool rcxWritten = false;
      for (size_t i = 0; i < count && !rcxWritten; ++i) { if (!insn[i].detail) continue;
          cs_regs rd, wr; uint8_t nr = 0, nw = 0; int w;
          if (cs_regs_access(h, &insn[i], rd, &nr, wr, &nw) != CS_ERR_OK) continue;
          for (uint8_t k = 0; k < nw; ++k) if (argGroup(wr[k], w) == 0) { rcxWritten = true; break; } }
      if (!rcxWritten) d.callArg = "p1"; }

    int alZero = -1;   // entry al value (from xor al,al / mov al,0), used for the guard's early return
    for (size_t i = 0; i < count && i < 6; ++i) { if (!insn[i].detail) continue;
        if (insn[i].id == X86_INS_XOR) { const cs_x86& x = insn[i].detail->x86;
            if (x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG
                && x.operands[0].reg == x.operands[1].reg && (x.operands[0].reg == X86_REG_AL || x.operands[0].reg == X86_REG_EAX)) alZero = 0; } }

    // selector: mov <chainReg>, [alias + off]  (before the dispatch)
    for (size_t i = 0; i < count; ++i) { if (!insn[i].detail) continue; const cs_x86& x = insn[i].detail->x86;
        if (insn[i].id == X86_INS_MOV && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[0].reg == chainReg
            && x.operands[1].type == X86_OP_MEM && alias.count(x.operands[1].mem.base) && x.operands[1].mem.index == X86_REG_INVALID) {
            long off = (long)x.operands[1].mem.disp;
            char b[40]; if (off == 0) snprintf(b, sizeof b, "*(u32*)(p1)"); else snprintf(b, sizeof b, "*(u32*)(p1 + 0x%lX)", off);
            d.selector = b; break; }
    }
    // guard: entry `test byte [alias+off], imm ; jne/je exit`  -> already-ran short-circuit
    for (size_t i = 0; i + 1 < count && i < 10; ++i) { if (!insn[i].detail) continue; const cs_x86& x = insn[i].detail->x86;
        if (insn[i].id == X86_INS_TEST && x.op_count == 2 && x.operands[0].type == X86_OP_MEM
            && alias.count(x.operands[0].mem.base) && x.operands[1].type == X86_OP_IMM
            && (insn[i + 1].id == X86_INS_JNE || insn[i + 1].id == X86_INS_JE)) {
            long off = (long)x.operands[0].mem.disp; long imm = (long)x.operands[1].imm;
            char b[80]; snprintf(b, sizeof b, "if (%s & 0x%lX) return %d;", dsField(off).c_str(), imm, alZero >= 0 ? alZero : 0);
            d.guard = b; break; }
    }
    // convergence: the common jmp target the handler blocks fall into.  Read `or byte[alias+off],imm ; mov al,V ; ret`.
    uint64_t conv = 0;
    { // find a handler block (a case target) and read its trailing jmp target
      for (auto& c : d.cases) { for (size_t i = 0; i < count; ++i) {
            if (insn[i].id == X86_INS_CALL && insn[i].detail && insn[i].detail->x86.op_count >= 1
                && insn[i].detail->x86.operands[0].type == X86_OP_IMM && (uint64_t)insn[i].detail->x86.operands[0].imm == c.second) {
                if (i + 1 < count && insn[i + 1].id == X86_INS_JMP && insn[i + 1].detail
                    && insn[i + 1].detail->x86.operands[0].type == X86_OP_IMM) { conv = (uint64_t)insn[i + 1].detail->x86.operands[0].imm; }
                break; } }
          if (conv) break; }
    }
    if (conv) { std::string orLine; int retV = alZero >= 0 ? alZero : 1;
        for (size_t i = 0; i < count; ++i) { if (insn[i].address != conv) continue;
            for (size_t k = i; k < count && k < i + 6; ++k) { if (!insn[k].detail) continue; const cs_x86& xk = insn[k].detail->x86;
                if (insn[k].id == X86_INS_OR && xk.op_count == 2 && xk.operands[0].type == X86_OP_MEM && alias.count(xk.operands[0].mem.base) && xk.operands[1].type == X86_OP_IMM)
                    orLine = dsField((long)xk.operands[0].mem.disp) + " |= 0x" + [&]{ char b[8]; snprintf(b, sizeof b, "%lX", (long)xk.operands[1].imm); return std::string(b); }() + ";";
                if (insn[k].id == X86_INS_MOV && xk.op_count == 2 && xk.operands[0].type == X86_OP_REG
                    && (xk.operands[0].reg == X86_REG_AL || xk.operands[0].reg == X86_REG_EAX) && xk.operands[1].type == X86_OP_IMM) retV = (int)xk.operands[1].imm;
                if (insn[k].id == X86_INS_RET) break; }
            break; }
        d.converge = (orLine.empty() ? "" : "    " + orLine + "\n") + "    return " + std::to_string(retV) + ";";
    }
    // Confidence gate: the switch must account for ~the whole function (guard + chain + one call per
    // case + converge ≈ 8 + 4N insns). If there's a lot of unaccounted code, abort — reconstructing
    // would silently drop it; the caller then keeps the raw body + annotation instead.
    d.ok = !d.selector.empty() && !d.converge.empty() && count <= 14 + 6 * (size_t)d.cases.size();
    return d;
}

// Replace the fragmented function body with a single clean switch. Each case body is the ORIGINAL
// call statement extracted from the decompiler text (args preserved, never fabricated). Aborts
// (leaving the raw body) if any handler's call can't be found.
inline bool unfragmentSwitch(std::string& text, const DSwitch& d) {
    if (!d.ok) return false;
    std::vector<std::pair<long, std::string>> caseLines;
    for (auto& c : d.cases) {
        char pat[24]; snprintf(pat, sizeof pat, "sub_%llX(", (unsigned long long)c.second);
        size_t p = text.find(pat); if (p == std::string::npos) return false;
        size_t semi = text.find(';', p); if (semi == std::string::npos) return false;
        std::string call = text.substr(p, semi - p + 1);                 // just `sub_X(...);`
        // fill the raw decompiler's unknown-args placeholder with the provably-inherited object ptr
        if (!d.callArg.empty()) { size_t ph = call.find("(...)"); if (ph != std::string::npos) call.replace(ph, 5, "(" + d.callArg + ")"); }
        size_t eol = text.find('\n', semi);
        std::string rest = text.substr(semi + 1, (eol == std::string::npos ? text.size() : eol) - semi - 1);
        size_t a = rest.find_first_not_of(" \t");                        // keep a trailing /* args */ comment
        if (a != std::string::npos && rest.compare(a, 2, "/*") == 0 && rest.find(';', a) == std::string::npos) call += "   " + rest.substr(a);
        caseLines.push_back({ c.first, call });
    }
    size_t bodyStart = text.find('{'), bodyEnd = text.rfind('}');
    if (bodyStart == std::string::npos || bodyEnd == std::string::npos || bodyEnd <= bodyStart) return false;
    std::string body = "{\n    // [reconstructed from a decision-chain switch — see disassembly]\n";
    if (!d.guard.empty()) body += "    " + d.guard + "\n\n";
    body += "    switch (" + d.selector + ") {\n";
    for (auto& cl : caseLines) body += "    case " + std::to_string(cl.first) + ":\n        " + cl.second + "\n        break;\n";
    body += "    }\n";
    if (!d.converge.empty()) body += d.converge + "\n";
    body += "}";
    text = text.substr(0, bodyStart) + body + text.substr(bodyEnd + 1);
    return true;
}

// The one entry point. `text` is the decompile output (modified in place).
inline void postProcess(std::string& text,
                        const std::vector<uint8_t>& img, const std::vector<Sec>& secs,
                        uint64_t imageBase, uint32_t fnStart, uint32_t fnEnd, Opts opt) {
    const bool maxLevel = opt.genericGlobals;
    long long fo = rvaToOff(secs, fnStart);
    if (fo < 0 || fnEnd <= fnStart) return;
    size_t n = (size_t)(fnEnd - fnStart);
    if ((size_t)fo + n > img.size()) n = img.size() - (size_t)fo;
    if (n == 0) return;

    csh h; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) return;
    cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* insn = nullptr;
    size_t count = cs_disasm(h, img.data() + (size_t)fo, n, imageBase + fnStart, 0, &insn);
    if (!count) { cs_close(&h); return; }

    // ---- single sweep: gather rip refs, frame-base, params, float compares, jump table ----
    std::map<int64_t, std::string> ripMap; std::set<int64_t> ripAmbig;
    int pstate[8] = { 0 }; unsigned pfirst[8] = { 0 }; bool varFrame = false, raxIsRsp = false; bool sawCall = false;
    struct Cmp { std::string a, b; const char* pred; }; std::vector<Cmp> cmps;
    std::string jtNote;

    auto renderXmmOrConst = [&](const cs_x86_op& op) -> std::string {
        if (op.type == X86_OP_REG) { const char* nm = cs_reg_name(h, op.reg); return nm ? nm : "xmm?"; }
        if (op.type == X86_OP_MEM) return "<mem>";          // resolved below for rip
        return "?";
    };

    for (size_t i = 0; i < count; ++i) {
        if (!insn[i].detail) continue;
        cs_x86& x = insn[i].detail->x86;
        if (insn[i].id == X86_INS_CALL) sawCall = true;

        // frame base: `mov rax, rsp` before any call, in the prologue
        if (!sawCall && insn[i].id == X86_INS_MOV && x.op_count == 2
            && x.operands[0].type == X86_OP_REG && x.operands[0].reg == X86_REG_RAX
            && x.operands[1].type == X86_OP_REG && x.operands[1].reg == X86_REG_RSP) raxIsRsp = true;
        if (insn[i].id == X86_INS_SUB && x.op_count == 2 && x.operands[0].type == X86_OP_REG
            && x.operands[0].reg == X86_REG_RSP && x.operands[1].type == X86_OP_REG) varFrame = true;

        // rip refs (any operand)
        for (int k = 0; k < x.op_count; ++k) {
            const cs_x86_op& op = x.operands[k];
            if (op.type != X86_OP_MEM || op.mem.base != X86_REG_RIP) continue;
            int64_t disp = op.mem.disp;
            uint64_t tva = insn[i].address + insn[i].size + (uint64_t)disp;
            std::string r = classifyTarget(img, secs, (uint32_t)(tva - imageBase), maxLevel);
            if (r.empty()) {
                // classifyTarget skips code sections, so a `lea`/`mov` of a FUNCTION POINTER stays a raw
                // "(rip + disp)". Emit sub_<VA> (address-of for lea) so the reader sees the pointer and the
                // later label pass can rename it to the project symbol. Only for .text targets.
                const Sec* ts = secOf(secs, (uint32_t)(tva - imageBase));
                if (ts && (ts->chars & 0x20000000)) {
                    char b[28]; snprintf(b, sizeof b, "sub_%llX", (unsigned long long)tva);   // one string per disp
                    r = b;
                }
            }
            if (r.empty()) continue;
            auto it = ripMap.find(disp);
            if (it == ripMap.end()) ripMap[disp] = r; else if (it->second != r) ripAmbig.insert(disp);
        }

        // params: self-clearing idiom is a write, not a read
        if ((insn[i].id == X86_INS_XOR || insn[i].id == X86_INS_SUB || insn[i].id == X86_INS_SBB || insn[i].id == X86_INS_PXOR)
            && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG
            && x.operands[0].reg == x.operands[1].reg) {
            int w0; int g0 = argGroup(x.operands[0].reg, w0); if (g0 >= 0 && pstate[g0] == 0) pstate[g0] = 2;
        } else {
            cs_regs rd, wr; uint8_t nr = 0, nw = 0;
            if (cs_regs_access(h, &insn[i], rd, &nr, wr, &nw) == CS_ERR_OK) {
                int w;
                for (uint8_t k = 0; k < nr; ++k) { int g = argGroup(rd[k], w); if (g >= 0 && pstate[g] == 0) { pstate[g] = 1; pfirst[g] = rd[k]; } }
                for (uint8_t k = 0; k < nw; ++k) { int g = argGroup(wr[k], w);
                    if (g >= 0 && pstate[g] == 0) { bool ar = false; for (uint8_t j = 0; j < nr; ++j) { int gg = argGroup(rd[j], w); if (gg == g) ar = true; } if (!ar) pstate[g] = 2; } }
            }
        }

        // float compare: comiss/ucomiss <a>, <b>  then the consuming jcc/setcc within a few insns
        if (insn[i].id == X86_INS_COMISS || insn[i].id == X86_INS_UCOMISS) {
            Cmp c; c.pred = nullptr;
            c.a = renderXmmOrConst(x.operands[0]);
            c.b = renderXmmOrConst(x.operands[1]);
            // resolve an operand to its float constant: a direct [rip+const], or a register traced
            // back to the movss [rip+const] that loaded it (reveals the epsilon/threshold).
            for (int oi = 0; oi < 2 && oi < x.op_count; ++oi) {
                const cs_x86_op& op = x.operands[oi]; std::string& slot = (oi == 0 ? c.a : c.b);
                if (op.type == X86_OP_MEM && op.mem.base == X86_REG_RIP) {
                    uint64_t tva = insn[i].address + insn[i].size + (uint64_t)op.mem.disp;
                    long long off = rvaToOff(secs, (uint32_t)(tva - imageBase));
                    if (off >= 0 && (size_t)off + 4 <= img.size()) { float fv; memcpy(&fv, &img[(size_t)off], 4);
                        char fb[32]; snprintf(fb, sizeof fb, "%gf", (double)fv); slot = fb; }
                } else if (op.type == X86_OP_REG) {
                    std::string cst = traceFloatConst(insn, i, op.reg, secs, img, imageBase, 0);
                    if (!cst.empty()) slot = cst;
                }
            }
            for (size_t j = i + 1; j < count && j <= i + 6; ++j) { const char* p = floatPred(insn[j].id); if (p) { c.pred = p; break; }
                if (insn[j].id == X86_INS_COMISS || insn[j].id == X86_INS_UCOMISS) break; }
            cmps.push_back(c);
        }

        // jump table: `jmp <reg>` (indirect register jump)
        if (insn[i].id == X86_INS_JMP && x.op_count == 1 && x.operands[0].type == X86_OP_REG && jtNote.empty()) {
            unsigned jr = x.operands[0].reg; int64_t tblDisp = -1, byteTblDisp = -1; long caseN = -1, caseBias = 0;
            unsigned idxReg = X86_REG_INVALID, idxSrc = X86_REG_INVALID;
            // Canonicalise a register to its 64-bit form so EAX and RAX compare equal.
            auto reg64 = [](unsigned r) -> unsigned {
                switch (r) {
                    case X86_REG_AL: case X86_REG_AH: case X86_REG_AX: case X86_REG_EAX: case X86_REG_RAX: return X86_REG_RAX;
                    case X86_REG_BL: case X86_REG_BH: case X86_REG_BX: case X86_REG_EBX: case X86_REG_RBX: return X86_REG_RBX;
                    case X86_REG_CL: case X86_REG_CH: case X86_REG_CX: case X86_REG_ECX: case X86_REG_RCX: return X86_REG_RCX;
                    case X86_REG_DL: case X86_REG_DH: case X86_REG_DX: case X86_REG_EDX: case X86_REG_RDX: return X86_REG_RDX;
                    case X86_REG_SIL: case X86_REG_SI: case X86_REG_ESI: case X86_REG_RSI: return X86_REG_RSI;
                    case X86_REG_DIL: case X86_REG_DI: case X86_REG_EDI: case X86_REG_RDI: return X86_REG_RDI;
                    case X86_REG_BPL: case X86_REG_BP: case X86_REG_EBP: case X86_REG_RBP: return X86_REG_RBP;
                    case X86_REG_SPL: case X86_REG_SP: case X86_REG_ESP: case X86_REG_RSP: return X86_REG_RSP;
                    case X86_REG_R8B: case X86_REG_R8W: case X86_REG_R8D: case X86_REG_R8: return X86_REG_R8;
                    case X86_REG_R9B: case X86_REG_R9W: case X86_REG_R9D: case X86_REG_R9: return X86_REG_R9;
                    case X86_REG_R10B: case X86_REG_R10W: case X86_REG_R10D: case X86_REG_R10: return X86_REG_R10;
                    case X86_REG_R11B: case X86_REG_R11W: case X86_REG_R11D: case X86_REG_R11: return X86_REG_R11;
                    case X86_REG_R12B: case X86_REG_R12W: case X86_REG_R12D: case X86_REG_R12: return X86_REG_R12;
                    case X86_REG_R13B: case X86_REG_R13W: case X86_REG_R13D: case X86_REG_R13: return X86_REG_R13;
                    case X86_REG_R14B: case X86_REG_R14W: case X86_REG_R14D: case X86_REG_R14: return X86_REG_R14;
                    case X86_REG_R15B: case X86_REG_R15W: case X86_REG_R15D: case X86_REG_R15: return X86_REG_R15;
                    default: return r;
                } };
            // Pass 1: find the DWORD target table and the register that indexes it.
            for (size_t j = (i > 14 ? i - 14 : 0); j < i; ++j) {
                if (!insn[j].detail) continue; cs_x86& xj = insn[j].detail->x86;
                if ((insn[j].id == X86_INS_MOV || insn[j].id == X86_INS_MOVSXD) && xj.op_count == 2
                    && xj.operands[1].type == X86_OP_MEM && xj.operands[1].mem.index != X86_REG_INVALID
                    && xj.operands[1].mem.scale == 4) { tblDisp = xj.operands[1].mem.disp; idxReg = reg64(xj.operands[1].mem.index); idxSrc = idxReg; }
            }
            // Pass 2, BACKWARDS from the jmp: follow the index register back through its
            // producers. Two things fall out of the same walk:
            //   * MSVC's TWO-LEVEL table. `movzx eax, byte [byteTbl + idx]` then
            //     `mov ecx,[dwordTbl + rax*4]` means the dword table is only the set of
            //     DISTINCT targets (often 16) while the real case count is the BYTE table's
            //     length (e.g. 67). Reading the dword table's length as the case count is
            //     how "16 cases" got printed for a 67-case switch, with every case number
            //     and mapping wrong.
            //   * the bounds `cmp`, which compares whichever register in the chain holds
            //     the ORIGINAL value -- not necessarily the one indexing the table.
            std::set<unsigned> idxChain;
            if (idxReg != X86_REG_INVALID) idxChain.insert(idxReg);
            {
                unsigned track = idxReg;
                for (size_t j = i; j-- > (i > 14 ? i - 14 : 0) && track != X86_REG_INVALID; ) {
                    if (!insn[j].detail) continue; cs_x86& xb = insn[j].detail->x86;
                    if (xb.op_count < 1 || xb.operands[0].type != X86_OP_REG) continue;
                    if (reg64(xb.operands[0].reg) != track) continue;
                    // byte-index table: the operand's displacement IS the byte table.
                    if ((insn[j].id == X86_INS_MOVZX || insn[j].id == X86_INS_MOVSX) && xb.op_count == 2
                        && xb.operands[1].type == X86_OP_MEM && xb.operands[1].mem.index != X86_REG_INVALID
                        && xb.operands[1].size == 1) {
                        byteTblDisp = xb.operands[1].mem.disp;
                        track = reg64(xb.operands[1].mem.index); idxChain.insert(track); continue;
                    }
                    if ((insn[j].id == X86_INS_MOVSXD || insn[j].id == X86_INS_MOV || insn[j].id == X86_INS_MOVZX)
                        && xb.op_count == 2 && xb.operands[1].type == X86_OP_REG) {
                        track = reg64(xb.operands[1].reg); idxChain.insert(track); continue;
                    }
                    if (insn[j].id == X86_INS_DEC) { caseBias += 1; continue; }
                    if (insn[j].id == X86_INS_INC) { caseBias -= 1; continue; }
                    if (insn[j].id == X86_INS_SUB && xb.op_count == 2 && xb.operands[1].type == X86_OP_IMM) { caseBias += (long)xb.operands[1].imm; continue; }
                    if (insn[j].id == X86_INS_ADD && xb.op_count == 2 && xb.operands[1].type == X86_OP_IMM) { caseBias -= (long)xb.operands[1].imm; continue; }
                    if (insn[j].id == X86_INS_LEA && xb.op_count == 2 && xb.operands[1].type == X86_OP_MEM
                        && xb.operands[1].mem.index == X86_REG_INVALID) {
                        caseBias += (long)(-xb.operands[1].mem.disp); track = reg64(xb.operands[1].mem.base); idxChain.insert(track); continue; }
                    break;                                   // produced by something else: stop
                }
            }
            // Pass 3: the bound, matched against ANY register in the chain. Requiring the
            // table-indexing register specifically made this miss `cmp eax,0x2d / ja` sitting
            // three instructions above, so every table was then reported as "count INFERRED -
            // no bounds check on the index register" even when the bounds check was right there.
            for (size_t j = (i > 14 ? i - 14 : 0); j < i; ++j) {
                if (!insn[j].detail) continue; cs_x86& xj = insn[j].detail->x86;
                if (insn[j].id == X86_INS_CMP && xj.op_count == 2 && xj.operands[1].type == X86_OP_IMM
                    && xj.operands[0].type == X86_OP_REG && !idxChain.empty()
                    && idxChain.count(reg64(xj.operands[0].reg))) caseN = (long)xj.operands[1].imm;
            }
            // No bounds check on the index register (common when the range is
            // guaranteed by the caller): infer the length from the table itself,
            // stopping at the first entry that does not point into this function.
            bool caseNInferred = false;
            if (tblDisp >= 0 && caseN < 0 && count > 0 && byteTblDisp < 0) {
                uint64_t loVA = insn[0].address, hiVA = insn[count - 1].address + insn[count - 1].size;
                // Stop at the next address this function uses as a table base. MSVC emits
                // a function's jump tables back to back, and the following table's entries
                // also point inside this function, so an unbounded walk runs through table
                // A into table B and doubles the case count (a verified 10-entry table was
                // reported as 24 cases).
                uint32_t stopRva = 0xFFFFFFFFu;
                for (size_t q = 0; q < count; ++q) {
                    if (!insn[q].detail) continue;
                    const cs_x86& xq = insn[q].detail->x86;
                    for (int oi = 0; oi < xq.op_count; ++oi) {
                        const cs_x86_op& op = xq.operands[oi];
                        if (op.type != X86_OP_MEM) continue;
                        uint64_t cand = 0;
                        if (op.mem.base == X86_REG_RIP) cand = insn[q].address + insn[q].size + (uint64_t)op.mem.disp;
                        else if (op.mem.index != X86_REG_INVALID && op.mem.scale == 4 && op.mem.disp > 0)
                            cand = imageBase + (uint64_t)op.mem.disp;
                        if (!cand || cand < imageBase) continue;
                        uint32_t r = (uint32_t)(cand - imageBase);
                        if (r > (uint32_t)tblDisp && r < stopRva) stopRva = r;
                    }
                }
                long maxE = 256;
                if (stopRva != 0xFFFFFFFFu && stopRva > (uint32_t)tblDisp)
                    maxE = (long)((stopRva - (uint32_t)tblDisp) / 4 < 256 ? (stopRva - (uint32_t)tblDisp) / 4 : 256);
                long long off0 = rvaToOff(secs, (uint32_t)tblDisp);
                if (off0 >= 0) {
                    long k = 0;
                    for (; k < maxE; ++k) {
                        if ((size_t)off0 + (k + 1) * 4 > img.size()) break;
                        uint32_t e3; memcpy(&e3, &img[(size_t)off0 + k * 4], 4);
                        uint64_t tv = imageBase + e3;
                        if (tv < loVA || tv >= hiVA) break;
                    }
                    if (k > 0) { caseN = k - 1; caseNInferred = true; }
                }
            }
            if (tblDisp >= 0 && caseN >= 0 && caseN < 4096) {
                long long off = rvaToOff(secs, (uint32_t)tblDisp);
                // resolve a jump-table target through an MSVC trampoline stub (`mov rcx,arg; call H; jmp cvg`)
                // to the real handler H, so the case list names the handler instead of the stub. Emits a
                // `sub_<VA>` token that the later label pass rewrites to the project name. count/insn cover
                // the whole (coalesced) function, so the stub blocks are in-range.
                auto resolveStub = [&](uint64_t stubVA) -> uint64_t {
                    for (size_t k = 0; k < count; ++k) { if (insn[k].address != stubVA) continue;
                        for (size_t m = k; m < count && m < k + 4; ++m) {
                            if (insn[m].id == X86_INS_CALL && insn[m].detail && insn[m].detail->x86.op_count >= 1
                                && insn[m].detail->x86.operands[0].type == X86_OP_IMM) return (uint64_t)insn[m].detail->x86.operands[0].imm;
                            if (insn[m].id == X86_INS_JMP || insn[m].id == X86_INS_RET) break; }   // no call before leaving => not a trampoline
                        break; }
                    return 0; };
                if (off >= 0) {
                    long N = caseN + 1; char hb[16]; snprintf(hb, sizeof hb, "%X", (uint32_t)tblDisp);
                    char jaddr[32]; snprintf(jaddr, sizeof jaddr, "0x%llX", (unsigned long long)insn[i].address);
                    std::string t = std::string("switch @ ") + jaddr + " (this jmp only): " + std::to_string(N) + " cases, table @ rva 0x" + hb
                                  + (byteTblDisp >= 0 ? ("  [TWO-LEVEL: byte index table @ rva 0x" + [&]{ char t2[16]; snprintf(t2, sizeof t2, "%X", (uint32_t)byteTblDisp); return std::string(t2); }() + " selects into it]") : "")
                                  + (caseNInferred ? "  (count INFERRED from the table - no bounds check on the index register)" : "")
                                  + ":";
                    // Case labels below are TABLE INDICES. When the index was biased the
                    // switched-on value differs, and saying so is the difference between a
                    // correct state-machine reading and one shifted by the bias.
                    if (caseBias)
                        t += "\n    //   NOTE: index is biased (value - " + std::to_string(caseBias)
                           + "), so `case N` below == switched value N+" + std::to_string(caseBias);
                    long shown = (N < 64 ? N : 64);
                    // Collapse runs of cases that share a target. A 12-entry table where
                    // 0-3 and 11 all reject and 4-10 all accept is TWO behaviours, and
                    // printing twelve near-identical lines (or twenty, for a two-level
                    // table) buries that structure instead of showing it.
                    // Rendered destination per case. Runs are collapsed on this
                    // STRING so the grouping matches what is actually printed.
                    std::vector<std::string> tgts;
                    long long boff = (byteTblDisp >= 0) ? rvaToOff(secs, (uint32_t)byteTblDisp) : -1;
                    for (long c = 0; c < shown; ++c) {
                        long slot = c;
                        // TWO-LEVEL: case c selects a byte, and THAT byte indexes the dword
                        // table. Reading the dword table directly numbers the cases by target
                        // index instead of by switched value.
                        if (boff >= 0) {
                            if ((size_t)boff + c + 1 > img.size()) break;
                            slot = (long)(unsigned char)img[(size_t)boff + c];
                        }
                        if ((size_t)off + (slot + 1) * 4 > img.size()) break;
                        uint32_t e2; memcpy(&e2, &img[(size_t)off + slot * 4], 4);        // table entry = target RVA (add imagebase)
                        uint64_t real = imageBase + e2;      // what the table ACTUALLY holds
                        // resolveStub() answers "what does this arm call first?", which is
                        // the dispatch target ONLY when the arm is a genuine MSVC
                        // trampoline. It fired on ordinary arms too, and its answer
                        // REPLACED the table entry -- so +0x52FA80 printed
                        // `case 6..7 -> sub_180524910`, naming a function that appears
                        // nowhere in the table, while the real targets (+0x530BF4,
                        // +0x530E0D) vanished. That sent a reader to conclude the message
                        // is handled by a function that never sees it. Report the table
                        // entry, and add the forwarded callee alongside so a real thunk is
                        // still easy to follow.
                        uint64_t stub = resolveStub(real);
                        char db[96];
                        if (stub && stub != real)
                            snprintf(db, sizeof db, "sub_%llX (calls sub_%llX)",
                                     (unsigned long long)real, (unsigned long long)stub);
                        else
                            snprintf(db, sizeof db, "sub_%llX", (unsigned long long)real);
                        tgts.push_back(db);
                    }
                    for (size_t c = 0; c < tgts.size(); ) {
                        size_t e4 = c; while (e4 + 1 < tgts.size() && tgts[e4 + 1] == tgts[c]) ++e4;
                        char cb[160];
                        if (e4 == c) snprintf(cb, sizeof cb, "\n    //   case %zu -> %s", c, tgts[c].c_str());
                        else         snprintf(cb, sizeof cb, "\n    //   case %zu..%zu -> %s", c, e4, tgts[c].c_str());
                        t += cb; c = e4 + 1;
                    }
                    if (N > shown) t += "\n    //   …";
                    jtNote = t; (void)jr; }
            }
        }
    }
    DSwitch dsw; if (opt.jumpTable) dsw = analyzeDecisionSwitch(h, insn, count);   // sub/je decision-chain switch
    cs_free(insn, count); cs_close(&h);

    // ---- apply to text (each gated by Opts) ----
    // 1) rip refs: substitute (rip + 0xDISP)/(rip - 0xDISP)
    if (opt.ripRefs && !ripMap.empty()) {
        std::string out; out.reserve(text.size() + 64); size_t p = 0;
        while (p < text.size()) {
            size_t q = text.find("(rip ", p);
            if (q == std::string::npos) { out.append(text, p, std::string::npos); break; }
            out.append(text, p, q - p);
            // parse "(rip ± 0xHEX)"
            size_t r = q + 5; bool neg = (r < text.size() && text[r] == '-');
            size_t hx = text.find("0x", r);
            size_t close = text.find(')', r);
            bool ok = (hx != std::string::npos && close != std::string::npos && hx < close);
            if (ok) {
                int64_t d = (int64_t)strtoull(text.c_str() + hx + 2, nullptr, 16); if (neg) d = -d;
                const std::string* rep = nullptr;
                if (!ripAmbig.count(d)) { auto it = ripMap.find(d);
                    if (it == ripMap.end() && d >= 0x80000000LL && d <= 0xFFFFFFFFLL) it = ripMap.find((int64_t)(int32_t)(uint32_t)d);
                    if (it != ripMap.end()) rep = &it->second; }
                if (rep) { out += *rep; p = close + 1; continue; }
            }
            out += "(rip "; p = q + 5;
        }
        text.swap(out);
    }
    // 2) frame base: the phantom retval is really the stack frame pointer
    if (opt.frameBase && raxIsRsp) replaceAll(text, "retval_from_caller", "stackbase");
    // 3) float compares: zip placeholders with recovered compares only if counts agree (else leave raw)
    if (opt.floatCmp && !cmps.empty()) {
        // count placeholders: "(unsigned)?? <op> ??", "?? <op> ??", "?? (parity) ??", "<cond>"
        auto isPh = [&](size_t pos, std::string& op, size_t& len) -> bool {
            // returns true if text[pos] starts a float-compare placeholder; fills op + total length
            size_t p = pos; bool uns = false;
            if (text.compare(p, 11, "(unsigned)?") == 0) { uns = true; }
            if (text.compare(p + (uns ? 10 : 0), 2, "??") != 0) return false;
            size_t a = p + (uns ? 10 : 0) + 2;                       // after first ??
            if (a >= text.size() || text[a] != ' ') return false;
            size_t b = a + 1; std::string o;
            if (text.compare(b, 9, "(parity) ") == 0) { o = "parity"; b += 9; }
            else { size_t sp = text.find(' ', b); if (sp == std::string::npos) return false; o = text.substr(b, sp - b); b = sp + 1; }
            if (text.compare(b, 2, "??") != 0) return false;
            op = o; len = (b + 2) - pos; return true;
        };
        std::vector<std::pair<size_t, std::pair<std::string, size_t>>> phs;  // pos -> (op, len)
        for (size_t p = 0; p + 2 < text.size(); ) {
            std::string op; size_t len;
            size_t condPos = text.compare(p, 6, "<cond>") == 0 ? p : std::string::npos;
            if (condPos == p) { phs.push_back({ p, { std::string("<cond>"), 6 } }); p += 6; continue; }
            if (isPh(p, op, len)) { phs.push_back({ p, { op, len } }); p += len; continue; }
            ++p;
        }
        if (phs.size() == cmps.size() && !phs.empty()) {
            std::string out; size_t prev = 0;
            for (size_t k = 0; k < phs.size(); ++k) {
                out.append(text, prev, phs[k].first - prev);
                const Cmp& c = cmps[k]; std::string op = phs[k].second.first;
                const char* pred = (op == "<cond>" || op == "parity") ? c.pred : op.c_str();
                std::string repl;
                if (op == "parity" || (op != "<cond>" && std::string(c.pred ? c.pred : "") == "" && false)) repl = "isunordered(" + c.a + ", " + c.b + ")";
                else if (pred) repl = c.a + " " + pred + " " + c.b;
                else repl = c.a + " ? " + c.b;            // predicate unknown — show operands at least
                out += repl; prev = phs[k].first + phs[k].second.second;
            }
            out.append(text, prev, std::string::npos); text.swap(out);
        }
    }
    // 4) jump table: append the recovered case list to the `// indirect` line
    if (opt.jumpTable && !jtNote.empty()) {
        size_t p = text.find("// indirect");
        if (p != std::string::npos) { size_t eol = text.find('\n', p); std::string ins = "   // " + jtNote;
            text.insert(eol == std::string::npos ? text.size() : eol, ins); }
        else text = "// " + jtNote + "\n" + text;
    }
    // 5) params: annotate above the signature when the decompiler admits it lost caller regs
    if (opt.params && text.find("uninit-in-scope") != std::string::npos) {
        std::string ps;
        for (int g = 0; g < 8; ++g) { if (pstate[g] != 1) continue; int w = 0; argGroup(pfirst[g], w);
            csh h2; std::string nm = "?"; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h2) == CS_ERR_OK) { const char* rn = cs_reg_name(h2, pfirst[g]); if (rn) nm = rn; cs_close(&h2); }
            const char* ty = (g >= 4) ? "float" : (w == 1 ? "bool" : w == 2 ? "int16" : w == 4 ? "int" : "ptr");
            ps += (ps.empty() ? "" : ", ") + nm + " (" + ty + ")"; }
        if (!ps.empty()) {
            std::string note = "// params (recovered from prologue): " + ps + (varFrame ? "   [large/variable __chkstk frame]" : "") + "\n";
            // insert above the first signature-like line (non-comment, has '(' and ')')
            size_t p = 0;
            while (p < text.size()) { size_t eol = text.find('\n', p); std::string ln = text.substr(p, eol == std::string::npos ? std::string::npos : eol - p);
                size_t a = ln.find_first_not_of(" \t");
                if (a != std::string::npos && ln[a] != '/' && ln.find('(') != std::string::npos && ln.find(')') != std::string::npos) { text.insert(p, note); break; }
                if (eol == std::string::npos) break; p = eol + 1; }
        }
    }
    // 6) decision-chain switch: reconstruct the un-fragmented body; if that can't be done confidently,
    //    fall back to annotating the recovered case->handler map above the signature.
    if (opt.jumpTable && dsw.cases.size() >= 3 && !unfragmentSwitch(text, dsw)) {
        std::string note = "// recovered switch (" + std::to_string(dsw.cases.size()) + " cases): ";
        for (size_t k = 0; k < dsw.cases.size(); ++k) { char b[40]; snprintf(b, sizeof b, "%s%ld -> sub_%llX", k ? ", " : "", dsw.cases[k].first, (unsigned long long)dsw.cases[k].second); note += b; }
        note += "\n"; size_t p = 0;
        while (p < text.size()) { size_t eol = text.find('\n', p); std::string ln = text.substr(p, eol == std::string::npos ? std::string::npos : eol - p);
            size_t a = ln.find_first_not_of(" \t");
            if (a != std::string::npos && ln[a] != '/' && ln.find('(') != std::string::npos && ln.find(')') != std::string::npos) { text.insert(p, note); break; }
            if (eol == std::string::npos) break; p = eol + 1; }
    }
}

// ---- dewolf-style readability text passes (narrow port of the GUI's prettifyDecompile) ----
// Run AFTER postProcess(). Idempotent; safe regexes wrapped so a bad pattern never breaks output.
inline void readability(std::string& text, bool maxLevel) {
    if (text.empty()) return;
    auto rx = [&](const char* pat, const char* rep) { try { text = std::regex_replace(text, std::regex(pat), rep); } catch (...) {} };
    if (maxLevel)  // field access *(T*)(base + 0xNN) -> base->field_0xNN (exclude rip globals)
        rx(R"(\*\(([A-Za-z]\w*) ?\*\)\((?!rip\b)([A-Za-z_]\w*) \+ (0x[0-9A-Fa-f]+)\))", "$2->field_$3");
    rx(R"(\(([A-Za-z_][\w ]*\*?)\)\(\1\))", "($1)");        // (T)(T)x -> (T)x

    std::vector<std::string> lines;
    { size_t s = 0; while (s <= text.size()) { size_t nl = text.find('\n', s);
        if (nl == std::string::npos) { lines.push_back(text.substr(s)); break; }
        lines.push_back(text.substr(s, nl - s)); s = nl + 1; } }

    if (maxLevel && !lines.empty() && lines[0].rfind("// decompile-native", 0) == 0) {   // collapse meta header
        std::string addr, instrs, blocks; std::smatch m;
        try { if (std::regex_search(lines[0], m, std::regex(R"(([^\\/]+\+0x[0-9A-Fa-f]+)\s*$)"))) addr = m[1].str(); } catch (...) {}
        // FIX 4(a): correctness-affecting notices (unresolved indirect JMPs,
        // tail-call extent gaps) must survive the header collapse — hiding
        // them in clean/pretty mode makes truncated output look complete.
        std::vector<std::string> keepNotes;
        size_t hdrEnd = 0;
        for (; hdrEnd < lines.size(); ++hdrEnd) { const std::string& l = lines[hdrEnd];
            bool meta = l.rfind("// decompile-native", 0) == 0 || l.rfind("//   ", 0) == 0 || l == "//" || l.rfind("//   WARNING", 0) == 0 || l.rfind("//   NOTE", 0) == 0;
            if (!meta) break;
            if (l.rfind("//   WARNING", 0) == 0 || l.rfind("//   NOTE", 0) == 0)
                keepNotes.push_back(l);
            try { std::smatch mm; if (std::regex_search(l, mm, std::regex(R"((\d+) instructions,.*?(\d+) basic blocks)"))) { instrs = mm[1].str(); blocks = mm[2].str(); } } catch (...) {}
        }
        if (hdrEnd >= 2) { std::string banner = "// " + (addr.empty() ? "native decompile" : addr);
            if (!instrs.empty()) banner += "  --  " + instrs + " instrs, " + blocks + " blocks";
            std::vector<std::string> nl2; nl2.push_back(banner);
            for (auto& kn : keepNotes) nl2.push_back(kn);
            for (size_t i = hdrEnd; i < lines.size(); ++i) nl2.push_back(lines[i]); lines.swap(nl2); }
    }

    std::map<std::string, std::string> labelReturn;     // goto loc_X; -> the return loc_X's body is
    if (maxLevel) for (size_t i = 0; i + 1 < lines.size(); ++i) { std::smatch lm;
        try { if (!std::regex_match(lines[i], lm, std::regex(R"(^\s*(loc_[0-9A-Fa-f]+):\s*$)"))) continue; } catch (...) { continue; }
        size_t j = i + 1; while (j < lines.size() && lines[j].find_first_not_of(" \t\r") == std::string::npos) ++j;
        if (j >= lines.size()) continue; std::smatch rm;
        try { if (std::regex_match(lines[j], rm, std::regex(R"(^\s*(return[^;]*;)\s*$)"))) labelReturn[lm[1].str()] = rm[1].str(); } catch (...) {}
    }
    // Labels actually defined in the body — a `goto` to one NOT here targets a folded exit (see below).
    std::set<std::string> definedLabels;
    if (maxLevel) for (auto& l : lines) { std::smatch dm;
        try { if (std::regex_match(l, dm, std::regex(R"(^\s*(loc_[0-9A-Fa-f]+):.*$)"))) definedLabels.insert(dm[1].str()); } catch (...) {} }
    auto hexShiftToDec = [](std::string s) -> std::string { try { static const std::regex re(R"((<<=?|>>=?) (0x[0-9A-Fa-f]+))");
        std::smatch m; std::string o; auto it = s.cbegin();
        while (std::regex_search(it, s.cend(), m, re)) { o.append(it, it + m.position(0));
            unsigned long v = strtoul(m[2].str().c_str(), nullptr, 16); o += m[1].str() + " " + std::to_string(v); it += m.position(0) + m.length(0); }
        o.append(it, s.cend()); return o; } catch (...) { return s; } };

    bool sigCleaned = false;
    for (auto& l : lines) {
        if (!sigCleaned && !l.empty() && l[0] != '/' && l.find('(') != std::string::npos && l.find("unread") != std::string::npos) {
            try { l = std::regex_replace(l, std::regex(R"(,\s*\w+ p\d+ /\* stack \+0x[0-9A-Fa-f]+, unread \*/)"), ""); } catch (...) {}
            sigCleaned = true;
        }
        if (l.find("security_cookie") != std::string::npos || l.find("security_check") != std::string::npos || l.find("__chkstk") != std::string::npos) { l.clear(); continue; }
        try { std::smatch m;
            if (std::regex_match(l, m, std::regex(R"(^(\s*)([A-Za-z_]\w*(?:(?:->|\.)\w+|\[[^\]\r]*\])*) = \2 ([-+*/&|^]) ([^;]+);(.*)$)"))) {
                std::string ind = m[1], lhs = m[2], op = m[3], rhs = m[4], tail = m[5];
                if (rhs == "1" && (op == "+" || op == "-")) l = ind + lhs + op + op + ";" + tail;
                else l = ind + lhs + " " + op + "= " + rhs + ";" + tail; }
        } catch (...) {}
        try { l = std::regex_replace(l, std::regex(R"(\b(0x[0-9A-Fa-f]+|\d+) (==|!=) ([A-Za-z_]\w*))"), "$3 $2 $1"); } catch (...) {}
        try { l = std::regex_replace(l, std::regex(R"(!\(\s*([^()=!<>]+?)\s*==\s*([^()]+?)\s*\))"), "$1 != $2");
              l = std::regex_replace(l, std::regex(R"(!\(\s*([^()=!<>]+?)\s*!=\s*([^()]+?)\s*\))"), "$1 == $2"); } catch (...) {}
        l = hexShiftToDec(l);
        if (maxLevel) for (auto& kv : labelReturn) replaceAll(l, "goto " + kv.first + ";", kv.second);
        // Dangling goto: label defined nowhere => it was folded into the function's normalized exit
        // (epilogue). Render as `return;` so `if (c) goto loc_X;` reads `if (c) return;`.
        if (maxLevel && !definedLabels.empty()) {
            try { static const std::regex dgoto(R"(goto (loc_[0-9A-Fa-f]+);)");
                std::smatch gm; std::string res; auto it = l.cbegin(); bool changed = false;
                while (std::regex_search(it, l.cend(), gm, dgoto)) {
                    res.append(it, it + gm.position(0));
                    if (definedLabels.count(gm[1].str())) res += gm[0].str(); else { res += "return;"; changed = true; }
                    it += gm.position(0) + gm.length(0); }
                res.append(it, l.cend()); if (changed) l.swap(res);
            } catch (...) {}
        }
        if (maxLevel) { size_t p = l.find(" // [stack]"); if (p != std::string::npos) l.erase(p); }
    }

    std::set<std::string> refLabels; static const std::regex gotoRe(R"(goto (loc_[0-9A-Fa-f]+))");
    for (auto& l : lines) { try { for (std::sregex_iterator it(l.cbegin(), l.cend(), gotoRe), e; it != e; ++it) refLabels.insert((*it)[1].str()); } catch (...) {} }

    std::vector<std::string> out; int depth = 0, blanks = 0;       // brace-depth reindent + dead-label drop
    for (auto& raw : lines) {
        size_t a = raw.find_first_not_of(" \t\r");
        if (a == std::string::npos) { if (++blanks >= 2) continue; out.push_back(""); continue; }
        blanks = 0; size_t b = raw.find_last_not_of(" \t\r"); std::string t = raw.substr(a, b - a + 1);
        std::smatch lm; bool isLabel = false;
        try { isLabel = std::regex_match(t, lm, std::regex(R"((loc_[0-9A-Fa-f]+):)")); } catch (...) {}
        if (isLabel && maxLevel && !refLabels.count(lm[1].str())) continue;
        if (!isLabel) { try { isLabel = std::regex_match(t, std::regex(R"((case .+|default):)")); } catch (...) {} }
        std::string scan = t; size_t cp = scan.find("//"), bp = scan.find("/*");
        size_t cut = (std::min)(cp == std::string::npos ? scan.size() : cp, bp == std::string::npos ? scan.size() : bp);
        int opens = 0, closes = 0; for (size_t k = 0; k < cut; ++k) { if (scan[k] == '{') ++opens; else if (scan[k] == '}') ++closes; }
        bool startsClose = t[0] == '}'; int eff = depth - ((startsClose || isLabel) ? 1 : 0); if (eff < 0) eff = 0;
        out.push_back(std::string((size_t)eff * 4, ' ') + t);
        depth += opens - closes; if (depth < 0) depth = 0;
    }
    while (!out.empty() && out.back().empty()) out.pop_back();
    text.clear();
    for (size_t i = 0; i < out.size(); ++i) { text += out[i]; if (i + 1 < out.size()) text += '\n'; }
}

} // namespace decpp
