// EmitBytesWrite.cpp — bytes.S (the original machine code with symbolic fixups, its .pdata/.xdata),
// bytes.json (every blob and why) and bytes_fixups.jsonl (every fixup, for the byte-identity check).
#include "EmitBytes.h"
#include "EmitUtil.h"
#include "dc/Image.h"
#include "Syms.h"
#include <algorithm>

namespace emitall {

namespace {

std::string HexS(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }
const char* const kWhatName[kWhatN] = { "call", "jmp", "jcc", "rip_data", "rip_code", "imgrel", "abs64", "unwind", "eh_table", "jump_table" };
const char* KindName(FixKind k) { return k == FixKind::Rel32 ? "rel32" : k == FixKind::Imgrel32 ? "imgrel32" : "abs64"; }

std::string Plus(const std::string& sym, int64_t off) {
    if (!off) return sym;
    char b[32]; snprintf(b, sizeof b, off < 0 ? "-0x%llX" : "+0x%llX", (unsigned long long)(off < 0 ? -off : off));
    return sym + b;
}

struct BSyms {
    Model& m; const Ctx& c; BytesPlan& plan;
    emitall::Syms rs{ m };          // the tree's VA resolver (Syms.h): import slots, ranges the linker writes
    std::string pieceSym(const Piece& p) const {
        if (!p.code) return p.sym;
        return p.rva == p.root ? BytesSymOf(m, p.rva) : "rmc_" + HexS(c.base + p.rva);
    }
    // the assembler expression for an address of the original image ("" = no symbol)
    std::string expr(uint32_t t, bool endRef, bool allowEnd = true) const {
        if (t < 0x1000) return Plus("__ImageBase", t);          // the PE header
        auto q = plan.pieces.upper_bound(t);
        const Piece *hit = nullptr, *ends = nullptr;
        if (q != plan.pieces.begin()) {
            auto pv = std::prev(q);
            if (t < pv->first + pv->second.size) {
                hit = &pv->second;
                if (pv != plan.pieces.begin()) { auto pp = std::prev(pv); if (pp->first + pp->second.size == t) ends = &pp->second; }
            } else if (pv->first + pv->second.size == t && pv->second.size) ends = &pv->second;
        }
        if (ends && allowEnd && (endRef || !hit)) return Plus(pieceSym(*ends), ends->size);
        if (hit) return Plus(pieceSym(*hit), t - hit->rva);
        { std::string imp = rs.importAt(t); if (!imp.empty()) return imp; }       // IAT and delay IAT slots
        if (rs.linkerOwned(t)) return {};                                          // import/export tables, debug data: the linker's
        if (m.im) if (auto s = m.im->iat.find(t); s != m.im->iat.end()) {
            auto cn = m.importName.find(s->second);
            return "__imp_" + (cn != m.importName.end() ? cn->second : SanitizeName(s->second));
        }
        if (m.im && m.im->isExec(t)) {
            if (m.fnName.count(t)) return m.fnName.at(t);
            return {};
        }
        auto ro = m.refObj.find(t);
        const DataObj* o = nullptr; uint32_t off = 0;
        if (ro != m.refObj.end()) { o = &m.objs.at(ro->second.first); off = ro->second.second; }
        else {
            auto it = m.objs.upper_bound(t);
            if (it != m.objs.begin()) { --it; if (t < it->first + it->second.size) { o = &it->second; off = t - it->first; } }
        }
        if (!o) {
            // no named object there -- the first byte of a section's zero-filled tail (`.data$b`, an /MD exe's CRT state at
            // the raw end of .data) is only its block label: address it through that (DataBlockOf), as externs.h does
            std::string lab; uint32_t boff = 0;
            if (DataBlockOf(m, t, lab, boff)) return Plus(lab, boff);
            return {};
        }
        return Plus(o->utype.empty() ? o->name : o->name + "_u", off);
    }
};

} // namespace

std::string BytesSymOf(const Model& m, uint32_t rva) {
    auto it = m.fnName.find(rva);
    return it != m.fnName.end() ? it->second : "sub_" + HexS(m.base + rva);
}

namespace {

// bytes with their fixups
void EmitBody(std::string& o, const Piece& p, const uint8_t* b, const BSyms& sy, std::vector<std::string>& bad, const std::string& who,
              std::vector<std::string>* exprs) {
    uint32_t pos = 0; int col = 0;
    auto flush = [&] { if (col) { o += "\n"; col = 0; } };
    for (size_t i = 0; i <= p.fix.size(); ++i) {
        uint32_t stop = i < p.fix.size() ? p.fix[i].off : p.size;
        for (; pos < stop; ++pos) {
            char t[8]; snprintf(t, sizeof t, "0x%02X", b[pos]);
            o += col == 0 ? "\t.byte " : ","; o += t; if (++col == 16) flush();
        }
        if (i == p.fix.size()) break;
        flush();
        const Fixup& f = p.fix[i];
        std::string e = sy.expr(f.target, f.endRef, f.endRef || f.kind != FixKind::Rel32);
        if (exprs) exprs->push_back(e);
        if (e.empty()) { bad.push_back(who + ": no symbol for 0x" + HexS(f.target) + " (" + kWhatName[f.what] + " at +0x" + HexS(f.off) + ")"); e = "__rm_unresolved_" + HexS(f.target); }
        if (f.kind == FixKind::Rel32) { o += "\t.long " + e + " - . - 4"; if (f.trail) o += " - " + std::to_string(f.trail); o += "\n"; pos += 4; }
        else if (f.kind == FixKind::Imgrel32) { o += "\t.rva " + e + "\n"; pos += 4; }
        else { o += "\t.quad " + e + "\n"; pos += 8; }
    }
    flush();
}


std::string Label(const std::string& sym, bool global) {
    if (!global) return sym + ":\n";
    return "\t.def\t" + sym + ";\t.scl\t2;\t.type\t32;\t.endef\n\t.globl\t" + sym + "\n" + sym + ":\n";
}

} // namespace

bool WriteBytes(Model& m, const Ctx& c, const std::string& outDir, BytesPlan& plan) {
    BSyms sy{ m, c, plan };
    const dc::Image& im = *m.im;
    std::vector<std::string> bad;
    std::string text, pdata;
    std::map<std::string, std::vector<std::string>> exprsByPiece;
    for (int round = 0; round < 6; ++round) {
        text.clear(); pdata.clear(); bad.clear();
        std::set<uint32_t> failedBlobs;
        for (auto& grp : PieceGroups(plan)) {
            std::string t; std::vector<std::string> mybad; std::set<uint32_t> roots;
            uint32_t prevEnd = 0;
            for (size_t i = 0; i < grp.size(); ++i) {
                const Piece& p = plan.pieces.at(grp[i]);
                auto bl = plan.blobs.find(p.root);
                if (bl == plan.blobs.end() || !bl->second.errors.empty()) { mybad.push_back("piece 0x" + HexS(p.rva) + " belongs to a dropped blob"); continue; }
                roots.insert(p.root);
                std::string sym = sy.pieceSym(p);
                if (i == 0) t += "\t.p2align 4, 0xCC\n";
                else {
                    // the gap is copied raw (no fixups): it must hold no piece, or that piece's relocations would be lost
                    auto in = plan.pieces.lower_bound(prevEnd);
                    if (in != plan.pieces.end() && in->first < p.rva && in->second.code)
                        mybad.push_back("piece 0x" + HexS(in->first) + " sits in a raw gap of blob " + sym);
                    for (uint32_t g = prevEnd; g < p.rva; ++g) { char q[24]; snprintf(q, sizeof q, "\t.byte 0x%02X\n", im.u8(g)); t += q; }
                }
                t += Label(sym, true);
                EmitBody(t, p, im.ptr(p.rva), sy, mybad, "blob " + sym, nullptr);
                prevEnd = p.rva + p.size;
            }
            if (!mybad.empty()) { for (uint32_t r : roots) { for (auto& e : mybad) plan.blobs[r].errors.push_back(e); failedBlobs.insert(r); } continue; }
            text += t;
        }
        for (uint32_t r : failedBlobs) for (uint32_t pb : plan.blobs[r].pieces) plan.pieces.erase(pb);
        if (failedBlobs.empty()) break;
    }
    for (auto& [rva, p] : plan.pieces)
        if (p.code && p.pdata) { std::string sym = sy.pieceSym(p); pdata += "\t.rva " + sym + "\n\t.rva " + Plus(sym, p.size) + "\n\t.rva .Lrmd_" + HexS(p.unwind) + "\n"; }
    for (auto& [r, slot] : plan.delayStubs) {   // the linker builds the delay-load tables: a stub only needs to jump through its slot
        std::string imp = sy.rs.importAt(slot);
        if (imp.empty()) { bad.push_back("delay stub 0x" + HexS(r) + ": slot 0x" + HexS(slot) + " is no import"); continue; }
        std::string n = BytesSymOf(m, r);
        text += "\t.p2align 4, 0xCC\n" + Label(n, true) + "\t.byte 0xFF,0x25\n\t.long " + imp + " - . - 4\n";
    }
    for (auto& [r, owner] : plan.aliases) {   // C names a place inside a function: an alias at the same offset of the blob
        std::string e = sy.expr(r, false);
        if (e.empty() || e.find('+') == std::string::npos) continue;   // not inside a blob (or its own function start)
        std::string n = BytesSymOf(m, r);
        text += "\t.globl " + n + "\n\t.set " + n + ", " + e + "\n";
    }
    std::string xdata, rdata;
    for (auto& [rva, p] : plan.pieces) {
        if (p.code) continue;
        std::string& o = p.section == ".xdata" ? xdata : rdata;
        o += std::string("\t.p2align ") + (p.kind == "jumpbytes" ? "0" : "2") + "\n" + Label(p.sym, false);
        EmitBody(o, p, im.ptr(p.rva), sy, bad, "data 0x" + HexS(rva), nullptr);
    }
    std::string S = "/* bytes.S -- generated by `reverseme emit --bytes*` (docs/EMIT.md, \"Original bytes\").\n"
                    " * " + c.module + ": the original machine code of the functions listed in bytes.json, with every field\n"
                    " * that names something outside its function written as a symbol expression. Assemble with\n"
                    " *   clang -c --target=x86_64-pc-windows-msvc bytes.S -o bytes.obj\n"
                    " * and link it with the C objects (lld-link or MSVC link.exe); .pdata/.xdata come from here. */\n";
    S += "\t.text\n" + text;
    if (!pdata.empty()) S += "\n\t.section .pdata,\"dr\"\n\t.p2align 2\n" + pdata;
    if (!xdata.empty()) S += "\n\t.section .xdata,\"dr\"\n" + xdata;
    if (!rdata.empty()) S += "\n\t.section .rdata,\"dr\"\n" + rdata;
    WriteFile(outDir + "/bytes.S", S);
    if (!text.empty() || !rdata.empty()) {   // the link recipe (link.rsp, `make dll`) takes bytes.S as one more object. dllMakeRules() (EmitLink.cpp)
        // already writes an `obj/bytes<ox>: bytes.S` rule, links it, and adds it to link.rsp whenever byteFns is
        // non-empty -- which is exactly when this code runs -- so this append is a fallback, skipped when that
        // rule is present. (Adding it anyway built bytes.S twice, as obj/bytes<ox> and obj/bytes_s<ox>, and linked
        // both -> duplicate symbols.) The old guard only looked for its own obj/bytes_s name, missing obj/bytes.
        const char* ox = m.msvc ? ".obj" : ".o";
        std::string rsp, mk;
        const std::string dllObj = std::string("obj/bytes") + ox;   // what dllMakeRules names it
        if (ReadFile(outDir + "/link.rsp", rsp) && rsp.find(dllObj + "\n") == std::string::npos) {
            std::string anchor = std::string("obj/globals_s") + ox + "\n", mine = std::string("obj/bytes_s") + ox + "\n";
            size_t at = rsp.find(anchor);
            if (at != std::string::npos && rsp.find(mine) == std::string::npos) { rsp.insert(at + anchor.size(), mine); WriteFile(outDir + "/link.rsp", rsp); }
        }
        if (ReadFile(outDir + "/Makefile", mk) && mk.find(dllObj + ":") == std::string::npos &&
            mk.find("obj/bytes_s") == std::string::npos && mk.find("OUT_DLL") != std::string::npos)
            WriteFile(outDir + "/Makefile", mk + (m.msvc
                ? "\n# ---- original bytes (emit --bytes*): bytes.S is assembled by clang and linked with the rest\nobj/bytes_s.obj: bytes.S\n\t@mkdir -p $(dir $@)\n\t$(CLANG) -target x86_64-pc-windows-msvc -c $< -o $@\n$(OUT_DLL): obj/bytes_s.obj\n"
                : "\n# ---- original bytes (emit --bytes*): bytes.S is assembled by clang and linked with the rest\nobj/bytes_s.o: bytes.S\n\t@mkdir -p $(dir $@)\n\t$(CC) $(TARGET_FLAGS) -c $< -o $@\n$(OUT_DLL): obj/bytes_s.o\n"));
    }
    {   // every fixup: where, what, the symbol expression and the original target (`bytesverify`)
        std::string j;
        auto line = [&](const Piece& p) {
            j += "{\"rva\":\"0x" + HexS(p.rva) + "\",\"size\":" + std::to_string(p.size) + ",\"sym\":\"" + sy.pieceSym(p) + "\",\"code\":" + (p.code ? "true" : "false") +
                 ",\"kind\":\"" + (p.code ? "code" : p.kind) + "\",\"fix\":[";
            for (size_t i = 0; i < p.fix.size(); ++i) {
                const Fixup& f = p.fix[i];
                j += std::string(i ? "," : "") + "[" + std::to_string(f.off) + ",\"" + KindName(f.kind) + "\"," + std::to_string(f.trail) + ",\"" + sy.expr(f.target, f.endRef, f.endRef || f.kind != FixKind::Rel32) + "\"," + std::to_string(f.target) + "," + (f.endRef ? "1" : "0") + "]";
            }
            j += "]}\n";
        };
        for (auto& [rva, p] : plan.pieces) line(p);
        WriteFile(outDir + "/bytes_fixups.jsonl", j);
    }
    {   // symbol -> original address, for the verifier
        std::string t;
        for (auto& [r, n] : m.fnName) t += n + "\t" + HexS(r) + "\tcode\n";
        for (auto& [r, o] : m.objs) t += (o.utype.empty() ? o.name : o.name + "_u") + "\t" + HexS(r) + "\tdata\n";
        for (auto& [r, p] : plan.pieces) if (p.code && p.rva != p.root) t += sy.pieceSym(p) + "\t" + HexS(r) + "\tchunk\n";
        for (auto& [r, p] : plan.pieces) if (p.code && p.rva == p.root && !m.fnName.count(r)) t += sy.pieceSym(p) + "\t" + HexS(r) + "\tcode\n";
        WriteFile(outDir + "/bytes_syms.tsv", t);
    }
    plan.unresolved = bad;
    return bad.empty();
}

} // namespace emitall
