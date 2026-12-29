#pragma once
// pdb/PdbSym.h -- address -> symbol with inline frames and file:line, from a PDB alone (no DIA, no llvm).
//
//   rmpdb::Symbolizer s; s.load("victory.pdb");
//   for (auto& f : s.lookup(rva)) ...   // innermost first: inlined callees, then the real function
//
// What it reads (llvm.org/docs/PDB, microsoft-pdb cvinfo.h):
//   * procedures  -- S_GPROC32/S_LPROC32 and the _ID variants in each module's symbol stream (rva + length);
//                    S_PUB32 code publics as a fallback for code with no debug info;
//   * inline sites -- S_INLINESITE/S_INLINESITE2 nested under the procedure; their binary annotations give the
//                    code ranges and line deltas; the inlinee's name comes from the IPI stream (LF_FUNC_ID /
//                    LF_MFUNC_ID, scope LF_STRING_ID) and its start line + file from DEBUG_S_INLINEELINES;
//   * lines       -- DEBUG_S_LINES blocks of the C13 subsections, file names through DEBUG_S_FILECHKSMS and the
//                    /names string table (found through the PDB info stream's named-stream map).
// The output matches `llvm-symbolizer --inlines` frame for frame (tests/crash.sh checks this on a fixture).
#include "Pdb.h"
#include <map>
#include <memory>

namespace rmpdb {

struct SymFrame {
    std::string name, file;    // file is the full path recorded in the PDB ("" when unknown)
    uint32_t line = 0;         // 0 = unknown
    uint32_t funcRva = 0;      // start of the enclosing real function (same for every frame of one address)
    uint32_t offset = 0;       // rva - funcRva (only meaningful on the outermost frame)
    bool inlined = false;      // an inlined callee (not the outermost frame)
    bool isPublic = false;     // from S_PUB32 (no debug info): no length, no lines
};

struct Symbolizer {
    enum : uint16_t { S_PUB32_ = 0x110E, S_LPROC32_ID = 0x1146, S_GPROC32_ID = 0x1147, S_INLINESITE2 = 0x115D };
    enum : uint32_t { DEBUG_S_LINES = 0xF2, DEBUG_S_FILECHKSMS = 0xF4, DEBUG_S_INLINEELINES = 0xF6 };
    enum : uint16_t { LF_FUNC_ID = 0x1601, LF_MFUNC_ID = 0x1602, LF_STRING_ID = 0x1605 };

    Pdb pdb; Tpi ipi; std::string err; bool ok = false;
    struct Proc { uint32_t rva = 0, len = 0, recOff = 0; uint16_t mod = 0; std::string name; };
    std::vector<Proc> procs;                                   // sorted by rva
    std::vector<std::pair<uint32_t, std::string>> pubs;        // code publics, sorted by rva
    std::vector<uint8_t> names;                                // /names stream (string table)

    struct ModData {
        bool loaded = false; std::vector<uint8_t> s;
        std::vector<std::pair<size_t, size_t>> lineSubs;       // DEBUG_S_LINES subsections (offset, length) in s
        size_t chkOff = 0, chkLen = 0;                         // DEBUG_S_FILECHKSMS
        std::map<uint32_t, std::pair<uint32_t, uint32_t>> inlinee;   // IPI id -> (file checksum offset, start line)
    };
    std::vector<std::unique_ptr<ModData>> mods;

    bool load(const std::string& path) {
        if (!pdb.load(path)) { err = pdb.err; return false; }
        ipi.load(pdb.msf, 4);                                   // absent in very old PDBs: inline names then read "inlined"
        loadNames();
        mods.resize(pdb.modules.size());
        for (size_t mi = 0; mi < pdb.modules.size(); ++mi) {
            auto& m = pdb.modules[mi];
            if (m.symStream == 0xFFFF || m.symByteSize < 4) continue;
            std::vector<uint8_t> s; if (!pdb.msf.read(m.symStream, s)) continue;
            size_t endp = m.symByteSize <= s.size() ? m.symByteSize : s.size();
            Pdb::walkSyms(s, 4, endp, [&](uint16_t kind, const uint8_t* d, size_t n) {
                if ((kind == S_GPROC32 || kind == S_LPROC32 || kind == S_GPROC32_ID || kind == S_LPROC32_ID) && n >= 35) {
                    Proc p; p.len = rd32(d + 12); p.rva = pdb.rvaOf(rd16(d + 32), rd32(d + 28));
                    p.recOff = (uint32_t)(d - s.data() - 4); p.mod = (uint16_t)mi;
                    size_t q = (size_t)(d - s.data()) + 35; p.name = Pdb::zstr(s, q);
                    if (p.rva) procs.push_back(std::move(p));
                }
            });
        }
        std::sort(procs.begin(), procs.end(), [](const Proc& a, const Proc& b) { return a.rva < b.rva || (a.rva == b.rva && a.len > b.len); });
        if (pdb.symRecordStream != 0xFFFF) {
            std::vector<uint8_t> s;
            if (pdb.msf.read(pdb.symRecordStream, s))
                Pdb::walkSyms(s, 0, s.size(), [&](uint16_t kind, const uint8_t* d, size_t n) {
                    if (kind != S_PUB32_ || n < 11) return;
                    uint16_t seg = rd16(d + 8);
                    // CVPSF_FUNCTION, or any label in an executable section (assembly: blake3_hash_many_avx512 has no flags)
                    bool code = (rd32(d) & 2) || (seg && seg <= pdb.sections.size() && (pdb.sections[seg - 1].ch & 0x20000000));
                    if (!code) return;
                    uint32_t rva = pdb.rvaOf(seg, rd32(d + 4)); size_t q = (size_t)(d - s.data()) + 10;
                    if (rva) pubs.push_back({ rva, Pdb::zstr(s, q) });
                });
            std::sort(pubs.begin(), pubs.end());
        }
        ok = !procs.empty() || !pubs.empty();
        if (!ok) err = "no procedures or code publics in the PDB";
        return ok;
    }
    bool guidMatches(const uint8_t guid[16]) const { return pdb.hasGuid && memcmp(pdb.pdbGuid, guid, 16) == 0; }

    // Frames for one rva, innermost first. Empty when nothing covers it. For a return address pass rva-1.
    std::vector<SymFrame> lookup(uint32_t rva) {
        std::vector<SymFrame> out;
        const Proc* p = procAt(rva);
        if (!p) {
            auto it = std::upper_bound(pubs.begin(), pubs.end(), std::make_pair(rva, std::string("\xff")));
            if (it == pubs.begin()) return out;
            --it;
            uint32_t nextProc = nextProcAfter(it->first);
            if (rva - it->first > 0x100000 || rva >= nextProc) return out;
            SymFrame f; f.name = it->second; f.funcRva = it->first; f.offset = rva - it->first; f.isPublic = true;
            out.push_back(f); return out;
        }
        ModData& md = mod(p->mod);
        SymFrame outer; outer.name = p->name; outer.funcRva = p->rva; outer.offset = rva - p->rva;
        lineAt(md, rva, outer.file, outer.line);

        // Inline sites nested under this proc: records in [recOff, proc end). A site is on the chain when its
        // parent is the chain's tail and one of its ranges covers rva.
        std::vector<SymFrame> chain;                            // outermost-inlined first
        const auto& s = md.s;
        if (p->recOff + 4 + 8 <= s.size()) {
            uint32_t procEnd = rd32(&s[p->recOff + 4 + 4]);     // "end" = offset of the matching S_END
            size_t endp = std::min<size_t>(s.size(), (size_t)procEnd + 4);
            uint32_t tail = p->recOff;
            Pdb::walkSyms(s, p->recOff, endp, [&](uint16_t kind, const uint8_t* d, size_t n) {
                if ((kind != S_INLINESITE && kind != S_INLINESITE2) || n < 12) return;
                uint32_t self = (uint32_t)(d - s.data() - 4), parent = rd32(d), inlinee = rd32(d + 8);
                if (parent != tail) return;
                size_t ann = kind == S_INLINESITE2 ? 16 : 12; if (ann > n) return;
                SymFrame f; f.inlined = true; f.funcRva = p->rva; f.offset = rva - p->rva;
                if (!siteCovers(md, d + ann, n - ann, inlinee, rva - p->rva, f)) return;
                f.name = inlineeName(inlinee);
                chain.push_back(f); tail = self;
            });
        }
        // Each frame's line is the line *inside that frame's function*: the innermost inlinee's line comes from its
        // own site, the outer function's from the C13 line table. llvm-symbolizer prints them the same way.
        for (auto it = chain.rbegin(); it != chain.rend(); ++it) out.push_back(*it);
        out.push_back(outer);
        return out;
    }

    const Proc* procAt(uint32_t rva) const {
        auto it = std::upper_bound(procs.begin(), procs.end(), rva, [](uint32_t v, const Proc& p) { return v < p.rva; });
        // Several procs can start at or below rva (nested COMDAT folding, zero-length thunks); take the closest
        // start whose range covers rva.
        while (it != procs.begin()) { --it; if (rva < it->rva + (it->len ? it->len : 1)) return &*it; if (rva - it->rva > 0x400000) break;
            if (it != procs.begin() && (it - 1)->rva == it->rva) continue; break; }
        return nullptr;
    }
    // Find a proc by exact or substring name (first exact match, else the only substring match).
    std::vector<const Proc*> find(const std::string& want) const {
        std::vector<const Proc*> exact, sub;
        for (auto& p : procs) { if (p.name == want) exact.push_back(&p); else if (p.name.find(want) != std::string::npos) sub.push_back(&p); }
        return exact.empty() ? sub : exact;
    }

private:
    uint32_t nextProcAfter(uint32_t rva) const {
        auto it = std::upper_bound(procs.begin(), procs.end(), rva, [](uint32_t v, const Proc& p) { return v < p.rva; });
        return it == procs.end() ? 0xFFFFFFFFu : it->rva;
    }
    // PDB info stream named-stream map -> "/names" -> the string table.
    void loadNames() {
        std::vector<uint8_t> s; if (!pdb.msf.read(1, s) || s.size() < 32) return;
        size_t p = 28; uint32_t strLen = rd32(&s[p]); p += 4; if (p + strLen > s.size()) return;
        size_t strBase = p; p += strLen;
        if (p + 12 > s.size()) return;
        uint32_t size = rd32(&s[p]); /* capacity */ p += 8;
        uint32_t presentWords = rd32(&s[p]); p += 4; if (p + presentWords * 4ull > s.size()) return;
        p += presentWords * 4ull;
        if (p + 4 > s.size()) return; uint32_t deletedWords = rd32(&s[p]); p += 4 + deletedWords * 4ull;
        for (uint32_t i = 0; i < size && p + 8 <= s.size(); ++i, p += 8) {
            uint32_t key = rd32(&s[p]), stream = rd32(&s[p + 4]);
            if (key >= strLen) continue;
            const char* nm = (const char*)&s[strBase + key];
            if (strncmp(nm, "/names", strLen - key) == 0) {
                std::vector<uint8_t> ns;
                if (pdb.msf.read(stream, ns) && ns.size() >= 12 && rd32(&ns[0]) == 0xEFFEEFFEu) {
                    uint32_t bytes = rd32(&ns[8]); if (12ull + bytes <= ns.size()) names.assign(ns.begin() + 12, ns.begin() + 12 + bytes);
                }
                return;
            }
        }
    }
    ModData& mod(uint16_t mi) {
        if (!mods[mi]) mods[mi] = std::make_unique<ModData>();
        ModData& md = *mods[mi];
        if (md.loaded) return md;
        md.loaded = true;
        auto& m = pdb.modules[mi];
        if (!pdb.msf.read(m.symStream, md.s)) return md;
        size_t c13 = (size_t)m.symByteSize + m.c11ByteSize, c13End = c13 + m.c13ByteSize;
        if (c13End > md.s.size()) c13End = md.s.size();
        for (size_t p = c13; p + 8 <= c13End;) {
            uint32_t kind = rd32(&md.s[p]) & 0x7FFFFFFFu, len = rd32(&md.s[p + 4]);
            size_t d = p + 8; if (d + len > c13End) break;
            if (kind == DEBUG_S_LINES) md.lineSubs.push_back({ d, len });
            else if (kind == DEBUG_S_FILECHKSMS) { md.chkOff = d; md.chkLen = len; }
            else if (kind == DEBUG_S_INLINEELINES && len >= 4) {
                uint32_t sig = rd32(&md.s[d]); size_t q = d + 4;
                while (q + 12 <= d + len) {
                    uint32_t id = rd32(&md.s[q]), file = rd32(&md.s[q + 4]), line = rd32(&md.s[q + 8]); q += 12;
                    if (sig == 1) { if (q + 4 > d + len) break; uint32_t extra = rd32(&md.s[q]); q += 4 + extra * 4ull; }
                    md.inlinee[id] = { file, line };
                }
            }
            p = (d + len + 3) & ~size_t(3);
        }
        return md;
    }
    std::string fileName(const ModData& md, uint32_t chkOffset) const {
        if (!md.chkLen || chkOffset + 4 > md.chkLen) return "";
        uint32_t nameOff = rd32(&md.s[md.chkOff + chkOffset]);
        if (nameOff >= names.size()) return "";
        return std::string((const char*)&names[nameOff], strnlen((const char*)&names[nameOff], names.size() - nameOff));
    }
    void lineAt(ModData& md, uint32_t rva, std::string& file, uint32_t& line) const {
        uint32_t bestRva = 0; bool found = false;
        for (auto& [off, len] : md.lineSubs) {
            if (len < 12) continue;
            const uint8_t* h = &md.s[off];
            uint32_t base = pdb.rvaOf(rd16(h + 4), rd32(h)), cb = rd32(h + 8); uint16_t flags = rd16(h + 6);
            if (!base || rva < base || rva >= base + cb) continue;
            size_t p = off + 12, end = off + len;
            while (p + 12 <= end) {
                uint32_t fileId = rd32(&md.s[p]), nLines = rd32(&md.s[p + 4]), cbBlock = rd32(&md.s[p + 8]);
                size_t lp = p + 12;
                for (uint32_t i = 0; i < nLines && lp + 8 <= end; ++i, lp += 8) {
                    uint32_t lo = rd32(&md.s[lp]), fl = rd32(&md.s[lp + 4]) & 0xFFFFFF;
                    uint32_t lr = base + lo;
                    if (lr > rva || fl == 0xFEEFEE || fl == 0xF00F00) continue;
                    if (!found || lr >= bestRva) { found = true; bestRva = lr; line = fl; file = fileName(md, fileId); }
                }
                if (cbBlock < 12) break;
                p += cbBlock; (void)flags;
            }
        }
    }
    // Compressed unsigned ints of the binary annotations (cvinfo.h CVUncompressData).
    static bool unc(const uint8_t*& p, const uint8_t* e, uint32_t& v) {
        if (p >= e) return false;
        uint8_t b = *p++;
        if ((b & 0x80) == 0) { v = b; return true; }
        if ((b & 0xC0) == 0x80) { if (p >= e) return false; v = ((uint32_t)(b & 0x3F) << 8) | *p++; return true; }
        if ((b & 0xE0) == 0xC0) { if (p + 3 > e) return false; v = ((uint32_t)(b & 0x1F) << 24) | ((uint32_t)p[0] << 16) | ((uint32_t)p[1] << 8) | p[2]; p += 3; return true; }
        return false;
    }
    static int32_t sgn(uint32_t v) { return (v & 1) ? -(int32_t)(v >> 1) : (int32_t)(v >> 1); }
    // Decode one site's annotations into line records (the `pdb` crate's InlineeLineIterator semantics); true when
    // a record covers `off` (offset into the proc), filling f.line / f.file.
    bool siteCovers(ModData& md, const uint8_t* a, size_t n, uint32_t inlinee, uint32_t off, SymFrame& f) const {
        const uint8_t* e = a + n;
        uint32_t codeOff = 0, base = 0, file = 0; int64_t line = 0; bool haveLen = false; uint32_t codeLen = 0;
        auto il = md.inlinee.find(inlinee);
        if (il != md.inlinee.end()) { file = il->second.first; line = il->second.second; }
        struct Rec { uint32_t off; bool hasLen; uint32_t len; int64_t line; uint32_t file; };
        bool haveLast = false; Rec last{};
        auto covers = [&](const Rec& r) { return r.hasLen && off >= r.off && off < r.off + r.len; };
        auto hit = [&](const Rec& r) { f.line = r.line > 0 ? (uint32_t)r.line : 0; f.file = fileName(md, r.file); return true; };
        for (;;) {
            uint32_t op; if (!unc(a, e, op) || op == 0) break;
            uint32_t x = 0, y = 0; bool emits = false;
            switch (op) {
            case 1: if (!unc(a, e, x)) return false; codeOff = x; break;                                   // CodeOffset
            case 2: if (!unc(a, e, x)) return false; base = x; break;                                      // ChangeCodeOffsetBase
            case 3: if (!unc(a, e, x)) return false; codeOff += x; emits = true; break;                    // ChangeCodeOffset
            case 4: if (!unc(a, e, x)) return false;                                                       // ChangeCodeLength
                if (haveLast && !last.hasLen) { last.hasLen = true; last.len = x; }
                codeOff += x; break;
            case 5: if (!unc(a, e, x)) return false; file = x; break;                                      // ChangeFile
            case 6: if (!unc(a, e, x)) return false; line += sgn(x); break;                                // ChangeLineOffset
            case 7: case 8: case 9: case 10: case 13: if (!unc(a, e, x)) return false; break;              // line end / kind / columns
            case 11: if (!unc(a, e, x)) return false; codeOff += x & 0xF; line += sgn(x >> 4); emits = true; break;
            case 12: if (!unc(a, e, x) || !unc(a, e, y)) return false; haveLen = true; codeLen = x; codeOff += y; emits = true; break;
            default: return false;
            }
            if (!emits) continue;
            uint32_t at = codeOff + base;
            if (haveLast) { if (!last.hasLen) { last.hasLen = true; last.len = at - last.off; } if (covers(last)) return hit(last); }
            last = { at, haveLen, codeLen, line, file }; haveLast = true; haveLen = false;
        }
        if (haveLast && covers(last)) return hit(last);
        return false;
    }
    std::string inlineeName(uint32_t id) const {
        const Tpi::Rec* r = ipi.rec(id);
        if (!r || r->len < 10) return "<inlined>";
        const uint8_t* d = &ipi.buf[r->off + 2]; size_t n = r->len - 2;
        auto zname = [&](size_t at) { return at < n ? std::string((const char*)d + at, strnlen((const char*)d + at, n - at)) : std::string(); };
        std::string nm = zname(8);
        if (r->leaf == LF_FUNC_ID) {
            uint32_t scope = rd32(d);
            if (const Tpi::Rec* sr = scope ? ipi.rec(scope) : nullptr; sr && sr->leaf == LF_STRING_ID && sr->len >= 6) {
                const uint8_t* sd = &ipi.buf[sr->off + 2]; size_t sn = sr->len - 2;
                std::string sc((const char*)sd + 4, strnlen((const char*)sd + 4, sn - 4));
                if (!sc.empty()) nm = sc + "::" + nm;
            }
        } else if (r->leaf == LF_MFUNC_ID) {
            std::string cls = pdb.tpi.udtName(rd32(d));
            if (!cls.empty()) nm = cls + "::" + nm;
        }
        return nm.empty() ? "<inlined>" : nm;
    }
};

// "file.c:12" with the directory dropped (the full path stays in SymFrame::file).
inline std::string ShortLoc(const SymFrame& f) {
    if (f.file.empty() && !f.line) return "";
    size_t s = f.file.find_last_of("/\\");
    std::string b = s == std::string::npos ? f.file : f.file.substr(s + 1);
    return f.line ? b + ":" + std::to_string(f.line) : b;
}

} // namespace rmpdb
