// EmitData.cpp — `emit`: the image's data sections as globals.S (docs/EMIT.md "Linking the tree").
//
// Every non-code section (.rdata, .data with its .bss tail, custom ones) is written as one ordered
// block under its original name and attributes: the bytes of the image, a label at each data object (the
// name externs.h declares), and every base-relocated 8-byte value as `.quad <symbol>+<addend>`, so the
// linker moves pointers with the symbols. Spacing and order inside a section are the image's, so code
// that indexes across objects keeps working. The linker writes the IAT, the import / export / delay-import
// tables and the debug data itself: those byte ranges are left out (PeInfo.h, linkerOwned).
#include <cstdio>
#include "EmitLayout.h"
#include "Syms.h"
#include <cstring>
#include <set>

namespace emitall {

static std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llx", (unsigned long long)v); return b; }

// sections the linker or the toolchain rebuilds: unwind data, relocations, resources, export / import tables
static std::string HexOf(uint64_t v) { char b[24]; snprintf(b, sizeof b, "%llX", (unsigned long long)v); return b; }   // as EmitWrite.cpp (rm_tls_* names)

static bool SkipSection(const dc::Section& s) {
    static const char* skip[] = { ".pdata", ".xdata", ".reloc", ".rsrc", ".edata", ".idata", ".didat" };
    for (const char* k : skip) if (s.name == k) return true;
    return s.exec();
}

// globals.S starts each emitted section's initialised part, and its zero-filled `<sec>$b` tail, with a global label. Under
// --target msvc externs.h names every labelled data object as an lvalue at its offset in that block (`(*(T *)(rm_sec__data +
// 0x1A630))`), not as an object of its own: dc does not know the source's object boundaries, and a variable-indexed access
// (`*(double *)((char *)&dbl_180C1A668 + v4)`) reaches neighbouring globals the machine code treats as the same memory. As
// separate objects cl assumed they could not alias and moved LoadMainGameMap's `dword_180C1A630 = 5` above a load of the
// record at index -1 (that same dword). One object per block keeps constant offsets disjoint and indexed accesses aliasing.
std::string DataBlockLabel(const dc::Section& s, bool tail) {
    std::string n = "rm_sec_";
    for (char c : s.name) n += isalnum((unsigned char)c) ? c : '_';
    return tail ? n + "_b" : n;
}
std::vector<std::pair<std::string, uint32_t>> DataBlocks(const Model& m) {
    std::vector<std::pair<std::string, uint32_t>> v;
    if (!m.im) return v;
    for (auto& s : m.im->secs) {
        if (SkipSection(s)) continue;
        uint32_t vend = s.va + (s.vsize ? s.vsize : s.rawsize), iend = std::min<uint32_t>(vend, s.va + s.rawsize);
        v.push_back({ DataBlockLabel(s, false), s.va });
        if (vend > iend && iend % 16 == 0) v.push_back({ DataBlockLabel(s, true), iend });
    }
    return v;
}
bool DataBlockOf(const Model& m, uint32_t r, std::string& label, uint32_t& off) {
    if (!m.im) return false;
    const dc::Section* s = m.im->sectionOf(r);
    if (!s || SkipSection(*s)) return false;
    for (auto& [a, b] : m.pe.linkerOwned) if (r >= a && r < b) return false;   // zeros in globals.S: the linker's (IAT, directories)
    uint32_t vend = s->va + (s->vsize ? s->vsize : s->rawsize), iend = std::min<uint32_t>(vend, s->va + s->rawsize);
    if (r < iend) { label = DataBlockLabel(*s, false); off = r - s->va; return true; }
    if (r < vend && iend % 16 == 0) { label = DataBlockLabel(*s, true); off = r - iend; return true; }
    return false;
}


// 32-bit image-relative fields of the MSVC C++ runtime structures (x64 EH throw info and RTTI). The base relocations
// cover only 8-byte pointers, so these RVAs were copied as raw bytes and kept pointing at the ORIGINAL layout: a `throw`
// in the rebuild walked a CatchableTypeArray at the wrong address, and RTTI's pSelf no longer matched. Found by walking
// from structures that verify themselves, never by guessing at integers:
//   TypeDescriptor       8-byte relocated vtable pointer, 8 spare bytes, a ".?A" mangled name
//   CatchableType        {u32 props, rva TypeDescriptor, i32 mdisp, i32 pdisp, i32 vdisp, u32 size, rva copyFunction}
//   CatchableTypeArray   {i32 n, rva CatchableType[n]}
//   ThrowInfo            {u32 attributes, rva pmfnUnwind, rva pForwardCompat, rva CatchableTypeArray}
//   CompleteObjectLocator{u32 1, u32 offset, u32 cdOffset, rva TypeDescriptor, rva ClassHierarchyDescriptor, rva self}
//   ClassHierarchyDesc.  {u32 0, u32 attributes, u32 n, rva BaseClassArray}; BaseClassArray = rva BaseClassDescriptor[n]
//   BaseClassDescriptor  {rva TypeDescriptor, u32 contained, i32 x3 PMD, u32 attributes, rva ClassHierarchyDescriptor}
// Returns site rva -> target rva.
static std::map<uint32_t, uint32_t> CxxRuntimeRvaFields(const dc::Image& im, const PeInfo& pe) {
    std::map<uint32_t, uint32_t> out;
    std::set<uint32_t> r64(pe.reloc64.begin(), pe.reloc64.end());
    auto dataSec = [&](uint32_t r) { auto s = im.sectionOf(r); return s && !s->exec(); };
    std::set<uint32_t> td, ct, cta, chd, bcd;
    for (uint32_t r : pe.reloc64) {   // TypeDescriptors
        if (r % 8 || !dataSec(r) || !im.valid(r, 20)) continue;
        if (im.u8(r + 16) == '.' && im.u8(r + 17) == '?' && im.u8(r + 18) == 'A') td.insert(r);
    }
    auto code = [&](uint32_t r) { return r == 0 || im.isExec(r); };
    // CatchableTypes: any 4-aligned data cell whose +4 names a TypeDescriptor and whose shape fits
    for (auto& sec : im.secs) {
        if (sec.exec() || !sec.rawsize) continue;
        uint32_t hi = sec.va + std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize);
        for (uint32_t r = sec.va; r + 28 <= hi; r += 4) {
            if (!td.count(im.u32(r + 4)) || im.u32(r) > 0xFF) continue;   // properties: a few flag bits
            uint32_t size = im.u32(r + 20);
            if (size == 0 || size > 0x100000 || !code(im.u32(r + 24))) continue;
            ct.insert(r);
        }
        for (uint32_t r = sec.va; r + 24 <= hi; r += 4) {   // CompleteObjectLocators: pSelf is its own rva
            if (im.u32(r) != 1 || im.u32(r + 20) != r || !td.count(im.u32(r + 12))) continue;
            uint32_t h = im.u32(r + 16);
            if (!dataSec(h) || !im.valid(h, 16) || im.u32(h) != 0) continue;
            out[r + 12] = im.u32(r + 12); out[r + 16] = h; out[r + 20] = r;
            chd.insert(h);
        }
    }
    for (auto& sec : im.secs) {   // CatchableTypeArrays, then ThrowInfos
        if (sec.exec() || !sec.rawsize) continue;
        uint32_t hi = sec.va + std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize);
        for (uint32_t r = sec.va; r + 8 <= hi; r += 4) {
            uint32_t n = im.u32(r);
            if (n == 0 || n > 64 || r + 4 + 4 * n > hi) continue;
            bool all = true;
            for (uint32_t k = 0; k < n && all; ++k) all = ct.count(im.u32(r + 4 + 4 * k)) != 0;
            if (all) cta.insert(r);
        }
    }
    std::set<uint32_t> usedCt;
    for (auto& sec : im.secs) {
        if (sec.exec() || !sec.rawsize) continue;
        uint32_t hi = sec.va + std::min(sec.rawsize, sec.vsize ? sec.vsize : sec.rawsize);
        for (uint32_t r = sec.va; r + 16 <= hi; r += 4) {
            if (im.u32(r) > 0xFF || !cta.count(im.u32(r + 12)) || !code(im.u32(r + 4)) || im.u32(r + 8) != 0) continue;
            if (im.u32(r + 4)) out[r + 4] = im.u32(r + 4);
            out[r + 12] = im.u32(r + 12);
            uint32_t a = im.u32(r + 12), n = im.u32(a);
            for (uint32_t k = 0; k < n; ++k) { uint32_t c = im.u32(a + 4 + 4 * k); out[a + 4 + 4 * k] = c; usedCt.insert(c); }
        }
    }
    for (uint32_t c : usedCt) { out[c + 4] = im.u32(c + 4); if (im.u32(c + 24)) out[c + 24] = im.u32(c + 24); }
    for (uint32_t h : chd) {   // hierarchy -> base class array -> descriptors (each descriptor names a hierarchy too)
        uint32_t n = im.u32(h + 8), a = im.u32(h + 12);
        if (n == 0 || n > 256 || !dataSec(a) || !im.valid(a, 4 * n)) continue;
        out[h + 12] = a;
        for (uint32_t k = 0; k < n; ++k) {
            uint32_t b = im.u32(a + 4 * k);
            if (!dataSec(b) || !im.valid(b, 28) || !td.count(im.u32(b))) continue;
            out[a + 4 * k] = b; bcd.insert(b);
        }
    }
    for (uint32_t b : bcd) {
        out[b] = im.u32(b);
        uint32_t h = im.u32(b + 24);
        if (dataSec(h) && im.valid(h, 16) && im.u32(h) == 0) out[b + 24] = h;
    }
    for (auto it = out.begin(); it != out.end();) it = r64.count(it->first) ? out.erase(it) : std::next(it);   // never inside an 8-byte site
    return out;
}

void Model::writeDataImage(const std::string& dir) {
    if (!im) return;
    Syms sy(*this);
    RelocStats& rs = relocs;
    rs = RelocStats();
    rs.total = pe.reloc64.size() + pe.reloc32.size();
    if (pe.relocsRecovered) fprintf(stderr, "emit: no base relocations (linked /FIXED): %zu pointer(s) recovered from the data sections\n", pe.relocsRecovered);
    rs.padding = pe.relocPad;
    rs.other = pe.relocOther;
    auto secOk = [&](const dc::Section* s) { return s && !SkipSection(*s); };

    // ---- classify every relocation site
    std::map<uint32_t, SymRef> site;       // sites in emitted data -> target
    std::set<uint32_t> anchors;            // data addresses outside every object that a pointer names
    auto count = [&](const SymRef& r) {
        switch (r.kind) {
            case SymRef::Func: ++rs.func; break;
            case SymRef::FuncInterior: ++rs.funcInterior; break;
            case SymRef::Data: ++rs.data; break;
            case SymRef::DataInterior: ++rs.dataInterior; break;
            case SymRef::Import: ++rs.import; break;
            case SymRef::Anchor: ++rs.anchor; break;
            default: ++rs.unresolved; ++rs.unresolvedWhy[r.why]; break;
        }
    };
    for (uint32_t r : pe.reloc64) {
        const dc::Section* s = im->sectionOf(r);
        if (!s) { ++rs.unresolved; ++rs.unresolvedWhy["site outside every section"]; continue; }
        if (s->exec()) ++rs.inCode;
        if (!secOk(s)) continue;
        if (sy.linkerOwned(r)) { ++rs.owned; continue; }
        ++rs.inData;
        SymRef t = sy.resolve(im->u64(r));
        count(t);
        if (t.kind == SymRef::Anchor) anchors.insert(t.rva);
        site[r] = t;
    }

    // 32-bit image-relative fields (C++ EH throw info, RTTI): written `.rva symbol`, relocated by the linker
    std::map<uint32_t, SymRef> rvaSite;
    for (auto [r, t] : CxxRuntimeRvaFields(*im, pe)) {
        if (!secOk(im->sectionOf(r)) || sy.linkerOwned(r)) continue;
        SymRef ref = sy.resolve(pe.base + t);
        if (ref.kind == SymRef::Unresolved) { ++rs.unresolved; ++rs.unresolvedWhy["C++ runtime rva field with no symbol"]; continue; }
        if (ref.kind == SymRef::Anchor) anchors.insert(ref.rva);
        rvaSite[r] = ref;
    }
    if (!rvaSite.empty()) fprintf(stderr, "emit: %zu image-relative field(s) of C++ throw info / RTTI written as relocations\n", rvaSite.size());

    // ---- the sections
    std::string out;
    out.reserve(24u << 20);
    out += "/* globals.S — the data sections of the image, assembled by clang (`clang -c`, GNU syntax).\n"
           " * One block per section under its original name; a label at every data object externs.h declares;\n"
           " * every base-relocated pointer is `.quad symbol+addend`, so a relink moves it with its target.\n"
           " * Ranges the linker writes itself (IAT, import / export / delay-import tables, debug data) are zeros here, so every other\n"
           " * offset in a section is the image's. */\n";
    out += "\t.text\n";
    std::map<uint32_t, std::vector<std::string>> labels;   // rva -> global labels
    dataAliases.clear();
    size_t hdrObjs = 0;
    for (auto& [r, ob] : objs) {
        const dc::Section* s = im->sectionOf(r);
        if (secOk(s) && !sy.linkerOwned(r)) { labels[r].push_back(ob.name); ++rs.objects; continue; }
        if (!s && r == 0) { dataAliases.push_back({ ob.name, "__ImageBase" }); continue; }
        if (!s && r < pe.sizeOfHeaders) { labels[r].push_back(ob.name); ++hdrObjs; continue; }   // a field of the PE header: see below
        std::string slot = sy.importAt(r);
        if (!slot.empty()) { dataAliases.push_back({ ob.name, slot }); continue; }
    }
    if (pe.dirs[9].rva && secOk(im->sectionOf(pe.dirs[9].rva))) labels[pe.dirs[9].rva].push_back("_tls_used");
    // --target msvc: dc's thread-local reads became `extern __declspec(thread)` variables (EmitMsvc.cpp MsvcTls). cl reaches
    // them as `_tls_index` + a SECREL offset from the start of the image's .tls section, so both must exist: `_tls_index` is
    // the original's index cell (the loader writes the module's slot there), and the variables live in a real .tls
    // section that holds the original template, each at its original block offset N, with _tls_used's raw-data range
    // pointing at it (the loader copies that range into every thread's block). Without it the link had undefined
    // `_tls_index` / `rm_tls_*` (Halo Wars).
    uint32_t tlsDir = pe.dirs[9].rva, tlsIdx = 0, tlsLo = 0, tlsHi = 0, tlsZero = 0, tlsAlign = 16;
    std::map<int64_t, std::vector<std::string>> tlsLabels;
    if (msvc && tlsDir && (!tlsVars.empty() || !tlsStructCells.empty()) && im->valid(tlsDir, 40)) {
        auto rvaOfVa = [&](uint64_t va) -> uint32_t { return va >= pe.base && va - pe.base < im->sizeOfImage ? (uint32_t)(va - pe.base) : 0; };
        tlsLo = rvaOfVa(im->u64(tlsDir)); tlsHi = rvaOfVa(im->u64(tlsDir + 8)); tlsIdx = rvaOfVa(im->u64(tlsDir + 16));
        tlsZero = im->u32(tlsDir + 32);
        if (uint32_t a = (im->u32(tlsDir + 36) >> 20) & 0xF) tlsAlign = 1u << (a - 1);
        if (tlsIdx && tlsHi >= tlsLo && tlsLo && secOk(im->sectionOf(tlsIdx))) {
            labels[tlsIdx].push_back("_tls_index");
            for (auto& [k, t] : tlsVars) {
                if (k.first == tlsIdx) tlsLabels[k.second].push_back("rm_tls_" + HexOf(k.first) + "_" + HexOf((uint64_t)k.second));
                else fprintf(stderr, "emit: warning: rm_tls_%s_%s reads index cell 0x%X, not the module's TLS index 0x%X: left undefined\n",
                             HexOf(k.first).c_str(), HexOf((uint64_t)k.second).c_str(), k.first, tlsIdx);
            }
            for (uint32_t cell : tlsStructCells) if (cell == tlsIdx) tlsLabels[0].push_back("rm_tls_" + HexOf(cell));
            SymRef st; st.kind = SymRef::Data; st.name = "__rm_tls_start"; site[tlsDir] = st;
            SymRef en; en.kind = SymRef::Data; en.name = "__rm_tls_end"; site[tlsDir + 8] = en;
        } else tlsLo = tlsHi = 0;
    }
    if (pe.dirs[10].rva && secOk(im->sectionOf(pe.dirs[10].rva))) labels[pe.dirs[10].rva].push_back("_load_config_used");

    auto flagsOf = [](const dc::Section& s) { return std::string(s.write() ? "dw" : "dr"); };
    auto bytes = [&](uint32_t a, uint32_t b, bool bss) {
        while (a < b) {
            uint32_t z = a;
            while (z < b && (bss || im->u8(z) == 0)) ++z;
            if (z - a >= (bss ? 1u : 32u)) { out += "\t.zero " + std::to_string(z - a) + "\n"; a = z; continue; }
            uint32_t n = std::min<uint32_t>(32, b - a), u = a;
            std::string line;
            if (u % 8) { uint32_t k = std::min<uint32_t>(8 - u % 8, n); line = "\t.byte "; for (uint32_t i = 0; i < k; ++i) line += (i ? "," : "") + Hex(im->u8(u + i)); out += line + "\n"; a += k; continue; }
            uint32_t nq = n / 8;
            if (nq) { line = "\t.quad "; for (uint32_t i = 0; i < nq; ++i) line += (i ? "," : "") + Hex(im->u64(u + i * 8)); out += line + "\n"; a += nq * 8; continue; }
            line = "\t.byte "; for (uint32_t i = 0; i < n; ++i) line += (i ? "," : "") + Hex(im->u8(u + i));
            out += line + "\n"; a += n;
        }
    };
    auto anchorName = [](uint32_t r) { return ".Lrm_" + Hex(r).substr(2); };
    const auto& owned = sy.ownedRanges();
    auto range = [&](uint32_t lo, uint32_t hi, bool bss) {
        uint32_t pos = lo;
        auto labelsAt = [&](uint32_t p) {
            if (auto it = labels.find(p); it != labels.end()) for (auto& n : it->second) out += "\t.globl " + n + "\n" + n + ":\n";
            if (anchors.count(p)) out += anchorName(p) + ":\n";
        };
        while (pos < hi) {
            auto o = std::upper_bound(owned.begin(), owned.end(), std::make_pair(pos, 0xFFFFFFFFu));
            // inside a linker-owned range: zeros of the same length (the linker writes the IAT, the import / export /
            // delay-import tables and the debug directory itself, elsewhere); every other offset stays the image's
            if (o != owned.begin() && pos < (o - 1)->second) {
                uint32_t e = std::min(hi, (o - 1)->second);
                rs.skippedBytes += e - pos;
                out += "\t.zero " + std::to_string(e - pos) + "\n";
                pos = e;
                continue;
            }
            labelsAt(pos);
            if (!bss) {
                if (auto s = site.find(pos); s != site.end() && pos + 8 <= hi) {
                    // A label INSIDE the pointer (a data object the analysis started in its upper half: `dword_180A8854C`
                    // reading the high dword of the pointer at 0xA88548) is defined at its offset, and the pointer is still
                    // written as its symbol. Written as raw bytes instead, it kept the ORIGINAL address unrelocated, and a
                    // vtable call jumped to 0x18073A430 at the original image base (execute fault in Game_MainLoop).
                    for (auto in = labels.lower_bound(pos + 1); in != labels.end() && in->first < pos + 8; ++in)
                        for (auto& n : in->second) out += "\t.globl " + n + "\n\t.set " + n + ", . + " + std::to_string(in->first - pos) + "\n";
                    for (auto an = anchors.lower_bound(pos + 1); an != anchors.end() && *an < pos + 8; ++an)
                        out += "\t.set " + anchorName(*an) + ", . + " + std::to_string(*an - pos) + "\n";
                    const SymRef& t = s->second;
                    std::string e = t.kind != SymRef::Unresolved ? Syms::asmExpr(t, anchorName(t.rva))
                                  : t.rva ? "__ImageBase+" + Hex(t.rva) : Hex(im->u64(pos));   // no symbol: still image-relative
                    out += "\t.quad " + e + "\n";
                    pos += 8; continue;
                }
            }
            if (!bss) if (auto v = rvaSite.find(pos); v != rvaSite.end() && pos + 4 <= hi) {
                for (auto in = labels.lower_bound(pos + 1); in != labels.end() && in->first < pos + 4; ++in)
                    for (auto& n : in->second) out += "\t.globl " + n + "\n\t.set " + n + ", . + " + std::to_string(in->first - pos) + "\n";
                for (auto an = anchors.lower_bound(pos + 1); an != anchors.end() && *an < pos + 4; ++an)
                    out += "\t.set " + anchorName(*an) + ", . + " + std::to_string(*an - pos) + "\n";
                out += "\t.rva " + Syms::asmExpr(v->second, anchorName(v->second.rva)) + "\n";
                pos += 4; continue;
            }
            // raw bytes up to the next label, relocation site or linker-owned range
            uint32_t nx = hi;
            if (auto l = labels.upper_bound(pos); l != labels.end()) nx = std::min(nx, l->first);
            if (auto a = anchors.upper_bound(pos); a != anchors.end()) nx = std::min(nx, *a);
            if (!bss) if (auto s = site.upper_bound(pos); s != site.end()) nx = std::min(nx, s->first);
            if (!bss) if (auto v = rvaSite.upper_bound(pos); v != rvaSite.end()) nx = std::min(nx, v->first);
            if (o != owned.end()) nx = std::min(nx, o->first);
            if (nx <= pos) nx = pos + 1;
            bytes(pos, nx, bss);
            pos = nx;
        }
        labelsAt(hi);
    };
    for (auto& s : im->secs) {
        if (SkipSection(s)) continue;
        uint32_t vend = s.va + (s.vsize ? s.vsize : s.rawsize);
        uint32_t iend = std::min<uint32_t>(vend, s.va + s.rawsize);
        ++rs.sections;
        out += "\n\t.section " + s.name + ",\"" + flagsOf(s) + "\"\n\t.balign 16\n";
        { std::string b = DataBlockLabel(s, false); out += "\t.globl " + b + "\n" + b + ":\n"; }
        range(s.va, iend, false);
        rs.initBytes += iend - s.va;
        if (vend > iend) {
            // the zero-filled tail stays CONTIGUOUS with the initialised part: grouped `<sec>$b` (COFF sorts `$` groups by name,
            // right after `<sec>`), as zero BYTES (initialised: a .bss section would be merged after every object's .data and the
            // linker's own delay-load tables). As `.bss` it sat 0x150 past its original offset (rm_support.o's data + the delay
            // IAT went between): every global of the original's bss lost its >16-byte alignment, and Havok's 128-byte-aligned
            // pool laid out its collision-agent table 0x30 off (the crash when the player died). Costs file size, keeps the layout.
            if (iend % 16) fprintf(stderr, "emit: warning: %s initialised size 0x%X is not 16-aligned: its zero-filled tail may not stay contiguous\n", s.name.c_str(), iend - s.va);
            out += "\n\t.section " + s.name + "$b,\"dw\"\n\t.balign 16\n";
            if (iend % 16 == 0) { std::string b = DataBlockLabel(s, true); out += "\t.globl " + b + "\n" + b + ":\n"; }
            range(iend, vend, true);
            rs.bssBytes += vend - iend;
        }
    }
    if (tlsHi > tlsLo || !tlsLabels.empty()) {   // the thread-local template (see _tls_index above)
        out += "\n/* the TLS template as a real .tls section: rm_tls_<index>_<N> at block offset N (cl's SECREL), _tls_used points here */\n"
               "\t.section .tls,\"dw\"\n\t.balign " + std::to_string(tlsAlign) + "\n\t.globl __rm_tls_start\n__rm_tls_start:\n";
        uint32_t len = tlsHi - tlsLo, at = 0;
        for (uint32_t r : pe.reloc64) if (r >= tlsLo && r < tlsHi) { fprintf(stderr, "emit: warning: the TLS template holds a relocated pointer at 0x%X: written unrelocated\n", r); break; }
        for (auto& [off, names] : tlsLabels) {
            if (off < 0 || off >= (int64_t)len + tlsZero) { fprintf(stderr, "emit: warning: %s lies outside the TLS template\n", names[0].c_str()); continue; }
            uint32_t o = (uint32_t)off;
            if (o > at) { uint32_t b = std::min(o, len); if (b > at) bytes(tlsLo + at, tlsLo + b, false); if (o > b) out += "\t.zero " + std::to_string(o - std::max(at, b)) + "\n"; at = o; }
            for (auto& n : names) out += "\t.globl " + n + "\n" + n + ":\n";
        }
        if (at < len) { bytes(tlsLo + at, tlsHi, false); at = len; }
        if (at < len + tlsZero) out += "\t.zero " + std::to_string(len + tlsZero - at) + "\n";
        out += "\t.globl __rm_tls_end\n__rm_tls_end:\n";
    }
    if (hdrObjs) {   // objects inside the PE header (e_lfanew, the signature ...): a copy of the original's header bytes under their names
        out += "\n/* the original's PE header, for the objects the code reads from it (`__ImageBase` itself is the linker's) */\n"
               "\t.section .rdata,\"dr\"\n\t.balign 16\n";
        range(0, pe.sizeOfHeaders, false);
    }
    // Data objects the compiler placed in an executable section (read-only tables, e.g. float/double constants
    // the C and the bytes.S functions reference by name). globals.S above writes only non-code sections and
    // bytes.S writes function blobs, so these would be declared in externs.h yet defined nowhere -> the link
    // fails on them. The image re-lays-out .text, so they cannot keep their original address; emit each as its
    // own read-only data under its name. One holding a base-relocated pointer is skipped (this raw pass would
    // write a stale pointer) and left to the existing unresolved report rather than emitted wrong.
    {
        auto hasReloc = [&](uint32_t a, uint32_t b) {
            for (uint32_t x : pe.reloc64) if (x >= a && x < b) return true;
            for (uint32_t x : pe.reloc32) if (x >= a && x < b) return true;
            return false;
        };
        bool opened = false;
        for (auto& [r, ob] : objs) {
            const dc::Section* s = im->sectionOf(r);
            if (!s || !s->exec()) continue;                       // only objects inside a code section
            if (sy.linkerOwned(r) || weakData.count(r)) continue; // the linker's, or already named by bytes.S
            if (!ob.initialised || !ob.size) continue;            // .bss or sizeless: nothing to define here
            if (hasReloc(r, r + ob.size)) { ++rs.unresolved; ++rs.unresolvedWhy["code-section data object with a base relocation"]; continue; }
            if (!opened) { out += "\n/* read-only data objects the compiler placed in a code section (named, referenced by the tree) */\n\t.section .rdata,\"dr\"\n"; opened = true; }
            out += "\t.balign 16\n" + ob.name + ":\n";
            bytes(r, r + ob.size, false);
        }
    }
    rs.asmBytes = out.size();
    WriteFile(dir + "/globals.S", out);
    {   // the zeroed ranges, for a check of the rebuilt image (tools/emit/relocverify.py)
        std::string h = "# rva length why: ranges of the image the linker writes itself; globals.S has zeros there\n";
        for (size_t i = 0; i < pe.linkerOwned.size(); ++i)
            h += Hex(pe.linkerOwned[i].first) + " " + Hex(pe.linkerOwned[i].second - pe.linkerOwned[i].first) + " " + pe.linkerOwnedWhy[i] + "\n";
        WriteFile(dir + "/holes.txt", h);
    }
}

} // namespace emitall
