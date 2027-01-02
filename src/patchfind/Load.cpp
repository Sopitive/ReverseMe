// patchfind/Load.cpp -- a PE32+ file as the loader would lay it out, and the tables that say where functions start. The files are
// not trusted: every table is read through the bounds checks of dc::Image, has a limit, and a limit that is hit is reported.
#include "patchfind/PatchFind.h"
#include "PeFile.h"
#include "triage/Authenticode.h"

namespace patchfind {
namespace {

constexpr uint32_t kMostDlls = 4096, kMostImports = 400000, kMostRelocs = 20000000, kMostSections = 256;
constexpr size_t kMostText = 64u << 20;   // all import and export names together

std::string Text(const dc::Image& im, uint32_t rva) {
    std::string s;
    for (uint32_t i = 0; i < 512 && im.valid(rva + i); ++i) { const char c = (char)im.img[rva + i]; if (!c) break; s += (unsigned char)c < 0x20 ? '?' : c; }
    return s;
}

void Pdata(Mod& m) {
    dc::Image& im = m.im; const uint32_t va = m.dir[3][0], sz = m.dir[3][1]; uint32_t bad = 0, cut = 0;
    im.pdataLo = va; im.pdataHi = va + sz;
    for (uint32_t o = 0; sz >= 12 && o <= sz - 12 && im.valid(va + o, 12); o += 12) {
        dc::RuntimeFn f; f.begin = im.u32(va + o); f.end = im.u32(va + o + 4); f.unwind = im.u32(va + o + 8);
        if (!f.begin && !f.end) continue;
        if (f.end <= f.begin || !im.valid(f.end - 1)) { ++bad; continue; }
        im.pdata.push_back(f);
    }
    if (bad) m.notes.push_back(std::to_string(bad) + " damaged entries in the unwind table were left out");
    // functions do not overlap; in a damaged table they can, a million times over the same code
    std::sort(im.pdata.begin(), im.pdata.end(), [](const dc::RuntimeFn& a, const dc::RuntimeFn& b) { return a.begin != b.begin ? a.begin < b.begin : a.end < b.end; });
    size_t k = 0; for (size_t i = 0; i < im.pdata.size(); ++i) { dc::RuntimeFn f = im.pdata[i]; if (i + 1 < im.pdata.size() && f.end > im.pdata[i + 1].begin) { f.end = im.pdata[i + 1].begin; ++cut; } if (f.end > f.begin) im.pdata[k++] = f; }
    im.pdata.resize(k); if (cut) m.notes.push_back(std::to_string(cut) + " overlapping entries in the unwind table were cut");
    im.finishPdata();
    std::unordered_map<uint32_t, uint32_t> root;
    for (auto& f : im.pdata) {   // CHAININFO: a part of another function
        uint32_t at = f.begin, uw = f.unwind;
        for (int depth = 0; depth < 32; ++depth) {
            uw &= ~1u;
            if (!(im.u8(uw) >> 3 & 4)) break;
            const uint32_t ch = uw + 4 + ((im.u8(uw + 2) + 1u) & ~1u) * 2, b = im.u32(ch);
            if (!b) break;
            at = b; uw = im.u32(ch + 8);
        }
        root[f.begin] = at;
    }
    for (auto& f : im.pdata) { f.root = root[f.begin]; if (f.root == f.begin) m.starts.emplace(f.begin, ""); }
}

void Imports(Mod& m, int dir, bool delay, uint32_t& total, size_t& text) {
    dc::Image& im = m.im; const uint32_t va = m.dir[dir][0], step = delay ? 32 : 20; if (!va) return;
    for (uint32_t n = 0, d = va; im.valid(d, step); ++n, d += step) {
        if (text > kMostText) { m.notes.push_back("the import names are longer than 64 MB: the rest was not read"); return; }
        if (n == kMostDlls) { m.notes.push_back("more than 4096 imported DLLs: the rest was not read"); return; }
        const uint32_t nameRva = im.u32(d + (delay ? 4 : 12)), iat = im.u32(d + (delay ? 12 : 16)), names = im.u32(d + (delay ? 16 : 0));
        if (!nameRva && !iat) break;
        if (delay && !(im.u32(d) & 1)) continue;
        ImportDll x; x.name = Text(im, nameRva); x.desc = d; x.iat = iat; x.delay = delay;
        const uint32_t src = names ? names : iat;
        for (uint32_t k = 0; im.valid(src + (uint64_t)k * 8 > 0xFFFFFFF0u ? 0xFFFFFFF0u : src + k * 8, 8); ++k) {
            const uint64_t e = im.u64(src + k * 8); if (!e) break;
            if (++total > kMostImports) { m.notes.push_back("more than 400000 imported functions: the rest was not read"); m.dlls.push_back(x); return; }
            im.iat.emplace(iat + k * 8, e >> 63 ? x.name + "_Ord" + std::to_string(e & 0xFFFF) : Text(im, (uint32_t)(e & 0x7FFFFFFF) + 2));
            im.iatDll.emplace(iat + k * 8, x.name); ++x.count;
            if ((text += im.iat[iat + k * 8].size() + x.name.size()) > kMostText) break;
        }
        m.dlls.push_back(x);
    }
}

void Exports(Mod& m) {
    dc::Image& im = m.im; const uint32_t va = m.dir[0][0], sz = m.dir[0][1]; if (!va || !im.valid(va, 40)) return;
    const uint32_t nf = im.u32(va + 20), nn = im.u32(va + 24), af = im.u32(va + 28), an = im.u32(va + 32), ao = im.u32(va + 36);
    auto fwd = [&](uint32_t r) { return r >= va && r - va < sz; };
    size_t text = 0;
    for (uint32_t i = 0; i < nn && i < 1000000 && im.valid(an + i * 4, 4) && im.valid(ao + i * 2, 2); ++i) {
        const uint32_t ord = im.u16(ao + i * 2); if (ord >= nf || !im.valid(af + ord * 4, 4)) continue;
        const uint32_t r = im.u32(af + ord * 4); if (!r || fwd(r)) continue;
        std::string s = Text(im, im.u32(an + i * 4)); if (!s.empty()) im.exports.emplace(r, s);
        if ((text += s.size()) > kMostText) { m.notes.push_back("the export names are longer than 64 MB: the rest was not read"); break; }
    }
    for (uint32_t i = 0; i < nf && i < 1000000 && im.valid(af + i * 4, 4); ++i) { const uint32_t r = im.u32(af + i * 4); if (r && !fwd(r) && im.isExec(r)) m.starts.emplace(r, ""); }
    for (auto& e : im.exports) if (im.isExec(e.first)) m.starts[e.first] = e.second;
}

void Relocs(Mod& m) {
    dc::Image& im = m.im; const uint32_t va = m.dir[5][0], sz = m.dir[5][1];
    for (uint32_t o = 0; va && sz >= 8 && o <= sz - 8 && im.valid(va + o, 8);) {
        const uint32_t page = im.u32(va + o), n = im.u32(va + o + 4);
        if (n < 8 || n > sz - o || !im.valid(va + o, n)) { if (page || n) m.notes.push_back("the relocation table is damaged: read up to rva " + Num(va + o)); break; }
        for (uint32_t k = 8; k + 2 <= n; k += 2) {
            const uint16_t e = im.u16(va + o + k);
            if (e >> 12 != 10) continue;
            if (m.relocs.size() >= kMostRelocs) { m.notes.push_back("the relocation table is too long: the rest was not read"); return; }
            if (im.valid(page + (e & 0xFFF), 8)) m.relocs.push_back(page + (e & 0xFFF));
        }
        o += n;
    }
    std::sort(m.relocs.begin(), m.relocs.end());
}

// The load configuration: the table of functions that may be called through a pointer, and the instructions Windows rewrites when it
// loads the file (import call optimisation, retpoline, switch tables).
void LoadConfig(Mod& m) {
    dc::Image& im = m.im; const uint32_t lc = m.dir[10][0]; if (!lc || !im.valid(lc, 4)) return;
    const uint32_t size = im.u32(lc);
    if (size >= 148) {
        const uint32_t t = im.vaToRva(im.u64(lc + 128)), step = 4 + (im.u32(lc + 144) >> 28); const uint64_t n = im.u64(lc + 136);
        if (t != 0xFFFFFFFFu) for (uint64_t i = 0; i < n && i < 4000000 && im.valid((uint32_t)std::min<uint64_t>(t + i * step, 0xFFFFFFF0u), 4); ++i) {
            const uint32_t f = im.u32((uint32_t)(t + i * step)); if (im.isExec(f)) m.starts.emplace(f, "");
        }
    }
    if (size >= 208 && im.u64(lc + 200)) m.hybrid = true;
    if (size < 230) return;
    const uint32_t off = im.u32(lc + 224), sec = im.u16(lc + 228);
    if (!off || !sec || sec > im.secs.size()) return;
    const uint32_t t = im.secs[sec - 1].va + off; if (!im.valid(t, 8) || im.u32(t) != 1) return;
    const uint64_t end = (uint64_t)t + 8 + im.u32(t + 4); uint64_t p = t + 8;
    while (p + 12 <= end && im.valid((uint32_t)p, 12)) {
        const uint64_t sym = im.u64((uint32_t)p); const uint64_t stop = p + 12 + im.u32((uint32_t)p + 8); p += 12;
        if (stop > end) break;
        const uint32_t each = sym == 3 ? 4 : sym == 4 || sym == 5 ? 2 : 0;
        while (each && p + 8 <= stop && im.valid((uint32_t)p, 8)) {
            const uint32_t page = im.u32((uint32_t)p), n = im.u32((uint32_t)p + 4); if (n < 8 || p + n > stop || !im.valid((uint32_t)p, n)) break;
            for (uint32_t k = 8; k + each <= n; k += each) { const uint32_t at = im.u16((uint32_t)p + k) & 0xFFF; if (each == 4 ? im.u32((uint32_t)p + k) : im.u16((uint32_t)p + k)) m.loaderSites.insert(page + at); }
            p += n;
        }
        p = stop;
    }
}

} // namespace

bool Load(const std::string& path, Mod& m, std::string& err) {
    pefile::Pe pe; if (!pefile::Load(path, pe, err)) return false;
    if (!pe.pe32plus || pe.machine != 0x8664) { err = path + ": only 64-bit x86 (x64) programs are supported; this is " + (pe.pe32plus ? "for another processor" : "a 32-bit file"); return false; }
    dc::Image& im = m.im; const uint32_t opt = pe.nt + 24;
    if (!pe.ok(opt, 112)) { err = path + ": the header is cut off"; return false; }
    im.path = path; im.base = pe.imageBase; im.sizeOfImage = pe.u32(opt + 56); m.headers = pe.u32(opt + 60);
    m.entry = pe.u32(opt + 16); m.stamp = pe.u32(pe.nt + 8); m.checksum = pe.u32(opt + 64); m.fileSize = pe.d.size();
    memcpy(m.dir, pe.dir, sizeof m.dir);
    if (!im.sizeOfImage || im.sizeOfImage > 0x7FFFF000u) { err = path + ": the image size in the header (" + Num(im.sizeOfImage) + ") makes no sense"; return false; }
    uint64_t top = std::min<uint64_t>(m.headers, pe.d.size()); uint32_t cut = 0;
    if (pe.secs.size() > kMostSections) { m.notes.push_back("the file has " + std::to_string(pe.secs.size()) + " sections; only the first 256 were read"); pe.secs.resize(kMostSections); }
    for (auto& s : pe.secs) {
        dc::Section x; x.name = s.name; x.va = s.va; x.vsize = s.vsize; x.rawptr = s.raw; x.rawsize = s.rawsize; x.chars = s.ch;
        for (char& c : x.name) if ((unsigned char)c < 0x20 || (unsigned char)c > 0x7E) c = '?';
        if (s.va >= im.sizeOfImage) { ++cut; x.va = im.sizeOfImage; x.vsize = x.rawsize = 0; }
        else { x.vsize = std::min(x.vsize, im.sizeOfImage - x.va); x.rawsize = std::min(x.rawsize, im.sizeOfImage - x.va); }
        SecInfo i; uint64_t n = x.rawsize;
        if (x.vsize) n = std::min<uint64_t>(n, ((uint64_t)x.vsize + 0xFFF) & ~0xFFFull);   // the loader maps whole pages
        n = x.rawptr < pe.d.size() ? std::min<uint64_t>(n, pe.d.size() - x.rawptr) : 0;
        i.mapped = (uint32_t)n; i.fileEnd = x.va + (uint32_t)n;
        if (n) top = std::max<uint64_t>(top, x.va + n);
        im.secs.push_back(x); m.sec.push_back(i);
    }
    if (cut) m.notes.push_back(std::to_string(cut) + " section(s) lie outside the image and were left out");
    // whole pages, so a section's zero tail can be read; not the whole image, which a small damaged file can claim to be 2 GB
    top = std::min<uint64_t>(im.sizeOfImage, (top + 0xFFF) & ~0xFFFull);
    if (top > (256ull << 20) + 64 * (uint64_t)pe.d.size()) { err = path + ": the sections are spread over " + Num(top) + " bytes, far more than the file holds"; return false; }
    im.img.assign((size_t)top, 0);
    memcpy(im.img.data(), pe.d.data(), std::min<size_t>(std::min<size_t>(m.headers, pe.d.size()), im.img.size()));
    for (size_t i = 0; i < im.secs.size(); ++i) if (m.sec[i].mapped) memcpy(&im.img[im.secs[i].va], &pe.d[im.secs[i].rawptr], m.sec[i].mapped);

    Pdata(m);
    uint32_t total = 0; size_t text = 0; Imports(m, 1, false, total, text); Imports(m, 13, true, total, text);
    Exports(m); Relocs(m); LoadConfig(m);
    if (m.entry && im.isExec(m.entry)) m.starts.emplace(m.entry, "entry point");

    uint64_t sum = 0; const size_t cso = opt + 64, n = pe.d.size();
    for (size_t i = 0; i < n; i += 2) { if (i == cso || i == cso + 2) continue; sum += pe.d[i] | (i + 1 < n ? pe.d[i + 1] << 8 : 0); sum = (sum & 0xFFFF) + (sum >> 16); }
    m.checksumReal = (uint32_t)(((sum & 0xFFFF) + (sum >> 16)) + n);

    if (const uint32_t co = pe.dir[4][0]; co && pe.dir[4][1]) {   // a file offset
        m.sig = Mod::Unread; const uint32_t len = pe.ok(co, 8) ? pe.u32(co) : 0;
        if (len > 8 && pe.ok(co, len) && pe.u16(co + 6) == 2) {
            triage::Signature s; triage::ParsePkcs7(&pe.d[co + 8], len - 8, s);
            const std::string h = s.signedDigest.empty() ? "" : triage::AuthenticodeDigest(pe.d, opt + 64, opt + 112 + 32, co, pe.dir[4][1], s.digestAlg);
            if (!h.empty()) m.sig = h == s.signedDigest ? Mod::Matches : Mod::Differs;
        }
    }
    return true;
}

void Rebase(Mod& m, uint64_t base) {
    const uint64_t d = base - m.im.base; if (!d) return;
    for (uint32_t r : m.relocs) { uint64_t v = m.im.u64(r) + d; memcpy(&m.im.img[r], &v, 8); }
    m.im.base = base;
}

} // namespace patchfind
