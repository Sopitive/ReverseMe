#pragma once
// PtrFeatures.h -- the feature vector of one data-section pointer candidate (PtrCands.h), for the learned pointer
// classifier (docs/EMIT.md "pointer recovery"; tools/ptrmodel/train.py). ONE definition, used both to export training
// rows (`ptrfeat`) and at inference in ReadPeInfo, so the model never sees features computed two ways.
// Bump kPtrFeatSchema whenever a feature's meaning or the order changes (the model file records the schema it was
// trained on, and a mismatch refuses to load).
#include "dc/Image.h"
#include "emit/PtrCands.h"
#include <cmath>
#include <cstdint>
#include <cstring>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace emitall {

constexpr int kPtrFeatSchema = 1;

// Feature names, in vector order (the TSV header and the model's feature_names)
inline const std::vector<std::string>& PtrFeatNames() {
    static const std::vector<std::string> n = {
        // the target
        "tgt_kind",            // 0 code, 1 read-only data, 2 initialised writable data, 3 beyond the section's raw bytes (bss)
        "tgt_secoff_log2",     // log2(1 + target - section start)
        "tgt_is_secstart",
        "tgt_tz",              // trailing zero bits of the target rva (capped 16)
        "tgt_pdata_begin",     // a .pdata function starts there
        "tgt_pdata_mid",       // inside a .pdata function, not at its start
        "tgt_codestart",       // PtrCodeStart (the hand rule's code test)
        "tgt_thunk_bytes",     // jmp [IAT] / jmp rel / adjustor thunk bytes at the target
        "tgt_after_pad",       // the byte before the target is CC / 90 / C3
        "tgt_cstr",            // an ASCII string of >= 4 printable bytes starts there (NUL-terminated)
        "tgt_wstr",            // a UTF-16 string of >= 4 characters starts there
        "tgt_prev_nul",        // the byte before the target is 0
        "tgt_is_cand",         // the target qword is itself a candidate (points at a pointer table)
        "tgt_zero8",           // the 8 bytes at the target are all 0 (bss-like)
        // the value read as a number
        "lo_f_exp",            // the low dword as a float32: biased exponent
        "lo_f_mtz",            // ... trailing zero bits of its mantissa (23 = a power of two)
        "lo_f_plaus",          // ... finite and 1e-3 <= |x| <= 1e6
        "lo_f_round",          // ... x * 100 is within 1e-3 of an integer (2.2, 3.0, 1000.0)
        "lo16_zero",           // the value's low 16 bits are 0 (a 64K-aligned target)
        // the neighbourhood of the site
        "nb_m32", "nb_m16", "nb_m8", "nb_p8", "nb_p16", "nb_p32",   // a candidate at site-32 .. site+32
        "run_len",             // length of the run of consecutive (8-stride) candidates holding the site
        "run_pos",             // the site's index in that run
        "nb_m8_floats",        // the qword before: both dwords plausible float32 (float-pair context)
        "nb_p8_floats",        // the qword after: ...
        "nb_m8_zero", "nb_p8_zero",
        "site_al16",           // the site is 16-aligned
        "site_kind",           // the site's section: 1 read-only, 2 writable (as tgt_kind)
        "site_secoff_log2",
        "site_is_target",      // another candidate points at this site
        "tgt_fanin_log2",      // log2(1 + number of candidates with this same target)
    };
    return n;
}

struct PtrFeatCtx {
    const dc::Image& im;
    const std::vector<PtrCand>& cand;
    std::unordered_set<uint32_t> sites, targets;
    std::unordered_map<uint32_t, uint32_t> fanin;
    PtrFeatCtx(const dc::Image& i, const std::vector<PtrCand>& c) : im(i), cand(c) {
        sites.reserve(c.size() * 2); targets.reserve(c.size() * 2);
        for (auto& x : c) { sites.insert(x.site); targets.insert(x.target); ++fanin[x.target]; }
    }
};

namespace ptrfeat_detail {
inline int SecKind(const dc::Image& im, uint32_t r) {
    const dc::Section* s = im.sectionOf(r);
    if (!s) return 3;
    if (s->exec()) return 0;
    if (r - s->va >= s->rawsize) return 3;
    return s->write() ? 2 : 1;
}
inline bool PlausF(uint32_t u) {
    float f; memcpy(&f, &u, 4);
    if (!std::isfinite(f)) return false;
    float a = std::fabs(f); return a >= 1e-3f && a <= 1e6f;
}
inline bool Printable(uint8_t c) { return c >= 0x20 && c < 0x7F; }
inline bool CStrAt(const dc::Image& im, uint32_t t) {
    int n = 0;
    for (; n < 256 && im.valid(t + n, 1); ++n) { uint8_t c = im.u8(t + n); if (!c) break; if (!Printable(c) && c != '\t' && c != '\n' && c != '\r') return false; }
    return n >= 4 && im.valid(t + n, 1) && im.u8(t + n) == 0;
}
inline bool WStrAt(const dc::Image& im, uint32_t t) {
    if (t & 1) return false;
    int n = 0;
    for (; n < 256 && im.valid(t + 2 * n, 2); ++n) { uint16_t c = im.u16(t + 2 * n); if (!c) break; if (c >= 0x80 || !Printable((uint8_t)c)) return false; }
    return n >= 4;
}
inline float Log2p(uint64_t x) { return (float)std::log2(1.0 + (double)x); }
} // namespace ptrfeat_detail

// The feature vector of cand[i] (PtrFeatNames order). Neighbourhood features need cand sorted by site (EnumeratePtrCandidates).
inline std::vector<float> PtrFeatures(const PtrFeatCtx& C, size_t i) {
    using namespace ptrfeat_detail;
    const dc::Image& im = C.im;
    const PtrCand& c = C.cand[i];
    uint32_t t = c.target, r = c.site;
    std::vector<float> f; f.reserve(PtrFeatNames().size());
    const dc::Section* ts = im.sectionOf(t);
    f.push_back((float)SecKind(im, t));
    f.push_back(ts ? Log2p(t - ts->va) : 0.f);
    f.push_back(ts && t == ts->va ? 1.f : 0.f);
    { int tz = 0; while (tz < 16 && !((t >> tz) & 1)) ++tz; f.push_back((float)tz); }
    const dc::RuntimeFn* pf = im.pdataAt(t);
    f.push_back(pf && pf->begin == t ? 1.f : 0.f);
    f.push_back(pf && pf->begin != t ? 1.f : 0.f);
    f.push_back(ts && ts->exec() && PtrCodeStart(im, t) ? 1.f : 0.f);
    {
        bool th = false;
        if (im.valid(t, 3)) {
            uint8_t b0 = im.u8(t), b1 = im.u8(t + 1), b2 = im.u8(t + 2);
            th = (b0 == 0xFF && b1 == 0x25) || (b0 == 0x48 && b1 == 0xFF && b2 == 0x25) || b0 == 0xE9 || b0 == 0xEB ||
                 (b0 == 0x48 && (b1 == 0x81 || b1 == 0x83) && b2 == 0xE9);
        }
        f.push_back(th ? 1.f : 0.f);
    }
    { bool pad = false; if (im.valid(t - 1, 1)) { uint8_t pv = im.u8(t - 1); pad = pv == 0xCC || pv == 0x90 || pv == 0xC3; } f.push_back(pad ? 1.f : 0.f); }
    f.push_back(CStrAt(im, t) ? 1.f : 0.f);
    f.push_back(WStrAt(im, t) ? 1.f : 0.f);
    f.push_back(im.valid(t - 1, 1) && im.u8(t - 1) == 0 ? 1.f : 0.f);
    f.push_back(C.sites.count(t) ? 1.f : 0.f);
    f.push_back(im.valid(t, 8) && im.u64(t) == 0 ? 1.f : 0.f);
    // the value as a number
    uint64_t v = im.u64(r); uint32_t lo = (uint32_t)v;
    { uint32_t e = (lo >> 23) & 0xFF, m = lo & 0x7FFFFF; int mtz = 0; while (mtz < 23 && !((m >> mtz) & 1)) ++mtz;
      f.push_back((float)e); f.push_back((float)mtz); }
    f.push_back(PlausF(lo) ? 1.f : 0.f);
    { float x; memcpy(&x, &lo, 4); double y = (double)x * 100.0; f.push_back(std::isfinite(x) && std::fabs(y - std::round(y)) < 1e-3 * std::max(1.0, std::fabs(y) * 1e-6) ? 1.f : 0.f); }
    f.push_back((v & 0xFFFF) == 0 ? 1.f : 0.f);
    // neighbourhood
    for (int d : { -32, -16, -8, 8, 16, 32 }) f.push_back(C.sites.count(r + d) ? 1.f : 0.f);
    {
        uint32_t a = r, b = r; while (C.sites.count(a - 8)) a -= 8; while (C.sites.count(b + 8)) b += 8;
        f.push_back((float)((b - a) / 8 + 1)); f.push_back((float)((r - a) / 8));
    }
    auto floats = [&](uint32_t q) { return im.valid(q, 8) && PlausF(im.u32(q)) && PlausF(im.u32(q + 4)); };
    f.push_back(floats(r - 8) ? 1.f : 0.f);
    f.push_back(floats(r + 8) ? 1.f : 0.f);
    f.push_back(im.valid(r - 8, 8) && im.u64(r - 8) == 0 ? 1.f : 0.f);
    f.push_back(im.valid(r + 8, 8) && im.u64(r + 8) == 0 ? 1.f : 0.f);
    f.push_back((r & 15) == 0 ? 1.f : 0.f);
    const dc::Section* ss = im.sectionOf(r);
    f.push_back((float)SecKind(im, r));
    f.push_back(ss ? Log2p(r - ss->va) : 0.f);
    f.push_back(C.targets.count(r) ? 1.f : 0.f);
    { auto it = C.fanin.find(t); f.push_back(Log2p(it == C.fanin.end() ? 0 : it->second)); }
    return f;
}

} // namespace emitall
