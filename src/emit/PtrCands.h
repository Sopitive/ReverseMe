#pragma once
// PtrCands.h -- the data-section pointer candidates of a PE image and the hand rule that accepts them.
//
// An image linked /FIXED (IMAGE_FILE_RELOCS_STRIPPED, reach_tag_test.exe) has no base relocations, yet its data holds
// pointers all the same: vtables, function-pointer and string tables, the CRT's initializer lists (__xi_a.. / __xc_a..).
// ReadPeInfo (PeInfo.h) recovers them as DIR64 sites from these candidates: every 8-aligned qword of a non-code section
// whose value lands in one of the image's sections (text, small integers and floats never look like 0x14xxxxxxx; unwind /
// resource / relocation sections hold RVAs and are skipped).
//
// The scan runs on ANY image, relocated or not: on a module that HAS a .reloc table (haloreach.dll, a truthbench build)
// every candidate is labelled by it -- in the relocation table = a pointer -- which is how the hand rule is measured and
// how the learned classifier (`ptrfeat`, tools/ptrmodel) gets its training rows.
#include "dc/Image.h"
#include <algorithm>
#include <cstdint>
#include <unordered_set>
#include <vector>

namespace emitall {

struct PtrCand {
    uint32_t site = 0;     // rva of the qword
    uint32_t target = 0;   // rva it would point at
};

// Every 8-aligned in-image qword of the data sections, in address order.
inline std::vector<PtrCand> EnumeratePtrCandidates(const dc::Image& im) {
    std::vector<PtrCand> cand;
    for (auto& sec : im.secs) {
        if (sec.exec() || sec.name == ".pdata" || sec.name == ".xdata" || sec.name == ".reloc" || sec.name == ".rsrc") continue;
        uint32_t lo = (sec.va + 7) & ~7u, hi = sec.va + std::min(sec.vsize ? sec.vsize : sec.rawsize, sec.rawsize);
        for (uint32_t r = lo; r + 8 <= hi && im.valid(r, 8); r += 8) {
            uint64_t v = im.u64(r);
            if (v <= im.base || v - im.base >= im.sizeOfImage) continue;
            uint32_t t = (uint32_t)(v - im.base);
            if (!im.sectionOf(t)) continue;
            cand.push_back({ r, t });
        }
    }
    return cand;
}

// A function's start, as a code pointer's target must be: a .pdata begin, or outside every .pdata range a 16-aligned
// entry, an import stub (jmp [IAT]), an adjustor thunk (sub rcx, N; jmp), or code right after padding / a ret / a jmp rel32
inline bool PtrCodeStart(const dc::Image& im, uint32_t t) {
    const dc::RuntimeFn* f = im.pdataAt(t);
    if (f) return f->begin == t;
    if ((t & 15) == 0) return true;
    if (!im.valid(t, 3)) return false;
    uint8_t b0 = im.u8(t), b1 = im.u8(t + 1), b2 = im.u8(t + 2);
    if ((b0 == 0xFF && b1 == 0x25) || (b0 == 0x48 && b1 == 0xFF && b2 == 0x25) || b0 == 0xE9 || b0 == 0xEB) return true;
    if (b0 == 0x48 && (b1 == 0x81 || b1 == 0x83) && b2 == 0xE9) return true;          // adjustor thunk
    if (im.valid(t - 1, 1)) { uint8_t pv = im.u8(t - 1); if (pv == 0xCC || pv == 0x90 || pv == 0xC3) return true; }
    return im.valid(t - 5, 1) && im.u8(t - 5) == 0xE9;                                 // after a jmp rel32 (thunk runs)
}

// The hand rule (what a real pointer looks like; a float beside an int 1 reads as one too: 10.0f, 1 = 0x1_41200000):
//  code: a function's start (PtrCodeStart)
//  data: any byte -- tail-merged strings, ASN.1 OID bytes, a member inside a struct, a short-table element all land on
//        odd / 2-aligned addresses. A target's alignment or contents can't tell a pointer from a float pair; a round
//        float's trailing zero bits (a 64K-aligned target) plus no pointer beside it can
// candSite = the sites of all candidates (EnumeratePtrCandidates).
inline bool PtrHeuristicAccept(const dc::Image& im, const PtrCand& c, const std::unordered_set<uint32_t>& candSite) {
    const dc::Section* ts = im.sectionOf(c.target);
    if (!ts) return false;
    if (ts->exec()) return PtrCodeStart(im, c.target);
    if ((c.target & 0xFFFF) != 0 || c.target == ts->va) return true;
    // 64K-aligned: a pointer sits in a run of pointers (shader_skin's field list starts at 0x142040000, its struct's other
    // members point too); a float pair sits among numbers (10.0f,1 / 3.0f,1 / 45.0f,1)
    uint32_t r = c.site;
    return candSite.count(r - 16) || candSite.count(r - 8) || candSite.count(r + 8) || candSite.count(r + 16);
}

inline std::unordered_set<uint32_t> PtrCandSites(const std::vector<PtrCand>& cand) {
    std::unordered_set<uint32_t> s; s.reserve(cand.size() * 2);
    for (auto& c : cand) s.insert(c.site);
    return s;
}

} // namespace emitall
