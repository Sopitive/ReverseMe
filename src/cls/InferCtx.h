#pragma once
// cls/InferCtx.h -- shared state of the inference passes (internal).
#include "cls/Infer.h"
#include "cls/Walk2.h"
#include "dc/ClassHier.h"
#include <unordered_map>

namespace rmcls {

struct VtInfo { uint32_t rva = 0, off = 0; int rtti = -1; std::string cls; bool discovered = false; std::vector<uint32_t> slots; };

struct Ctx {
    dc::Image im; std::shared_ptr<const dc::ClassHier> H; FnList fns; NameOf nameOf; InferOpts opt; InferStats st;
    std::unordered_set<uint32_t> vtSet;                  // vtable candidates (RTTI vtables + data pointers to code that a `lea` takes)
    std::map<uint32_t, VtInfo> vts;                      // confirmed (RTTI or stored into a `this`)
    std::map<uint32_t, FnScan> scans; void* cs = nullptr;
    std::map<std::string, ClassRec> cls;                 // output classes
    std::map<std::pair<uint32_t, std::string>, Member> mem;   // output members, merged per (fn, class)
    std::vector<std::pair<uint32_t, uint32_t>> sites;    // (lea site, vtable candidate) pairs found by the prefilter
    std::map<uint32_t, std::set<std::string>> dtorOf;    // fn -> classes it is the dtor of (from deleting dtors)

    // function range containing rva (begin==0 when none)
    std::pair<uint32_t, uint32_t> rangeOf(uint32_t rva) const {
        auto it = std::upper_bound(fns.begin(), fns.end(), std::make_pair(rva, 0xFFFFFFFFu));
        if (it == fns.begin()) return { 0, 0 }; --it; return rva < it->second ? *it : std::pair<uint32_t, uint32_t>{ 0, 0 };
    }
    bool isStart(uint32_t rva) const { auto r = rangeOf(rva); return r.first == rva && rva; }
    const FnScan& scan(uint32_t fn) {
        auto it = scans.find(fn); if (it != scans.end()) return it->second;
        auto r = rangeOf(fn); uint32_t end = r.first == fn ? r.second : fn;
        ++st.scanned; return scans[fn] = WalkFn(im, cs, fn, end, vtSet);
    }
    // a function that is one `jmp rel32` (incremental-link thunk, ICF stub) stands for its target
    uint32_t unwrap(uint32_t t) const { for (int i = 0; i < 2 && im.u8(t) == 0xE9; ++i) { int32_t d = (int32_t)im.u32(t + 1); t = t + 5 + (uint32_t)d; } return t; }
    // Add or strengthen a member; the best source stays `src`, every source is kept in `evidence`.
    void add(uint32_t fn, const std::string& c, Role role, const char* src, const char* conf, const std::string& ev, int slot = -1, uint32_t vt = 0);
    bool hasClass(uint32_t fn) const { for (auto it = mem.lower_bound({ fn, std::string() }); it != mem.end() && it->first.first == fn; ++it) return true; return false; }
};

void RttiClasses(Ctx& c);
void Discover(Ctx& c);
Role VirtRole(Ctx& c, uint32_t f, const std::string& cls, bool secondary, std::string& ev);
void PassRtti(Ctx& c);
void PassScan(Ctx& c);
void PassMethods(Ctx& c);
void PassThis(Ctx& c);
void PassRefine(Ctx& c);
bool Related(const Ctx& c, const std::string& a, const std::string& b);   // a derives from b or vice versa (output class bases)

}  // namespace rmcls
