#pragma once
//
// dc/ClassHier.h -- the MSVC RTTI class hierarchy of an image, for class-hierarchy analysis (CHA) of virtual calls.
//
// Built once per image (every x64 RTTI Complete Object Locator is self-describing: vtable[-1] -> COL ->
// {TypeDescriptor, ClassHierarchyDescriptor -> base class array}). Self-contained: reads only dc::Image.
//
// CLOSED WORLD: the candidate set of a call through a `C *` is slot k of C's vtable and of every class that
// derives from C according to the RTTI of THIS image. A class without RTTI (compiled /GR-), or defined in
// another module, is invisible; results are labelled with that assumption wherever they are printed.
//
#include "dc/Image.h"
#include <cstdint>
#include <memory>
#include <mutex>
#include <string>
#include <unordered_map>
#include <vector>

namespace dc {

struct HVt { uint32_t rva = 0, col = 0, offset = 0, slots = 0; int cls = -1; std::vector<uint32_t> fns; };
struct HBase { int cls = -1; uint32_t mdisp = 0; int pdisp = -1; bool direct = false; };
struct HClass {
    std::string name, decorated;
    uint32_t td = 0;
    std::vector<HVt> vts;               // sorted by subobject offset
    std::vector<HBase> bases;           // all ancestors (BCD order, array[1..])
    std::vector<int> derived;           // classes listing this one as a DIRECT base
};

// Implementations of one virtual slot over a class family.
struct ChaSet {
    bool ok = false;                    // the family could be enumerated (every member has the slot)
    std::vector<uint32_t> impls;        // distinct implementations, purecall stubs excluded, sorted
    uint32_t vtables = 0;               // family vtables examined
    bool pureSeen = false;              // some family member leaves the slot pure
    bool virtualBase = false;           // a derived class reaches C through a virtual base (offset unknown): its vtable is not in the family
};

class ClassHier {
public:
    std::vector<HClass> cls;
    std::unordered_map<uint32_t, int> vtCls;                   // vtable rva -> class index
    std::unordered_map<uint32_t, uint32_t> vtOff;              // vtable rva -> subobject offset
    std::unordered_map<uint32_t, int> thisClass;               // method -> the class whose `this` (a C*) it receives
    std::unordered_map<uint32_t, uint32_t> vtShare;            // function -> number of RTTI vtables holding it
    mutable std::unordered_map<uint32_t, bool> pure;                   // function -> is a pure-virtual stub (cached)

    // the hierarchy of `im`, built on first use (thread-safe)
    static std::shared_ptr<const ClassHier> For(const Image& im);

    int classOfVt(uint32_t vt) const { auto it = vtCls.find(vt); return it == vtCls.end() ? -1 : it->second; }
    int classOfThis(uint32_t fn) const { auto it = thisClass.find(fn); return it == thisClass.end() ? -1 : it->second; }
    // slot `slot` of class c (subobject 0) and of every class derived from it
    ChaSet family(const Image& im, int c, int slot) const;
    // classes C derives from or equals (for "is D a C"), by index
    bool isPure(const Image& im, uint32_t fn) const;
    std::string displayName(int c) const { return c >= 0 && c < (int)cls.size() ? cls[c].name : std::string(); }

private:
    void build(const Image& im);
    void build2(const Image& im);
    mutable std::unordered_map<uint64_t, ChaSet> famCache_;
    mutable std::mutex mu_, pmu_;
};

// "ns::c_foo" from a decorated MSVC type name (".?AVc_foo@ns@@"); templates keep "name<args>".
std::string DecodeRttiName(const std::string& dec);

} // namespace dc
