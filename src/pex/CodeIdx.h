#pragma once
// pex/CodeIdx.h -- a cheap code index of an x64 PE image: functions from .pdata, scans for RIP-relative `lea` and for calls
// through the import table. Shared by the `etw` (TraceLogging call sites) and `driver` (dispatch / IOCTL) verbs, which need
// "which function references this address" without a full analysis of the module.
#include "LibSig.h"
#include <functional>
#include <map>

namespace pex {

struct Fn { uint32_t begin = 0, end = 0, head = 0; };      // head: the primary entry when this is a chained fragment (== begin otherwise)

struct CodeIdx {
    const libsig::Image* im = nullptr;
    std::vector<Fn> fns;                                   // sorted by begin
    uint32_t entry = 0;                                    // AddressOfEntryPoint
    uint32_t peOff = 0, optOff = 0; uint16_t subsystem = 0, dllChars = 0;
    bool Build(const libsig::Image& image);
    const Fn* FnAt(uint32_t rva) const;                    // the .pdata range containing rva (nullptr: none)
    std::vector<std::pair<uint32_t, uint32_t>> RangesOf(uint32_t head) const;   // every [begin,end) that belongs to the function whose primary entry is head
    std::map<uint32_t, uint32_t> HeadSizes() const;                // primary entry -> total bytes (fragments included)
    uint32_t HeadAt(uint32_t rva) const { const Fn* f = FnAt(rva); return f ? f->head : 0; }
    uint32_t U32(uint32_t rva) const;
    uint64_t U64(uint32_t rva) const;
    bool InCode(uint32_t rva) const { return im->IsCode(rva); }
    bool ConstData(uint32_t rva) const { auto s = im->SecOf(rva); return s && !(s->ch & 0x80000000u); }     // in a section that is never written (read-only data, code)
    std::string CStr(uint32_t rva, size_t max = 260) const;          // NUL-terminated ASCII at rva ("" if not printable)
    std::string WStr(uint32_t rva, size_t maxChars = 260) const;     // NUL-terminated UTF-16 -> UTF-8
};

// Every `lea r64,[rip+disp32]` in executable sections: cb(insn rva, target rva).
void ForEachLea(const CodeIdx& ci, const std::function<void(uint32_t, uint32_t)>& cb);
// Every `call/jmp [rip+disp32]` through an import slot: cb(insn rva, import name).
void ForEachIatCall(const CodeIdx& ci, const std::function<void(uint32_t, const std::string&)>& cb);

} // namespace pex
