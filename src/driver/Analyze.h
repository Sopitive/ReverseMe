#pragma once
// driver/Analyze.h -- the analysis passes of the `driver` verb (docs/DRIVER.md). One Ctx per image; each pass fills a part of Report.
#include "driver/Model.h"
#include "pex/Disasm.h"
#include "pex/Walk.h"
#include <algorithm>
#include <cstring>
#include <set>

namespace drv {

struct Ctx {
    libsig::Image im; pex::CodeIdx ci; Report* R = nullptr;
    std::map<uint32_t, std::string> slotName;                       // IAT slot rva -> imported routine
    std::map<std::string, std::vector<uint32_t>> callsOf;           // routine -> rvas of the instructions that call it through the IAT
    std::map<uint32_t, std::vector<pex::Ins>> cache;                // primary function rva -> its decoded instructions

    bool Imports(const char* name) const { return callsOf.count(name) > 0 || importedNames.count(name) > 0; }
    std::set<std::string> importedNames;
    const std::vector<pex::Ins>& Code(uint32_t head);               // [begin, end) of the primary range; empty if unknown
    std::string CalleeName(const pex::Ins& x) const;                 // import name for call/jmp [rip+slot], else ""
    bool IsCodeRva(uint32_t r) const { return im.IsCode(r); }
    // a function entry: a .pdata begin, or code outside every .pdata range (a leaf function / tail-call stub has no unwind data)
    bool IsFnStart(uint32_t r) const { if (!im.IsCode(r)) return false; const pex::Fn* f = ci.FnAt(r); return f ? f->begin == r : true; }
};

std::vector<Import> ReadImports(const libsig::Image& im);
std::string Subsystem(const std::string& importName);
const char* MjName(int mj);

void DetectKind(Ctx& c);          // Kind.cpp
void FindEntry(Ctx& c);           // Entry.cpp: real DriverEntry behind GsDriverEntry
void FindDispatch(Ctx& c);        // Dispatch.cpp: MajorFunction[], DriverUnload, StartIo, AddDevice
void FindNames(Ctx& c);           // Names.cpp: device / symbolic-link names
void FindIoctls(Ctx& c);          // Ioctl.cpp
void FindWdf(Ctx& c);             // Wdf.cpp
void FindFilter(Ctx& c);          // Filter.cpp
void FindCallbacks(Ctx& c);       // Callbacks.cpp
bool Analyze(const std::string& path, Report& R, std::string& err);   // Analyze.cpp: runs everything

} // namespace drv
