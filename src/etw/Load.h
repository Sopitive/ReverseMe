#pragma once
// etw/Load.h -- read the ETW manifests and TraceLogging providers of one PE file (and its .mui message resources).
#include "etw/Model.h"
#include "etw/TraceLog.h"

namespace etw {

struct MSite { int provider = 0, event = 0; uint32_t fn = 0, insn = 0; bool callsWrite = false; };   // a manifest event descriptor used by a function
struct MReg  { int provider = 0; uint32_t fn = 0; };                                                   // a function that registers a manifest provider

struct ModuleEtw {
    std::string path, module;                      // module = base file name
    std::vector<Provider> providers;               // manifest-based (WEVT_TEMPLATE)
    TlResult tl;                                   // TraceLogging (filled by LoadTraceLogging)
    std::vector<MSite> msites; std::vector<MReg> mregs;   // filled by LinkManifestSites
    std::map<uint32_t, uint32_t> fnSize;                  // primary function RVA -> bytes (filled with the sites)
    MessageMap msgs; std::string msgSource;        // where the message strings came from ("" = none found)
    std::vector<std::string> notes;
};

// Manifest providers + their message strings. `msgFile` (optional) names a PE whose MESSAGETABLE is used instead of the .mui.
// Returns false (with err) only when the file cannot be read as a PE.
bool LoadManifests(const std::string& path, const std::string& msgFile, ModuleEtw& out, std::string& err);

// Functions that use a manifest provider's GUID (EventRegister) and its EVENT_DESCRIPTOR constants (EventWrite). Maps the image.
bool LinkManifestSites(const std::string& path, ModuleEtw& out, std::string& err);
// TraceLogging providers/events of the file; with `sites` also the emitting functions.
bool LoadTraceLogging(const std::string& path, bool sites, ModuleEtw& out, std::string& err);

// The .mui next to `path` (<dir>/<culture>/<name>.mui), en-US first; "" when there is none.
std::string FindMui(const std::string& path);

// MESSAGETABLE resources of a PE file merged into `m`; returns the number of messages added.
size_t LoadMessageTables(const std::string& path, MessageMap& m);

} // namespace etw
