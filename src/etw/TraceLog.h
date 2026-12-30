#pragma once
// etw/TraceLog.h -- TraceLogging: the self-describing metadata blobs in a binary, and the code that references them.
//
// Layout (public TraceLoggingProvider.h): a module carries a 16-byte header (signature "ETW0", magic 0xBB8A052B88040E86)
// followed by 1-byte-aligned blobs; a provider blob is {4, GUID, u16 size, name\0, traits...}, an event blob is
// {6, channel, level, opcode, u64 keyword, u16 size, tags, name\0, fields...}. Code reaches an event through a RIP-relative
// `lea` of its blob and a provider through the handle (a writable struct pointing at the provider blob).
#include <cstdint>
#include <string>
#include <vector>

namespace libsig { struct Image; }

namespace etw {

struct TlField { std::string name; uint8_t inType = 0, outType = 0; bool hasOut = false; uint16_t count = 0; uint32_t tag = 0; int structFields = 0; };

struct TlSite { uint32_t fn = 0, insn = 0; bool callsWrite = false; };     // an emitting function (RVA) and the lea that names the event

struct TlEvent {
    uint32_t rva = 0, size = 0;                    // the blob
    std::string name; uint8_t channel = 0, level = 0, opcode = 0; uint64_t keyword = 0; uint32_t tag = 0;
    std::vector<TlField> fields; int provider = -1;       // provider: index into the providers of the same scan (-1 = not resolved)
    std::vector<TlSite> sites;
};

struct TlProvider {
    uint32_t rva = 0, size = 0;                    // the blob
    std::string name, guid, group;                 // group: provider-group GUID trait, if any
    std::vector<uint32_t> handles;                 // RVAs of the TraceLoggingHProvider structs that point at it
    std::vector<uint32_t> registerFns;             // functions that register it (call EventRegister with the handle in sight)
    std::vector<uint32_t> traits;                  // raw chunk types seen
};

struct TlResult {
    std::vector<TlProvider> providers; std::vector<TlEvent> events;
    uint32_t headerRva = 0; bool found = false; std::string note;
};

// Decode the metadata blobs only (no code scan). `img` is a mapped image (libsig::Image).
bool ScanTraceLoggingMeta(const libsig::Image& img, TlResult& out);
// Resolve events to the functions that reference them; fills `sites`, `handles`, `registerFns`, `provider`.
void LinkTraceLoggingSites(const libsig::Image& img, TlResult& out);
// One field as text: "name:UInt32/hex" etc.
std::string FieldText(const TlField& f);
const char* TlInName(uint8_t t);
const char* TlOutName(uint8_t t);

} // namespace etw
