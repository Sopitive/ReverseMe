#pragma once
// hermes/Hbc.h -- reader for Hermes bytecode (HBC) bundles, version 96 (docs/HERMES.md). Own implementation written
// from the public file-format description of facebook/hermes (BytecodeFileFormat.h); no Hermes source is vendored.
#include <cstdint>
#include <string>
#include <vector>

namespace hbc {

static const uint32_t kSupportedVersion = 96;
static const uint32_t kNoStr = 0xFFFFFFFFu;

struct Header {
    uint32_t version = 0, fileLength = 0, globalCodeIndex = 0, functionCount = 0, stringKindCount = 0, identifierCount = 0;
    uint32_t stringCount = 0, overflowStringCount = 0, stringStorageSize = 0, bigIntCount = 0, bigIntStorageSize = 0;
    uint32_t regExpCount = 0, regExpStorageSize = 0, arrayBufferSize = 0, objKeyBufferSize = 0, objValueBufferSize = 0;
    uint32_t segmentID = 0, cjsModuleCount = 0, functionSourceCount = 0, debugInfoOffset = 0, options = 0;
    uint8_t sourceHash[20] = {};
};

struct StrEntry { uint32_t off = 0, len = 0; bool utf16 = false, ident = false; uint32_t hash = 0; bool overflow = false; };

struct Handler { uint32_t start, end, target; };

struct Func {
    uint32_t id = 0, offset = 0, paramCount = 0, size = 0, nameId = 0, infoOffset = 0, frameSize = 0, envSize = 0;
    uint32_t hrc = 0, hwc = 0, flags = 0;            // flags: bits 0-1 prohibitInvoke, 2 strict, 3 exception handler, 4 debug info, 5 overflowed
    bool overflowed = false;
    uint32_t dbgOffsets[3] = { 0xFFFFFFFFu, 0xFFFFFFFFu, 0xFFFFFFFFu };   // sourceLocations, scopeDescData, textifiedCallees
    std::vector<Handler> handlers;
    bool strict() const { return flags & 4; }
    bool hasHandler() const { return flags & 8; }
    bool hasDebug() const { return flags & 16; }
};

struct RegExpEntry { uint32_t off = 0, len = 0; };
struct CjsEntry { uint32_t a = 0, b = 0; };

struct DebugFile { uint32_t fromAddress, filenameId, sourceMappingUrlId; };
struct DebugInfo {
    bool present = false;
    uint32_t filenameCount = 0, filenameStorageSize = 0, fileRegionCount = 0, scopeDescDataOffset = 0, textifiedCalleeOffset = 0;
    uint32_t stringTableOffset = 0, debugDataSize = 0;
    std::vector<std::string> filenames; std::vector<DebugFile> regions;
};

} // namespace hbc
