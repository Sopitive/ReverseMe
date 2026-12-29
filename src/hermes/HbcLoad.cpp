// hermes/HbcLoad.cpp -- read a bundle with plain portable I/O and parse its header and segment layout.
#include "hermes/HbcBundle.h"
#include <chrono>
#include <cstdio>
#include <cstring>
namespace hbc {

static uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

static bool ReadFile(const std::string& path, std::vector<uint8_t>& out, std::string& err) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) { err = "cannot open " + path; return false; }
    fseek(f, 0, SEEK_END); long n = ftell(f); fseek(f, 0, SEEK_SET);
    if (n < 0) { fclose(f); err = "cannot size " + path; return false; }
    out.resize((size_t)n);
    size_t got = n ? fread(out.data(), 1, (size_t)n, f) : 0; fclose(f);
    if (got != (size_t)n) { err = "short read on " + path; return false; }
    return true;
}

bool Bundle::Load(const std::string& file, std::string& err) {
    auto t0 = std::chrono::steady_clock::now(); path = file;
    if (!ReadFile(file, data, err)) return false;
    size = data.size();
    static const uint8_t magic[8] = { 0xc6, 0x1f, 0xbc, 0x03, 0xc1, 0x03, 0x19, 0x1f };
    if (size < 128 || memcmp(data.data(), magic, 8)) { err = "not a Hermes bytecode file (bad magic): " + file; return false; }
    const uint8_t* d = data.data();
    h.version = U32(d + 8);
    if (h.version != kSupportedVersion) { err = "unsupported version " + std::to_string(h.version) + " (this reader supports Hermes bytecode version " + std::to_string(kSupportedVersion) + ")"; return false; }
    memcpy(h.sourceHash, d + 12, 20);
    uint32_t* f[] = { &h.fileLength, &h.globalCodeIndex, &h.functionCount, &h.stringKindCount, &h.identifierCount, &h.stringCount, &h.overflowStringCount,
        &h.stringStorageSize, &h.bigIntCount, &h.bigIntStorageSize, &h.regExpCount, &h.regExpStorageSize, &h.arrayBufferSize, &h.objKeyBufferSize,
        &h.objValueBufferSize, &h.segmentID, &h.cjsModuleCount, &h.functionSourceCount, &h.debugInfoOffset };
    for (int i = 0; i < 19; ++i) *f[i] = U32(d + 32 + 4 * i);
    h.options = d[108];
    if (h.fileLength > size) { err = "truncated file: header says " + std::to_string(h.fileLength) + " bytes, have " + std::to_string(size); return false; }
    if (!Tables(err) || !Funcs(err)) return false;
    Strings(); DebugTables();
    parseSeconds = std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count();
    return true;
}

size_t Bundle::Seg(size_t& pos, size_t bytes) const {
    pos = (pos + 3) & ~(size_t)3; size_t at = pos; pos += bytes; return at;
}

} // namespace hbc
