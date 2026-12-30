// hermes/HbcDebug.cpp -- the debug-info section: header, file names, file regions (source locations are not decoded).
#include "hermes/HbcBundle.h"
namespace hbc {

static uint32_t U32(const uint8_t* p) { return p[0] | (p[1] << 8) | (p[2] << 16) | ((uint32_t)p[3] << 24); }

void Bundle::DebugTables() {
    uint64_t o = h.debugInfoOffset; if (o + 28 > size) return;
    const uint8_t* d = data.data() + o;
    uint32_t* f[] = { &dbg.filenameCount, &dbg.filenameStorageSize, &dbg.fileRegionCount, &dbg.scopeDescDataOffset, &dbg.textifiedCalleeOffset, &dbg.stringTableOffset, &dbg.debugDataSize };
    for (int i = 0; i < 7; ++i) *f[i] = U32(d + 4 * i);
    dbg.present = dbg.filenameCount || dbg.fileRegionCount || dbg.debugDataSize;
    if (!dbg.present) return;
    uint64_t p = o + 28, tab = p, stor = tab + 8ull * dbg.filenameCount, reg = stor + dbg.filenameStorageSize;
    reg = (reg + 3) & ~(uint64_t)3;
    if (reg + 12ull * dbg.fileRegionCount > size) return;
    for (uint32_t i = 0; i < dbg.filenameCount; ++i) {
        uint32_t w = U32(data.data() + tab + 8 * i), len = U32(data.data() + tab + 8 * i + 4); bool u16 = w & 1; (void)u16;
        uint32_t off = w >> 1; std::string s;
        if (off + (uint64_t)len <= dbg.filenameStorageSize) s.assign((const char*)data.data() + stor + off, len);
        dbg.filenames.push_back(s);
    }
    for (uint32_t i = 0; i < dbg.fileRegionCount; ++i) { const uint8_t* q = data.data() + reg + 12 * i; dbg.regions.push_back({ U32(q), U32(q + 4), U32(q + 8) }); }
}

} // namespace hbc
