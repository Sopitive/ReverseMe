// rpc/ImgTables.cpp -- import / delay-import slots and the .pdata function table.
#include "rpc/Img.h"

namespace rpcx {

static void Slots(Img& m, uint32_t nameTab, uint32_t iatRva, const std::string& dll) {
    for (uint32_t i = 0; i < 20000; ++i) {
        uint64_t v = m.u64(nameTab + 8ull * i); if (!v) break;
        std::string nm = (v >> 63) ? wa::Fmt("#%llu", (unsigned long long)(v & 0xFFFF)) : m.cstr((uint32_t)(v & 0x7FFFFFFF) + 2, 200);
        if (nm.empty()) nm = "?";
        m.iat[iatRva + 8 * i] = nm; m.iatDll[iatRva + 8 * i] = dll;
    }
}

void Img::LoadImports() {
    for (uint32_t d = pe.dir[1][0], i = 0; d && i < 4000; ++i) {                   // IMAGE_IMPORT_DESCRIPTOR, 20 bytes
        const uint8_t* e = at(d + 20ull * i, 20); if (!e || !wa::R32(e + 12)) break;
        std::string dll = wa::Lower(cstr(wa::R32(e + 12), 120));
        Slots(*this, wa::R32(e) ? wa::R32(e) : wa::R32(e + 16), wa::R32(e + 16), dll);
    }
    for (uint32_t d = pe.dir[13][0], i = 0; d && i < 4000; ++i) {                  // IMAGE_DELAYLOAD_DESCRIPTOR, 32 bytes
        const uint8_t* e = at(d + 32ull * i, 32); if (!e || !wa::R32(e + 4)) break;
        if (!(wa::R32(e) & 1)) continue;                                          // RVA form only
        std::string dll = wa::Lower(cstr(wa::R32(e + 4), 120));
        Slots(*this, wa::R32(e + 16), wa::R32(e + 12), dll);
    }
}

void Img::LoadFuncs() {
    uint32_t d = pe.dir[3][0], sz = pe.dir[3][1]; if (!d || pe.machine != 0x8664) return;   // arm64 .pdata is packed: not read
    uint32_t n = std::min<uint32_t>(sz / 12, 1u << 20);
    for (uint32_t i = 0; i < n; ++i) {
        const uint8_t* e = at(d + 12ull * i, 12); if (!e) break;
        uint32_t b = wa::R32(e), en = wa::R32(e + 4); if (!b) continue;
        funcs.push_back({ b, en });
    }
    std::sort(funcs.begin(), funcs.end(), [](const Func& a, const Func& b) { return a.begin < b.begin; });
}

} // namespace rpcx
