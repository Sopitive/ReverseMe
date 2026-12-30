#pragma once
// rpc/Img.h -- a PE file read whole into memory, addressed by RVA or preferred-base VA (docs/RPC.md).
// Pointers inside MIDL tables are absolute VAs at the preferred image base, so VA - base is the RVA.
#include "winapp/PeLite.h"

namespace rpcx {

struct Func { uint32_t begin, end; };

struct Img {
    wa::PeInfo pe; std::vector<uint8_t> f; std::string path, err;
    std::map<uint32_t, std::string> iat;          // import address slot RVA -> "function" (delay imports included)
    std::map<uint32_t, std::string> iatDll;       // slot RVA -> lower-case DLL name
    std::vector<Func> funcs;                      // .pdata, sorted
    uint64_t base() const { return pe.imageBase; }
    bool load(const std::string& p);
    bool load(const std::string& p, const wa::PeInfo& headers);   // headers already read by wa::ReadPe
    bool loadBody();
    void LoadImports(); void LoadFuncs();
    // file-backed bytes at rva (n bytes), or nullptr when any of them lies outside a section's raw data
    const uint8_t* at(uint64_t rva, size_t n = 1) const;
    bool va2rva(uint64_t va, uint32_t& rva) const;               // false unless va lies inside the image
    bool ok32(uint64_t rva) const { return at(rva, 4) != nullptr; }
    uint8_t u8(uint64_t rva) const { const uint8_t* p = at(rva, 1); return p ? *p : 0; }
    uint16_t u16(uint64_t rva) const { const uint8_t* p = at(rva, 2); return p ? wa::R16(p) : 0; }
    uint32_t u32(uint64_t rva) const { const uint8_t* p = at(rva, 4); return p ? wa::R32(p) : 0; }
    uint64_t u64(uint64_t rva) const { const uint8_t* p = at(rva, 8); return p ? wa::R64(p) : 0; }
    bool ptr(uint64_t rva, uint32_t& target) const;               // 8-byte VA at rva -> target RVA (false for 0 / outside)
    std::string cstr(uint32_t rva, size_t max = 260) const;       // printable ASCII, "" if not text
    std::string wstr(uint32_t rva, size_t max = 260) const;       // printable UTF-16LE -> UTF-8, "" if not text
    const wa::PeSection* sec(uint64_t rva) const;
    bool isExec(uint64_t rva) const { const wa::PeSection* s = sec(rva); return s && (s->chars & 0x20000000u); }
    uint32_t funcOf(uint32_t rva) const;                          // .pdata function containing rva (0 = none)
    std::string guid(uint32_t rva) const;                         // 16 bytes at rva as {8-4-4-4-12}, lower case
};

} // namespace rpcx
