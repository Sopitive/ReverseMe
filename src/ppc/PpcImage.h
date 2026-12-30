#pragma once
//
// ppc/PpcImage.h -- read-only model of an Xbox 360 (Xenon) PE image.
//
// The XEX container is unpacked elsewhere (src/xex) into a PE32 whose headers are little-endian
// but whose code and data are big-endian PowerPC.  This class maps the PE (flat or file-layout),
// gives big-endian accessors, the .pdata RUNTIME_FUNCTION table and a per-path process cache.
//
#include <cstdint>
#include <memory>
#include <string>
#include <vector>

namespace ppc {

constexpr uint16_t kMachinePpc = 0x01F2;    // IMAGE_FILE_MACHINE_POWERPCBE as the Xbox 360 linker writes it
inline bool IsPpcMachine(uint16_t m) { return m == 0x01F2 || m == 0x01F0 || m == 0x01F1; }

struct Sec {
    std::string name;
    uint32_t va = 0, vsize = 0, raw = 0, rawsize = 0, chars = 0;
    bool exec() const { return (chars & 0x20000000u) != 0; }
    bool write() const { return (chars & 0x80000000u) != 0; }
    uint32_t span() const { return vsize > rawsize ? vsize : rawsize; }
};

// One .pdata RUNTIME_FUNCTION (the 8-byte packed Xbox 360 form).
struct RtFn {
    uint32_t begin = 0;      // rva
    uint32_t len = 0;        // bytes (FunctionLength * 4)
    uint8_t prolog = 0;      // prolog length in instructions
    bool is32 = true;        // ThirtyTwoBit
    bool eh = false;         // ExceptionFlag: a language-specific handler exists
    uint32_t end() const { return begin + len; }
};

class Image {
public:
    std::string path;
    uint64_t base = 0;
    uint32_t sizeOfImage = 0, entry = 0;
    uint16_t machine = 0;
    std::vector<Sec> secs;
    std::vector<uint8_t> file;
    uint32_t dir[16][2] = {};
    std::vector<RtFn> pdata;   // sorted by begin

    static std::shared_ptr<const Image> Get(const std::string& path, std::string& err);   // process-wide cache
    bool load(const std::string& path, std::string& err);

    const Sec* sectionOf(uint32_t rva) const;
    bool isExec(uint32_t rva) const { auto s = sectionOf(rva); return s && s->exec(); }
    // bytes backing [rva, rva+n) or null (must lie in one section's raw data)
    const uint8_t* at(uint32_t rva, uint32_t n = 1) const;
    // bytes from rva to the end of its section's raw data
    const uint8_t* span(uint32_t rva, uint32_t& avail) const;
    bool u8(uint32_t rva, uint8_t& v) const;
    bool u16(uint32_t rva, uint16_t& v) const;
    bool u32(uint32_t rva, uint32_t& v) const;   // big-endian
    uint32_t va(uint32_t rva) const { return (uint32_t)base + rva; }
    bool rvaOfVa(uint64_t v, uint32_t& rva) const;
    const RtFn* pdataAt(uint32_t rva) const;      // the entry whose range contains rva
    long long offOf(uint32_t rva) const;
};

}  // namespace ppc
