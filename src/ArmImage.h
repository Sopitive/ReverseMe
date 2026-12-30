#pragma once
// Common input to ARM static analysis. Addresses are relative to imageBase,
// including the low-bit-cleared entry and symbol addresses on AArch32.
#include <algorithm>
#include <cstddef>
#include <cstdint>
#include <map>
#include <string>
#include <vector>

namespace armanalysis {
struct Function {
    uint32_t size = 0;
    std::string name;
};
struct Region {
    size_t offset = 0, bytes = 0;
};
struct Section {
    std::string name, segment;
    uint32_t rva;
    uint64_t size;
    Region file;
    bool executable, writable;
};
struct Symbol {
    std::string name, library;
    uint32_t rva = 0;
};
struct Image {
    std::vector<Section> sections;
    std::vector<Symbol> imports, exports;
    size_t sliceOffset = 0, sliceSize = 0;
    std::vector<uint8_t> d;
    std::map<uint32_t, Region> code;
    std::map<uint32_t, Function> functions;
    std::map<uint32_t, std::string> stubs;
    // Keep pointer slots distinct from callable stubs, even for imports
    // that have both kinds of references.
    std::map<uint32_t, std::string> importSlots;
    std::string format = "PE";
    std::map<std::string, uint32_t> aliases;
    std::map<uint32_t, bool> thumbModes;
    uint64_t imageBase = 0;
    uint32_t entry = 0;
    bool arm32 = false, defaultThumb = false, intel = false;
    uint32_t normalize(uint32_t r) const { return arm32 ? r & ~1u : r; }
    bool thumb(uint32_t r) const {
        auto it = thumbModes.find(r);
        return it == thumbModes.end() ? defaultThumb : it->second;
    }
    Region region(uint32_t r) const {
        auto it = code.upper_bound(r);
        if (it == code.begin())
            return {};
        --it;
        size_t delta = r - it->first;
        if (delta >= it->second.bytes)
            return {};
        return {it->second.offset + delta, it->second.bytes - delta};
    }
};
} // namespace armanalysis

namespace elfv {
bool LoadArmImage(armanalysis::Image &image, std::string &err);
}

namespace macho {
bool Recognized(const char *magic);
bool LoadImage(armanalysis::Image &image, std::string &err);
} // namespace macho
