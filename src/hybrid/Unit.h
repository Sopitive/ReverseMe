#pragma once
// hybrid/Unit.h -- the data model the planner fills and the builder applies. Ports tools/hybrid/rmh/
// unit.py and areas.py (plain holders; the logic lives in Plan/Build) plus classify.py's Facts.
#include "AsmParse.h"
#include <cstdint>
#include <map>
#include <set>
#include <string>
#include <vector>
#include <stdexcept>

namespace hybrid {

// ---- areas: the sections hybrid appends. Offsets fixed while planning; RVAs once sizes are known. ----
struct Area {
    std::string name;
    uint64_t size = 0;
    std::vector<std::tuple<uint64_t, uint64_t, std::string>> items;   // (off, n, tag)
    int64_t base = -1;   // -1 = not placed yet

    explicit Area(std::string n = "") : name(std::move(n)) {}
    uint64_t alloc(uint64_t n, uint64_t align = 1, const std::string& tag = "") {
        uint64_t o = (size + align - 1) / align * align;
        items.emplace_back(o, n, tag);
        size = o + n;
        return o;
    }
    uint64_t rva(uint64_t off) const {
        if (base < 0) throw std::runtime_error("area " + name + " has no base yet");
        return (uint64_t)base + off;
    }
};

// Where a chunk's bytes end up: ("abs", rva) | ("rmx", off) | ("rmd", off).
struct Placement {
    std::string kind;   // "abs" | "rmx" | "rmd"
    uint64_t val = 0;
    Placement() = default;
    Placement(std::string k, uint64_t v) : kind(std::move(k)), val(v) {}
    uint64_t resolve(const std::map<std::string, Area*>& areas) const {
        if (kind == "abs") return val;
        auto it = areas.find(kind);
        if (it == areas.end()) throw std::runtime_error("no area '" + kind + "'");
        return it->second->rva(val);
    }
};

// One contiguous run of a function's blocks, going to one place in the patched image.
struct Chunk {
    std::pair<int, int> blocks;   // [first, last+1) into the function's parsed Func
    Placement placement;
    std::string secName;          // the COFF section EmitAsm gave it (".rmc_<fi>_<ci>")
    long size = -1;               // bytes, once the object is assembled
    std::vector<uint8_t> data;    // final patched bytes (Build fills)
    long rva = -1;                // resolved placement, once areas have a base
    Chunk(std::pair<int, int> b, Placement p, std::string s) : blocks(b), placement(std::move(p)), secName(std::move(s)) {}
};

namespace strategy { inline constexpr const char* INPLACE = "inplace"; inline constexpr const char* CONTINUATION = "continuation"; inline constexpr const char* HOOK = "hook"; }
namespace status {
    inline constexpr const char* CANDIDATE = "candidate";   // classify passed it; not planned
    inline constexpr const char* REFUSED   = "refused";
    inline constexpr const char* PLANNED   = "planned";
    inline constexpr const char* BUILT     = "built";
    inline constexpr const char* VERIFIED  = "verified";
    inline constexpr const char* FAILED    = "failed";
}

struct Unit {
    int fi = 0;                          // index into THIS unit's funcs (each unit owns its compile's pair)
    const std::vector<Func>* funcs = nullptr;
    const std::vector<std::string>* rest = nullptr;
    std::string className;               // project class (empty outside a project)
    uint32_t rva = 0;                    // original module RVA (the symbol callers already use)
    std::string name;
    uint32_t origSize = 0;               // original function size (from `funcs`/.pdata)
    std::string source = "lift";         // "lift" (auto, prove equivalent) | "edit" (user-changed)

    std::string strategyTag;             // strategy::*
    std::vector<Chunk> chunks;           // function order (chunk 0 starts at rva)
    std::vector<std::pair<std::string, std::string>> reason;   // (tag, detail)
    std::string statusTag = status::CANDIDATE;
    int64_t original_span = -1;          // bytes available at rva with no jmp (pad end - rva)
    std::vector<std::string> seh_log;    // chunk 0's raw ".seh_*" texts, in order (Build fills)

    std::vector<uint8_t> original_bytes; // rva..pad before patching (byte-diff / revert)
    std::vector<uint8_t> unwind_bytes;   // new UNWIND_INFO for the primary piece
    bool have_unwind_placement = false;
    Placement unwind_placement;          // if the new UNWIND_INFO didn't fit the old slot
    std::vector<std::tuple<uint32_t, uint32_t, uint32_t>> chain_entries;  // (begin, end, unwind_rva) rows

    Unit(int fi_, uint32_t rva_, std::string name_, uint32_t size_) : fi(fi_), rva(rva_), name(std::move(name_)), origSize(size_) {}

    void refuse(const std::vector<std::pair<std::string, std::string>>& reasons) { reason = reasons; statusTag = status::REFUSED; }
    void fail(const std::string& why) { reason.emplace_back("build-failed", why); statusTag = status::FAILED; }
    bool ok() const { return statusTag != status::REFUSED && statusTag != status::FAILED; }

    std::string describe() const {
        if (statusTag == status::REFUSED) {
            std::string s = name; s.resize(std::max<size_t>(s.size(), 24), ' ');
            s += " refused: ";
            for (size_t i = 0; i < reason.size(); ++i) { if (i) s += "; "; s += reason[i].first + " (" + reason[i].second + ")"; }
            return s;
        }
        std::string parts; for (size_t i = 0; i < chunks.size(); ++i) { if (i) parts += "+"; parts += std::to_string(chunks[i].size); }
        char buf[256];
        snprintf(buf, sizeof buf, "%-24s %-12s %u -> %s bytes in %zu chunk(s) [%s]",
                 name.c_str(), strategyTag.c_str(), origSize, parts.c_str(), chunks.size(), statusTag.c_str());
        return buf;
    }
};

// Whole-module facts from a project's lift/ tree (empty for a single-shot takeover).
struct Facts {
    std::map<uint32_t, std::set<std::string>> callee_regs;   // callee rva -> regs some caller relies on
    std::map<uint32_t, std::vector<std::string>> census;     // rva -> eh:* / primitive:* reasons
    std::map<uint32_t, std::vector<std::tuple<uint32_t, std::string, uint32_t>>> interior;  // rva -> (dst,kind,src)
    // manifest rows unused by classify's core checks; the project layer loads them when present.
};

}  // namespace hybrid
