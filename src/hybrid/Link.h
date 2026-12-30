#pragma once
// hybrid/Link.h -- apply an object's relocations to bytes that will live at known RVAs (a one-purpose
// linker). Port of tools/hybrid/rmh/link.py.
#include "Coff.h"
#include "Symbols.h"
#include <cstdint>
#include <functional>
#include <map>
#include <stdexcept>
#include <string>
#include <vector>

namespace hybrid {

struct LinkError : std::runtime_error { using std::runtime_error::runtime_error; };
struct ForeignChunk : LinkError { using LinkError::LinkError; };   // a reloc into another function's .rmc_* chunk

// REL32 bias (REL32 .. REL32_5 -> 0 .. 5); -1 if not a pc-relative 32-bit kind.
inline int RelBias(const std::string& t) {
    if (t == "REL32") return 0; if (t == "REL32_1") return 1; if (t == "REL32_2") return 2;
    if (t == "REL32_3") return 3; if (t == "REL32_4") return 4; if (t == "REL32_5") return 5;
    return -1;
}

using HelperRva = std::function<long(const std::string&)>;   // returns -1 for "not found" (python None)

// RVA of a COFF symbol. A name the ORIGINAL module has (another function, global, import) resolves to ITS
// real address even when this throwaway compile also defines it locally -- external callers reach a
// taken-over function at its ORIGINAL rva regardless of strategy. Only a symbol with no real-module
// meaning (a chunk section symbol, a synthetic label, a local jump-table target) uses this pass's placements.
inline long SymRva(const Coff& co, const CSym& sym, const std::map<int, uint32_t>& placed, const Syms& syms,
                   const HelperRva& helper) {
    long r = syms.lookup(sym.name);
    if (r != -1) return r;
    if (sym.sec > 0) {
        auto it = placed.find(sym.sec);
        if (it != placed.end()) return (long)it->second + (long)sym.value;
        if ((size_t)sym.sec < co.secs.size() && co.secs[sym.sec].name.rfind(".rmc_", 0) == 0)
            throw ForeignChunk(co.secs[sym.sec].name);
        throw LinkError("section " + std::to_string(sym.sec) + " was never placed");
    }
    if (sym.cls == 2) {
        if (helper) { long h = helper(sym.name); if (h != -1) return h; }
        throw LinkError("unresolved symbol " + sym.name);
    }
    throw LinkError("symbol " + sym.name + ": unsupported");
}

// (patched bytes, [rva of every 64-bit absolute field]) for section `sec` placed at at_rva.
inline std::pair<std::vector<uint8_t>, std::vector<uint32_t>>
LinkApply(const Coff& co, const CSec& sec, const std::vector<uint8_t>& data, uint32_t at_rva,
          const std::map<int, uint32_t>& placed, const Syms& syms, uint64_t image_base, const HelperRva& helper = {}) {
    std::vector<uint8_t> b = data;
    std::vector<uint32_t> absolute;
    auto ri32 = [&](uint32_t o) { return (int32_t)((uint32_t)b[o] | (uint32_t)b[o+1]<<8 | (uint32_t)b[o+2]<<16 | (uint32_t)b[o+3]<<24); };
    auto ri64 = [&](uint32_t o) { uint64_t v=0; for (int i=0;i<8;i++) v |= (uint64_t)b[o+i]<<(8*i); return (int64_t)v; };
    auto wu32 = [&](uint32_t o, uint32_t v) { for (int i=0;i<4;i++) b[o+i] = (v>>(8*i)) & 0xFF; };
    auto wu64 = [&](uint32_t o, uint64_t v) { for (int i=0;i<8;i++) b[o+i] = (v>>(8*i)) & 0xFF; };
    for (auto& rl : sec.relocs) {
        long s;
        auto symIt = co.syms.find(rl.sym);
        if (symIt == co.syms.end()) throw LinkError("reloc references missing symbol index " + std::to_string(rl.sym));
        try { s = SymRva(co, symIt->second, placed, syms, helper); }
        catch (const ForeignChunk& e) {   // a section reached from the unit's code calls code that was never placed:
            // left unpatched it is `call next-instruction` (rel32 = 0). Build places every reachable helper, so this is a bug
            throw LinkError("reloc at +" + std::to_string(rl.off) + " in " + sec.name + " targets unplaced code " + e.what() +
                            " (" + symIt->second.name + ")");
        }
        uint32_t p = at_rva + rl.off;
        int bias = RelBias(rl.type);
        if (rl.type == "ADDR64") {
            uint64_t v = (uint64_t)(ri64(rl.off) + (int64_t)image_base + s);
            wu64(rl.off, v); absolute.push_back(p);
        } else if (rl.type == "ADDR32NB") {
            wu32(rl.off, (uint32_t)(ri32(rl.off) + s));
        } else if (bias >= 0) {
            int64_t v = (int64_t)ri32(rl.off) + s - (int64_t)(p + 4 + bias);
            if (v < -(int64_t)2147483648LL || v >= (int64_t)2147483648LL)
                throw LinkError("rel32 out of range at " + std::to_string(p) + " to " + symIt->second.name);
            wu32(rl.off, (uint32_t)(int32_t)v);
        } else {
            throw LinkError("unsupported relocation " + rl.type + " against " + symIt->second.name);
        }
    }
    return { b, absolute };
}

}  // namespace hybrid
