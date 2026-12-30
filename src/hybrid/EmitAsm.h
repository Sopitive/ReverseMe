#pragma once
// hybrid/EmitAsm.h -- write assembly for chosen chunks of a parsed function and read back the assembled
// sizes. Port of tools/hybrid/rmh/emitasm.py.
//
// render() emits each chunk as its own `.rmc_fi_ci` section. The original `.seh_*` directives are NOT
// written back as directives; instead, on the prologue block (chunk 0, block 0) -- or on every block in
// probe mode -- each seh item becomes a LABEL `rmseh_fi_<N>:` and its directive text is logged, so Build
// can later read the label's byte offset and rebuild UNWIND_INFO by hand. Falling-through / jcc chunk
// ends that are not the function's end get an explicit inter-chunk `jmp` to the next chunk's first label.
#include "AsmParse.h"
#include "Coff.h"
#include "Toolchain.h"
#include "Unit.h"
#include <map>
#include <string>
#include <vector>

namespace hybrid {

inline std::string SecName(int fi, int ci) { return ".rmc_" + std::to_string(fi) + "_" + std::to_string(ci); }

namespace emitdetail {
// append one block's lines; log seh directive texts into `sehLog` (emitting a label for each) when
// `sehPrefix` is non-empty.
inline void blockLines(const Block& b, const std::string& sehPrefix, std::vector<std::string>& sehLog,
                       std::vector<std::string>& out) {
    for (auto& l : b.labels) out.push_back(l + ":");
    for (auto& it : b.items) {
        if (it.kind == "ins") out.push_back("\t" + it.text);
        else if (!sehPrefix.empty()) {
            out.push_back(sehPrefix + std::to_string(sehLog.size()) + ":");
            sehLog.push_back(it.text);
        }
    }
}
}  // namespace emitdetail

// render chosen chunks. `parts[fi]` = [(firstBlock, lastBlock+1), ...]; a function absent from `parts` is
// one whole chunk. probe=true: one `.text`, a `rmblk_fi_bi:` label per block, seh labelled everywhere.
// Returns the asm text; fills `seh` (fi -> directive texts in order).
inline std::string Render(const std::vector<Func>& funcs, const std::vector<std::string>& rest,
                          const std::map<int, std::vector<std::pair<int, int>>>& parts,
                          std::map<int, std::vector<std::string>>& seh, bool probe = false) {
    std::vector<std::string> out; out.push_back("\t.text");
    seh.clear();
    for (size_t fi = 0; fi < funcs.size(); ++fi) {
        const Func& f = funcs[fi];
        std::vector<std::pair<int, int>> chunks;
        auto it = parts.find((int)fi);
        if (it != parts.end() && !it->second.empty()) chunks = it->second;
        else chunks.push_back({0, (int)f.blocks.size()});
        seh[(int)fi] = {};
        if (probe) { out.push_back("\t.globl\t" + f.name); out.push_back(f.name + ":"); }
        for (size_t ci = 0; ci < chunks.size(); ++ci) {
            int a = chunks[ci].first, z = chunks[ci].second;
            if (!probe) {
                out.push_back("\t.section\t" + SecName((int)fi, (int)ci) + ",\"xr\"");
                if (ci == 0) { out.push_back("\t.globl\t" + f.name); out.push_back(f.name + ":"); }
            }
            for (int bi = a; bi < z; ++bi) {
                if (probe) out.push_back("rmblk_" + std::to_string(fi) + "_" + std::to_string(bi) + ":");
                std::string pref = ((ci == 0 && bi == 0) || probe) ? ("rmseh_" + std::to_string(fi) + "_") : std::string();
                emitdetail::blockLines(f.blocks[bi], pref, seh[(int)fi], out);
            }
            const Block& last = f.blocks[z - 1];
            if (!probe && z < (int)f.blocks.size() && (last.term == "fall" || last.term == "jcc"))
                out.push_back("\tjmp\t" + f.blocks[z].labels[0]);
        }
    }
    for (auto& ln : rest) out.push_back(ln);
    std::string s; for (auto& ln : out) { s += ln; s += "\n"; }
    return s;
}

// Block sizes (bytes) of every function assembled whole: fi -> [size per block]. Also sets Func::entry_off.
inline bool ProbeSizes(std::vector<Func>& funcs, const std::vector<std::string>& rest, const std::string& workdir,
                       const std::string& tag, std::map<int, std::vector<long>>& sizes, std::string& err) {
    std::map<int, std::vector<std::string>> seh;
    std::string text = Render(funcs, rest, {}, seh, /*probe*/true);
    std::vector<uint8_t> obj;
    if (!AsmTextToObj(text, workdir, tag, obj, err)) return false;
    Coff co; if (!co.parse(obj)) { err = co.err; return false; }
    auto textSec = co.section(".text");
    long textSize = textSec.empty() ? 0 : (long)textSec[0]->size;
    sizes.clear();
    for (size_t fi = 0; fi < funcs.size(); ++fi) {
        Func& f = funcs[fi];
        std::vector<long> offs;
        for (size_t bi = 0; bi < f.blocks.size(); ++bi) {
            long v = co.symValue("rmblk_" + std::to_string(fi) + "_" + std::to_string(bi));
            if (v < 0) { err = "probe: missing block symbol rmblk_" + std::to_string(fi) + "_" + std::to_string(bi); return false; }
            offs.push_back(v);
        }
        long endSym = co.symValue(f.name);
        long nxt = (fi + 1 < funcs.size()) ? co.symValue(funcs[fi + 1].name) : textSize;
        if (nxt < 0) nxt = textSize;
        std::vector<long> bounds = offs; bounds.push_back(nxt);
        std::vector<long> per;
        for (size_t i = 0; i + 1 < bounds.size(); ++i) per.push_back(bounds[i + 1] - bounds[i]);
        sizes[(int)fi] = per;
        f.entry_off = endSym;
    }
    return true;
}

}  // namespace hybrid
