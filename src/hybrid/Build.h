#pragma once
// hybrid/Build.h -- turn planned units into an actual patched PE: relink every chunk at its final address,
// rebuild UNWIND_INFO / the exception directory, patch the original bytes, append the new sections.
// Port of tools/hybrid/rmh/build.py apply_units(). SENSITIVE (produces the modified image).
#include "Coff.h"
#include "EmitAsm.h"
#include "Link.h"
#include <cstdio>
#include <set>
#include "Pdata.h"
#include "Pe.h"
#include "PeWrite.h"
#include "Symbols.h"
#include "Toolchain.h"
#include "Unit.h"
#include "Unwind.h"
#include <algorithm>
#include <map>
#include <string>
#include <vector>

namespace hybrid {

// (ops, prolog_size) for UnwindInfo() from chunk 0's recorded `.seh_*` directives. EmitAsm labels each as
// rmseh_<fi>_<i>; its assembled offset is the directive's code offset. `.seh_endprologue` carries no code
// -- its offset IS the prologue size -- and is not passed to EncodeUnwindCodes.
inline void PrimaryOps(const Coff& co, int fi, const std::vector<std::string>& seh_log,
                       std::vector<std::tuple<uint8_t, std::string, std::vector<std::string>>>& ops, int& prolog) {
    ops.clear(); prolog = 0;
    for (size_t i = 0; i < seh_log.size(); ++i) {
        std::string kind; std::vector<std::string> args;
        if (!ParseDirective(seh_log[i], kind, args)) continue;
        long off = co.symValue("rmseh_" + std::to_string(fi) + "_" + std::to_string(i));
        uint8_t offset = off < 0 ? 0 : (uint8_t)off;
        if (kind == "endprologue") prolog = off < 0 ? 0 : (int)off;
        else ops.emplace_back(offset, kind, args);
    }
}

// What a unit's code reaches, walked from ITS OWN chunk sections through every relocation, transitively:
//   * data sections (a switch jump table, a string table a jump table points at...) -> `data`, placed in .rmd
//   * code sections of SOURCE-ONLY helpers -> `helpers`, placed in .rmx with their own unwind: a function this
//     throwaway compile defines but the original module has no name for (a `roundf` shim, a prelude `static inline`
//     that -O0 does not inline). Left unplaced, its call kept rel32 = 0 -- `call next-instruction`, rsp 8 low for the
//     rest of the caller (the round-1 render.dll crash: sub_1802A13A0 read its spilled a1 one slot off).
// A name the ORIGINAL module has (a sibling function, a global) links to ITS real address (Link.h SymRva), so its
// section is never needed. Seeding from every function's code instead copied the whole source's constants per unit
// (1049 units x ~1.7 MB = a 1.76 GB .rmd).
struct Reach { std::vector<const CSec*> data; std::vector<std::pair<const CSec*, int>> helpers; };   // helper: (section, fi)
inline Reach ReachFrom(const Coff& co, const Syms& syms, const std::set<int>& own) {
    auto isCode = [&](const CSec& s) { return s.name.rfind(".rmc_", 0) == 0; };
    auto isRest = [&](const CSec& s) { return !isCode(s) && s.size && !s.isBss(); };
    std::vector<char> seen(co.secs.size(), 0);
    std::vector<size_t> work;
    for (int i : own) if (i > 0 && (size_t)i < co.secs.size()) { seen[i] = 1; work.push_back((size_t)i); }
    Reach out;
    while (!work.empty()) {
        size_t i = work.back(); work.pop_back();
        for (const CReloc& r : co.secs[i].relocs) {
            auto it = co.syms.find(r.sym);
            if (it == co.syms.end() || it->second.sec <= 0) continue;
            if (syms.lookup(it->second.name) != -1) continue;
            size_t t = (size_t)it->second.sec;
            if (t >= co.secs.size() || seen[t]) continue;
            seen[t] = 1;
            const CSec& ts = co.secs[t];
            if (isCode(ts)) {
                int fi = -1; std::sscanf(ts.name.c_str(), ".rmc_%d_", &fi);
                out.helpers.push_back({ &ts, fi }); work.push_back(t);
            } else if (isRest(ts)) { out.data.push_back(&ts); work.push_back(t); }
        }
    }
    return out;
}

// Mutates `pe` in place; returns {unit.rva: (before, after)} for the byte-diff gate. On a link/unwind
// failure (an unsupported case), sets `err` and returns false.
inline bool ApplyUnits(PE& pe, std::vector<Unit>& units, const Syms& syms, Area& rmx, const std::string& workdir,
                       const std::string& tag, std::map<uint32_t, std::pair<std::vector<uint8_t>, std::vector<uint8_t>>>& changes,
                       std::string& err) {
    try {
        StripSignature(pe);
        uint64_t image_base = pe.base;
        Area rmd("rmd");
        std::vector<Unit*> planned;
        for (auto& u : units) if (u.statusTag == status::PLANNED) planned.push_back(&u);

        std::map<Unit*, Coff> recos;
        std::map<Unit*, std::vector<std::pair<const CSec*, uint64_t>>> rest_secs;
        struct Helper { const CSec* sec = nullptr; int fi = -1; std::vector<std::string> seh; uint64_t off = 0, unwind = 0; };
        std::map<Unit*, std::vector<Helper>> helpers;

        // pass 1: re-assemble each unit's final chunks WITH seh captured; claim rmd space for rest-data.
        for (Unit* u : planned) {
            std::map<int, std::vector<std::pair<int, int>>> pmap;
            std::vector<std::pair<int, int>> parts; for (auto& c : u->chunks) parts.push_back(c.blocks);
            pmap[u->fi] = parts;
            std::map<int, std::vector<std::string>> seh;
            std::string text = Render(*u->funcs, *u->rest, pmap, seh);
            std::vector<uint8_t> obj;
            if (!AsmTextToObj(text, workdir, tag + "_b" + std::to_string((uintptr_t)u & 0xffff) + "_" + std::to_string(u->fi), obj, err)) return false;
            Coff co; if (!co.parse(obj)) { err = co.err; return false; }
            u->seh_log = seh[u->fi];
            std::set<int> own;
            for (auto& c : u->chunks) { auto sec = co.section(c.secName); if (!sec.empty()) own.insert(sec[0]->idx); }
            Reach rc = ReachFrom(co, syms, own);
            std::vector<std::pair<const CSec*, uint64_t>> rsecs;
            for (const CSec* s : rc.data)
                rsecs.push_back({ s, rmd.alloc(s->data.size(), std::max<uint32_t>(s->align(), 1), u->name + " " + s->name) });
            for (auto& [s, hfi] : rc.helpers) {
                if (hfi < 0 || seh.find(hfi) == seh.end()) { err = u->name + ": helper section " + s->name + " has no function"; return false; }
                Helper h; h.sec = s; h.fi = hfi; h.seh = seh[hfi];
                h.off = rmx.alloc(s->data.size(), 16, u->name + " helper " + (*u->funcs)[hfi].name);
                helpers[u].push_back(h);
            }
            recos.emplace(u, std::move(co));
            if (!rsecs.empty()) rest_secs[u] = std::move(rsecs);
        }

        // pass 2: give both appended areas a base; claim each unit's primary UNWIND_INFO slot; resolve rvas.
        rmx.base = PeNextRva(pe);
        std::map<Unit*, uint64_t> unwind_off;
        for (Unit* u : planned) unwind_off[u] = rmd.alloc(32, 4, u->name + " unwind");
        for (auto& [u, hs] : helpers) for (auto& h : hs) h.unwind = rmd.alloc(32, 4, u->name + " helper unwind");
        rmd.base = rmx.size ? PeAfterRva(pe, (uint32_t)rmx.base, (uint32_t)rmx.size) : PeNextRva(pe);
        std::map<std::string, Area*> areas = { {"rmx", &rmx}, {"rmd", &rmd} };
        for (Unit* u : planned) for (auto& c : u->chunks) c.rva = (long)c.placement.resolve(areas);

        // pass 3: relink every chunk + rest-section; build new unwind data.
        std::map<uint32_t, std::vector<uint8_t>> patches;
        std::vector<std::tuple<uint32_t, uint32_t, uint32_t>> runtime_functions;
        for (Unit* u : planned) {
            Coff& co = recos.at(u);
            std::map<int, uint32_t> placed;
            for (auto& c : u->chunks) { auto sec = co.section(c.secName); if (!sec.empty()) placed[sec[0]->idx] = (uint32_t)c.rva; }
            auto rsIt = rest_secs.find(u);
            if (rsIt != rest_secs.end()) for (auto& [s, off] : rsIt->second) placed[s->idx] = (uint32_t)rmd.rva(off);
            auto hIt = helpers.find(u);
            if (hIt != helpers.end()) for (auto& h : hIt->second) placed[h.sec->idx] = (uint32_t)rmx.rva(h.off);
            if (hIt != helpers.end()) for (auto& h : hIt->second) {
                uint32_t at = (uint32_t)rmx.rva(h.off);
                auto [data, absolute] = LinkApply(co, *h.sec, h.sec->data, at, placed, syms, image_base);
                if (!absolute.empty()) { err = u->name + ": helper " + h.sec->name + " needs a base relocation (not yet supported)"; return false; }
                patches[at] = std::move(data);
                std::vector<std::tuple<uint8_t, std::string, std::vector<std::string>>> hops; int hprolog;
                PrimaryOps(co, h.fi, h.seh, hops, hprolog);
                std::vector<uint8_t> hinfo = (!hops.empty() || hprolog) ? UnwindInfo(hops, hprolog) : EmptyInfo();
                uint32_t huw = (uint32_t)rmd.rva(h.unwind);
                patches[huw] = hinfo;
                runtime_functions.emplace_back(at, (uint32_t)(at + h.sec->data.size()), huw);
            }
            for (auto& c : u->chunks) {
                auto sec = co.section(c.secName); if (sec.empty()) continue;
                auto [data, absolute] = LinkApply(co, *sec[0], sec[0]->data, (uint32_t)c.rva, placed, syms, image_base);
                if (!absolute.empty()) { err = u->name + ": an absolute 64-bit reference needs a base relocation (not yet supported)"; return false; }
                patches[(uint32_t)c.rva] = std::move(data);
            }
            if (rsIt != rest_secs.end()) for (auto& [s, off] : rsIt->second) {
                auto [data, absolute] = LinkApply(co, *s, s->data, (uint32_t)rmd.rva(off), placed, syms, image_base);
                if (!absolute.empty()) { err = u->name + ": " + s->name + " needs a base relocation (not yet supported)"; return false; }
                patches[(uint32_t)rmd.rva(off)] = std::move(data);
            }
            Chunk& primary = u->chunks[0];
            std::vector<std::tuple<uint8_t, std::string, std::vector<std::string>>> ops; int prolog;
            PrimaryOps(co, u->fi, u->seh_log, ops, prolog);
            std::vector<uint8_t> info = (!ops.empty() || prolog) ? UnwindInfo(ops, prolog) : EmptyInfo();
            uint32_t uw_rva = (uint32_t)rmd.rva(unwind_off[u]);
            patches[uw_rva] = info;
            u->unwind_bytes = info; u->have_unwind_placement = true; u->unwind_placement = Placement("rmd", unwind_off[u]);
            runtime_functions.emplace_back((uint32_t)primary.rva, (uint32_t)(primary.rva + primary.size), uw_rva);
            for (size_t ci = 1; ci < u->chunks.size(); ++ci) {
                Chunk& extra = u->chunks[ci];
                std::vector<uint8_t> chain = ChainInfo((uint32_t)primary.rva, (uint32_t)(primary.rva + primary.size), uw_rva);
                uint64_t off = rmd.alloc(chain.size(), 4, u->name + " chain");
                patches[(uint32_t)rmd.rva(off)] = chain;
                runtime_functions.emplace_back((uint32_t)extra.rva, (uint32_t)(extra.rva + extra.size), (uint32_t)rmd.rva(off));
            }
        }

        // pass 4: patch the original image, then append .rmx / .rmd / .rmp and repoint the exception dir.
        for (Unit* u : planned) {
            std::vector<uint8_t> before = pe.read(u->rva, (uint32_t)u->original_span);
            std::vector<uint8_t> nw;
            if (u->strategyTag == strategy::HOOK) {
                int32_t rel = (int32_t)((long)u->chunks[0].rva - (long)(u->rva + 5));
                nw.push_back(0xE9); for (int i = 0; i < 4; ++i) nw.push_back((uint8_t)((uint32_t)rel >> (8 * i)));
                while (nw.size() < (size_t)u->original_span) nw.push_back(0xCC);
            } else {
                auto pit = patches.find(u->rva);
                std::vector<uint8_t> body = pit != patches.end() ? pit->second : std::vector<uint8_t>();
                if (pit != patches.end()) patches.erase(pit);
                nw = body; while (nw.size() < (size_t)u->original_span) nw.push_back(0xCC);
            }
            pe.write(u->rva, nw);
            changes[u->rva] = { before, nw };
            u->statusTag = status::BUILT;
        }

        std::vector<uint8_t> rmx_buf(rmx.size, 0), rmd_buf(rmd.size, 0);
        for (auto& [off, n, tagstr] : rmx.items) { auto& src = patches[(uint32_t)rmx.rva(off)]; for (uint64_t i = 0; i < n; ++i) rmx_buf[off + i] = i < src.size() ? src[i] : 0; }
        for (auto& [off, n, tagstr] : rmd.items) { auto& src = patches[(uint32_t)rmd.rva(off)]; for (uint64_t i = 0; i < n; ++i) rmd_buf[off + i] = i < src.size() ? src[i] : 0; }
        if (rmx.size) PeAddSection(pe, ".rmx", rmx_buf, CODE_RX);
        if (rmd.size) PeAddSection(pe, ".rmd", rmd_buf, DATA_R);

        std::set<uint32_t> taken; for (Unit* u : planned) taken.insert(u->rva);
        std::vector<std::tuple<uint32_t, uint32_t, uint32_t>> full;
        // an original entry is dead if its function was taken over OR its bytes now hold a placed chunk (an area can be an
        // original span with its own entry -- a cold part of a taken function -- and the new entry covers the same range)
        std::vector<std::pair<uint32_t, uint32_t>> placedRanges;
        for (auto& [b, e, uw] : runtime_functions) placedRanges.emplace_back(b, e);
        std::sort(placedRanges.begin(), placedRanges.end());
        auto overlapsPlaced = [&](uint32_t b, uint32_t e) {
            auto it = std::lower_bound(placedRanges.begin(), placedRanges.end(), std::make_pair(e, 0u));
            while (it != placedRanges.begin()) { --it; if (it->second > b) return true; if (it->first < b && it->second <= b) break; }
            return false;
        };
        for (auto& e : ReadTable(pe)) if (!taken.count(std::get<0>(e)) && !overlapsPlaced(std::get<0>(e), std::get<1>(e))) full.push_back(e);
        for (auto& e : runtime_functions) full.push_back(e);
        std::sort(full.begin(), full.end());
        full.erase(std::unique(full.begin(), full.end()), full.end());   // (one function named twice -- an alias in the list -- added its entry twice)
        PeAddSection(pe, ".rmp", TableBytes(full), DATA_R);
        const Sec* rmp = pe.sec(".rmp");
        pe.set_dd(3, rmp->rva, (uint32_t)(full.size() * 12));
        return true;
    } catch (const std::exception& e) {
        err = std::string("hybrid build: ") + e.what();
        return false;
    }
}

}  // namespace hybrid
