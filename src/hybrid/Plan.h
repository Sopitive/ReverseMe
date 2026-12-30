#pragma once
// hybrid/Plan.h -- decide HOW each takeover function is placed: inplace | continuation | hook, tried in
// order automatically. Port of tools/hybrid/rmh/plan.py. SENSITIVE: chooses where recompiled bytes land.
//
// inplace       recompiled function (+ its own trailing padding) fits where the original lived; no jmp.
// continuation  head stays at the original address, falls through into a jmp to the rest in `.rmx`.
// hook          not even the first block fits: entry becomes a 5-byte jmp to the whole body in `.rmx`.
//
// A function is only planned if Classify passed it. Build re-assembles chosen chunks on its own (it needs
// the `.seh_*` directives these trial objects drop), so all Plan needs from assembling is each chunk SIZE.
#include "Chunker.h"
#include "Coff.h"
#include "EmitAsm.h"
#include "Toolchain.h"
#include "Unit.h"
#include <map>
#include <string>
#include <vector>

namespace hybrid {

// sizes for every function in one shared list, assembled together once.
inline bool ProbePlan(std::vector<Func>& funcs, const std::vector<std::string>& rest, const std::string& workdir,
                      const std::string& tag, std::map<int, std::vector<long>>& sizes, std::string& err) {
    return ProbeSizes(funcs, rest, workdir, tag, sizes, err);
}

// Fill unit.strategyTag / unit.chunks. unit.fi indexes funcs/sizes; unit.original_span must be set.
inline bool PlanUnit(Unit& unit, const std::vector<Func>& funcs, const std::vector<std::string>& rest,
                     const std::map<int, std::vector<long>>& sizes, Area& rmx, const std::string& workdir,
                     const std::string& tag, std::string& err) {
    unit.funcs = &funcs; unit.rest = &rest;
    const Func& f = funcs[unit.fi];
    int fi = unit.fi; int64_t span = unit.original_span;

    std::vector<std::pair<int, int>> parts;
    std::vector<std::string> wheres;   // "abs" | "rmx", parallel to parts
    Coff co;

    std::vector<int64_t> caps = { span };
    SplitResult sr = PlanSplit(funcs, fi, rest, sizes, caps, workdir, tag + "_p" + std::to_string(fi), err);
    if (sr.ok) {
        parts = sr.parts; co = std::move(sr.co); err.clear();
        if (parts.size() == 1) { unit.strategyTag = strategy::INPLACE; wheres = { "abs" }; }
        else { unit.strategyTag = strategy::CONTINUATION; wheres.assign(parts.size(), "rmx"); wheres[0] = "abs"; }
    } else {
        err.clear();   // PlanSplit "did not fit" is not an error here -- fall through to hook
        parts = { {0, (int)f.blocks.size()} };
        std::map<int, std::vector<std::pair<int, int>>> pmap; pmap[fi] = parts;
        std::map<int, std::vector<std::string>> seh;
        std::string text = Render(funcs, rest, pmap, seh);
        std::vector<uint8_t> obj;
        if (!AsmTextToObj(text, workdir, tag + "_h" + std::to_string(fi), obj, err)) return false;
        if (!co.parse(obj)) { err = co.err; return false; }
        unit.strategyTag = strategy::HOOK; wheres = { "rmx" };
    }

    unit.chunks.clear();
    for (size_t ci = 0; ci < parts.size(); ++ci) {
        std::string sname = SecName(fi, (int)ci);
        auto sec = co.section(sname);
        long size = sec.empty() ? 0 : (long)sec[0]->size;
        Placement placement;
        if (wheres[ci] == "abs") placement = Placement("abs", unit.rva);
        else { uint64_t off = rmx.alloc((uint64_t)size, 16, unit.name + " chunk " + std::to_string(ci)); placement = Placement("rmx", off); }
        Chunk c(parts[ci], placement, sname);
        c.size = size;
        unit.chunks.push_back(std::move(c));
    }
    unit.statusTag = status::PLANNED;
    return true;
}

// PlanUnit over every classify-passed unit (anything already refused is left alone).
inline bool PlanAll(std::vector<Unit>& units, const std::vector<Func>& funcs, const std::vector<std::string>& rest,
                    const std::map<int, std::vector<long>>& sizes, Area& rmx, const std::string& workdir,
                    const std::string& tag, std::string& err) {
    for (auto& u : units)
        if (u.statusTag == status::CANDIDATE)
            if (!PlanUnit(u, funcs, rest, sizes, rmx, workdir, tag, err)) return false;
    return true;
}

}  // namespace hybrid
