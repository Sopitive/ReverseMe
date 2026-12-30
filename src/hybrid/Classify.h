#pragma once
// hybrid/Classify.h -- can this function be taken over at all? Every refusal carries a reason.
// Port of tools/hybrid/rmh/classify.py.
#include "Image.h"
#include "Pdata.h"
#include "Unit.h"
#include <string>
#include <vector>

namespace hybrid {

inline constexpr uint32_t HYBRID_MIN_SPAN = 5;

inline std::string hx(uint32_t v) { char b[16]; snprintf(b, sizeof b, "%#x", v); return b; }

// -> list of (tag, detail). Empty = takeable.
inline std::vector<std::pair<std::string, std::string>> Classify(const ImageView& view, const Facts& facts, uint32_t rva) {
    std::vector<std::pair<std::string, std::string>> out;
    std::pair<uint32_t, uint32_t> f;
    if (!view.func(rva, f)) { out.emplace_back("not-a-function", "no function starts at " + hx(rva)); return out; }
    auto [end, pad] = view.extent(rva);
    if (pad - rva < HYBRID_MIN_SPAN)
        out.emplace_back("span-too-small", std::to_string(pad - rva) + " bytes (a hook needs " + std::to_string(HYBRID_MIN_SPAN) + ")");
    int inside = 0; for (uint32_t b : view.pdata_inside(rva, end)) if (b != rva) ++inside;
    if (inside) out.emplace_back("multi-piece", std::to_string(inside) + " more .pdata entries inside (funclets / cold parts)");
    auto& ch = view.chain_children();
    auto cit = ch.find(rva);
    if (cit != ch.end()) out.emplace_back("chained-pieces", std::to_string(cit->second.size()) + " chained .pdata entries elsewhere belong to it");
    auto pit = view.pd.find(rva);
    if (pit != view.pd.end()) {
        uint32_t u = pit->second.second;
        if (u & 1) out.emplace_back("indirect-unwind", "UnwindData has the indirect bit");
        else {
            Unwind uw(view.pe, u);
            std::string tag = ClassifyUnwind(view.pe, u, uw);
            if (tag != "ok") out.emplace_back(tag, "unwind flags " + hx(uw.flags));
        }
    }
    auto ci = facts.census.find(rva);
    if (ci != facts.census.end())
        for (auto& why : ci->second) {
            bool eh = why.rfind("eh", 0) == 0;   // "eh:" or "eh="
            out.emplace_back(eh ? "needs-eh" : "primitive", why);
        }
    auto ri = facts.callee_regs.find(rva);
    if (ri != facts.callee_regs.end() && !ri->second.empty()) {
        std::string regs; for (auto& r : ri->second) { if (!regs.empty()) regs += ","; regs += r; }  // set is sorted
        out.emplace_back("custom-convention", "callers rely on " + regs + " staying intact");
    }
    auto ii = facts.interior.find(rva);
    if (ii != facts.interior.end() && !ii->second.empty()) {
        auto& [dst, kind, src] = ii->second[0];
        out.emplace_back("interior-entry", std::to_string(ii->second.size()) + " reference(s) into the middle, e.g. " +
                         kind + " from " + hx(src) + " to +" + hx(dst - rva));
    }
    return out;
}

}  // namespace hybrid
