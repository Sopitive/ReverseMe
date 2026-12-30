#pragma once
// hybrid/Image.h -- the original module as the placer sees it: function extents, .pdata, chained pieces,
// trailing padding. Port of tools/hybrid/rmh/image.py.
#include "Caves.h"
#include "Pdata.h"
#include "Pe.h"
#include <algorithm>
#include <cstdint>
#include <map>
#include <vector>

namespace hybrid {

class ImageView {
public:
    const PE& pe;
    std::vector<std::pair<uint32_t, uint32_t>> funcs;   // (rva, size), sorted
    std::vector<uint32_t> starts;
    std::map<uint32_t, std::pair<uint32_t, uint32_t>> pd;  // begin -> (end, unwind)
    std::vector<uint32_t> pd_begins;
    const Sec* text = nullptr;

    ImageView(const PE& pe_, std::vector<std::pair<uint32_t, uint32_t>> fns) : pe(pe_), funcs(std::move(fns)) {
        std::sort(funcs.begin(), funcs.end());
        for (auto& f : funcs) starts.push_back(f.first);
        for (auto& [b, e, u] : ReadTable(pe)) { pd[b] = {e, u}; }
        for (auto& kv : pd) pd_begins.push_back(kv.first);   // map iteration is sorted
        text = pe.sec(".text");
    }

    // (rva, size) of the function starting exactly at rva, or {0,0} with found=false.
    bool func(uint32_t rva, std::pair<uint32_t, uint32_t>& out) const {
        auto it = std::lower_bound(starts.begin(), starts.end(), rva);
        if (it != starts.end() && *it == rva) { out = funcs[it - starts.begin()]; return true; }
        return false;
    }

    uint32_t next_start(uint32_t rva) const {
        auto it = std::upper_bound(starts.begin(), starts.end(), rva);
        if (it != starts.end()) return *it;
        return text ? text->rva + text->rawsize : rva;
    }

    // (end of the function, end including trailing pure padding). end = max(analysis size, .pdata entry),
    // padding counted only up to the next function start.
    std::pair<uint32_t, uint32_t> extent(uint32_t rva) const {
        std::pair<uint32_t, uint32_t> f; bool have = func(rva, f);
        uint32_t end = rva + (have ? f.second : 0);
        auto pit = pd.find(rva);
        if (pit != pd.end()) end = std::max(end, pit->second.first);
        uint32_t nxt = next_start(rva);
        if (nxt > rva) end = std::min(std::max(end, rva), nxt);
        uint32_t pad = end;
        if (end < nxt && IsPadding(pe.read(end, nxt - end))) pad = nxt;
        return { end, pad };
    }

    std::vector<uint32_t> pdata_inside(uint32_t lo, uint32_t hi) const {
        std::vector<uint32_t> out;
        auto it = std::upper_bound(pd_begins.begin(), pd_begins.end(), lo);
        while (it != pd_begins.end() && *it < hi) { out.push_back(*it); ++it; }
        return out;
    }

    const std::map<uint32_t, std::vector<uint32_t>>& chain_children() const {
        if (!children_built_) {
            for (auto& [b, eu] : pd) {
                uint32_t u = eu.second;
                try {
                    Unwind uw(pe, u & ~1u);
                    if (uw.flags & UNW_CHAIN) children_[std::get<0>(uw.chain)].push_back(b);
                } catch (const PeError&) { continue; }
            }
            children_built_ = true;
        }
        return children_;
    }

private:
    mutable bool children_built_ = false;
    mutable std::map<uint32_t, std::vector<uint32_t>> children_;
};

}  // namespace hybrid
