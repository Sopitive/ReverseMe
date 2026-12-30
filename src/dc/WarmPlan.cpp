// dc/WarmPlan.cpp — the order in which callee summaries can be settled in parallel.
//
// A summary needs the summaries of the function's callees first (dc/Dc.cpp: depth-first on demand). Settled one process at a time
// that is 25 s on a 33k-function module; handed out in address order to several processes every one of them re-derives most of the
// call graph below its functions. The plan cuts the direct call graph into levels instead: level 0 = functions that call nothing
// (or only one another), level k = functions whose callees are all in lower levels. Every function of a level can be settled at
// once from the levels below it; a recursive cycle is one task. The graph is read off the code (direct calls / tail jumps), so it
// is only an ordering hint: a call the analysis finds that the scan did not is still settled on demand, and the summaries do not
// depend on the order they are settled in.
#include "dc/Dc.h"
#include "dc/Image.h"
#include "dc/Par.h"
#include "capstone/capstone.h"
#include <algorithm>
#include <unordered_map>

namespace dc {

namespace {
// Direct call / tail-jump targets of the code of each root: other function starts only.
void Targets(const Image& im, const std::vector<std::pair<uint32_t, uint32_t>>& ext, std::vector<std::vector<uint32_t>>& out) {
    out.assign(ext.size(), {});
    ParallelChunks(ext.size(), 128, [&](size_t lo, size_t hi) {
        csh cs; if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return;
        cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
        cs_insn* in = cs_malloc(cs);
        for (size_t i = lo; i < hi; ++i) {
            const uint32_t root = ext[i].first;
            auto frags = im.fragmentsOf(root);
            if (frags.empty()) frags.push_back(ext[i]);   // no unwind data: the function model's extent
            std::vector<uint32_t>& t = out[i];
            for (auto& fr : frags) {
                const uint8_t* code = im.ptr(fr.first);
                if (!code || fr.second <= fr.first || !im.valid(fr.first, fr.second - fr.first)) continue;
                size_t n = fr.second - fr.first; uint64_t va = im.base + fr.first;
                while (n && cs_disasm_iter(cs, &code, &n, &va, in)) {
                    bool jump = in->id == X86_INS_CALL || in->id == X86_INS_JMP;   // (or a conditional jump out of the function: a tail call)
                    for (int g = 0; !jump && g < in->detail->groups_count; ++g) jump = in->detail->groups[g] == X86_GRP_JUMP;
                    if (!jump) continue;
                    const cs_x86& x = in->detail->x86;
                    if (x.op_count != 1 || x.operands[0].type != X86_OP_IMM) continue;
                    uint32_t r = im.vaToRva((uint64_t)x.operands[0].imm);
                    if (r == 0xFFFFFFFFu || !im.isExec(r) || im.ownerOf(r) != r || r == root) continue;
                    t.push_back(r);
                }
            }
            std::sort(t.begin(), t.end()); t.erase(std::unique(t.begin(), t.end()), t.end());
        }
        cs_free(in, 1); cs_close(&cs);
    });
}
}

std::vector<std::vector<uint32_t>> PlanWarmLevels(const Image& im, const std::vector<uint32_t>& rvas, std::vector<std::pair<uint32_t, uint32_t>> ext,
                                                  std::vector<std::vector<uint32_t>>* weights) {
    // nodes: the functions reachable from `rvas` through direct calls / tail jumps, discovered breadth-first (a round decodes the
    // functions found by the previous one, in parallel), so a single function with a small closure costs next to nothing
    std::sort(ext.begin(), ext.end()); ext.erase(std::unique(ext.begin(), ext.end(), [](const auto& a, const auto& b) { return a.first == b.first; }), ext.end());
    auto extOf = [&](uint32_t r) -> const std::pair<uint32_t, uint32_t>* {
        auto it = std::lower_bound(ext.begin(), ext.end(), r, [](const auto& e, uint32_t v) { return e.first < v; });
        return it != ext.end() && it->first == r ? &*it : nullptr;
    };
    std::unordered_map<uint32_t, uint32_t> idx;
    std::vector<uint32_t> roots;
    std::vector<std::vector<uint32_t>> adj;
    std::vector<uint32_t> loose, frontier;
    auto node = [&](uint32_t r, bool& fresh) {
        auto it = idx.find(r); fresh = it == idx.end();
        if (!fresh) return it->second;
        uint32_t id = (uint32_t)roots.size(); idx.emplace(r, id); roots.push_back(r); adj.emplace_back(); return id;
    };
    for (uint32_t r : rvas) {
        if (!extOf(r)) { loose.push_back(r); continue; }   // no function extent: its calls are unknown
        bool fresh; node(r, fresh); if (fresh) frontier.push_back(r);
    }
    while (!frontier.empty()) {
        std::vector<std::pair<uint32_t, uint32_t>> batch; for (uint32_t r : frontier) batch.push_back(*extOf(r));
        std::vector<std::vector<uint32_t>> tg;
        Targets(im, batch, tg);
        std::vector<uint32_t> next;
        for (size_t k = 0; k < batch.size(); ++k) {
            const uint32_t from = idx[batch[k].first];
            for (uint32_t t : tg[k]) {
                if (!extOf(t)) continue;
                bool fresh; uint32_t to = node(t, fresh);
                adj[from].push_back(to);
                if (fresh) next.push_back(t);
            }
        }
        frontier.swap(next);
    }
    const uint32_t N = (uint32_t)roots.size();
    // Tarjan, iterative, from the requested functions only (SCCs come out callee-first)
    std::vector<int> index(N, -1), low(N, 0), comp(N, -1);
    std::vector<char> on(N, 0);
    std::vector<uint32_t> stk, level;          // level[c] per component
    std::vector<std::vector<uint32_t>> members;
    int counter = 0;
    struct Fr { uint32_t v; size_t e; };
    for (uint32_t r : rvas) {
        auto st = idx.find(r);
        if (st == idx.end() || index[st->second] >= 0) continue;
        std::vector<Fr> cs; cs.push_back({ st->second, 0 });
        index[st->second] = low[st->second] = counter++; stk.push_back(st->second); on[st->second] = 1;
        while (!cs.empty()) {
            Fr& f = cs.back(); const uint32_t v = f.v;
            if (f.e < adj[v].size()) {
                uint32_t w = adj[v][f.e++];
                if (index[w] < 0) { index[w] = low[w] = counter++; stk.push_back(w); on[w] = 1; cs.push_back({ w, 0 }); }
                else if (on[w]) low[v] = std::min(low[v], index[w]);
            } else {
                if (low[v] == index[v]) {
                    int c = (int)members.size(); members.emplace_back();
                    uint32_t lv = 0;
                    for (uint32_t w = 0;;) { w = stk.back(); stk.pop_back(); on[w] = 0; comp[w] = c; members[c].push_back(roots[w]); if (w == v) break; }
                    for (uint32_t m : members[c]) for (uint32_t cw : adj[idx[m]]) if (comp[cw] >= 0 && comp[cw] != c) lv = std::max(lv, level[comp[cw]] + 1);
                    level.push_back(lv);
                }
                cs.pop_back();
                if (!cs.empty()) low[cs.back().v] = std::min(low[cs.back().v], low[v]);
            }
        }
    }
    
    std::vector<std::vector<std::pair<uint32_t, uint32_t>>> byLevel;   // (rva, bytes of the cycle's code)
    for (size_t c = 0; c < members.size(); ++c) {
        if (level[c] >= byLevel.size()) byLevel.resize(level[c] + 1);
        uint64_t bytes = 0; for (uint32_t m : members[c]) bytes += extOf(m)->second - extOf(m)->first;
        byLevel[level[c]].push_back({ *std::min_element(members[c].begin(), members[c].end()), (uint32_t)std::min<uint64_t>(bytes, 0xFFFFFFFFu) });   // any member settles the whole cycle
    }
    std::vector<std::vector<uint32_t>> out(byLevel.size());
    if (weights) weights->assign(byLevel.size(), {});
    if (!loose.empty() && byLevel.empty()) { byLevel.resize(1); out.resize(1); if (weights) weights->resize(1); }
    for (size_t l = 0; l < byLevel.size(); ++l) {
        if (l == 0) for (uint32_t r : loose) byLevel[0].push_back({ r, 0 });   // no unwind data / extent: settled on demand, whatever they call
        std::sort(byLevel[l].begin(), byLevel[l].end());
        byLevel[l].erase(std::unique(byLevel[l].begin(), byLevel[l].end(), [](const auto& a, const auto& b) { return a.first == b.first; }), byLevel[l].end());
        for (auto& pr : byLevel[l]) { out[l].push_back(pr.first); if (weights) (*weights)[l].push_back(pr.second); }
    }
    return out;
}

} // namespace dc
