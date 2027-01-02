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
// Xbox 360 code (big-endian PowerPC words): b / bl / bc, relative or absolute.
void PpcTargets(const Image& im, uint32_t root, const std::vector<std::pair<uint32_t, uint32_t>>& frags, std::vector<uint32_t>& t) {
    for (auto& fr : frags) {
        const uint8_t* p = im.ptr(fr.first);
        if (!p || fr.second <= fr.first || !im.valid(fr.first, fr.second - fr.first)) continue;
        for (uint32_t o = 0; o + 4 <= fr.second - fr.first; o += 4) {
            const uint32_t w = (uint32_t)p[o] << 24 | (uint32_t)p[o + 1] << 16 | (uint32_t)p[o + 2] << 8 | p[o + 3], op = w >> 26;
            int32_t d;
            if (op == 18) d = (int32_t)((w & 0x03FFFFFCu) << 6) >> 6;
            else if (op == 16) d = (int16_t)(w & 0xFFFCu);
            else continue;
            const uint32_t r = (w & 2) ? im.vaToRva((uint64_t)(uint32_t)d) : fr.first + o + (uint32_t)d;
            if (r == 0xFFFFFFFFu || r == root || !im.isExec(r) || im.ownerOf(r) != r) continue;
            t.push_back(r);
        }
    }
}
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
            if (im.ppc()) PpcTargets(im, root, frags, t);
            else for (auto& fr : frags) {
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
// The end of a function the model does not list (small ones without unwind data, often only a jump on to the real one): its first return
// or jump away that no branch before it goes past.
uint32_t OpenEnd(const Image& im, uint32_t at) {
    const uint32_t stop = std::min<uint64_t>({ (uint64_t)at + 4096, im.nextPdataBegin(at), im.img.size() });
    uint32_t far = at;
    if (im.ppc()) {
        for (uint32_t o = at; o + 4 <= stop; o += 4) {
            const uint8_t* p = im.ptr(o); const uint32_t w = (uint32_t)p[0] << 24 | (uint32_t)p[1] << 16 | (uint32_t)p[2] << 8 | p[3], op = w >> 26;
            if (op == 16) { const uint32_t t = o + (uint32_t)(int32_t)(int16_t)(w & 0xFFFCu); if (t < stop) far = std::max(far, t); }
            else if (((op == 18 && !(w & 1)) || w == 0x4E800020 || w == 0x4E800420) && o >= far) return o + 4;   // b, blr, bctr
        }
        return stop;
    }
    csh cs; if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return at;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    cs_insn* in = cs_malloc(cs); const uint8_t* code = im.ptr(at); size_t n = stop - at; uint64_t va = im.base + at; uint32_t end = stop;
    while (n && cs_disasm_iter(cs, &code, &n, &va, in)) {
        const uint32_t here = (uint32_t)(in->address - im.base); bool jump = false, ret = in->id == X86_INS_INT3;
        for (int g = 0; g < in->detail->groups_count; ++g) { jump |= in->detail->groups[g] == X86_GRP_JUMP; ret |= in->detail->groups[g] == X86_GRP_RET; }
        const cs_x86& x = in->detail->x86;
        if (jump && in->id != X86_INS_JMP && x.op_count == 1 && x.operands[0].type == X86_OP_IMM) { const uint64_t t = (uint64_t)x.operands[0].imm - im.base; if (t < stop) far = std::max(far, (uint32_t)t); }
        if ((ret || in->id == X86_INS_JMP) && here >= far) { end = here + in->size; break; }
    }
    cs_free(in, 1); cs_close(&cs);
    return end;
}
}

std::vector<std::vector<uint32_t>> PlanWarmLevels(const Image& im, const std::vector<uint32_t>& rvas, std::vector<std::pair<uint32_t, uint32_t>> ext,
                                                  std::vector<std::vector<uint32_t>>* weights) {
    // nodes: the functions reachable from `rvas` through direct calls / tail jumps, discovered breadth-first (a round decodes the
    // functions found by the previous one, in parallel), so a single function with a small closure costs next to nothing
    std::sort(ext.begin(), ext.end()); ext.erase(std::unique(ext.begin(), ext.end(), [](const auto& a, const auto& b) { return a.first == b.first; }), ext.end());
    std::unordered_map<uint32_t, std::pair<uint32_t, uint32_t>> open;
    auto extOf = [&](uint32_t r) -> const std::pair<uint32_t, uint32_t>* {
        auto it = std::lower_bound(ext.begin(), ext.end(), r, [](const auto& e, uint32_t v) { return e.first < v; });
        if (it != ext.end() && it->first == r) return &*it;
        auto o = open.find(r); return o == open.end() ? nullptr : &o->second;
    };
    // an address called or jumped to that is no listed function: one of its own, unless it lies inside a listed one
    auto openAt = [&](uint32_t r) {
        auto it = std::upper_bound(ext.begin(), ext.end(), r, [](uint32_t v, const auto& e) { return v < e.first; });
        if (it != ext.begin() && r < std::prev(it)->second) return false;
        const uint32_t end = OpenEnd(im, r); if (end <= r) return false;
        open.emplace(r, std::make_pair(r, end)); return true;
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
        if (!extOf(r) && !openAt(r)) { loose.push_back(r); continue; }   // (an address inside a function: its calls are unknown)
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
                if (t >= batch[k].first && t < batch[k].second) continue;   // (a jump inside a function without unwind data)
                if (!extOf(t) && !openAt(t)) continue;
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
