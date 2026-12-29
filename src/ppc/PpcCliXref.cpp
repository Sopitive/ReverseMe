#include "PpcCliCommon.h"
#include <algorithm>
#include <deque>
#include <map>

namespace ppc {
namespace cli {

// Compiler prologue/epilogue register-save helpers (__savegprlr_N / __savefpr_N / __savevmx_N and the
// __rest* counterparts, and the LR-less __savegpr_/__restgpr_ forms). These are frame traffic, not
// semantic calls — the decompiler already inlines them — so they are dropped from callees/calltree.
static bool IsFrameHelperName(const std::string& n) {
    static const char* kPfx[] = {"__savegprlr", "__restgprlr", "__savefpr", "__restfpr", "__savevmx",
                                 "__restvmx", "__savegpr", "__restgpr", "_savegpr", "_restgpr", nullptr};
    for (const char** p = kPfx; *p; ++p) if (n.rfind(*p, 0) == 0) return true;
    return false;
}

std::vector<Ref> RefsFrom(const Analysis& A, uint32_t b, uint32_t e) {
    std::vector<Ref> v;
    for (auto& r : A.refs) if (r.site >= b && r.site < e) v.push_back(r);
    std::sort(v.begin(), v.end(), [](const Ref& x, const Ref& y) { return x.site != y.site ? x.site < y.site : x.target < y.target; });
    return v;
}

namespace {

// --json output for the GUI (which reads callers/callees/calltree through `run_json`). Shapes mirror the
// x64 emitters: callers/callees -> {module, fn:{rva,name}, <key>:[{rva,name,size,sites,label?}]};
// calltree -> {direction, root:{rva,name}, depth, nodes:[{depth, fn:{rva,name}, via, seen}]} in DFS
// pre-order. `rva` is the RVA (what the GUI's function table is keyed on), not the VA.
std::string RvaHex(uint32_t r) { char b[16]; snprintf(b, sizeof b, "0x%X", r); return b; }
std::string JEsc(const std::string& s) {
    std::string o; o.reserve(s.size() + 8);
    for (char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += c; } else if ((unsigned char)c < 0x20) { char e[8]; snprintf(e, sizeof e, "\\u%04x", c); o += e; } else o += c; }
    return o;
}

const char* KindWord(uint8_t k) {
    switch (k) { case RK_CALL: return "call"; case RK_TAIL: return "tail"; case RK_JUMP: return "jump"; case RK_ADDR: return "addr"; case RK_READ: return "read";
                 case RK_WRITE: return "write"; default: return "data"; }
}

// function begin of the target: the owner of an address, or the address itself when it is data
struct Target { uint32_t rva = 0; bool isFn = false; const Fn* fn = nullptr; };
bool PickTarget(Ctx& c, const Args& a, Target& t) {
    if (a.pos.size() < 2) { std::cerr << "[ERROR] give an address or function name\n"; return false; }
    uint32_t r; if (!c.resolve(a.pos[1], r)) return false;
    const Fn* f = c.A->ownerAt(r);
    t.rva = r;
    if (f && c.A->img->isExec(r)) { t.fn = f; t.isFn = true; t.rva = f->b; }
    return true;
}

std::string Where(Ctx& c, uint32_t site) {
    const Fn* f = c.A->ownerAt(site);
    return f ? "in " + c.name(f->b) : std::string("in data ") + (c.A->img->sectionOf(site) ? c.A->img->sectionOf(site)->name : std::string("?"));
}

}  // namespace

int RunXref(Ctx& c, const Args& a, const std::string& cmd) {
    Target t; if (!PickTarget(c, a, t)) return 2;
    const Analysis& A = *c.A;
    auto rg = A.refsTo(t.rva);
    std::vector<Ref> direct, indirect;
    for (auto p = rg.first; p != rg.second; ++p) (p->kind == RK_CALL || p->kind == RK_TAIL || p->kind == RK_JUMP ? direct : indirect).push_back(*p);
    // `xrefcode` = code (call/jump) refs only; `xrefdata`/`dataxref` = data refs only (addresses formed in
    // code, loads/stores, pointers in data); `xref` = both.
    bool codeOnly = (cmd == "xrefcode"), dataOnly = (cmd == "xrefdata" || cmd == "dataxref");
    bool json = a.has("--json");
    if (json) {
        printf("{\"module\":\"%s\",\"target\":\"0x%X\",\"refs\":[", JsonEscape(c.mod).c_str(), c.va(t.rva));
        bool first = true;
        for (auto* v : {&direct, &indirect}) for (auto& r : *v) {
            const Fn* f = A.ownerAt(r.site);
            printf("%s{\"site\":\"0x%X\",\"kind\":\"%s\",\"function\":\"%s\"}", first ? "" : ",", c.va(r.site), KindWord(r.kind), f ? JsonEscape(c.name(f->b)).c_str() : "");
            first = false;
        }
        printf("]}\n"); return 0;
    }
    printf("// %s of: %s @ %s   (%s)%s\n", t.isFn ? "Callers" : "References to", c.name(t.rva).c_str(), HexStr(c.va(t.rva)).c_str(), c.modOff(t.rva).c_str(),
           t.isFn && t.rva != 0 && a.pos.size() > 1 ? "" : "");
    long max = a.has("--all") ? 0 : a.num("--max", 200);
    long n = 0;
    if (!a.has("--indirect") && !dataOnly)
        for (auto& r : direct) { if (max && n >= max) break; n++;
            printf("  %s  %-5s %s   %s\n", HexStr(c.va(r.site)).c_str(), KindWord(r.kind), Where(c, r.site).c_str(), c.modOff(r.site).c_str()); }
    if (!indirect.empty() && !a.has("--direct") && !codeOnly) {
        printf("// address-taken / data (%zu): pointers stored in data, addresses formed in code, loads and stores\n", indirect.size());
        for (auto& r : indirect) { if (max && n >= max) break; n++;
            printf("  %s  %-5s %s   %s\n", HexStr(c.va(r.site)).c_str(), KindWord(r.kind), Where(c, r.site).c_str(), c.modOff(r.site).c_str()); }
    }
    printf("// %zu direct call/jump site(s), %zu indirect.  Calls through registers (bctrl/blrl) have no static evidence here.\n", direct.size(), indirect.size());
    return 0;
}

int RunCallers(Ctx& c, const Args& a, bool callers) {
    Target t; if (!PickTarget(c, a, t)) return 2;
    const Analysis& A = *c.A;
    std::map<uint32_t, std::pair<size_t, bool>> byFn;     // function -> (sites, tail)
    if (callers) {
        auto rg = A.refsTo(t.rva);
        for (auto p = rg.first; p != rg.second; ++p) {
            if (p->kind != RK_CALL && p->kind != RK_TAIL) continue;
            const Fn* f = A.ownerAt(p->site); uint32_t k = f ? f->b : 0;
            byFn[k].first++; if (p->kind == RK_TAIL) byFn[k].second = true;
        }
    } else if (t.fn) {
        for (auto& e : A.edges) if (e.site >= t.fn->b && e.site < t.fn->e && e.kind != EK_COND) {
            const Fn* g = A.fnStart(e.target); uint32_t k = g ? g->b : e.target;
            if (IsFrameHelperName(c.name(k))) continue;   // prologue/epilogue save-restore helpers are not callees
            byFn[k].first++; if (e.kind == EK_TAIL) byFn[k].second = true;
        }
    }
    size_t sites = 0; for (auto& kv : byFn) sites += kv.second.first;
    if (a.has("--json")) {
        std::string o = "{\"module\":\"" + JEsc(c.mod) + "\",\"fn\":{\"rva\":\"" + RvaHex(t.rva) + "\",\"name\":\"" + JEsc(c.name(t.rva)) + "\"},\"" + (callers ? "callers" : "callees") + "\":[";
        bool first = true;
        for (auto& kv : byFn) {
            const Fn* f = A.fnStart(kv.first); uint32_t sz = f ? f->e - f->b : 0;
            o += first ? "" : ","; first = false;
            o += "{\"rva\":\"" + RvaHex(kv.first) + "\",\"name\":\"" + JEsc(c.name(kv.first)) + "\",\"size\":" + std::to_string(sz) + ",\"sites\":" + std::to_string(kv.second.first) + (kv.second.second ? ",\"label\":\"tail\"" : "") + "}";
        }
        o += "]}"; printf("%s\n", o.c_str()); return 0;
    }
    printf("// %s of %s  %s   %zu function(s), %zu site(s)%s\n", callers ? "callers" : "callees", c.name(t.rva).c_str(), c.modOff(t.rva).c_str(), byFn.size(), sites,
           (!callers && !t.fn) ? "  [not inside a function]" : "");
    long max = a.has("--all") ? 0 : a.num("--max", 500), n = 0;
    for (auto& kv : byFn) { if (max && n++ >= max) break;
        printf("  %s  %-44s %s  %zu site(s)%s\n", HexStr(c.va(kv.first)).c_str(), c.name(kv.first).c_str(), c.modOff(kv.first).c_str(), kv.second.first, kv.second.second ? "  [tail]" : ""); }
    if (byFn.empty()) printf("  (none)\n");
    return 0;
}

// Direct callees (down) or caller functions (up) of `fn`, deduped, frame helpers dropped.
static std::vector<uint32_t> ChildrenOf(Ctx& c, uint32_t fn, bool up) {
    std::vector<uint32_t> kids; std::set<uint32_t> dd;
    if (up) {
        auto rg = c.A->refsTo(fn);
        for (auto p = rg.first; p != rg.second; ++p) {
            if (p->kind != RK_CALL && p->kind != RK_TAIL) continue;
            const Fn* o = c.A->ownerAt(p->site); uint32_t k = o ? o->b : 0;
            if (k && dd.insert(k).second && !IsFrameHelperName(c.name(k))) kids.push_back(k);
        }
    } else {
        const Fn* f = c.A->fnStart(fn); if (!f) return kids;
        for (auto& e : c.A->edges) if (e.site >= f->b && e.site < f->e && e.kind != EK_COND && dd.insert(e.target).second && !IsFrameHelperName(c.name(e.target))) kids.push_back(e.target);
    }
    return kids;
}

// DFS pre-order node list for `calltree --json`, matching the GUI's build_cg (depth + fn{rva,name}).
static void TreeJson(Ctx& c, uint32_t fn, int depth, int maxDepth, bool up, std::set<uint32_t>& seen, std::string& o, int& budget) {
    for (uint32_t k : ChildrenOf(c, fn, up)) {
        if (budget <= 0) return;
        --budget;
        bool again = !seen.insert(k).second;
        o += ",{\"depth\":" + std::to_string(depth + 1) + ",\"fn\":{\"rva\":\"" + RvaHex(k) + "\",\"name\":\"" + JEsc(c.name(k)) + "\"},\"via\":\"\",\"seen\":" + (again ? "true" : "false") + "}";
        if (!again && depth + 1 < maxDepth) TreeJson(c, k, depth + 1, maxDepth, up, seen, o, budget);
    }
}

static void Tree(Ctx& c, uint32_t fn, int depth, int maxDepth, std::set<uint32_t>& seen, const std::string& ind) {
    const Fn* f = c.A->fnStart(fn); if (!f) return;
    std::vector<uint32_t> kids; std::set<uint32_t> dedupe;
    for (auto& e : c.A->edges) if (e.site >= f->b && e.site < f->e && e.kind != EK_COND && dedupe.insert(e.target).second) {
        if (IsFrameHelperName(c.name(e.target))) continue;   // skip prologue/epilogue save-restore helpers
        kids.push_back(e.target);
    }
    for (uint32_t k : kids) {
        bool again = !seen.insert(k).second;
        printf("%s%s%s\n", ind.c_str(), c.name(k).c_str(), again ? "  (seen)" : "");
        if (!again && depth + 1 < maxDepth) Tree(c, k, depth + 1, maxDepth, seen, ind + "  ");
    }
}

int RunCallTree(Ctx& c, const Args& a) {
    Target t; if (!PickTarget(c, a, t)) return 2;
    int d = (int)a.num("--depth", 3);
    bool up = a.has("--in");                            // caller tree (the GUI's "up" direction) vs callee tree
    if (a.has("--json")) {
        std::string root = "{\"rva\":\"" + RvaHex(t.rva) + "\",\"name\":\"" + JEsc(c.name(t.rva)) + "\"}";
        std::string o = "{\"direction\":\"" + std::string(up ? "in" : "out") + "\",\"root\":" + root + ",\"depth\":" + std::to_string(d) + ",\"nodes\":[";
        o += "{\"depth\":0,\"fn\":" + root + ",\"via\":\"\",\"seen\":false}";
        std::set<uint32_t> seen{t.rva};
        int budget = (int)a.num("--max", 120);
        TreeJson(c, t.rva, 0, d, up, seen, o, budget);
        o += "]}"; printf("%s\n", o.c_str()); return 0;
    }
    printf("// calltree %s  %s  depth %d\n%s\n", c.name(t.rva).c_str(), c.modOff(t.rva).c_str(), d, c.name(t.rva).c_str());
    std::set<uint32_t> seen{t.rva};
    Tree(c, t.rva, 0, d, seen, "  ");
    return 0;
}

int RunCallPath(Ctx& c, const Args& a) {
    if (a.pos.size() < 3) { std::cerr << "usage: reverseme callpath <module> <from> <to>\n"; return 2; }
    uint32_t x, y; if (!c.resolve(a.pos[1], x) || !c.resolve(a.pos[2], y)) return 2;
    const Fn *fx = c.A->ownerAt(x), *fy = c.A->ownerAt(y);
    if (!fx || !fy) { std::cerr << "[ERROR] both ends must be inside functions\n"; return 2; }
    std::map<uint32_t, std::vector<uint32_t>> g;
    for (auto& e : c.A->edges) if (e.kind != EK_COND) { const Fn* o = c.A->ownerAt(e.site); if (o) g[o->b].push_back(e.target); }
    std::map<uint32_t, uint32_t> prev; std::deque<uint32_t> q{fx->b}; prev[fx->b] = 0;
    while (!q.empty() && !prev.count(fy->b)) { uint32_t u = q.front(); q.pop_front(); for (uint32_t v : g[u]) if (!prev.count(v)) { prev[v] = u; q.push_back(v); } }
    if (!prev.count(fy->b)) { printf("// callpath: no static path from %s to %s\n", c.name(fx->b).c_str(), c.name(fy->b).c_str()); return 1; }
    std::vector<uint32_t> path; for (uint32_t u = fy->b; u; u = prev[u]) { path.push_back(u); if (u == fx->b) break; }
    std::reverse(path.begin(), path.end());
    printf("// callpath: %zu hop(s)\n", path.size() - 1);
    for (size_t i = 0; i < path.size(); i++) printf("  %s%s  %s\n", i ? "-> " : "   ", HexStr(c.va(path[i])).c_str(), c.name(path[i]).c_str());
    return 0;
}

}  // namespace cli
}  // namespace ppc
