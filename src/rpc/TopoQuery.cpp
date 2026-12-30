// rpc/TopoQuery.cpp -- --iface / --service / --module / --proc: the matched nodes and their counterparts across the interface.
#include "rpc/Topo.h"
#include <set>

namespace rpcx {

namespace {
bool Match(const std::string& hay, const std::string& want) {            // exact (case-insensitive) or, for 3+ characters, a substring
    std::string h = wa::Lower(hay), w = wa::Lower(want); return h == w || (w.size() >= 3 && h.find(w) != std::string::npos);
}
bool UuidMatch(const TNode& n, std::string w) {
    w = wa::Lower(w); w.erase(std::remove(w.begin(), w.end(), '{'), w.end()); w.erase(std::remove(w.begin(), w.end(), '}'), w.end());
    return !n.uuid.empty() && (n.uuid == w || (w.size() >= 4 && n.uuid.compare(0, w.size(), w) == 0));
}
} // namespace

bool FilterTopology(Graph& g, const TopoQuery& q, std::string& err) {
    if (!q.any()) return true;
    std::set<std::string> mods, ifaces, svcs, procs;
    bool exactMod = false; for (auto& n : g.nodes) if (n.type == "module" && !q.module.empty() && wa::Lower(n.name) == wa::Lower(q.module)) exactMod = true;
    for (auto& n : g.nodes) {
        if (n.type == "module" && !q.module.empty() && (exactMod ? wa::Lower(n.name) == wa::Lower(q.module) : Match(n.name, q.module))) mods.insert(n.id);
        if (n.type == "service" && !q.service.empty() && Match(n.name, q.service)) svcs.insert(n.id);
        if (n.type == "interface" && !q.iface.empty() && (UuidMatch(n, q.iface) || Match(n.name, q.iface))) ifaces.insert(n.id);
        if (n.type == "proc" && !q.proc.empty() && Match(n.name, q.proc)) { procs.insert(n.id); ifaces.insert(n.parent); }
    }
    for (auto& e : g.edges) if (e.kind == "hosted-by" && svcs.count(e.to)) mods.insert(e.from);
    if (mods.empty() && ifaces.empty() && svcs.empty()) { err = "nothing in the scan matches the query"; return false; }
    for (auto& e : g.edges) {                                         // interfaces of the seed modules
        if (!mods.count(e.from)) continue;
        if (e.kind == "serves") ifaces.insert(e.to);
        else if (e.kind == "calls") { const TNode* t = g.Find(e.to); if (t) ifaces.insert(t->type == "proc" ? t->parent : t->id); }
    }
    for (auto& e : g.edges) {                                         // the other side of those interfaces
        if (e.kind == "serves" && ifaces.count(e.to)) mods.insert(e.from);
        if (e.kind == "calls") { const TNode* t = g.Find(e.to); if (t && ifaces.count(t->type == "proc" ? t->parent : t->id)) mods.insert(e.from); }
    }
    for (auto& e : g.edges) if (e.kind == "hosted-by" && mods.count(e.from)) svcs.insert(e.to);
    Graph o;
    auto keepProc = [&](const TNode& n) { return procs.empty() || procs.count(n.id); };
    for (auto& n : g.nodes) {
        bool keep = (n.type == "module" && mods.count(n.id)) || (n.type == "service" && svcs.count(n.id)) || (n.type == "interface" && ifaces.count(n.id)) || (n.type == "proc" && ifaces.count(n.parent) && keepProc(n));
        if (keep) { o.nodes.push_back(n); o.ix[n.id] = o.nodes.size() - 1; }
    }
    for (auto& e : g.edges) if (o.ix.count(e.from) && o.ix.count(e.to)) o.edges.push_back(e);
    g = std::move(o); return true;
}

} // namespace rpcx
