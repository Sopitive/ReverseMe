// rpc/TopoOut.cpp -- text tree, JSON and Graphviz renderings of a topology.
#include "rpc/Topo.h"
#include <set>

namespace rpcx {

namespace {
std::string Svcs(const Graph& g, const std::string& mod) {
    std::vector<std::string> v; for (auto& e : g.edges) if (e.kind == "hosted-by" && e.from == mod) if (auto* s = g.Find(e.to)) v.push_back(s->name);
    return v.empty() ? "" : "  [service " + wa::Join(v, ", ") + "]";
}
std::string ModName(const Graph& g, const std::string& id) { auto* n = g.Find(id); return n ? n->name : id; }
std::string Site(const Graph& g, const TEdge& e) {
    return ModName(g, e.from) + wa::Fmt("+0x%X", e.site) + " in " + e.funcName + (e.how.find("only") != std::string::npos ? "  (opnum not recovered)" : "");
}
} // namespace

void PrintTopoText(const Graph& g, const TopoQuery& q) {
    size_t nS = 0, nM = 0, nI = 0, nP = 0, nC = 0;
    for (auto& n : g.nodes) { nS += n.type == "service"; nM += n.type == "module"; nI += n.type == "interface"; nP += n.type == "proc"; }
    for (auto& e : g.edges) nC += e.kind == "calls";
    printf("// rpc topology: %zu service(s), %zu module(s), %zu interface(s), %zu procedure(s), %zu call site(s)\n", nS, nM, nI, nP, nC);
    std::vector<const TNode*> ifs; for (auto& n : g.nodes) if (n.type == "interface") ifs.push_back(&n);
    std::sort(ifs.begin(), ifs.end(), [](const TNode* a, const TNode* b) { return a->uuid != b->uuid ? a->uuid < b->uuid : a->version < b->version; });
    for (auto* in : ifs) {
        printf("\ninterface %s v%s  %s  (%d proc(s), %d named)%s\n", in->uuid.c_str(), in->version.c_str(), in->name.c_str(), in->procs, in->named, in->endpoints.empty() ? "" : ("  " + in->endpoints).c_str());
        std::set<std::string> srv, cli;
        for (auto& e : g.edges) {
            if (e.kind == "serves" && e.to == in->id) srv.insert(e.from);
            if (e.kind == "calls") { auto* t = g.Find(e.to); if (t && (t->id == in->id || t->parent == in->id)) cli.insert(e.from); }
        }
        if (srv.empty()) printf("  served by  (no server in the scan set)\n");
        for (auto& m : srv) printf("  served by  %s%s\n", ModName(g, m).c_str(), Svcs(g, m).c_str());
        for (auto& m : cli) printf("  called by  %s%s\n", ModName(g, m).c_str(), Svcs(g, m).c_str());
        std::vector<const TNode*> ps; for (auto& n : g.nodes) if (n.type == "proc" && n.parent == in->id) ps.push_back(&n);
        std::sort(ps.begin(), ps.end(), [](const TNode* a, const TNode* b) { return a->opnum < b->opnum; });
        for (auto* p : ps) {
            std::vector<const TEdge*> calls, impl;
            for (auto& e : g.edges) { if (e.kind == "calls" && e.to == p->id) calls.push_back(&e); if (e.kind == "implements" && e.from == p->id) impl.push_back(&e); }
            if (calls.empty() && p->label.empty() && !q.allProcs) continue;
            printf("    [%3d] %s%s\n", p->opnum, p->name.c_str(), p->aliases.empty() ? "" : ("   (also " + p->aliases + ")").c_str());
            for (auto* e : calls) printf("          called from %s\n", Site(g, *e).c_str());
            for (auto* e : impl) printf("          served by   %s+0x%X %s\n", ModName(g, e->to).c_str(), e->func, e->funcName.c_str());
        }
        for (auto& e : g.edges) if (e.kind == "calls" && e.to == in->id) printf("    [  ?] called from %s\n", Site(g, e).c_str());
    }
    bool any = false;
    for (auto& n : g.nodes) if (n.type == "service") {
        if (!any) { printf("\nhosting\n"); any = true; }
        printf("  service %s\n", n.name.c_str());
        for (auto& e : g.edges) if (e.kind == "hosted-by" && e.to == n.id) {
            std::vector<std::string> sv, cl;
            for (auto& x : g.edges) { if (x.from != e.from) continue; auto* t = g.Find(x.to); if (!t) continue;
                if (x.kind == "serves") sv.push_back(t->uuid.substr(0, 8)); else if (x.kind == "calls") { std::string u = t->uuid.substr(0, 8); if (std::find(cl.begin(), cl.end(), u) == cl.end()) cl.push_back(u); } }
            printf("    +- %s%s%s\n", ModName(g, e.from).c_str(), sv.empty() ? "" : ("  serves " + wa::Join(sv, ",")).c_str(), cl.empty() ? "" : ("  calls " + wa::Join(cl, ",")).c_str());
        }
    }
}

void PrintTopoJson(const Graph& g) {
    wa::W w; w.obj().key("nodes").arr();
    for (auto& n : g.nodes) {
        w.obj().kv("id", n.id).kv("type", n.type).kv("name", n.name).kvOpt("uuid", n.uuid).kvOpt("version", n.version).kvOpt("path", n.path).kvOpt("parent", n.parent).kvOpt("label", n.label).kvOpt("aliases", n.aliases).kvOpt("endpoints", n.endpoints);
        if (n.opnum >= 0) w.kv("opnum", n.opnum); if (n.type == "interface") w.kv("procs", n.procs).kv("named", n.named); w.end();
    }
    w.end().key("edges").arr();
    for (auto& e : g.edges) {
        w.obj().kv("kind", e.kind).kv("from", e.from).kv("to", e.to); if (e.site) w.kv("site", e.site); if (e.func) w.kv("func", e.func); w.kvOpt("func_name", e.funcName);
        if (e.opnum >= 0) w.kv("opnum", e.opnum); w.kvOpt("how", e.how); w.end();
    }
    w.end().end(); printf("%s\n", w.s.c_str());
}

void PrintTopoDot(const Graph& g, const TopoQuery& q) {
    auto id = [](const std::string& s) { std::string o = "\""; for (char c : s) { if (c == '"' || c == '\\') o += '\\'; o += c; } return o + "\""; };
    std::set<std::string> shown;
    for (auto& e : g.edges) if (e.kind == "calls" || e.kind == "implements") { shown.insert(e.kind == "calls" ? e.to : e.from); }
    auto drawn = [&](const TNode& n) { return n.type != "proc" || shown.count(n.id) || !n.label.empty() || q.allProcs; };
    printf("digraph rpc_topology {\n  rankdir=LR;\n  node [fontname=\"Helvetica\", fontsize=10];\n");
    for (auto& n : g.nodes) {
        if (!drawn(n)) continue;
        const char* shape = n.type == "service" ? "box3d" : n.type == "module" ? "box" : n.type == "interface" ? "ellipse" : "plaintext";
        std::string lab = n.type == "interface" ? n.name + "\\n" + n.uuid + " v" + n.version : n.name;
        printf("  %s [shape=%s, label=\"%s\"];\n", id(n.id).c_str(), shape, lab.c_str());
        if (n.type == "proc") printf("  %s -> %s [style=dotted, arrowhead=none];\n", id(n.id).c_str(), id(n.parent).c_str());
    }
    for (auto& e : g.edges) {
        if (!g.Find(e.from) || !g.Find(e.to)) continue;
        const TNode* pn = e.kind == "calls" ? g.Find(e.to) : e.kind == "implements" ? g.Find(e.from) : nullptr;
        if (pn && !drawn(*pn)) continue;
        std::string lab = e.kind; if (e.kind == "calls" && e.site) lab += wa::Fmt(" +0x%X", e.site); if (e.kind == "implements") lab += wa::Fmt(" +0x%X", e.func);
        printf("  %s -> %s [label=\"%s\"%s];\n", id(e.from).c_str(), id(e.to).c_str(), lab.c_str(), e.kind == "hosted-by" ? ", style=dashed" : "");
    }
    printf("}\n");
}

} // namespace rpcx
