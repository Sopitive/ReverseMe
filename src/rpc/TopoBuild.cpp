// rpc/TopoBuild.cpp -- the graph of a scan set.
#include "rpc/Topo.h"
#include <set>

namespace rpcx {

TNode& Graph::Node(const std::string& id, const std::string& type, const std::string& name) {
    auto it = ix.find(id); if (it != ix.end()) return nodes[it->second];
    TNode n; n.id = id; n.type = type; n.name = name; nodes.push_back(n); ix[id] = nodes.size() - 1; return nodes.back();
}
void Graph::Add(const std::string& kind, const std::string& from, const std::string& to, uint32_t site, uint32_t func, const std::string& fn, int opnum, const std::string& how) {
    TEdge e; e.kind = kind; e.from = from; e.to = to; e.site = site; e.func = func; e.funcName = fn; e.opnum = opnum; e.how = how; edges.push_back(e);
}
std::string IfaceNodeId(const std::string& u, unsigned a, unsigned b) { return wa::Fmt("interface:%s:%u.%u", u.c_str(), a, b); }
std::string ProcNodeId(const std::string& u, unsigned a, unsigned b, unsigned op) { return wa::Fmt("proc:%s:%u.%u#%u", u.c_str(), a, b, op); }

namespace {
// The name of the function at rva: the label / generic name this scan proposes for it, else sub_<rva>.
std::string FnName(const Result& r, uint32_t rva) {
    for (auto& n : r.names) if (n.rva == rva && n.kind == "func") return n.name;
    return wa::Fmt("sub_%X", rva);
}
const Iface* IfaceOf(const Result& r, const std::string& uuid) {
    const Iface* best = nullptr; for (auto& f : r.ifaces) if (f.uuid == uuid && f.kind != "com" && (!best || f.kind == "server")) best = &f; return best;
}
void AddProc(Graph& g, const Iface& f, const Proc& p, const std::string& iid) {
    TNode& n = g.Node(ProcNodeId(f.uuid, f.major, f.minor, p.opnum), "proc", ProcName(f, p));
    n.uuid = f.uuid; n.version = wa::Fmt("%u.%u", f.major, f.minor); n.opnum = (int)p.opnum; n.parent = iid;
    if (n.label.empty()) { n.name = p.nameSrc == "label" ? p.name : wa::Fmt("%s_Proc%u", Ident(IfaceLabel(f)).c_str(), p.opnum); if (p.nameSrc == "label") { n.label = p.name; n.aliases = p.aliases; } }
}
} // namespace

void BuildTopology(const ScanSet& S, Graph& g) {
    for (auto& row : S.rows) {
        if (!row.analysed) continue; const Result& r = row.res;
        std::string lower = wa::Lower(row.name), mid = "module:" + lower;
        bool used = false;
        for (auto& f : r.ifaces) if (f.kind != "com") used = true;
        if (!used && r.calls.empty()) continue;
        TNode& mn = g.Node(mid, "module", row.name); mn.path = row.path;
        for (auto& s : row.services) { g.Node("service:" + wa::Lower(s), "service", s); g.Add("hosted-by", mid, "service:" + wa::Lower(s)); }
        for (auto& f : r.ifaces) {
            if (f.kind == "com") continue;
            std::string iid = IfaceNodeId(f.uuid, f.major, f.minor);
            TNode& in = g.Node(iid, "interface", f.name.empty() ? IfaceLabel(f) : f.name); in.uuid = f.uuid; in.version = wa::Fmt("%u.%u", f.major, f.minor);
            if (in.endpoints.empty()) in.endpoints = Endpoints(f);
            if (f.kind == "server") g.Add("serves", mid, iid);
            for (auto& p : f.procs) {
                if (p.delegated || p.name == "-") continue;
                AddProc(g, f, p, iid);
                if (f.kind == "server" && p.serverRva) g.Add("implements", ProcNodeId(f.uuid, f.major, f.minor, p.opnum), mid, 0, p.serverRva, FnName(r, p.serverRva), (int)p.opnum);
            }
        }
        for (auto& c : r.calls) {
            if (c.uuid.empty()) continue;
            const Iface* f = IfaceOf(r, c.uuid); if (!f) continue;
            std::string iid = IfaceNodeId(f->uuid, f->major, f->minor);
            g.Node(iid, "interface", f->name.empty() ? IfaceLabel(*f) : f->name);
            std::string to = iid;
            if (c.opnum >= 0) { to = ProcNodeId(f->uuid, f->major, f->minor, c.opnum); if (!g.Find(to)) { TNode& n = g.Node(to, "proc", wa::Fmt("%s_Proc%d", Ident(IfaceLabel(*f)).c_str(), c.opnum)); n.uuid = f->uuid; n.version = wa::Fmt("%u.%u", f->major, f->minor); n.opnum = c.opnum; n.parent = iid; } }
            g.Add("calls", mid, to, c.rva, c.func, FnName(r, c.func), c.opnum, c.how);
        }
    }
    for (auto& n : g.nodes) if (n.type == "proc") { TNode& i = g.nodes[g.ix[n.parent]]; ++i.procs; if (!n.label.empty()) ++i.named; }
}

} // namespace rpcx
