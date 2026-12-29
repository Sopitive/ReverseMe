// winapp/DbRpc.cpp -- wa_rpc_nodes, wa_rpc_edges (the RPC topology graph of the installation; `rpc topology`).
#include "winapp/DbWinappInt.h"
#include "rpc/Topo.h"

namespace wa {

bool DbRpc(DbCtx& c) {
    const WinappDbOpts& o = *c.o;
    rpcx::ScanSet S; std::string e;
    std::vector<std::string> pats = { c.wr.system32 }; for (auto& d : o.extraDirs) pats.push_back(d);
    if (!rpcx::ScanFiles(pats, false, o.winDir, {}, o.jobs, true, S, e)) { c.err = "rpc: " + e; return false; }
    rpcx::Graph g; rpcx::BuildTopology(S, g);
    rmsql::Stmt sn, se;
    if (!sn.prepare(c.db.get(), "INSERT OR REPLACE INTO wa_rpc_nodes VALUES(?,?,?,?,?,?,?,?,?,?,?,?)", c.err) || !se.prepare(c.db.get(), "INSERT INTO wa_rpc_edges VALUES(?,?,?,?,?,?,?,?)", c.err)) return false;
    for (auto& n : g.nodes) {
        sn.t(1, n.id).t(2, n.type).t(3, n.name).tn(4, n.uuid).tn(5, n.version); if (n.opnum >= 0) sn.i(6, n.opnum); else sn.n(6);
        sn.tn(7, n.parent).tn(8, n.label).tn(9, n.path).tn(10, n.endpoints);
        if (n.type == "interface") sn.i(11, n.procs).i(12, n.named); else sn.n(11).n(12);
        if (!sn.run(c.err)) return false; ++c.rows["wa_rpc_nodes"];
    }
    for (auto& x : g.edges) {
        se.t(1, x.kind).t(2, x.from).t(3, x.to); if (x.site) se.i(4, x.site); else se.n(4); if (x.func) se.i(5, x.func); else se.n(5);
        se.tn(6, x.funcName); if (x.opnum >= 0) se.i(7, x.opnum); else se.n(7); se.tn(8, x.how);
        if (!se.run(c.err)) return false; ++c.rows["wa_rpc_edges"];
    }
    c.note("wa_rpc: %zu node(s), %zu edge(s) from %zu module(s)", g.nodes.size(), g.edges.size(), S.rows.size());
    return c.exec("CREATE INDEX wa_rpc_edges_kind ON wa_rpc_edges(kind, dst); CREATE INDEX wa_rpc_edges_src ON wa_rpc_edges(src); CREATE INDEX wa_rpc_nodes_uuid ON wa_rpc_nodes(uuid, opnum);");
}

} // namespace wa
