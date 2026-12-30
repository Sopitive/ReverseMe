#pragma once
// rpc/Topo.h -- `rpc topology`: one graph of services, DLLs, interfaces and procedures over a scan set (docs/RPC.md).
#include "rpc/Run.h"

namespace rpcx {

// Node types: service | module | interface | proc.  Edge kinds:
//   hosted-by   module    -> service      (rpc scan --win: the services whose image or ServiceDll is the module)
//   serves      module    -> interface    (RPC_SERVER_INTERFACE registered by / present in the module)
//   calls       module    -> proc|interface   (an NdrClientCall* site: site = the call instruction, func = the calling function)
//   implements  proc      -> module       (the server routine of the opnum: func = its RVA)
struct TNode {
    std::string id, type, name;
    std::string uuid, version, module, path, parent, label, aliases, endpoints;   // parent: the interface node of a proc; label: non-empty when the proc name came from a label string
    int opnum = -1, procs = 0, named = 0;                                // interface: procedures / procedures with a label name
};
struct TEdge {
    std::string kind, from, to, funcName, how;
    uint32_t site = 0, func = 0; int opnum = -1;
};
struct Graph {
    std::vector<TNode> nodes; std::vector<TEdge> edges; std::map<std::string, size_t> ix;
    TNode& Node(const std::string& id, const std::string& type, const std::string& name);
    const TNode* Find(const std::string& id) const { auto it = ix.find(id); return it == ix.end() ? nullptr : &nodes[it->second]; }
    void Add(const std::string& kind, const std::string& from, const std::string& to, uint32_t site = 0, uint32_t func = 0, const std::string& fn = "", int opnum = -1, const std::string& how = "");
};

struct TopoQuery { std::string iface, service, module, proc; bool allProcs = false; bool any() const { return !iface.empty() || !service.empty() || !module.empty() || !proc.empty(); } };

void BuildTopology(const ScanSet& S, Graph& g);                                 // TopoBuild.cpp
bool FilterTopology(Graph& g, const TopoQuery& q, std::string& err);            // TopoQuery.cpp: keeps the matched nodes and their neighbours across the interface
void PrintTopoText(const Graph& g, const TopoQuery& q);                         // TopoOut.cpp
void PrintTopoJson(const Graph& g);
void PrintTopoDot(const Graph& g, const TopoQuery& q);
std::string IfaceNodeId(const std::string& uuid, unsigned major, unsigned minor);
std::string ProcNodeId(const std::string& uuid, unsigned major, unsigned minor, unsigned opnum);
int RunTopology(int argc, char** argv);                                         // TopoRun.cpp

} // namespace rpcx
