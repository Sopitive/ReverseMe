// rpc/Names.cpp -- generic name proposals (never Microsoft's own names; only labels derived from the interface id).
#include "rpc/Scan.h"
#include <set>

namespace rpcx {

void ProposeNames(const Img& m, Result& r) {
    std::set<uint32_t> used; (void)m;
    auto add = [&](uint32_t rva, const std::string& n, const char* kind, const std::string& why) {
        if (!rva || !used.insert(rva).second) return; r.names.push_back({ rva, n, kind, why }); };
    for (auto& f : r.ifaces) {
        std::string L = Ident(IfaceLabel(f));
        if (f.kind == "server" || f.kind == "client") add(f.rva, L + (f.kind == "server" ? "_RpcServerInterface" : "_RpcClientInterface"), "data", "RPC interface " + f.uuid);
        if (f.kind == "com") {
            add(f.proxyVtblRva, L + "_ProxyVtbl", "data", "CInterfaceProxyVtbl of " + f.uuid); add(f.stubVtblRva, L + "_StubVtbl", "data", "CInterfaceStubVtbl of " + f.uuid);
            add(f.pfiRva, "_ProxyFileInfo", "data", "ProxyFileInfo");
        }
        add(f.infoRva, L + (f.serverLayout ? "_ServerInfo" : "_ProxyInfo"), "data", "MIDL info of " + f.uuid);
        add(f.stubDescRva, L + "_StubDesc", "data", "MIDL_STUB_DESC of " + f.uuid);
        add(f.dispRva, L + "_DispatchTable", "data", "RPC_DISPATCH_TABLE of " + f.uuid);
        add(f.routinesRva, L + "_ServerRoutineTable", "data", "server routine table of " + f.uuid);
        add(f.procFmtRva, L + "_ProcFormatString", "data", "NDR procedure format string of " + f.uuid);
        add(f.fmtOffRva, L + "_FormatStringOffsetTable", "data", "procedure offset table of " + f.uuid);
        add(f.typeFmtRva, L + "_TypeFormatString", "data", "NDR type format string of " + f.uuid);
        for (auto& p : f.procs) if (p.serverRva && r.ifaces.size()) add(p.serverRva, wa::Fmt("%s_Proc%u", L.c_str(), p.opnum), "func", "server routine of opnum " + std::to_string(p.opnum) + " of " + f.uuid);
    }
    std::map<uint32_t, std::vector<const CallSite*>> byFn;
    for (auto& c : r.calls) if (c.func && c.opnum >= 0 && !c.uuid.empty() && c.api.find("Call") != std::string::npos) byFn[c.func].push_back(&c);
    for (auto& kv : byFn) {
        if (kv.second.size() != 1) continue;                                   // a function with several calls is not a stub of one procedure
        const CallSite& c = *kv.second[0]; std::string L = "Rpc_" + c.uuid.substr(0, 8);
        for (auto& f : r.ifaces) if (f.uuid == c.uuid) { L = Ident(IfaceLabel(f)); break; }
        add(kv.first, wa::Fmt("%s_ClientProc%d", L.c_str(), c.opnum), "func", "client stub: " + c.api + " of " + c.uuid + " opnum " + std::to_string(c.opnum));
    }
}

} // namespace rpcx
