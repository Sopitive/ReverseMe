// rpc/RegJoin.cpp -- interface names from the offline registry (HKLM\\SOFTWARE\\Classes\\Interface\\{IID}) for proxies without a name table.
#include "rpc/Run.h"
#include "winapp/ComDb.h"

namespace rpcx {

size_t JoinRegistryNames(Result& r, const std::string& winDir) {
    wa::WinRoot wr = wa::FindWinRoot(winDir); wa::ComDb db; std::string err; size_t n = 0;
    if (!wr.ok() || !db.open(wr, "", "", err)) { r.warnings.push_back("registry names unavailable: " + (err.empty() ? "not a Windows directory" : err)); return 0; }
    for (auto& f : r.ifaces) {
        if (f.kind != "com" || !f.name.empty()) continue;
        wa::ComIface ci = db.iface("{" + f.uuid + "}");
        if (ci.found && !ci.name.empty()) { f.name = ci.name; f.nameSrc = "registry"; ++n; }
    }
    return n;
}

} // namespace rpcx
