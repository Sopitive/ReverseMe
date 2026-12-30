// rpc/Scan.cpp -- Analyze(): the whole recovery for one module.
#include "rpc/Scan.h"

namespace rpcx {

bool AnalyzeImg(const Img& m, Result& r, const ScanOpts& o) {
    size_t sl = m.path.find_last_of("/\\"); r.path = m.path; r.module = sl == std::string::npos ? m.path : m.path.substr(sl + 1);
    for (auto& kv : m.iat) { const std::string& n = kv.second; if (wa::StartsWith(n, "Rpc") || wa::StartsWith(n, "Ndr") || wa::StartsWith(n, "I_Rpc") || wa::StartsWith(n, "Ndr64")) { r.usesRpc = true; break; } }
    for (auto& sc : m.pe.sections) if ((uint64_t)sc.rawptr + sc.rawsize > m.f.size()) { r.warnings.push_back("the file is truncated: section " + std::string(sc.name) + " is cut short; interfaces in it may be missing"); break; }
    FindRpcInterfaces(m, r);
    if (o.com) FindComProxies(m, r);
    if (o.decode) DecodeInterfaces(m, r);
    if (o.calls) FindCalls(m, r);
    if (o.decode) for (auto& f : r.ifaces) if (f.kind == "com" && f.procs.empty() && f.infoRva) DecodeOne(m, f);     // proxy tables reached through NdrDllGetClassObject
    if (o.strings) FindStrings(m, r);
    ProposeNames(m, r);
    if (o.labels && o.calls) { FindLabels(m, r); JoinLabels({ &r }); }
    if (!r.ifaces.empty()) r.usesRpc = true;
    return true;
}

bool Analyze(const std::string& path, Result& r, const ScanOpts& o, std::string& err) {
    Img m; if (!m.load(path)) { err = m.err; return false; }
    return AnalyzeImg(m, r, o);
}

} // namespace rpcx
