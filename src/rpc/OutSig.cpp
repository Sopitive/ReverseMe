// rpc/OutSig.cpp -- one-line signatures.
#include "rpc/Out.h"

namespace rpcx {

std::string ParamText(const Param& p, int index) {
    std::string a = p.attrs; // attrs already holds in/out/retval and the type attributes
    return (a.empty() ? "" : "[" + a + "] ") + p.type + (p.isRet ? "" : wa::Fmt(" a%d", index));
}

std::string ProcSig(const Proc& p, const std::string& name) {
    std::string ret = "void"; std::vector<std::string> v; int idx = 0;
    for (auto& a : p.params) {
        if (a.isRet) { ret = a.type; continue; }
        v.push_back(ParamText(a, ++idx));
    }
    std::string args = wa::Join(v, ", ");
    if (!p.undecodable.empty() && !p.ok) args = "/* not decoded: " + p.undecodable + " */";
    return ret + " " + name + "(" + args + ")";
}

std::string ProcName(const Iface& f, const Proc& p) {
    if (!p.name.empty() && p.name != "-") return p.name;
    std::string L = IfaceLabel(f);
    if (f.kind == "com") return wa::Fmt("%s::Method%u", L.c_str(), p.opnum);
    return wa::Fmt("%s_%sProc%u", L.c_str(), f.kind == "client" ? "Client" : "", p.opnum);
}

std::string Endpoints(const Iface& f) {
    std::vector<std::string> v; for (auto& e : f.endpoints) v.push_back(e.protseq + ":" + e.endpoint); return wa::Join(v, " ");
}

std::string Syntaxes(const Iface& f) {
    std::string s = f.hasNdr32 ? "NDR32" : ""; if (f.hasNdr64) s += (s.empty() ? "" : "+") + std::string("NDR64"); return s.empty() ? f.transfer : s;
}

const Iface* Find(const Result& r, const std::string& sel0) {
    std::string sel = wa::Lower(sel0); sel.erase(std::remove(sel.begin(), sel.end(), '{'), sel.end()); sel.erase(std::remove(sel.begin(), sel.end(), '}'), sel.end());
    const Iface* hit = nullptr;
    for (auto& f : r.ifaces) { if (f.uuid == sel || wa::Lower(f.name) == sel || wa::Lower(IfaceLabel(f)) == sel) return &f; }
    for (auto& f : r.ifaces) if (f.uuid.compare(0, sel.size(), sel) == 0 || (sel.size() >= 3 && wa::IContains(f.name, sel))) { if (hit) return nullptr; hit = &f; }
    return hit;
}

} // namespace rpcx
