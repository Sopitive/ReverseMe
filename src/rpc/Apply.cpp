// rpc/Apply.cpp -- write the proposals into the annotation store (by=rpc). An existing real name always wins.
#include "rpc/Run.h"
#include "Names.h"

namespace rpcx {

bool ApplyNames(const Result& r, bool dryRun, ApplyStats& st, std::string& err) {
    std::string sha = annot::Sha256File(r.path); if (sha.empty()) { err = "cannot hash " + r.path; return false; }
    Img m; if (!m.load(r.path)) { err = m.err; return false; }
    const rmnames::Provider& P = rmnames::For(r.module, r.path, m.base());
    auto cur = annot::Load(sha); std::vector<annot::Record> writes;
    for (auto& n : r.names) {
        ++st.proposed;
        if (!m.sec(n.rva)) { ++st.notInImage; continue; }
        if (n.kind == "func" && !m.isExec(n.rva)) { ++st.notInImage; continue; }
        const rmnames::Entry* e = P.find(n.rva);
        auto ci = cur.find(n.rva);
        bool storeReal = ci != cur.end() && !ci->second.name.empty() && !rmnames::IsAutoName(ci->second.name);
        // a label name replaces the generic name an earlier `rpc --names --apply` wrote (by=rpc, Rpc_<id>_ClientProc<N> / _Proc<N>), never a real one
        bool genericRpc = ci != cur.end() && n.by == "label" && ci->second.by == "rpc" && ci->second.name.compare(0, 4, "Rpc_") == 0;
        if (genericRpc) storeReal = false;
        if (storeReal && ci->second.name == n.name) { ++st.same; continue; }
        bool provReal = e && !e->name.empty() && !rmnames::IsAutoName(e->name) && !(genericRpc && e->name == ci->second.name);
        if (storeReal || provReal) {
            ++st.keptExisting; if (st.keptExisting <= 3) st.examples.insert(st.examples.begin(), wa::Fmt("+0x%X keeps %s (proposed %s)", n.rva, storeReal ? ci->second.name.c_str() : e->name.c_str(), n.name.c_str()));
            continue;
        }
        annot::Record a; a.rva = n.rva; a.name = n.name; a.by = n.by; a.confidence = n.confidence; a.module = r.module; a.ts = annot::NowStamp();
        a.evidence = n.why; a.note = n.by == "label" ? "name derived from a label string of the RPC client wrapper; see docs/RPC.md" : "generic name derived from the interface id; see docs/RPC.md";
        if (n.kind == "data") a.tags.push_back("global");
        a.tags.push_back("rpc"); if (n.by == "label") a.tags.push_back("label");
        writes.push_back(a); if (writes.size() <= 4) st.examples.push_back(wa::Fmt("+0x%X %s", n.rva, n.name.c_str()));
    }
    st.written = writes.size();
    if (dryRun) return true;
    for (auto& a : writes) { std::string e2; if (!annot::Append(sha, a, e2)) { err = e2; return false; } }
    rmnames::Invalidate(); return true;
}

} // namespace rpcx
