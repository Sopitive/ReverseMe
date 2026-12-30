// pex/Propose.cpp -- see Propose.h.
#include "pex/Propose.h"
#include "Names.h"
#include <algorithm>
#include <map>

namespace pex {

void Normalize(std::vector<Proposal>& props) {
    std::map<uint32_t, size_t> at; std::vector<Proposal> out;
    for (auto& p : props) {
        auto it = at.find(p.rva);
        if (it == at.end()) { at[p.rva] = out.size(); out.push_back(p); continue; }
        Proposal& q = out[it->second];
        if (q.name.empty()) q.name = p.name;
        if (!p.note.empty() && q.note.find(p.note) == std::string::npos) q.note += (q.note.empty() ? "" : "\n") + p.note;
        for (auto& t : p.tags) if (std::find(q.tags.begin(), q.tags.end(), t) == q.tags.end()) q.tags.push_back(t);
    }
    std::map<std::string, int> uses; for (auto& p : out) if (!p.name.empty()) ++uses[p.name];
    for (auto& p : out) if (!p.name.empty() && uses[p.name] > 1) p.name.clear();
    props.swap(out);
}

bool Apply(const std::string& by, const std::string& modName, const std::string& path, uint64_t base,
           const std::vector<Proposal>& props, bool dry, ApplyStats& st, std::string& err) {
    std::string sha = annot::Sha256File(path);
    if (sha.empty()) { err = "cannot hash the binary; refusing to write annotations that cannot be pinned to a build"; return false; }
    const rmnames::Provider& P = rmnames::For(modName, path, base);
    auto cur = annot::Load(sha);
    std::vector<annot::Record> writes;
    for (auto& p : props) {
        const rmnames::Entry* e = P.find(p.rva);
        auto ci = cur.find(p.rva);
        annot::Record r; if (ci != cur.end()) r = ci->second;
        bool keep = e && e->by != by;                                   // somebody else's name (or an export / project label) wins
        bool nameOk = !p.name.empty() && !keep;
        if (nameOk) { auto dup = P.byLower.find(rmnames::Lower(p.name));
                      if (dup != P.byLower.end()) for (uint32_t o : dup->second) if (o != p.rva) { nameOk = false; ++st.nameClash; break; } }
        bool changed = false;
        if (nameOk && r.name != p.name) { r.name = p.name; r.by = by; r.confidence = p.confidence; r.evidence = p.evidence; changed = true; }
        if (keep && !p.name.empty()) ++st.keptName;
        for (auto& t : p.tags) if (!r.hasTag(t)) { r.tags.push_back(t); changed = true; }
        if (!p.note.empty() && (r.note.empty() || r.by == by) && r.note != p.note) { r.note = p.note; changed = true; }
        if (!changed) { ++st.same; continue; }
        if (r.by.empty()) r.by = by;
        r.rva = p.rva; r.module = modName; r.ts = annot::NowStamp();
        if (nameOk && p.name == r.name) ++st.named; else ++st.annotated;
        writes.push_back(r);
    }
    if (dry) return true;
    for (auto& r : writes) { if (!annot::Append(sha, r, err)) return false; }
    rmnames::Invalidate();
    return true;
}

} // namespace pex
