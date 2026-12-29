// import/ApplyCore.cpp -- Report helpers and the Apply() driver.
#include "import/ApplyInt.h"

namespace rmimport {

size_t& Report::c(const std::string& cat, const std::string& name) {
    for (auto& k : cats) if (k.first == cat) {
        for (auto& p : k.second) if (p.first == name) return p.second;
        k.second.push_back({ name, 0 }); return k.second.back().second;
    }
    cats.push_back({ cat, {} }); cats.back().second.push_back({ name, 0 }); return cats.back().second.back().second;
}

void Report::why(const std::string& cat, const std::string& reason, const std::string& line) {
    ++reasons[cat + ": " + reason];
    if (lines.size() < 400000) lines.push_back(cat + ": " + reason + ": " + line);
}

std::string Hex(uint32_t v) { char b[16]; snprintf(b, sizeof b, "0x%X", v); return b; }

annot::Record& Ctx::rec(uint32_t rva) {
    auto it = work.find(rva);
    if (it != work.end()) return it->second;
    annot::Record r; auto ci = cur.find(rva);
    if (ci != cur.end()) r = ci->second;
    else { r.rva = rva; r.by = by; r.confidence = o.conf; r.module = e.module; r.evidence = evidence(); }
    return work.emplace(rva, r).first->second;
}

int Apply(const Doc& d, const Opts& o, const Env& e, Report& r, std::string& err) {
    Ctx c(d, o, e, r);
    c.tool = d.tool.empty() ? "file" : d.tool;
    c.by = !o.by.empty() ? o.by : (d.tool.empty() || d.tool == "file") ? "import" : d.tool;
    c.cur = annot::Load(e.sha);
    // categories this run rewrites: asked for AND present in the document
    auto has = [&](const char* part, bool nonEmpty) { return d.parts.count(part) || nonEmpty; };
    if (o.wants("names") && has("names", !d.names.empty())) c.active.insert("names");
    if (o.wants("comments") && has("comments", !d.comments.empty())) c.active.insert("comments");
    if (o.wants("bookmarks") && has("bookmarks", !d.bookmarks.empty())) c.active.insert("bookmarks");
    bool anyProto = false, anyLocal = false;
    for (auto& f : d.funcs) { anyProto |= f.hasProto; anyLocal |= !f.locals.empty() || !f.frame.empty(); }
    if (o.wants("protos") && has("protos", anyProto)) c.active.insert("protos");
    if (o.wants("locals") && has("locals", anyLocal)) c.active.insert("locals");
    if (o.wants("funcs") && has("funcs", !d.funcs.empty())) c.active.insert("funcs");
    std::string uerr;
    if (!types::LoadUserStore(e.userDir, e.sha, c.store, uerr)) { err = "user types: " + uerr; return 2; }
    c.store.module = e.module;
    if (o.wants("names") && !d.names.empty()) PhaseNames(c);
    if (o.wants("types") || o.wants("protos")) if (!PhaseTypes(c, err)) return 2;
    if (o.wants("protos")) PhaseProtos(c);
    PhaseNotes(c);
    return Commit(c, err) ? 0 : 2;
}

} // namespace rmimport
