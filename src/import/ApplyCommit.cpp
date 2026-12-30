// import/ApplyCommit.cpp -- fold the note blocks into the annotation records, then write everything.
#include "import/ApplyInt.h"
#include <fstream>
#include <sstream>

namespace rmimport {

namespace {
struct Parsed { std::vector<std::string> plain; std::vector<std::string> blocks; };   // blocks: "kind: text" (continuations joined)

Parsed ParseNote(const std::string& note, const std::string& prefix) {
    Parsed p; std::istringstream is(note); std::string line; bool inBlock = false;
    while (std::getline(is, line)) {
        if (line.compare(0, prefix.size(), prefix) == 0) { p.blocks.push_back(line.substr(prefix.size())); inBlock = true; continue; }
        if (inBlock && line.compare(0, 2, "  ") == 0) { p.blocks.back() += "\n" + line; continue; }
        inBlock = false; p.plain.push_back(line);
    }
    return p;
}

std::string CatOfBlock(const std::string& b) {
    std::string k = b.substr(0, b.find(':'));
    if (k.find("comment") != std::string::npos) return "comments";
    if (k == "bookmark") return "bookmarks";
    if (k == "proto") return "protos";
    if (k == "local" || k == "frame") return "locals";
    if (k == "function-start hint") return "funcs";
    if (k == "decorated") return "names";
    return "";
}

bool SameRec(const annot::Record& a, const annot::Record& b) {
    return a.name == b.name && a.tags == b.tags && a.note == b.note && a.confidence == b.confidence && a.evidence == b.evidence &&
           a.by == b.by && a.module == b.module;
}
}  // namespace

static void FoldBlocks(Ctx& c) {
    std::set<uint32_t> rvas;
    for (auto& [rva, m] : c.blocks) rvas.insert(rva);
    for (auto& [rva, r] : c.cur) if (r.note.find(c.prefix()) != std::string::npos) rvas.insert(rva);
    std::map<std::string, std::string> tagOf = { { "comments", c.tool + "-comment" }, { "bookmarks", c.tool + "-bookmark" },
        { "protos", c.tool + "-proto" }, { "locals", c.tool + "-locals" }, { "funcs", "function-start-hint" } };
    std::map<std::string, size_t> nNew, nSame, nGone;
    for (uint32_t rva : rvas) {
        auto wi = c.work.find(rva); auto ci = c.cur.find(rva);
        const std::string& oldNote = wi != c.work.end() ? wi->second.note : ci != c.cur.end() ? ci->second.note : std::string();
        Parsed p = ParseNote(oldNote, c.prefix());
        std::map<std::string, std::set<std::string>> oldSet; std::vector<std::string> keep;
        for (auto& b : p.blocks) { std::string cat = CatOfBlock(b); if (c.active.count(cat)) oldSet[cat].insert(b); else keep.push_back(b); }
        std::vector<std::string> fresh;
        auto bi = c.blocks.find(rva);
        if (bi != c.blocks.end()) for (auto& [cat, v] : bi->second) for (auto& b : v) {
            fresh.push_back(b);
            if (oldSet[cat].erase(b)) ++nSame[cat]; else ++nNew[cat];
        }
        for (auto& [cat, s] : oldSet) nGone[cat] += s.size();
        std::vector<std::string> all = keep;          // blocks of categories this run does not touch + the new ones, one order
        all.insert(all.end(), fresh.begin(), fresh.end());
        std::sort(all.begin(), all.end());
        std::string note; for (auto& l : p.plain) note += (note.empty() ? "" : "\n") + l;
        for (auto& b : all) note += (note.empty() ? "" : "\n") + c.prefix() + b;
        if (note == oldNote && (wi == c.work.end())) continue;
        annot::Record& w = c.rec(rva); w.note = note;
        Parsed fin = ParseNote(note, c.prefix()); std::set<std::string> cats;
        for (auto& b : fin.blocks) cats.insert(CatOfBlock(b));
        for (auto& [cat, tag] : tagOf) {
            auto it = std::find(w.tags.begin(), w.tags.end(), tag);
            if (cats.count(cat) && it == w.tags.end()) w.tags.push_back(tag);
            if (!cats.count(cat) && it != w.tags.end()) w.tags.erase(it);
        }
    }
    for (auto& cat : c.active) {
        if (cat == "names") continue;
        c.r.c(cat, "note blocks new") = nNew[cat]; c.r.c(cat, "note blocks unchanged") = nSame[cat]; c.r.c(cat, "stale blocks removed") = nGone[cat];
    }
}

static void WriteText(const std::string& path, const std::string& text) {
    annot::EnsureDir(path.substr(0, path.find_last_of('/')));
    std::ofstream f(path, std::ios::binary); f << text;
}

std::string ReportText(const Ctx& c);   // ApplyReport.cpp

bool Commit(Ctx& c, std::string& err) {
    FoldBlocks(c);
    std::vector<uint32_t> changed;
    for (auto it = c.work.begin(); it != c.work.end();) {
        auto ci = c.cur.find(it->first);
        bool empty = it->second.name.empty() && it->second.tags.empty() && it->second.note.empty();
        if ((ci == c.cur.end() && empty) || (ci != c.cur.end() && SameRec(ci->second, it->second))) { it = c.work.erase(it); continue; }
        it->second.ts = annot::NowStamp(); changed.push_back(it->first); ++it;
    }
    c.r.written = changed.size();
    std::string sh = c.e.sha.substr(0, 16);
    c.r.storePath = annot::PathForBuild(c.e.sha);
    c.r.reportPath = !c.o.reportPath.empty() ? c.o.reportPath : annot::StoreRoot() + "/" + sh + ".import-report.txt";
    c.r.enumsPath = c.e.userDir + "/" + sh + ".import-enums.h";
    if (c.o.dry) return true;
    for (uint32_t rva : changed) { std::string e; if (!annot::Append(c.e.sha, c.work[rva], e)) { err = e; return false; } }
    if (c.typesDirty) if (!types::SaveUserTypes(c.e.userDir, c.store, err)) return false;
    if (c.appliedDirty) if (!types::SaveUserApplied(c.e.userDir, c.store, err)) return false;
    if (!c.trep.enumsHeader.empty() && c.o.wants("types")) WriteText(c.r.enumsPath, "// enums of the imported database (" + c.e.srcDesc + "); the user types hold them as integer typedefs\n" + c.trep.enumsHeader);
    WriteText(c.r.reportPath, ReportText(c));
    return true;
}

} // namespace rmimport
