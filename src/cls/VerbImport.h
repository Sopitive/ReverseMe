#pragma once
// cls/VerbImport.h -- `class import <module> <file.json> [--dry-run] [--force] [--by WHO] [--names]`.
#include "cls/VerbIo.h"

namespace clsv {

struct ImportOpts { bool dry = false, force = false, json = false, names = false; std::string by = "import", conf = "med", dll; };

inline int Import(Tgt& t, const std::string& file, const ImportOpts& o) {
    std::ifstream f(file, std::ios::binary); if (!f) { std::cerr << "[ERROR] cannot read " << file << "\n"; return 2; }
    std::ostringstream ss; ss << f.rdbuf(); rmjson::Value doc; std::string err;
    if (!rmjson::Parse(ss.str(), doc, err)) { std::cerr << "[ERROR] " << file << ": not JSON (" << err << ")\n"; return 2; }
    std::string fmt = JStr(doc["format"]); if (!fmt.empty() && fmt != "rm-classes-v1" && fmt != "rm-import-v1") { std::cerr << "[ERROR] unknown format '" << fmt << "'\n"; return 2; }
    std::string sha = JStr(doc["input_sha256"]);
    if (!sha.empty() && rmnames::Lower(sha) != rmnames::Lower(t.sha) && !o.force) { std::cerr << "[ERROR] the file is for another build (sha " << sha.substr(0, 16) << " vs " << t.sha.substr(0, 16) << "); --force imports anyway\n"; return 5; }
    if (!doc["classes"].isArr()) { std::cerr << "[ERROR] no \"classes\" array in " << file << "\n"; return 2; }
    Db cur = LoadStoreDb(t.sha); std::vector<std::string> lines; size_t nc = 0, nm = 0, kept = 0, bad = 0, nn = 0; std::string ts = StampNow(); std::vector<std::pair<uint32_t, std::string>> nameWrites;
    for (const rmjson::Value& cv : doc["classes"].a) {
        std::string name = JStr(cv["name"]); if (!GoodClassName(name)) { ++bad; continue; }
        ClassRec c; c.name = name; c.kind = JStr(cv["kind"]).empty() ? "class" : JStr(cv["kind"]); c.src = "import"; c.conf = o.conf; c.by = o.by; c.note = JStr(cv["note"]); c.ts = ts;
        if (cv["bases"].isArr()) { c.basesSet = true; for (auto& b : cv["bases"].a) { std::string bn = b.isStr() ? b.s : JStr(b["name"]); if (!bn.empty()) c.bases.push_back(bn); } }
        if (cv["vtables"].isArr()) for (auto& v : cv["vtables"].a) { uint64_t r = JNum(v); if (r) c.vtables.push_back(rmnames::VaToRva(r, t.base)); }
        c.size = (uint32_t)JNum(cv["size"]);
        auto ex = cur.classes.find(name);
        if (ex == cur.classes.end() || o.force || !ex->second.user) { lines.push_back(EmitClass("define", c, t.module)); ++nc; } else ++kept;
        const rmjson::Value& ml = Pick(cv, { "methods", "members", "functions" });
        if (!ml.isArr()) continue;
        for (const rmjson::Value& mv : ml.a) {
            const rmjson::Value& a = Pick(mv, { "rva", "start", "fn", "address", "ea" }); if (a.isNull()) { ++bad; continue; }
            Member m; m.fn = rmnames::VaToRva(JNum(a), t.base); m.cls = name; m.by = o.by; m.src = "import"; m.ts = ts;
            std::string rs = JStr(Pick(mv, { "role", "kind" })); int sl = -1; if (!ParseRole(rs, m.role, sl)) m.role = Role::Unknown; m.slot = sl;
            const rmjson::Value& sv = Pick(mv, { "slot", "index", "vindex" }); if (sv.isNum()) m.slot = (int)sv.n;
            if (m.role == Role::Unknown && (mv["virtual"].type == rmjson::Type::Bool && mv["virtual"].b)) m.role = Role::Virtual;
            m.vt = (uint32_t)(JNum(mv["vtable"]) ? rmnames::VaToRva(JNum(mv["vtable"]), t.base) : 0); m.conf = JStr(mv["confidence"]).empty() ? o.conf : JStr(mv["confidence"]);
            bool dupe = false; for (const Member* x : cur.of(name, true)) if (x->fn == m.fn && x->user) dupe = true;
            if (dupe && !o.force) { ++kept; continue; }
            lines.push_back(EmitMember("set", m, t.module)); ++nm;
            std::string nmx = JStr(mv["name"]); if (o.names && !nmx.empty() && !t.P->find(m.fn)) nameWrites.push_back({ m.fn, nmx });
        }
    }
    if (!o.dry) {
        if (!lines.empty() && !AppendLines(t.sha, lines, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; }
        for (auto& w : nameWrites) { if (!SetName(t, w.first, w.second, "class import", false, err)) { std::cerr << "[ERROR] " << err << "\n"; return 2; } ++nn; }
    } else nn = nameWrites.size();
    if (o.json) { std::cout << "{\"ok\":true,\"dry_run\":" << (o.dry ? "true" : "false") << ",\"classes\":" << nc << ",\"members\":" << nm << ",\"kept\":" << kept << ",\"skipped\":" << bad << ",\"names\":" << nn << "}\n"; return 0; }
    printf("// %s %zu class record(s), %zu member record(s)%s; %zu existing user entr%s kept, %zu skipped\n", o.dry ? "would import" : "imported", nc, nm, o.names ? (", " + std::to_string(nn) + " name(s)").c_str() : "", kept, kept == 1 ? "y" : "ies", bad);
    return 0;
}

}  // namespace clsv
