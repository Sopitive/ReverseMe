#pragma once
// cls/VerbMain.h -- dispatch of `class ...` and `classes ...` (included by Cli.cpp after ClassModel.h and the Cli.cpp helpers).
#include "cls/VerbEval.h"
#include "cls/VerbList.h"

namespace clsv {

inline bool IsSub(const std::string& s) {
    static const char* k[] = { "define", "assign", "unassign", "rename", "delete", "infer", "import", "export" };
    for (auto x : k) if (s == x) return true; return false;
}

inline int SubVerb(int argc, char** argv) {
    std::string sub = argv[2]; WOpts w; ImportOpts io; bool apply = false, all = false, noNames = false, noMethods = false, rebuild = false, eval = false, auto_ = false, listMiss = false, holdout = false, useTypes = false; std::string out, minConf = "low"; long maxN = 0;
    std::vector<std::string> rest;
    for (int i = 3; i < argc; ++i) { std::string a = argv[i];
        if (sub == "infer" || sub == "export" || sub == "import") {
            auto val = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; };
            if (a == "--apply") apply = true; else if (a == "--all") all = true; else if (a == "--no-names") noNames = true; else if (a == "--no-methods") noMethods = true; else if (a == "--rebuild") rebuild = true;
            else if (a == "--evidence") { std::string v; if (!val(v)) return 1; rmcls::g_minEvidence = atoi(v.c_str()); } else if (a == "--types") useTypes = true; else if (a == "--eval") eval = true; else if (a == "--holdout") holdout = true; else if (a == "--list-misses") listMiss = true; else if (a == "--auto") auto_ = true; else if (a == "--json") { w.json = true; io.json = true; }
            else if (a == "--dry-run" || a == "-n") io.dry = true; else if (a == "--force") io.force = true; else if (a == "--names") io.names = true;
            else if (a == "--out") { if (!val(out)) return 1; } else if (a == "--min-conf") { if (!val(minConf)) return 1; } else if (a == "--by") { if (!val(io.by)) return 1; }
            else if (a == "--conf" || a == "--confidence") { if (!val(io.conf)) return 1; } else if (a == "--dll") { if (!val(w.dll)) return 1; io.dll = w.dll; }
            else if (a == "--max") { std::string v; if (!val(v)) return 1; maxN = atol(v.c_str()); }
            else if (a.size() > 1 && a[0] == '-' && a[1] == '-') { std::cerr << "[ERROR] class " << sub << ": unknown option " << a << "\n"; return 1; }
            else rest.push_back(a);
        } else rest.push_back(a); }
    if (sub != "infer" && sub != "export" && sub != "import") { if (!ParseW(argc, argv, 3, w, sub.c_str())) return 1; rest = w.pos; }
    if (rest.empty()) { std::cerr << "usage: reverseme class " << sub << " <module> ...\n"; return rmhelp::UsageHint("class"); }
    Tgt t; if (!Open(rest[0], w.dll, t)) return 2;
    if (sub != "infer" && sub != "export" && sub != "import") w.pos.erase(w.pos.begin());
    if (sub == "define") return Define(t, w);
    if (sub == "assign") return Assign(t, w);
    if (sub == "unassign") return Unassign(t, w);
    if (sub == "rename") return RenameDelete(t, w, false);
    if (sub == "delete") return RenameDelete(t, w, true);
    if (sub == "infer") { if (eval) return Eval(t, w.json, noMethods, listMiss, holdout, useTypes); return InferVerb(t, rest, apply, w.json, all, ConfRank(minConf), noNames, noMethods, rebuild, maxN, useTypes); }
    if (sub == "import") { if (rest.size() < 2) { std::cerr << "usage: reverseme class import <module> <file.json> [--dry-run] [--force] [--by WHO] [--names]\n"; return 1; } return Import(t, rest[1], io); }
    Db db = auto_ ? LiveDb(t, true, true, true) : LoadStoreDb(t.sha); std::string only = rest.size() > 1 ? rest[1] : std::string();
    if (!only.empty()) { const ClassRec* c = FindClass(db, t, only); if (!c) { std::cerr << "[ERROR] no class '" << only << "'\n"; return 4; } only = c->name; }
    std::string doc = ExportDoc(t, db, only, auto_);
    if (out.empty()) { std::cout << doc; return 0; }
    std::ofstream f(out, std::ios::binary); if (!f) { std::cerr << "[ERROR] cannot write " << out << "\n"; return 2; } f << doc;
    printf("// exported %zu class(es) to %s\n", db.classes.size(), out.c_str()); return 0;
}

}  // namespace clsv
