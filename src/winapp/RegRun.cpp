// winapp/RegRun.cpp -- the `reg` verb: argument parsing, hive selection, info and sd.
#include "winapp/RegCmds.h"
#include "winapp/RegSd.h"
#include "winapp/WaJson.h"
#include "winapp/WaPath.h"
#include "winapp/Run.h"
#include <iostream>

namespace wa {

static int Usage() {
    std::cerr << "usage: reverseme reg <hive-file | SYSTEM|SOFTWARE|... --win DIR> info | ls [key] | tree [key] [--depth N] | get <key> [value] | find <text> [--under KEY] [--keys|--values|--data]\n"
                 "                     | sd <key> <value> [--com|--service]        (options: --json, --raw, --limit N)\n";
    return 2;
}

static int Info(RegCtx& c) {
    const Hive& h = c.h;
    if (c.json) { W w; w.obj().kv("file", h.filePath).kv("root", h.hiveName).kv("bytes", h.bytes()).kv("dirty", h.dirty).kv("sequence_primary", (long long)h.seq1).kv("sequence_secondary", (long long)h.seq2)
                       .kv("last_written", FileTimeStr(h.stamp)).kv("root_subkeys", h.subkeyCount(h.root())).end(); printf("%s\n", w.s.c_str()); return 0; }
    printf("%s\n  root key       %s\n  size           %zu bytes\n  last written   %s\n  sequence       %u / %u%s\n  root subkeys   %zu\n", h.filePath.c_str(), h.hiveName.c_str(), h.bytes(),
           FileTimeStr(h.stamp).c_str(), h.seq1, h.seq2, h.dirty ? "  DIRTY: recent writes live in the .LOG1/.LOG2 files and are not applied" : "  (clean)", h.subkeyCount(h.root()));
    return 0;
}

static int Sd(RegCtx& c, const std::string& key, const std::string& val, SdKind kind) {
    Hive::Key k = c.h.find(key); RegValue v;
    if (k == Hive::kNone || !c.h.value(k, val, v)) { std::cerr << "[ERROR] reg sd: no value '" << val << "' under " << key << "\n"; return 3; }
    SdInfo sd = DecodeSd(v.data, kind);
    if (!sd.ok) { std::cerr << "[ERROR] reg sd: " << sd.err << "\n"; return 3; }
    if (c.json) { W w; w.obj().kv("owner", sd.owner).kv("group", sd.group).key("dacl").arr();
        for (auto& a : sd.dacl) w.obj().kv("type", a.type).kv("sid", a.sid).kvOpt("who", a.who).kv("mask", (long long)a.mask).kv("rights", a.rights).end(); w.end().end(); printf("%s\n", w.s.c_str()); return 0; }
    for (auto& l : SdLines(sd)) printf("%s\n", l.c_str());
    return 0;
}

int RunReg(int argc, char** argv) {
    RegCtx c; std::string spec = argv[2], win, cmd, hostFile; std::vector<std::string> pos; std::string under; int depth = 2; size_t limit = 200;
    bool keys = false, vals = false, data = false; SdKind kind = SdKind::Generic;
    for (int i = 3; i < argc; ++i) { std::string a = argv[i];
        if (a == "--json") c.json = true; else if (a == "--raw") c.raw = true; else if (a == "--keys") keys = true; else if (a == "--values") vals = true; else if (a == "--data") data = true;
        else if (a == "--com") kind = SdKind::Com; else if (a == "--service") kind = SdKind::Service;
        else if (a == "--win" && i + 1 < argc) win = argv[++i]; else if (a == "--under" && i + 1 < argc) under = argv[++i];
        else if (a == "--depth" && i + 1 < argc) depth = atoi(argv[++i]); else if (a == "--limit" && i + 1 < argc) limit = (size_t)atol(argv[++i]);
        else if (a.size() > 1 && a[0] == '-' && a != "-") { std::cerr << "[ERROR] reg: unknown or incomplete option " << a << "\n"; return Usage(); }
        else pos.push_back(a); }
    if (pos.empty()) return Usage();
    cmd = pos[0];
    std::string file = ResolveCI(spec);
    if (file.empty() || spec.find('/') == std::string::npos) {
        WinRoot wr = win.empty() ? WinRoot() : FindWinRoot(win);
        if (!win.empty() && !wr.ok()) { std::cerr << "[ERROR] reg: not a Windows directory (no System32): " << win << "\n"; return 3; }
        std::string byName = wr.Hive(spec); if (!byName.empty()) file = byName;
    }
    if (file.empty()) { std::cerr << "[ERROR] reg: cannot find hive '" << spec << "' (give a file, or a hive name with --win DIR)\n"; return 3; }
    std::string err; if (!c.h.open(file, err)) { std::cerr << "[ERROR] reg: " << err << "\n"; return 3; }
    if (c.h.dirty && !c.json) std::cerr << "[warn] reg: hive has unflushed changes in its .LOG files (primary/secondary sequence differ); newest writes are not visible\n";
    auto arg = [&](size_t i) { return i < pos.size() ? pos[i] : std::string(); };
    if (cmd == "info") return Info(c);
    if (cmd == "ls" || cmd == "dir") return RegLs(c, arg(1));
    if (cmd == "tree") return RegTree(c, arg(1), depth, limit);
    if (cmd == "get" && pos.size() >= 2) return RegGet(c, arg(1), arg(2), pos.size() < 3);
    if (cmd == "find" && pos.size() >= 2) return RegFind(c, arg(1), under, keys, vals, data, limit);
    if (cmd == "sd" && pos.size() >= 3) return Sd(c, arg(1), arg(2), kind);
    return Usage();
}

} // namespace wa
