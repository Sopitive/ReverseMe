// winapp/ComRun.cpp -- the `com` verb.
#include "winapp/ComOut.h"
#include "winapp/Run.h"
#include <iostream>

namespace wa {

static int Usage() {
    std::cerr << "usage: reverseme com <clsid|iid|appid|typelib|progid|name>... (--win DIR | --software HIVE [--hive SYSTEM]) [--sd] [--link] [--json] [--limit N]\n"
                 "       reverseme com --server <file> | --interfaces <text> | --defaults   (--win DIR ...)\n";
    return 2;
}

namespace {
struct Out {
    ComOpts o; W w; bool any = false;
    void cls(const ComDb& db, const ComClass& c) { any = true; if (o.json) JsonClass(w, c, db, o.sd); else TextClass(db, c, o); }
    void iface(const ComDb& db, const ComIface& f) { any = true; if (o.json) JsonIface(w, f); else TextIface(db, f, o); }
    void app(const ComApp& a) { any = true; if (o.json) JsonApp(w, a, true); else { printf("AppID %s\n", a.appId.c_str()); TextApp(a, o); for (auto& c : a.clsids) printf("    class %s\n", c.c_str()); } }
    void tl(const ComTypeLib& t) { any = true; if (o.json) JsonTypeLib(w, t); else TextTypeLib(t); }
};

void Guid(const ComDb& db, const std::string& g, Out& out) {
    bool hit = false;
    ComClass c = db.cls(g); if (c.found) { out.cls(db, c); hit = true; }
    ComClass cw = db.cls(g, "wow64"); if (cw.found && (!c.found || cw.servers.size() != c.servers.size() || (!cw.servers.empty() && !c.servers.empty() && cw.servers[0].path != c.servers[0].path))) { out.cls(db, cw); hit = true; }
    ComIface f = db.iface(g); if (f.found) { out.iface(db, f); hit = true; }
    ComApp a = db.app(g); if (a.found) { a.clsids = db.classesOfApp(g); out.app(a); hit = true; }
    ComTypeLib t = db.typeLib(g); if (t.found) { out.tl(t); hit = true; }
    if (!hit) { if (out.o.json) { out.w.obj().kv("kind", "guid").kv("guid", g).kv("found", false).end(); } else printf("%s: not found as CLSID, IID, AppID or TypeLib\n", g.c_str()); }
}

void Name(const ComDb& db, const std::string& q, Out& out) {
    ComClass p = db.progId(q); if (p.found) { out.cls(db, p); return; }
    auto cl = db.findClasses(q, out.o.limit), il = db.findInterfaces(q, out.o.limit);
    if (cl.size() == 1 && il.empty()) { out.cls(db, db.cls(cl[0])); return; }
    if (cl.empty() && il.size() == 1) { out.iface(db, db.iface(il[0])); return; }
    if (cl.empty() && il.empty()) { if (out.o.json) out.w.obj().kv("kind", "name").kv("query", q).kv("found", false).end(); else printf("%s: no class, ProgID or interface matches\n", q.c_str()); return; }
    out.any = true;
    if (out.o.json) { for (auto& id : cl) JsonClass(out.w, db.cls(id), db, out.o.sd); for (auto& id : il) JsonIface(out.w, db.iface(id)); return; }
    for (auto& id : cl) { ComClass c = db.cls(id); printf("CLSID %s  %-36s %s\n", id.c_str(), c.name.c_str(), c.servers.empty() ? "" : (c.servers[0].kind + " " + c.servers[0].path).c_str()); }
    for (auto& id : il) { ComIface f = db.iface(id); printf("IID   %s  %-36s %s\n", id.c_str(), f.name.c_str(), f.proxyDll.empty() ? "" : ("proxy " + f.proxyDll).c_str()); }
    printf("// %zu class(es), %zu interface(s); pass a CLSID/IID for the detail%s\n", cl.size(), il.size(), cl.size() >= out.o.limit || il.size() >= out.o.limit ? " (limit reached)" : "");
}
} // namespace

int RunCom(int argc, char** argv) {
    Out out; std::vector<std::string> q; std::string win, sw, sys, server, ifs; bool defaults = false;
    for (int i = 2; i < argc; ++i) { std::string a = argv[i]; auto nx = [&](std::string& d) { if (i + 1 >= argc) return false; d = argv[++i]; return true; }; std::string v;
        if (a == "--json") out.o.json = true; else if (a == "--sd") out.o.sd = true; else if (a == "--link") out.o.link = true; else if (a == "--defaults") defaults = true;
        else if (a == "--win" && nx(win)) {} else if (a == "--software" && nx(sw)) {} else if (a == "--hive" && nx(sys)) {} else if (a == "--server" && nx(server)) {} else if (a == "--interfaces" && nx(ifs)) {}
        else if (a == "--limit" && nx(v)) out.o.limit = (size_t)std::max<long long>(1, atoll(v.c_str()));
        else if (a.size() > 1 && a[0] == '-') { std::cerr << "[ERROR] com: unknown or incomplete option " << a << "\n"; return Usage(); }
        else q.push_back(a); }
    if (q.empty() && server.empty() && ifs.empty() && !defaults) return Usage();
    WinRoot wr; if (!win.empty()) { wr = FindWinRoot(win); if (!wr.ok()) { std::cerr << "[ERROR] com: not a Windows directory (no System32): " << win << "\n"; return 3; } }
    ComDb db; std::string err; if (!db.open(wr, sw, sys, err)) { std::cerr << "[ERROR] com: " << err << "\n"; return 3; }
    if (db.dirty && !out.o.json) std::cerr << "[warn] com: SOFTWARE hive has unflushed changes in its .LOG files; the newest registrations may be missing\n";
    if (out.o.json) out.w.obj().key("results").arr();
    if (!server.empty()) for (auto& id : db.classesOfServer(server, out.o.limit)) out.cls(db, db.cls(id));
    if (!ifs.empty()) for (auto& id : db.findInterfaces(ifs, out.o.limit)) out.iface(db, db.iface(id));
    if (defaults) { std::vector<std::pair<std::string, SdInfo>> d; db.machineDefaults(d); out.any = true;
        for (auto& x : d) { if (out.o.json) { out.w.obj().kv("kind", "machine-default").kv("name", x.first).kv("acl", Join(SdLines(x.second), " | ")).end(); } else { printf("%s\n", x.first.c_str()); for (auto& l : SdLines(x.second)) printf("    %s\n", l.c_str()); } } }
    for (auto& s : q) { std::string g = NormGuid(s); if (!g.empty()) Guid(db, g, out); else Name(db, s, out); }
    if (out.o.json) { out.w.end().end(); printf("%s\n", out.w.s.c_str()); }
    return out.any ? 0 : 1;
}

} // namespace wa
