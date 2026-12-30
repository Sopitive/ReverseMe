// winapp/RegCmds.cpp -- the subcommands of the `reg` verb (ls, get, tree, find).
#include "winapp/RegCmds.h"
#include "winapp/RegSd.h"
#include "winapp/WaJson.h"
#include "winapp/WaPath.h"
#include <fstream>
#include <iostream>

namespace wa {

namespace {

void ValueJson(W& w, const RegValue& v, bool raw) {
    w.obj().kv("name", v.name.empty() ? "(Default)" : v.name).kv("type", v.typeName()).kv("data", raw && v.type == REG_BINARY ? Hex(0) : v.display());
    if (v.type == REG_BINARY || raw) { std::string h; for (uint8_t b : v.data) h += Fmt("%02x", b); w.kv("hex", h); }
    if (v.type == REG_MULTI_SZ) { w.key("items").arr(); for (auto& s : v.multi()) w.val(s); w.end(); }
    w.kv("size", v.data.size()).end();
}

std::string Full(const RegValue& v, bool raw) {
    if (v.type != REG_BINARY && !raw) return v.display();
    size_t n = raw ? v.data.size() : std::min<size_t>(v.data.size(), 64);
    std::string o; for (size_t i = 0; i < n; ++i) { if (i % 16 == 0) o += (i ? "\n      " : "") + Fmt("%04zx  ", i); o += Fmt("%02x ", v.data[i]); }
    if (v.data.empty()) return "(empty)";
    if (n < v.data.size()) o += Fmt("\n      ... %zu more byte(s); --raw shows all", v.data.size() - n);
    return "\n      " + o;
}

int Ls(RegCtx& c, const std::string& path) {
    Hive::Key k = path.empty() ? c.h.root() : c.h.find(path);
    if (k == Hive::kNone) { std::cerr << "[ERROR] reg: no such key: " << path << "\n"; return 3; }
    auto subs = c.h.subkeys(k); auto vals = c.h.values(k);
    if (c.json) { W w; w.obj().kv("key", path).kv("last_write", FileTimeStr(c.h.lastWrite(k))).key("subkeys").arr();
        for (auto s : subs) w.obj().kv("name", c.h.name(s)).kv("subkeys", c.h.subkeyCount(s)).kv("last_write", FileTimeStr(c.h.lastWrite(s))).end();
        w.end().key("values").arr(); for (auto& v : vals) ValueJson(w, v, c.raw); w.end().end(); printf("%s\n", w.s.c_str()); return 0; }
    printf("%s\\%s   (last written %s)\n", c.h.hiveName.c_str(), path.c_str(), FileTimeStr(c.h.lastWrite(k)).c_str());
    for (auto s : subs) printf("  [key]   %-44s %zu subkeys  %s\n", c.h.name(s).c_str(), c.h.subkeyCount(s), FileTimeStr(c.h.lastWrite(s)).c_str());
    for (auto& v : vals) printf("  [value] %-30s %-13s %s\n", v.name.empty() ? "(Default)" : v.name.c_str(), v.typeName(), Full(v, c.raw).c_str());
    printf("// %zu subkey(s), %zu value(s)\n", subs.size(), vals.size());
    return 0;
}

int Get(RegCtx& c, const std::string& path, const std::string& name, bool all) {
    Hive::Key k = c.h.find(path);
    if (k == Hive::kNone) { std::cerr << "[ERROR] reg: no such key: " << path << "\n"; return 3; }
    std::vector<RegValue> vs; if (all) vs = c.h.values(k); else { RegValue v; if (!c.h.value(k, name == "(Default)" ? "" : name, v)) { std::cerr << "[ERROR] reg: no value '" << name << "' under " << path << "\n"; return 3; } vs.push_back(v); }
    if (c.json) { W w; w.arr(); for (auto& v : vs) ValueJson(w, v, c.raw); w.end(); printf("%s\n", w.s.c_str()); return 0; }
    for (auto& v : vs) printf("%s = [%s] %s\n", v.name.empty() ? "(Default)" : v.name.c_str(), v.typeName(), Full(v, c.raw).c_str());
    return 0;
}

void Tree(RegCtx& c, Hive::Key k, int depth, int maxd, std::string indent, size_t& n, size_t lim) {
    if (n >= lim) return;
    for (auto s : c.h.subkeys(k)) { if (n++ >= lim) return; printf("%s%s  (%zu)\n", indent.c_str(), c.h.name(s).c_str(), c.h.subkeyCount(s)); if (depth + 1 < maxd) Tree(c, s, depth + 1, maxd, indent + "  ", n, lim); }
}

int Find(RegCtx& c, const std::string& text, const std::string& under, bool keys, bool vals, bool data, size_t lim) {
    Hive::Key from = under.empty() ? c.h.root() : c.h.find(under);
    if (from == Hive::kNone) { std::cerr << "[ERROR] reg: no such key: " << under << "\n"; return 3; }
    if (!keys && !vals && !data) keys = vals = data = true;
    size_t n = 0; W w; if (c.json) w.arr();
    c.h.walk(from, [&](Hive::Key k) {
        std::string p = c.h.path(k); bool hit = keys && IContains(c.h.name(k), text);
        if (hit) { ++n; if (c.json) w.obj().kv("kind", "key").kv("key", p).end(); else printf("[key]   %s\n", p.c_str()); }
        if (vals || data) for (auto& v : c.h.values(k)) {
            bool vh = vals && IContains(v.name, text), dh = data && (v.isString() || v.type == REG_MULTI_SZ) && IContains(v.str(), text);
            if (!vh && !dh) continue; ++n;
            if (c.json) w.obj().kv("kind", "value").kv("key", p).kv("name", v.name).kv("type", v.typeName()).kv("data", v.display()).end();
            else printf("[value] %s : %s = %s\n", p.c_str(), v.name.empty() ? "(Default)" : v.name.c_str(), v.display().c_str());
            if (n >= lim) return false;
        }
        return n < lim; });
    if (c.json) { w.end(); printf("%s\n", w.s.c_str()); } else printf("// %zu hit(s)%s\n", n, n >= lim ? " (limit reached)" : "");
    return n ? 0 : 1;
}
} // namespace

int RegLs(RegCtx& c, const std::string& p) { return Ls(c, p); }
int RegGet(RegCtx& c, const std::string& p, const std::string& n, bool all) { return Get(c, p, n, all); }
int RegFind(RegCtx& c, const std::string& t, const std::string& u, bool k, bool v, bool d, size_t l) { return Find(c, t, u, k, v, d, l); }
int RegTree(RegCtx& c, const std::string& p, int maxd, size_t lim) {
    Hive::Key k = p.empty() ? c.h.root() : c.h.find(p); if (k == Hive::kNone) { std::cerr << "[ERROR] reg: no such key: " << p << "\n"; return 3; }
    size_t n = 0; Tree(c, k, 0, maxd, "", n, lim); printf("// %zu key(s)\n", n); return 0;
}

} // namespace wa
