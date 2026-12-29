// EmitBytesSel.cpp — which functions `emit --bytes*` keeps as original machine code: an explicit list,
// the verdicts of tools/emit/equiv.py (jsonl), a `ledger_v` export, or everything (docs/EMIT.md).
#include "EmitBytes.h"
#include "EmitUtil.h"
#include <fstream>
#include <sstream>

namespace emitall {

// equiv.py's classes -> a verdict (the SQL layer's EquivVerdict, plus `fault`)
std::string EquivVerdictOf(const std::string& c) {
    if (c == "eq") return "equivalent";
    if (!c.empty() && c[0] == '~') return "equivalent-soft";
    if (c == "uncheckable") return "uncheckable";
    if (c == "nounit" || c == "nocompile" || c == "noload") return "not-run";
    if (c.rfind("fault", 0) == 0) return "fault";
    return "differs";
}

namespace {

std::set<std::string> SplitSet(const std::string& s) {
    std::set<std::string> o; std::string cur;
    for (char ch : s + ",") { if (ch == ',' || ch == ' ') { if (!cur.empty()) o.insert(cur); cur.clear(); } else cur += ch; }
    return o;
}

bool Number(const std::string& s, uint64_t& v) {
    if (s.empty()) return false;
    char* e = nullptr; v = strtoull(s.c_str(), &e, 0);
    return e && *e == 0;
}
uint32_t ToRva(const Ctx& c, uint64_t v) { return (uint32_t)(c.base && v >= c.base ? v - c.base : v); }

// a function named by an address or a stored name
bool Resolve(const Ctx& c, const std::string& tok, const std::map<std::string, uint32_t>& byName, uint32_t& rva) {
    bool hex0x = tok.size() > 2 && tok[0] == '0' && (tok[1] == 'x' || tok[1] == 'X');
    if (hex0x || (tok.size() >= 5 && tok.find_first_not_of("0123456789abcdefABCDEF") == std::string::npos)) {
        rva = ToRva(c, strtoull(tok.c_str(), nullptr, 16)); return true;
    }
    auto it = byName.find(tok);
    if (it == byName.end()) return false;
    rva = it->second; return true;
}

std::vector<std::string> Lines(const std::string& path) {
    std::vector<std::string> v; std::ifstream f(path); std::string l;
    while (std::getline(f, l)) v.push_back(l);
    return v;
}

// "key": value in one jsonl line (json.dumps writes a space after the colon; JsonField expects none)
std::string Fld(const std::string& l, const char* key) {
    std::string k = std::string("\"") + key + "\"";
    size_t p = l.find(k);
    if (p == std::string::npos) return {};
    p = l.find(':', p + k.size());
    if (p == std::string::npos) return {};
    ++p; while (p < l.size() && (l[p] == ' ' || l[p] == '\t')) ++p;
    if (p < l.size() && l[p] == '"') {
        std::string v;
        for (size_t i = p + 1; i < l.size() && l[i] != '"'; ++i) { if (l[i] == '\\' && i + 1 < l.size()) ++i; v += l[i]; }
        return v;
    }
    size_t e = l.find_first_of(",} \t", p);
    return l.substr(p, e == std::string::npos ? std::string::npos : e - p);
}

// jsonl, or csv / tsv with a header line, as rows of column -> text
std::vector<std::map<std::string, std::string>> ReadRows(const std::string& path, std::string& err) {
    std::vector<std::map<std::string, std::string>> rows;
    auto ls = Lines(path);
    if (ls.empty()) { err = "cannot read " + path; return rows; }
    size_t first = 0; while (first < ls.size() && ls[first].find_first_not_of(" \t\r") == std::string::npos) ++first;
    if (first < ls.size() && ls[first].find_first_not_of(" \t") != std::string::npos && ls[first][ls[first].find_first_not_of(" \t")] == '[') {
        std::string all; for (auto& l : ls) all += l + "\n";   // `sql --json`: one array of flat objects
        for (size_t a = all.find('{'); a != std::string::npos; a = all.find('{', a + 1)) {
            size_t e = all.find('}', a); if (e == std::string::npos) break;
            std::string o = all.substr(a, e - a + 1); std::map<std::string, std::string> r;
            for (const char* k : { "rva", "cls", "class", "verdict", "status", "equiv_class", "equivalent", "name" }) { std::string v = Fld(o, k); if (v != "null" && !v.empty()) r[k] = v; }
            rows.push_back(r); a = e;
        }
        return rows;
    }
    if (first < ls.size() && ls[first].find_first_not_of(" \t") != std::string::npos && ls[first][ls[first].find_first_not_of(" \t")] == '{') {
        for (auto& l : ls) {
            if (l.empty() || l[0] != '{') continue;
            std::map<std::string, std::string> r;
            for (const char* k : { "rva", "cls", "class", "verdict", "status", "equiv_class", "equivalent", "name" }) { std::string v = Fld(l, k); if (!v.empty()) r[k] = v; }
            rows.push_back(r);
        }
        return rows;
    }
    if (first >= ls.size()) return rows;
    char sep = ls[first].find('\t') != std::string::npos ? '\t' : ',';
    std::vector<std::string> head = SplitTab(ls[first], sep);
    for (size_t i = first + 1; i < ls.size(); ++i) {
        if (ls[i].empty()) continue;
        auto f = SplitTab(ls[i], sep); std::map<std::string, std::string> r;
        for (size_t k = 0; k < head.size() && k < f.size(); ++k) {
            std::string v = f[k]; while (!v.empty() && (v.back() == '\r' || v.back() == '"')) v.pop_back();
            if (!v.empty() && v[0] == '"') v.erase(0, 1);
            std::string h = head[k]; while (!h.empty() && (h.back() == '\r' || h.back() == '"')) h.pop_back();
            if (!h.empty() && h[0] == '"') h.erase(0, 1);
            r[h] = v;
        }
        rows.push_back(r);
    }
    return rows;
}

} // namespace

bool SelectBytes(const Ctx& c, const BytesSelect& s, std::map<uint32_t, std::string>& out, std::string& err) {
    auto add = [&](uint32_t r, const std::string& why) { std::string& w = out[r]; if (w.find(why) == std::string::npos) w += (w.empty() ? "" : ";") + why; };
    std::map<std::string, uint32_t> byName;
    for (auto& [r, n] : c.names) byName.emplace(n, r);
    std::set<uint32_t> known;
    for (auto& f : c.functions) known.insert(f.begin);
    if (s.all) for (uint32_t r : known) add(r, "all");
    for (auto& item : s.list) {
        std::vector<std::string> toks;
        std::ifstream f(item);
        if (f.good() && item.find_first_not_of("0123456789abcdefABCDEFxX") != std::string::npos && item.find(',') == std::string::npos) {
            for (auto& l : Lines(item)) { size_t p = l.find_first_not_of(" \t"); if (p == std::string::npos || l[p] == '#' || l[p] == '/') continue; toks.push_back(l.substr(p, l.find_first_of(" \t", p) - p)); }
        } else for (auto& t : SplitSet(item)) toks.push_back(t);
        for (auto& t : toks) {
            uint32_t r;
            if (!Resolve(c, t, byName, r)) { err = "--bytes: '" + t + "' is not an address or a known name"; return false; }
            if (!known.count(r)) { char b[96]; snprintf(b, sizeof b, "--bytes: %s (rva 0x%X) is not a function entry", t.c_str(), r); err = b; return false; }
            add(r, "user");
        }
    }
    std::set<std::string> want = SplitSet(s.classes.empty() ? "differs,fault" : s.classes);
    std::set<std::string> wantLedger = SplitSet(s.classes.empty() ? "differs,fault,compile-fails" : s.classes);
    for (auto& file : s.equiv) {
        std::string e2; auto rows = ReadRows(file, e2);
        if (!e2.empty()) { err = e2; return false; }
        for (auto& r : rows) {
            uint64_t v; std::string cls = r.count("cls") ? r["cls"] : r["class"];
            if (!Number(r["rva"], v) || cls.empty()) continue;
            std::string vd = EquivVerdictOf(cls);
            if (want.count(vd) || want.count(cls)) add(ToRva(c, v), "equiv:" + cls);
        }
    }
    for (auto& file : s.ledger) {
        std::string e2; auto rows = ReadRows(file, e2);
        if (!e2.empty()) { err = e2; return false; }
        for (auto& r : rows) {
            uint64_t v;
            if (!Number(r["rva"], v)) continue;
            for (const char* col : { "status", "equivalent", "verdict", "equiv_class", "cls" }) {
                std::string val = r.count(col) ? r[col] : "";
                if (val.empty() || val == "NULL") continue;
                if (wantLedger.count(val) || wantLedger.count(EquivVerdictOf(val))) { add(ToRva(c, v), std::string("ledger:") + col + "=" + val); break; }
            }
        }
    }
    return true;
}

} // namespace emitall
