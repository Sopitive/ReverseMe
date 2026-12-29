// types/UserVerb3.cpp — `types <m> apply <file.json|file.csv>`: many applied types at once.
#include "types/UserVerb.h"
#include <cstring>   // rm_json.h uses strlen
#include "rm_json.h"
#include <cstdio>
#include <fstream>
#include <map>
#include <sstream>

namespace types {

using Rec = std::map<std::string, std::string>;   // lower-case column -> value

std::string UserLower(std::string s) { for (auto& c : s) c = (char)tolower((unsigned char)c); return s; }

static std::vector<std::string> CsvRow(const std::string& line) {
    std::vector<std::string> f(1); bool q = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (q) { if (c == '"' && i + 1 < line.size() && line[i + 1] == '"') { f.back() += '"'; ++i; } else if (c == '"') q = false; else f.back() += c; }
        else if (c == '"') q = true;
        else if (c == ',') f.emplace_back();
        else if (c != '\r') f.back() += c;
    }
    for (auto& x : f) { size_t a = x.find_first_not_of(" \t"), b = x.find_last_not_of(" \t"); x = a == std::string::npos ? "" : x.substr(a, b - a + 1); }
    return f;
}

static void JsonRecs(const rmjson::Value& v, const std::string& kind, std::vector<Rec>& out) {
    auto one = [&](const rmjson::Value& o) {
        Rec r; if (!kind.empty()) r["kind"] = kind;
        for (auto& [k, x] : o.o) r[UserLower(k)] = x.isNum() ? std::to_string((long long)x.num()) : x.str();
        out.push_back(r);
    };
    if (v.isArr()) for (auto& o : v.a) one(o); else if (v.isObj()) one(v);
}

// file -> records (JSON: {"args":[...],"rets":[...],"globals":[...],"locals":[...],"tls":{...}} or a flat
// array of records with "kind"; CSV: a header row naming the columns)
bool ReadApplyRecs(const std::string& file, std::vector<Rec>& out, std::string& err) {
    std::ifstream f(file, std::ios::binary); if (!f) { err = "can't read " + file; return false; }
    std::ostringstream ss; ss << f.rdbuf(); std::string text = ss.str();
    size_t lead = text.find_first_not_of(" \t\r\n");
    if (lead != std::string::npos && (text[lead] == '{' || text[lead] == '[')) {
        rmjson::Value v; if (!rmjson::Parse(text, v, err)) return false;
        if (v.isArr()) { JsonRecs(v, "", out); return true; }
        JsonRecs(v["args"], "arg", out); JsonRecs(v["rets"], "ret", out); JsonRecs(v["returns"], "ret", out);
        JsonRecs(v["globals"], "global", out); JsonRecs(v["locals"], "local", out); JsonRecs(v["tls"], "tls", out);
        return true;
    }
    std::istringstream is(text); std::string line; std::vector<std::string> hdr;
    while (std::getline(is, line)) {
        if (line.empty() || line[0] == '#') continue;
        auto row = CsvRow(line);
        if (hdr.empty()) { for (auto& h : row) hdr.push_back(UserLower(h)); continue; }
        Rec r; for (size_t i = 0; i < row.size() && i < hdr.size(); ++i) r[hdr[i]] = row[i];
        out.push_back(r);
    }
    if (hdr.empty()) { err = file + ": empty"; return false; }
    return true;
}

} // namespace types
