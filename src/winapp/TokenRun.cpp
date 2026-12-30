// winapp/TokenRun.cpp -- `token inspect <file|->`: decode the structure of tokens the user passes in.
// Offline: no network, reads only the one file named (or stdin), never searches credential locations.
#include "winapp/Run.h"
#include "winapp/TokDec.h"
#include <ctime>
#include <fstream>
#include <iostream>
#include <iterator>
using rmjson::Value; using rmjson::Object; using rmjson::Array;

namespace wa {

static void Print(const Value& v, int ind, std::string& o) {
    std::string pad(ind * 2, ' ');
    if (v.isObj()) {
        for (auto& kv : v.o) {
            const Value& c = kv.second;
            bool scalarArr = c.isArr() && std::all_of(c.a.begin(), c.a.end(), [](const Value& e) { return !e.isObj() && !e.isArr(); });
            if (c.isObj() || (c.isArr() && !scalarArr)) { o += pad + kv.first + ":\n"; Print(c, ind + 1, o); }
            else if (scalarArr) { std::string j; for (size_t i = 0; i < c.a.size(); ++i) j += (i ? ", " : "") + (c.a[i].isStr() ? c.a[i].s : rmjson::Dump(c.a[i])); o += pad + kv.first + ": " + (j.empty() ? "(none)" : j) + "\n"; }
            else o += pad + kv.first + ": " + (c.isStr() ? c.s : rmjson::Dump(c)) + "\n";
        }
    } else if (v.isArr()) { for (auto& e : v.a) { o += pad + "-\n"; Print(e, ind + 1, o); } }
}

static bool Decode(const std::string& s, const TokOpts& op, Value& out) {
    std::string t = Trim(s); if (t.empty()) return false;
    if (t[0] == '{' || t[0] == '[') { Value j; std::string err; if (rmjson::Parse(t, j, err)) return DecodeJson(j, op, out); }
    if (t[0] == '<') return DecodeXml(t, op, out);
    return DecodeText(t, op, out);
}

static int Usage() {
    std::cerr << "usage: reverseme token inspect <file|-> [--show-claims [--show-ids]] [--json] [--now EPOCH]\n"
                 "  decodes tokens YOU pass in (offline, redacted by default); see: reverseme help token\n";
    return 2;
}

int RunToken(int argc, char** argv) {
    if (argc < 3 || std::string(argv[2]) != "inspect") return Usage();
    TokOpts op; bool json = false; std::string file; bool have = false;
    for (int i = 3; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--show-claims") op.showClaims = true; else if (a == "--show-ids") op.showIds = true; else if (a == "--json") json = true;
        else if (a == "--now" && i + 1 < argc) op.now = atoll(argv[++i]);
        else if (a == "-" || a.empty() || a[0] != '-') { if (have) return Usage(); file = a; have = true; }
        else { std::cerr << "[ERROR] token: unknown option " << a << "\n"; return Usage(); }
    }
    if (!have) return Usage();
    if (op.showIds && !op.showClaims) op.showClaims = true;
    if (!op.now) op.now = (long long)time(nullptr);
    std::string text;
    if (file == "-") text.assign(std::istreambuf_iterator<char>(std::cin), std::istreambuf_iterator<char>());
    else { std::ifstream f(file, std::ios::binary); if (!f) { std::cerr << "[ERROR] token: cannot read " << file << "\n"; return 3; }
           text.assign(std::istreambuf_iterator<char>(f), std::istreambuf_iterator<char>()); }
    if (text.size() > (16u << 20)) { std::cerr << "[ERROR] token: input larger than 16 MB\n"; return 3; }
    Array toks; Value one;
    if (Decode(text, op, one)) { Object w; w["index"] = Value(1); w["token"] = one; toks.push_back(Value(w)); }
    else { size_t line = 0, p = 0;
        while (p <= text.size()) { size_t q = text.find('\n', p); std::string l = text.substr(p, q == std::string::npos ? std::string::npos : q - p); ++line;
            Value t; if (!Trim(l).empty() && Decode(l, op, t)) { Object w; w["index"] = Value((double)toks.size() + 1); w["line"] = Value((double)line); w["token"] = t; toks.push_back(Value(w)); }
            if (q == std::string::npos) break; p = q + 1; } }
    if (toks.empty()) { std::cerr << "[ERROR] token: nothing decodable in the input (not a JWT, JSON token document, XML assertion or header value)\n"; return 3; }
    if (json) { Object r; r["tokens"] = Value(toks); r["redacted"] = Value(true); r["tool_note"] = Value("structure only: signatures are not validated and no keys are fetched");
                r["show_claims"] = Value(op.showClaims); printf("%s\n", rmjson::Dump(Value(r)).c_str()); return 0; }
    std::string o;
    for (auto& t : toks) {
        o += "== token " + std::to_string((int)t["index"].num()) + (t.has("line") ? " (line " + std::to_string((int)t["line"].num()) + ")" : "") + " ==\n";
        Print(t["token"], 0, o);
    }
    o += std::string("// redacted by default; ") + (op.showClaims ? "non-secret claim values shown" : "use --show-claims for non-secret values") + "; signatures are not validated\n";
    fputs(o.c_str(), stdout); return 0;
}

} // namespace wa
