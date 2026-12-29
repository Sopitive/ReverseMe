// rpc/ScanOut.cpp -- the inventory table / JSON / CSV of `rpc scan`.
#include "rpc/Run.h"
#include <set>

namespace rpcx {

static std::string Svc(const ScanRow& r) { return wa::Join(r.services, ","); }

// uuid -> binaries that serve it / call it, over the whole scan ("which DLL talks to which")
struct Peers { std::map<std::string, std::set<std::string>> servers, clients; };
static Peers MakePeers(const ScanSet& S) {
    Peers P;
    for (auto& r : S.rows) for (auto& f : r.res.ifaces) { if (f.kind == "server") P.servers[f.uuid].insert(r.name); else if (f.kind == "client") P.clients[f.uuid].insert(r.name); }
    return P;
}
static std::string PeerText(const Peers& P, const Iface& f, const std::string& self) {
    const auto& m = f.kind == "server" ? P.clients : P.servers; auto it = m.find(f.uuid); if (it == m.end()) return "";
    std::vector<std::string> v; for (auto& x : it->second) if (x != self) v.push_back(x);
    if (v.empty()) return ""; if (v.size() > 4) { v.resize(4); v.push_back("..."); }
    return std::string(f.kind == "server" ? "called by " : "served by ") + wa::Join(v, ",");
}

void PrintScan(const ScanSet& S, const OutOpts& o, bool procs) {
    size_t withIf = 0, nIf = 0, nProc = 0, nDec = 0, nFail = 0, nUp = 0, nCalls = 0;
    for (auto& w : S.rows) { if (!w.analysed) { ++nFail; continue; } if (!w.res.ifaces.empty()) ++withIf; nIf += w.res.ifaces.size(); nCalls += w.res.calls.size();
        for (auto& f : w.res.ifaces) { nProc += f.nReal(); nDec += f.nDecoded(); nUp += f.nUndecodedParams(); } }
    if (o.json) {
        wa::W w; w.obj().kv("scanned", S.scanned).kv("without_rpc", S.noRpc).kv("analysed", S.rows.size() - nFail).kv("failed", nFail).kv("with_interfaces", withIf)
         .kv("interfaces", nIf).kv("procedures", nProc).kv("decoded", nDec).kv("params_undecoded", nUp).kv("client_call_sites", nCalls);
        w.key("files").arr();
        for (auto& r : S.rows) { if (!r.analysed || (r.res.ifaces.empty() && r.res.calls.empty() && r.res.strings.empty())) continue;
            OutOpts oo; oo.summary = !procs; wa::W sub; WriteJson(r.res, oo, sub); w.s += (w.s.back() == '[' ? "" : ","); w.s += sub.s; }
        w.end().end(); printf("%s\n", w.s.c_str()); return;
    }
    if (o.csv) {
        printf("binary,services,uuid,version,kind,syntax,endpoints,procs,decoded,params_undecoded\n");
        for (auto& r : S.rows) for (auto& f : r.res.ifaces)
            printf("%s,%s,%s,%u.%u,%s,%s,%s,%zu,%d,%d\n", wa::CsvCell(r.name).c_str(), wa::CsvCell(Svc(r)).c_str(), f.uuid.c_str(), f.major, f.minor, f.kind.c_str(), Syntaxes(f).c_str(),
                   wa::CsvCell(f.kind == "com" ? f.name : Endpoints(f)).c_str(), f.nReal(), f.nDecoded(), f.nUndecodedParams());
        return;
    }
    long shown = 0; Peers P = MakePeers(S);
    std::vector<std::vector<std::string>> t = { { "BINARY", "SERVICE", "UUID", "VER", "KIND", "SYNTAX", "PROCS", "OK", "NAME/ENDPOINT" } };
    for (auto& r : S.rows) {
        if (!r.analysed) continue;
        for (auto& f : r.res.ifaces) {
            if (o.limit && shown >= o.limit) break;
            t.push_back({ r.name, Svc(r), f.uuid, wa::Fmt("%u.%u", f.major, f.minor), f.kind, Syntaxes(f), std::to_string(f.nReal()), std::to_string(f.nDecoded()), f.kind == "com" ? f.name : (Endpoints(f).empty() ? PeerText(P, f, r.name) : Endpoints(f)) });
            ++shown;
            if (procs) for (auto& p : f.procs) if (p.name != "-") t.push_back({ "\x01" + wa::Fmt("      [%u] ", p.opnum) + ProcSig(p, ProcName(f, p)) });
        }
        if (o.strings) for (auto& s : r.res.strings) t.push_back({ "\x01" + wa::Fmt("      %-9s ", s.kind.c_str()) + s.text });
    }
    std::vector<size_t> wd(9, 0); for (auto& row : t) if (row[0][0] != '\x01') for (size_t i = 0; i < 9; ++i) wd[i] = std::max(wd[i], std::min<size_t>(row[i].size(), 40));
    for (auto& row : t) {
        if (row[0][0] == '\x01') { printf("%s\n", row[0].c_str() + 1); continue; }
        std::string l; for (size_t i = 0; i < 9; ++i) { std::string c = row[i]; if (c.size() > wd[i] && i < 8) c = c.substr(0, wd[i] - 1) + "~"; l += c; if (i < 8) l += std::string(wd[i] - c.size() + 2, ' '); }
        printf("%s\n", l.c_str());
    }
    printf("// %zu file(s) scanned: %zu import no RPC, %zu analysed (%zu unreadable); %zu with interfaces; %zu interface(s), %zu procedure(s), %zu fully decoded, %zu parameter(s) not decoded; %zu client call site(s)\n",
           S.scanned, S.noRpc, S.rows.size() - nFail, nFail, withIf, nIf, nProc, nDec, nUp, nCalls);
}

} // namespace rpcx
