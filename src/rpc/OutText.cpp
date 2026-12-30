// rpc/OutText.cpp -- the human-readable listing and the single-interface view.
#include "rpc/Out.h"

namespace rpcx {

void PrintModule(const Result& r, const OutOpts& o) {
    int ns = 0, nc = 0, nm = 0, procs = 0, dec = 0, up = 0;
    for (auto& f : r.ifaces) { ns += f.kind == "server"; nc += f.kind == "client"; nm += f.kind == "com"; procs += (int)f.nReal(); dec += f.nDecoded(); up += f.nUndecodedParams(); }
    printf("// %s: %zu interface(s) (%d server, %d client, %d com), %d procedure(s), %d fully decoded, %d parameter(s) not decoded; %zu client call site(s)\n",
           r.module.c_str(), r.ifaces.size(), ns, nc, nm, procs, dec, up, r.calls.size());
    if (r.ifaces.empty()) printf("// no RPC_SERVER_INTERFACE / RPC_CLIENT_INTERFACE / ProxyFileInfo found%s\n", r.usesRpc ? " (the module does import rpcrt4: its interfaces may be built at run time)" : "");
    std::vector<std::vector<std::string>> t = { { "UUID", "VER", "KIND", "SYNTAX", "PROCS", "OK", "NAME/ENDPOINT" } };
    for (auto& f : r.ifaces) {
        std::string nm2 = f.kind == "com" ? f.name : Endpoints(f);
        if (nm2.empty() && !f.registeredAt.empty()) nm2 = "registered at +0x" + wa::Fmt("%X", f.registeredAt[0]);
        t.push_back({ f.uuid, wa::Fmt("%u.%u", f.major, f.minor), f.kind, Syntaxes(f), std::to_string(f.nReal()), std::to_string(f.nDecoded()), nm2 });
    }
    std::vector<size_t> w(7, 0); for (auto& row : t) for (size_t i = 0; i < 7; ++i) w[i] = std::max(w[i], row[i].size());
    for (auto& row : t) { std::string l; for (size_t i = 0; i < 7; ++i) { l += row[i]; if (i < 6) l += std::string(w[i] - row[i].size() + 2, ' '); } if (t.size() > 1) printf("%s\n", l.c_str()); }
    if (o.strings || o.all) for (auto& s : r.strings) printf("%-10s %s%s\n", s.kind.c_str(), s.text.c_str(), s.kind == "endpoint" || s.kind == "protseq" ? "" : "");
    (void)o;
}

void PrintIface(const Result& r, const Iface& f, const OutOpts& o) {
    printf("interface %s version %u.%u  (%s)\n", f.uuid.c_str(), f.major, f.minor, f.kind.c_str());
    printf("  module     %s   struct +0x%X\n", r.module.c_str(), f.rva);
    if (!f.name.empty()) printf("  name       %s  (from the %s)\n", f.name.c_str(), f.nameSrc.empty() ? "proxy name table" : f.nameSrc.c_str());
    printf("  syntax     %s%s\n", Syntaxes(f).c_str(), f.stubless ? "" : "  (not stubless)");
    if (!f.endpoints.empty()) printf("  endpoints  %s\n", Endpoints(f).c_str());
    for (auto fn : f.registeredAt) printf("  registered by the function at +0x%X (RpcServerRegisterIf*)\n", fn);
    if (f.midlVersion) printf("  MIDL       %u.%u.%u  NDR %u.%u\n", f.midlVersion >> 24, (f.midlVersion >> 16) & 0xFF, f.midlVersion & 0xFFFF, f.ndrVersion >> 16, f.ndrVersion & 0xFFFF);
    if (f.infoRva) printf("  tables     info +0x%X  stub desc +0x%X  proc fmt +0x%X  offsets +0x%X  types +0x%X%s\n", f.infoRva, f.stubDescRva, f.procFmtRva, f.fmtOffRva, f.typeFmtRva,
                          f.routinesRva ? wa::Fmt("  routines +0x%X", f.routinesRva).c_str() : "");
    if (f.kind == "com") printf("  vtables    proxy +0x%X  stub +0x%X\n", f.proxyVtblRva, f.stubVtblRva);
    printf("  procedures %zu (%s), %d decoded, %d not\n", f.nReal(), f.countBasis.c_str(), f.nDecoded(), f.nUndecodedProcs());
    for (auto& n : f.notes) printf("  note       %s\n", n.c_str());
    for (auto& p : f.procs) {
        if (p.name == "-") { printf("  [%3u] -  (%s)\n", p.opnum, p.undecodable.c_str()); continue; }
        std::string rv = p.serverRva ? wa::Fmt("+0x%-8X", p.serverRva) : std::string(f.kind == "client" ? "(client)  " : "          ");
        printf("  [%3u] %s %s\n", p.opnum, rv.c_str(), ProcSig(p, ProcName(f, p)).c_str());
        if (!p.aliases.empty()) printf("                   also labelled: %s\n", p.aliases.c_str());
        if (o.all || !p.undecodable.empty()) {
            if (!p.undecodable.empty()) printf("                   ! %s\n", p.undecodable.c_str());
            for (auto& a : p.params) if (a.undecoded && !a.note.empty()) printf("                   ! %s\n", a.note.c_str());
            if (o.all) { std::string t; for (auto& a : p.params) t += a.base ? " base" : wa::Fmt(" T+0x%X", a.typeOff); printf("                   type offsets:%s\n", t.c_str()); }
            if (o.all) printf("                   handle: %s  stack 0x%X%s\n", p.handle.c_str(), p.stackSize, p.ndr64Params >= 0 ? wa::Fmt("  ndr64 params %d", p.ndr64Params).c_str() : "");
        }
    }
    for (auto& t : f.types) printf("\n%s\n", t.body.c_str());
    if (o.calls) for (auto& c : r.calls) if (c.uuid == f.uuid) printf("  call site +0x%X in +0x%X: %s opnum %d\n", c.rva, c.func, c.api.c_str(), c.opnum);
}

void PrintCalls(const Result& r, const OutOpts& o) {
    (void)o;
    printf("// %zu NDR client call site(s) in %s\n", r.calls.size(), r.module.c_str());
    for (auto& c : r.calls) {
        std::string who = c.uuid.empty() ? "?" : c.uuid; for (auto& f : r.ifaces) if (f.uuid == c.uuid) { who = IfaceLabel(f); break; }
        printf("+0x%-8X in +0x%-8X %-22s %s opnum %s  (%s%s%s)\n", c.rva, c.func, c.api.c_str(), who.c_str(), c.opnum >= 0 ? std::to_string(c.opnum).c_str() : "?", c.how.c_str(), c.argRva ? wa::Fmt("; table +0x%X", c.argRva).c_str() : "", c.label.empty() ? "" : ("; label " + c.label + " from " + c.labelSrc).c_str());
    }
}

void PrintIdl(const Result& r, const OutOpts& o) {
    for (auto& f : r.ifaces) {
        if (!o.select.empty() && Find(r, o.select) != &f) continue;
        printf("// recovered from %s by `reverseme rpc` -- parameter names are not in the binary; types are decoded from the NDR format strings\n", r.module.c_str());
        printf("[\n    uuid(%s),\n    version(%u.%u)%s\n]\ninterface %s {\n", f.uuid.c_str(), f.major, f.minor, f.kind == "com" ? ",\n    object" : "", IfaceLabel(f).c_str());
        for (auto& t : f.types) { std::string b = t.body; size_t p = 0; while ((p = b.find('\n', p)) != std::string::npos) { b.insert(p + 1, "    "); p += 5; } printf("    %s\n\n", b.c_str()); }
        for (auto& p : f.procs) {
            if (p.name == "-") continue;
            printf("    /* opnum %u%s */ %s;%s\n", p.opnum, p.serverRva ? wa::Fmt(", server +0x%X", p.serverRva).c_str() : "", ProcSig(p, p.nameSrc == "label" ? p.name : wa::Fmt("Proc%u", p.opnum)).c_str(),
                   p.undecodable.empty() ? "" : ("  // " + p.undecodable).c_str());
        }
        printf("}\n\n");
    }
}

} // namespace rpcx
