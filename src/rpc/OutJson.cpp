// rpc/OutJson.cpp -- JSON and CSV.
#include "rpc/Out.h"

namespace rpcx {

static void IfaceJson(wa::W& w, const Result& r, const Iface& f, bool detail) {
    (void)r;
    w.obj().kv("uuid", f.uuid).kv("version", wa::Fmt("%u.%u", f.major, f.minor)).kv("kind", f.kind).kvOpt("name", f.name).kv("syntax", Syntaxes(f)).kv("rva", f.rva)
     .kv("procs", f.nReal()).kv("decoded", f.nDecoded()).kv("params_undecoded", f.nUndecodedParams()).kvOpt("count_basis", f.countBasis);
    w.key("endpoints").arr(); for (auto& e : f.endpoints) w.obj().kv("protseq", e.protseq).kv("endpoint", e.endpoint).end(); w.end();
    w.key("registered_at").arr(); for (auto x : f.registeredAt) w.val(x); w.end();
    w.key("tables").obj().kv("info", f.infoRva).kv("stub_desc", f.stubDescRva).kv("proc_format", f.procFmtRva).kv("offsets", f.fmtOffRva).kv("types", f.typeFmtRva).kv("routines", f.routinesRva)
     .kv("proxy_vtbl", f.proxyVtblRva).kv("stub_vtbl", f.stubVtblRva).end();
    if (f.midlVersion) w.kv("midl_version", wa::Fmt("%u.%u.%u", f.midlVersion >> 24, (f.midlVersion >> 16) & 0xFF, f.midlVersion & 0xFFFF));
    w.key("notes").arr(); for (auto& n : f.notes) w.val(n); w.end();
    if (detail) {
        w.key("procedures").arr();
        for (auto& p : f.procs) {
            w.obj().kv("opnum", p.opnum).kv("delegated", p.delegated).kv("server_rva", p.serverRva).kv("name", ProcName(f, p)).kvOpt("name_src", p.nameSrc).kvOpt("aliases", p.aliases).kv("signature", ProcSig(p, ProcName(f, p))).kv("ok", p.ok && p.undecodable.empty())
             .kvOpt("undecodable", p.undecodable).kvOpt("handle", p.handle).kv("stack_size", p.stackSize).kv("format_offset", p.fmtOff).kv("object", p.isObject).kv("async", p.async);
            if (p.ndr64Params >= 0) w.kv("ndr64_params", p.ndr64Params).kv("ndr64_agrees", p.ndr64State == 1).kvOpt("ndr64_note", p.ndr64Note);
            w.key("params").arr(); int idx = 0;
            for (auto& a : p.params) { w.obj().kv("type", a.type).kvOpt("attrs", a.attrs).kv("stack_offset", a.stackOff).kv("return", a.isRet).kv("undecoded", a.undecoded).kvOpt("note", a.note);
                                       if (!a.isRet) w.kv("name", wa::Fmt("a%d", ++idx)); w.end(); }
            w.end().end();
        }
        w.end();
        w.key("types").arr(); for (auto& t : f.types) w.obj().kv("name", t.name).kv("body", t.body).end(); w.end();
    }
    w.end();
}

void WriteJson(const Result& r, const OutOpts& o, wa::W& w) {
    w.obj().kv("module", r.module).kv("path", r.path).kv("uses_rpc", r.usesRpc);
    w.key("services").arr(); for (auto& x : r.services) w.val(x); w.end();
    w.key("interfaces").arr();
    for (auto& f : r.ifaces) { if (!o.select.empty() && Find(r, o.select) != &f) continue; IfaceJson(w, r, f, !o.summary); }
    w.end();
    w.key("calls").arr();
    for (auto& c : r.calls) w.obj().kv("rva", c.rva).kv("function", c.func).kv("api", c.api).kvOpt("uuid", c.uuid).kv("opnum", c.opnum).kv("how", c.how).kvOpt("label", c.label).kvOpt("label_src", c.labelSrc).end();
    w.end();
    w.key("strings").arr(); for (auto& s : r.strings) w.obj().kv("kind", s.kind).kv("text", s.text).kv("rva", s.rva).end(); w.end();
    w.key("names").arr(); for (auto& n : r.names) w.obj().kv("rva", n.rva).kv("name", n.name).kv("kind", n.kind).kv("by", n.by).kv("confidence", n.confidence).kv("why", n.why).end(); w.end();
    w.end();
}

void PrintCsv(const Result& r, const OutOpts& o) {
    printf("module,uuid,version,kind,name,opnum,server_rva,signature,ok\n");
    for (auto& f : r.ifaces) {
        if (!o.select.empty() && Find(r, o.select) != &f) continue;
        if (f.procs.empty()) printf("%s,%s,%u.%u,%s,%s,,,,\n", wa::CsvCell(r.module).c_str(), f.uuid.c_str(), f.major, f.minor, f.kind.c_str(), wa::CsvCell(IfaceLabel(f)).c_str());
        for (auto& p : f.procs) printf("%s,%s,%u.%u,%s,%s,%u,0x%X,%s,%d\n", wa::CsvCell(r.module).c_str(), f.uuid.c_str(), f.major, f.minor, f.kind.c_str(), wa::CsvCell(IfaceLabel(f)).c_str(),
                                       p.opnum, p.serverRva, wa::CsvCell(ProcSig(p, ProcName(f, p))).c_str(), p.ok && p.undecodable.empty());
    }
}

} // namespace rpcx
