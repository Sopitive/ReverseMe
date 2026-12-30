#pragma once
// sql/Rpc.h -- the optional rpc_* tables of `reverseme db` (db <m> --rpc): the RPC / COM-RPC interfaces of the module
// recovered by src/rpc (docs/RPC.md). Included by SqlDb.h after Build.h.
#include "rpc/Out.h"

namespace sqldb {

inline bool BuildRpc(const Target& T, size_t& nIfaces, std::string& err) {
    rpcx::Result R; if (!rpcx::Analyze(T.path, R, rpcx::ScanOpts(), err)) return false;
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err)) return false;
    if (!db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    for (const char* t : { "rpc_interfaces", "rpc_procs", "rpc_params", "rpc_calls" }) if (!ReplaceTable(db, t, "db --rpc", err)) return false;
    rmsql::Stmt si, sp, sa, sc;
    if (!si.prepare(db.get(), "INSERT INTO rpc_interfaces VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err) || !sp.prepare(db.get(), "INSERT INTO rpc_procs VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?)", err) ||
        !sa.prepare(db.get(), "INSERT INTO rpc_params VALUES(?,?,?,?,?,?,?,?,?,?)", err) || !sc.prepare(db.get(), "INSERT INTO rpc_calls VALUES(?,?,?,?,?,?,?,?,?)", err)) return false;
    nIfaces = 0;
    for (auto& f : R.ifaces) {
        std::string reg; for (auto x : f.registeredAt) reg += (reg.empty() ? "" : " ") + wa::Fmt("0x%X", x);
        std::string midl = f.midlVersion ? wa::Fmt("%u.%u.%u", f.midlVersion >> 24, (f.midlVersion >> 16) & 0xFF, f.midlVersion & 0xFFFF) : "";
        si.t(1, f.uuid).t(2, wa::Fmt("%u.%u", f.major, f.minor)).t(3, f.kind); if (!f.name.empty()) si.t(4, f.name); else si.n(4);
        si.t(5, rpcx::Syntaxes(f)).i(6, f.rva).i(7, f.infoRva).i(8, f.stubDescRva).i(9, f.procFmtRva).i(10, f.typeFmtRva).i(11, f.nReal()).i(12, f.nDecoded()).i(13, f.nUndecodedParams());
        si.t(14, rpcx::Endpoints(f)).t(15, reg).t(16, midl).t(17, f.countBasis);
        if (!si.run(err)) return false;
        ++nIfaces;
        for (auto& p : f.procs) {
            if (p.delegated) continue;
            sp.t(1, f.uuid).t(2, f.kind).i(3, p.opnum); if (p.serverRva) sp.i(4, p.serverRva); else sp.n(4);
            sp.t(5, rpcx::ProcName(f, p)).t(6, rpcx::ProcSig(p, rpcx::ProcName(f, p))).i(7, p.stackSize).t(8, p.handle).i(9, p.fmtOff);
            sp.i(10, p.ok && p.undecodable.empty() ? 1 : 0); if (!p.undecodable.empty()) sp.t(11, p.undecodable); else sp.n(11);
            sp.t(12, p.ndr64State == 1 ? "agrees" : p.ndr64State == 2 ? "differs" : "none"); if (!p.nameSrc.empty()) sp.t(13, p.nameSrc); else sp.n(13);
            if (!sp.run(err)) return false;
            int idx = 0;
            for (auto& a : p.params) {
                sa.t(1, f.uuid).t(2, f.kind).i(3, p.opnum).i(4, a.isRet ? 0 : ++idx).t(5, a.type); if (!a.attrs.empty()) sa.t(6, a.attrs); else sa.n(6);
                sa.i(7, a.stackOff).i(8, a.isRet ? 1 : 0).i(9, a.undecoded ? 1 : 0); if (!a.note.empty()) sa.t(10, a.note); else sa.n(10);
                if (!sa.run(err)) return false;
            }
        }
    }
    for (auto& c : R.calls) {
        sc.i(1, c.rva).i(2, c.func).t(3, c.api); if (!c.uuid.empty()) sc.t(4, c.uuid); else sc.n(4);
        if (c.opnum >= 0) sc.i(5, c.opnum); else sc.n(5);
        sc.t(6, c.how); if (c.argRva) sc.i(7, c.argRva); else sc.n(7);
        if (!c.label.empty()) sc.t(8, c.label).t(9, c.labelSrc); else sc.n(8).n(9);
        if (!sc.run(err)) return false;
    }
    for (const char* ix : { "CREATE INDEX rpc_interfaces_uuid ON rpc_interfaces(uuid)", "CREATE INDEX rpc_procs_uuid ON rpc_procs(uuid, opnum)",
                            "CREATE INDEX rpc_params_uuid ON rpc_params(uuid, opnum)", "CREATE INDEX rpc_calls_uuid ON rpc_calls(uuid, opnum)", "CREATE INDEX rpc_calls_func ON rpc_calls(func)" })
        if (!db.exec(ix, err)) return false;
    return db.exec("COMMIT", err);
}

} // namespace sqldb
