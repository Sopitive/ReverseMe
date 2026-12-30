#pragma once
// winapp/DbWinappInt.h -- shared state of the standalone database builders (DbWinapp*.cpp).
#include "sql/Sqlite.h"
#include "winapp/RegSd.h"
#include "winapp/Run.h"
#include "winapp/WaPath.h"
#include <map>

namespace wa {

struct DbCtx {
    const WinappDbOpts* o = nullptr; WinRoot wr; rmsql::Db db; std::string err; std::map<std::string, size_t> rows;
    void note(const char* fmt, ...) __attribute__((format(printf, 2, 3)));
    bool exec(const std::string& sql) { return db.exec(sql, err); }
};

bool DbFiles(DbCtx& c);       // wa_files, wa_imports, wa_services      (DbFiles.cpp)
bool DbCom(DbCtx& c);         // wa_com_*                               (DbCom.cpp)
bool DbWinmd(DbCtx& c);       // wa_winrt_*, wa_activation              (DbWinmd.cpp)
bool DbRpc(DbCtx& c);         // wa_rpc_nodes, wa_rpc_edges, view wa_rpc_topology (DbRpc.cpp)
bool DbAppx(DbCtx& c);        // wa_packages, wa_package_items          (DbAppx.cpp)
std::string AclText(const SdInfo& sd);

} // namespace wa
