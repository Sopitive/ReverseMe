#pragma once
// winapp/Inventory.h -- `inventory`: batch PE listing plus service mapping (docs/WINAPP.md).
#include "winapp/PeLite.h"
#include "winapp/Services.h"

namespace wa {

struct InvOpts {
    std::vector<std::string> patterns, match, tags;      // match: every entry must hit (case-insensitive substring)
    std::string kind, win, systemHive, softwareHive, sort = "name", svcFilter;
    std::vector<std::string> exts = { "dll", "exe", "sys", "ocx", "cpl", "drv", "winmd", "efi", "scr", "ax", "mui" };
    bool recursive = false, json = false, csv = false, imports = false, all = false, paths = false, services = false, tableForce = false, quiet = false;
    int jobs = 8; long limit = 0;
};

struct InvRow {
    std::string path, name; PeInfo pe; bool ok = false;
    std::vector<const Service*> svc;                      // services this file implements (image or ServiceDll)
};

struct InvResult { std::vector<InvRow> rows; size_t scanned = 0, notPe = 0, failed = 0; ServiceSet set; bool haveSet = false; std::string svcErr; };

bool Gather(const InvOpts& o, InvResult& r, std::string& err);       // InvGather.cpp
void PrintInventory(const InvOpts& o, const InvResult& r);          // InvOut.cpp
int RunServices(int argc, char** argv);                              // InvSvc.cpp  (inventory services ...)
std::string ShortVersion(const PeInfo& p);                           // "10.0.22621.5415"
std::string NormPath(const std::string& p);                          // lower-cased, "/"-separated key for joins

} // namespace wa
