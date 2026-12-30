#pragma once
// winapp/Services.h -- the service table of an offline SYSTEM hive: name -> image / svchost group / ServiceDll /
// start type / account, joined with the SOFTWARE hive's svchost group lists and the files on disk.
#include "winapp/Regf.h"
#include "winapp/WaPath.h"

namespace wa {

struct Service {
    std::string name, display, description, imagePath, exe, args, objectName, loadGroup, serviceDll, serviceMain;
    std::string svchostGroup;                  // from `-k <group>` in the image path
    std::vector<std::string> groupMembers;     // services sharing that svchost group (SOFTWARE hive), may be empty
    std::vector<std::string> dependOn, privileges, triggers;
    uint32_t type = 0, start = 0, errorControl = 0, delayed = 0, splitDisable = 0, sidType = 0;
    uint64_t lastWrite = 0;
    std::string exeHost, dllHost;              // paths on this machine ("" = not found / no WinRoot)
    bool isDriver() const { return type & 0x0B; }
    std::string typeName() const;              // kernel-driver | fs-driver | own-process | share-process | user-own ... (+ interactive)
    std::string startName() const;             // boot | system | auto | auto-delayed | manual | disabled
    std::string implementation() const { return serviceDll.empty() ? exe : serviceDll; }
};

struct ServiceSet {
    std::vector<Service> list; std::string controlSet, systemHive, softwareHive; bool dirty = false;
    const Service* find(const std::string& name) const;
};

// Pass a WinRoot (hives and files found automatically) or explicit hive paths (then `wr` may be empty).
bool LoadServices(const WinRoot& wr, const std::string& systemHive, const std::string& softwareHive, ServiceSet& out, std::string& err);
std::string ExeOfCommandLine(const std::string& cmd, const WinRoot& wr, std::string& args);

} // namespace wa
