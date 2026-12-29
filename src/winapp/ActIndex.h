#pragma once
// winapp/ActIndex.h -- WinRT activation index: runtime class name -> implementing DLL / server, from the offline
// registry (HKLM\SOFTWARE\Microsoft\WindowsRuntime\ActivatableClassId, ...\Server, Classes\ActivatableClasses) and from the
// <ActivatableClass> entries of installed packages' AppxManifest.xml.
#include "winapp/AppxModel.h"
#include "winapp/Services.h"
#include <map>

namespace wa {

struct ActEntry {
    std::string cls, source;          // source: registry | registry-package | package
    std::string kind;                 // in-process | out-of-process | com-server
    std::string dll, dllHost;         // registered path (as written) and where it is on this machine
    std::string clsid, server, serverService, serverExe, serverIdentity, serverDll, threading, trust, package, extension;
};

class ActIndex {
public:
    // Registry: SOFTWARE hive (and optionally the SYSTEM hive to resolve out-of-process service servers).
    bool loadRegistry(const WinRoot& wr, const std::string& softwareHive, const std::string& systemHive, std::string& err);
    // Packages: every folder with an AppxManifest.xml under `windowsApps` (e.g. C:\Program Files\WindowsApps).
    size_t loadPackages(const std::string& windowsApps, const WinRoot& wr, std::string& err);
    std::vector<const ActEntry*> find(const std::string& cls) const;                 // exact (case-insensitive)
    std::vector<const ActEntry*> inNamespace(const std::string& prefix) const;
    size_t size() const { return v_.size(); }
    const std::vector<ActEntry>& all() const { return v_; }
    size_t registryCount = 0, packageCount = 0, packagesScanned = 0;
private:
    std::vector<ActEntry> v_; std::multimap<std::string, size_t> by_;
    void add(ActEntry e);
};

// Parse every package folder under `windowsApps` (a folder with an AppxManifest.xml); unreadable ones are counted in `skipped`.
std::vector<AppxPackage> LoadPackageDir(const std::string& windowsApps, size_t& skipped, std::string& err);

} // namespace wa
