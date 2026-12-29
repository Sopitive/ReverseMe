#pragma once
// winapp/ComDb.h -- COM registration data read from an offline SOFTWARE hive (HKLM\SOFTWARE\Classes and the WOW6432Node view):
// CLSID -> server, ProgID, AppID (DCOM identity and launch/access permissions), TypeLib, interface -> proxy/stub.
#include "winapp/RegSd.h"
#include "winapp/Regf.h"
#include "winapp/Services.h"

namespace wa {

struct ComServer { std::string kind, path, threading, view, host, serviceImpl, note; };   // kind: InprocServer32 | LocalServer32 | InprocHandler32 | LocalService | PackagedCom
struct ComClass {
    std::string clsid, name, progId, verIndProgId, appId, typeLib, treatAs, view, package;
    std::vector<ComServer> servers; std::vector<std::string> categories; bool found = false;
};
struct ComApp {
    std::string appId, name, localService, serviceParams, runAs, dllSurrogate, remoteServer, authLevel, activateAtStorage; SdInfo launch, access;
    bool hasLaunch = false, hasAccess = false, found = false; std::vector<std::string> clsids;      // classes that name this AppID
};
struct ComIface { std::string iid, name, proxyStub, proxyDll, proxyHost, numMethods, baseInterface, typeLib, typeLibVer, view; bool found = false; };
struct ComTypeLib { std::string guid, name; std::vector<std::string> entries; bool found = false; };    // entries: "1.0 [0] win64 path"

class ComDb {
public:
    bool open(const WinRoot& wr, const std::string& softwareHive, const std::string& systemHive, std::string& err);
    ComClass cls(const std::string& clsid, const std::string& view = "native") const;
    ComApp app(const std::string& appId) const;
    ComIface iface(const std::string& iid, const std::string& view = "native") const;
    ComTypeLib typeLib(const std::string& guid) const;
    ComClass progId(const std::string& name) const;                                  // ProgID -> class
    std::vector<std::string> findClasses(const std::string& text, size_t limit) const;     // CLSIDs whose name/ProgID/server/AppID contains text
    std::vector<std::string> findInterfaces(const std::string& text, size_t limit) const;
    std::vector<std::string> classesOfServer(const std::string& file, size_t limit) const; // CLSIDs whose server path ends with `file`
    std::vector<std::string> classesOfApp(const std::string& appId) const;
    std::vector<std::string> keyNames(const std::string& path) const;                       // subkey names below Classes\\<path>
    bool machineDefaults(std::vector<std::pair<std::string, SdInfo>>& out) const;          // Microsoft\Ole default permissions
    size_t classCount() const, interfaceCount() const;
    WinRoot wr; std::string hivePath; bool dirty = false;
private:
    Hive h_; ServiceSet svc_; bool haveSvc_ = false;
    Hive::Key root(const std::string& view) const;
    void fillServer(ComServer& s) const;
    void addPackaged(ComClass& c) const;
};

std::string NormGuid(const std::string& s);       // "{XXXXXXXX-...}" upper-case, "" if not a GUID (accepts without braces)

} // namespace wa
