#pragma once
// winapp/AppxModel.h -- the data model the `appx` reader (AppxRead*.cpp) produces and the rest of winapp consumes
// (activation index for `winmd`/`com`, the standalone SQL database). Plain data; no I/O.
#include "winapp/Wa.h"

namespace wa {

struct AppxActivation {            // one <ActivatableClass> (in-proc or out-of-proc) or COM server class
    std::string classId;           // WinRT runtime class name, or a CLSID for com-server entries
    std::string kind;              // inProcessServer | outOfProcessServer | comServer | comExeServer | comSurrogate
    std::string server;            // inProc: DLL path relative to the package; outOfProc: <Server Name>; com: Executable
    std::string executable;        // outOfProcessServer / comExeServer: the exe (relative path), else ""
    std::string threading;         // ThreadingModel (both/mta/sta/...), "" if absent
    std::string extension;         // the owning Extension Category, e.g. windows.activatableClass.inProcessServer
};

struct AppxApp {
    std::string id, executable, entryPoint, displayName, startPage;
};

struct AppxExt {                   // any <Extension> / <uap:Extension> element, flattened
    std::string category;          // windows.protocol, windows.fileTypeAssociation, windows.backgroundTasks, windows.service, ...
    std::string appId;             // owning Application Id ("" for package-level extensions)
    std::string entryPoint, executable;
    std::vector<std::pair<std::string, std::string>> attrs;   // useful attributes/children, e.g. ("Protocol","ms-xbl-xxx")
};

struct AppxPackage {
    std::string source;            // the path given
    std::string sourceKind;        // msix | appx | bundle | folder | manifest | game-config
    std::string name, publisher, version, arch, resourceId;
    std::string displayName, publisherDisplayName, description, logo;
    std::string familyName;        // <name>_<publisherId>, "" if not computable
    std::string fullName;          // <name>_<version>_<arch>_<resourceId>_<publisherId>
    std::vector<std::string> deps;             // "Name>=1.2.3.4 (publisher)" for PackageDependency; TargetDeviceFamily/OS lines "os:Windows.Desktop>=10.0.x"
    std::vector<std::string> capabilities;     // "general:internetClient", "restricted:runFullTrust", "device:..."
    std::vector<AppxApp> apps;
    std::vector<AppxActivation> activations;
    std::vector<AppxExt> exts;
    std::vector<std::string> protocols, fileTypes, services;   // convenience lists (also present in exts)
    std::vector<std::string> files;            // zip/blockmap file names or folder listing (capped), "" when unknown
    // --- fields added by the appx reader ---
    std::vector<std::pair<std::string, std::string>> info;   // game-config / XVC container: flattened key/value dump, well-known first
    std::vector<std::string> bundlePackages;   // AppxBundleManifest: "FileName type=... arch=... version=..."
    std::string packageDir;                    // folder form: the folder; zip form: ""
    std::string signatureMagic;                // first 4 bytes of AppxSignature.p7x ("PKCX" when well-formed), "" if absent
    size_t signatureBytes = 0, blockMapBytes = 0, blockMapBlocks = 0, manifestBytes = 0;
    bool hasBlockMap = false, hasSignature = false, hasContentTypes = false;
    size_t blockMapFiles = 0;
};

// Implemented by AppxRead.cpp. `path` = .msix/.appx/.msixbundle zip, a package folder, or an AppxManifest.xml.
bool LoadAppxPackage(const std::string& path, AppxPackage& out, std::string& err);

} // namespace wa
