// winapp/ActPackages.cpp -- package side of the activation index (uses the appx reader).
#include "winapp/ActIndex.h"
#include "winapp/WaPath.h"
#include <filesystem>

namespace wa {

std::vector<AppxPackage> LoadPackageDir(const std::string& root, size_t& skipped, std::string& err) {
    std::error_code ec; std::vector<std::string> dirs; std::vector<AppxPackage> out; skipped = 0;
    for (std::filesystem::directory_iterator it(root, ec), e; !ec && it != e; it.increment(ec)) { std::error_code e2; if (it->is_directory(e2)) dirs.push_back(it->path().string()); }
    if (ec) { err = "cannot read " + root; return out; }
    std::sort(dirs.begin(), dirs.end());
    for (auto& d : dirs) {
        if (ResolveCI(d + "/AppxManifest.xml").empty()) { ++skipped; continue; }
        AppxPackage p; std::string e2; if (LoadAppxPackage(d, p, e2)) out.push_back(std::move(p)); else ++skipped;
    }
    return out;
}

static std::string Slash(std::string s) { for (auto& c : s) if (c == '\\') c = '/'; return s; }

size_t ActIndex::loadPackages(const std::string& root, const WinRoot&, std::string& err) {
    size_t skipped = 0; auto pk = LoadPackageDir(root, skipped, err); size_t before = v_.size(); packagesScanned = pk.size();
    for (auto& p : pk) for (auto& a : p.activations) {
        std::string dir = p.packageDir;
        ActEntry e; e.source = "package"; e.cls = a.classId; e.package = p.fullName.empty() ? p.name : p.fullName; e.extension = a.extension; e.threading = a.threading;
        e.kind = a.kind == "inProcessServer" ? "in-process" : a.kind == "outOfProcessServer" ? "out-of-process" : "com-server";
        if (a.kind == "inProcessServer") { e.dll = a.server; e.dllHost = ResolveCI(dir + "/" + Slash(a.server)); }
        else { e.server = a.server; e.serverExe = a.executable; e.dll = a.executable; if (!a.executable.empty()) e.dllHost = ResolveCI(dir + "/" + Slash(a.executable)); }
        add(std::move(e));
    }
    packageCount = v_.size() - before; return packageCount;
}

} // namespace wa
