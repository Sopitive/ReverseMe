// winapp/AppxOut.cpp -- text rendering of one package; the JSON form lives in AppxOutJson.cpp.
#include "winapp/AppxOut.h"
#include "winapp/WaJson.h"

namespace wa {

bool AppxMatch(const AppxPackage& p, const std::string& m) {
    if (m.empty()) return true;
    if (IContains(p.name, m) || IContains(p.fullName, m) || IContains(p.source, m) || IContains(p.publisher, m) || IContains(p.displayName, m)) return true;
    for (auto& a : p.activations) if (IContains(a.classId, m) || IContains(a.server, m) || IContains(a.executable, m)) return true;
    for (auto& a : p.apps) if (IContains(a.id, m) || IContains(a.executable, m)) return true;
    for (auto& s : p.services) if (IContains(s, m)) return true;
    for (auto& s : p.protocols) if (IContains(s, m)) return true;
    return false;
}

static void Sec(const char* t) { printf("\n%s\n", t); }

void PrintAppx(const AppxPackage& p, const AppxView& v) {
    printf("// %s: %s (%s)\n", p.sourceKind.c_str(), p.source.c_str(), p.manifestBytes ? Fmt("%zu-byte manifest", p.manifestBytes).c_str() : "no manifest");
    if (!p.name.empty()) {
        printf("name       %s\nversion    %s\narch       %s%s\npublisher  %s\n", p.name.c_str(), p.version.c_str(), p.arch.empty() ? "neutral" : p.arch.c_str(),
               p.resourceId.empty() ? "" : ("  resource " + p.resourceId).c_str(), p.publisher.c_str());
        if (!p.familyName.empty()) printf("family     %s\nfull name  %s\n", p.familyName.c_str(), p.fullName.c_str());
        if (!p.displayName.empty()) printf("display    %s   by %s\n", p.displayName.c_str(), p.publisherDisplayName.c_str());
    }
    if (p.hasBlockMap || p.hasSignature || p.hasContentTypes)
        printf("blockmap   %s%s\nsignature  %s\ncontent-types %s\n", p.hasBlockMap ? "present" : "absent",
               p.hasBlockMap && p.blockMapFiles ? Fmt(" (%zu files, %zu blocks, %zu bytes)", p.blockMapFiles, p.blockMapBlocks, p.blockMapBytes).c_str() : "",
               p.hasSignature ? Fmt("present (%zu bytes, magic '%s'%s)", p.signatureBytes, p.signatureMagic.c_str(), p.signatureMagic == "PKCX" ? "" : " - unexpected").c_str() : "absent (not validated either way)",
               p.hasContentTypes ? "present" : "absent");
    for (auto& b : p.bundlePackages) if (v.all || v.files) printf("bundle     %s\n", b.c_str());
    if (!p.info.empty()) { Sec("fields:"); for (auto& kv : p.info) printf("  %-34s %s\n", kv.first.c_str(), kv.second.c_str()); }
    if ((v.all || v.deps) && !p.deps.empty()) { Sec("dependencies:"); for (auto& d : p.deps) printf("  %s\n", d.c_str()); }
    if ((v.all || v.caps) && !p.capabilities.empty()) { Sec("capabilities:"); for (auto& c : p.capabilities) printf("  %s\n", c.c_str()); }
    if ((v.all || v.apps) && !p.apps.empty()) {
        Sec("applications:");
        for (auto& a : p.apps) printf("  %-28s %s%s%s\n", a.id.c_str(), a.executable.c_str(), a.entryPoint.empty() ? "" : ("   entry " + a.entryPoint).c_str(), a.displayName.empty() ? "" : ("   \"" + a.displayName + "\"").c_str());
    }
    if ((v.all || v.act) && !p.activations.empty()) {
        Sec("activatable classes / COM servers:");
        for (auto& a : p.activations) if ((v.match.empty() || IContains(a.classId, v.match) || IContains(a.server, v.match)))
            printf("  %-52s %-18s %s%s%s\n", a.classId.c_str(), a.kind.c_str(), a.server.c_str(), a.threading.empty() ? "" : ("  [" + a.threading + "]").c_str(),
                   a.executable.empty() || a.executable == a.server ? "" : ("  exe " + a.executable).c_str());
    }
    if ((v.all || v.exts) && !p.exts.empty()) {
        Sec("extensions:");
        for (auto& e : p.exts) {
            printf("  %s%s%s%s\n", e.category.c_str(), e.appId.empty() ? "" : ("  app=" + e.appId).c_str(), e.executable.empty() ? "" : ("  exe=" + e.executable).c_str(), e.entryPoint.empty() ? "" : ("  entry=" + e.entryPoint).c_str());
            if (e.category.compare(0, 24, "windows.activatableClass") == 0) { printf("      (%zu detail rows; see --activation)\n", e.attrs.size()); continue; }
            for (auto& a : e.attrs) printf("      %s = %s\n", a.first.c_str(), a.second.c_str());
        }
    }
    if (v.files && !p.files.empty()) { Sec("files:"); for (auto& f : p.files) printf("  %s\n", f.c_str()); }
}

} // namespace wa

namespace wa {
void PrintAppxTable(const std::vector<AppxPackage>& ps, const std::vector<std::string>& skipped, const AppxView& v) {
    (void)v; printf("%-52s %-16s %-6s %4s %5s %4s %5s  %s\n", "package", "version", "arch", "apps", "wrt", "com", "caps", "publisher");
    for (auto& p : ps) {
        size_t cls = 0; for (auto& a : p.activations) if (a.kind != "comServer" && a.kind != "comExeServer" && a.kind != "comSurrogate") ++cls;
        std::string pub = p.publisher; size_t cn = pub.find("CN="); if (cn != std::string::npos) { pub = pub.substr(cn + 3); pub = pub.substr(0, pub.find(',')); }
        printf("%-52s %-16s %-6s %4zu %5zu %4zu %5zu  %s\n", p.name.c_str(), p.version.c_str(), p.arch.empty() ? "neutral" : p.arch.c_str(), p.apps.size(), cls, p.activations.size() - cls, p.capabilities.size(), pub.c_str());
    }
    printf("// %zu package(s)%s\n", ps.size(), skipped.empty() ? "" : Fmt(", %zu folder(s) without a readable manifest (use --verbose to list)", skipped.size()).c_str());
}
}
