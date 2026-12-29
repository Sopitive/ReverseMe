// winapp/AppxManifest.cpp -- AppxManifest.xml / AppxBundleManifest.xml -> AppxPackage (identity, deps, capabilities, apps).
#include "winapp/AppxRead.h"

namespace wa {

void FillExtension(const XNode& ext, const std::string& appId, AppxPackage& p);   // AppxManifestExt.cpp

static void Deps(const XNode& d, AppxPackage& p) {
    for (auto& k : d.kids) {
        if (k.name == "PackageDependency") p.deps.push_back(k.get("Name") + ">=" + k.get("MinVersion", "0") + (k.attr("Publisher") ? " (" + k.get("Publisher") + ")" : ""));
        else if (k.name == "TargetDeviceFamily") p.deps.push_back("os:" + k.get("Name") + ">=" + k.get("MinVersion") + (k.attr("MaxVersionTested") ? " tested<=" + k.get("MaxVersionTested") : ""));
        else if (k.name == "OSPackageDependency") p.deps.push_back("ospackage:" + k.get("Name") + ">=" + k.get("MinVersion"));
        else if (k.name == "MainPackageDependency") p.deps.push_back("main:" + k.get("Name") + (k.attr("Publisher") ? " (" + k.get("Publisher") + ")" : ""));
        else if (k.name == "PackageDependency") {}
        else if (k.name == "Prerequisites") for (auto& q : k.kids) p.deps.push_back("prereq:" + q.name + "=" + q.text);
    }
}

static void Caps(const XNode& c, AppxPackage& p) {
    for (auto& k : c.kids) {
        if (k.name == "Capability") p.capabilities.push_back((k.prefix.empty() ? "general" : k.prefix == "rescap" ? "restricted" : k.prefix) + ":" + k.get("Name"));
        else if (k.name == "DeviceCapability") p.capabilities.push_back("device:" + k.get("Name") + (k.attr("Function") ? "" : ""));
        else if (k.name == "CustomCapability") p.capabilities.push_back("custom:" + k.get("Name"));
    }
}

static void App(const XNode& a, AppxPackage& p) {
    AppxApp x; x.id = a.get("Id"); x.executable = a.get("Executable"); x.entryPoint = a.get("EntryPoint"); x.startPage = a.get("StartPage");
    for (auto& k : a.kids) if (k.name == "VisualElements") x.displayName = k.get("DisplayName");
    p.apps.push_back(x);
    for (auto& k : a.kids) if (k.name == "Extensions") for (auto& e : k.kids) if (e.name == "Extension") FillExtension(e, x.id, p);
}

bool FillManifest(const XNode& r, AppxPackage& p, std::string& err) {
    if (r.name != "Package" && r.name != "Bundle") { err = "root element is <" + r.name + ">, expected <Package> or <Bundle>"; return false; }
    const XNode* id = r.first("Identity"); if (!id) { err = "manifest has no <Identity>"; return false; }
    p.name = id->get("Name"); p.publisher = id->get("Publisher"); p.version = id->get("Version");
    p.arch = id->get("ProcessorArchitecture"); p.resourceId = id->get("ResourceId");
    if (const XNode* pr = r.first("Properties")) {
        for (auto& k : pr->kids) { if (k.name == "DisplayName") p.displayName = k.text; else if (k.name == "PublisherDisplayName") p.publisherDisplayName = k.text;
            else if (k.name == "Description") p.description = k.text; else if (k.name == "Logo") p.logo = k.text; }
    }
    if (const XNode* d = r.first("Dependencies")) Deps(*d, p);
    if (const XNode* d = r.first("Prerequisites")) Deps(*d, p);
    if (const XNode* c = r.first("Capabilities")) Caps(*c, p);
    if (const XNode* a = r.first("Applications")) for (auto& k : a->kids) if (k.name == "Application") App(k, p);
    if (const XNode* e = r.first("Extensions")) for (auto& k : e->kids) if (k.name == "Extension") FillExtension(k, "", p);
    if (const XNode* b = r.first("Packages"))
        for (auto& k : b->kids) if (k.name == "Package")
            p.bundlePackages.push_back(k.get("FileName") + " type=" + k.get("Type") + (k.attr("Architecture") ? " arch=" + k.get("Architecture") : "") + " version=" + k.get("Version") + (k.attr("ResourceId") ? " res=" + k.get("ResourceId") : ""));
    FinishIdentity(p); return true;
}

static void Count(const XNode& n, size_t& files, size_t& blocks) {
    for (auto& k : n.kids) { if (k.name == "File") ++files; else if (k.name == "Block") ++blocks; Count(k, files, blocks); }
}
void FillBlockMap(const XNode& r, AppxPackage& p) { p.hasBlockMap = true; Count(r, p.blockMapFiles, p.blockMapBlocks); }

} // namespace wa
