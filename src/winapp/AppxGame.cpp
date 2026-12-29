// winapp/AppxGame.cpp -- MicrosoftGame.config (GDK): well-known fields first, then a flat dump of everything.
#include "winapp/AppxRead.h"

namespace wa {

bool FillGameConfig(const XNode& r, AppxPackage& p, std::string& err) {
    if (r.name != "Game") { err = "root element is <" + r.name + ">, expected <Game> (MicrosoftGame.config)"; return false; }
    p.sourceKind = "game-config";
    if (const XNode* id = r.first("Identity")) { p.name = id->get("Name"); p.publisher = id->get("Publisher"); p.version = id->get("Version"); }
    FinishIdentity(p);
    for (auto& a : r.attrs) if (a.first.compare(0, 5, "xmlns") != 0) p.info.push_back({ "Game@" + a.first, a.second });
    static const char* known[] = { "TitleId", "StoreId", "MSAAppId", "ContentIdOverride", "RequiresXboxLive", "AdvancedUserModel", "KinectRequired", "SupportedLanguages" };
    for (const char* k : known) if (const XNode* n = r.first(k)) p.info.push_back({ k, Trim(n->text) });
    if (const XNode* v = r.first("ShellVisuals")) for (auto& a : v->attrs) p.info.push_back({ "ShellVisuals@" + a.first, a.second });
    if (const XNode* l = r.first("ExecutableList"))
        for (auto& e : l->kids) if (e.name == "Executable") {
            AppxApp a; a.id = e.get("Id"); a.executable = e.get("Name"); a.entryPoint = e.get("TargetDeviceFamily"); a.displayName = e.get("DlcPackageName");
            p.apps.push_back(a);
            std::string d; for (auto& at : e.attrs) d += (d.empty() ? "" : " ") + at.first + "=" + at.second;
            p.info.push_back({ "Executable", d });
        }
    Attrs flat; Flat(r, "", flat, 0);
    for (auto& f : flat) { bool dup = false; for (auto& q : p.info) if (q == f) { dup = true; break; } if (!dup) p.info.push_back(f); }
    for (auto& f : flat) if (f.first == "DesktopRegistration/DependencyList/KnownDependency@Name" || f.first.find("PackageDependency") != std::string::npos) p.deps.push_back(f.first + "=" + f.second);
    return true;
}

} // namespace wa
