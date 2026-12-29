// winapp/AppxManifestExt.cpp -- <Extension> elements: activation classes, COM servers, protocols, services, ...
#include "winapp/AppxRead.h"

namespace wa {


// Generic flattening: every descendant's attributes become ("Child.Attr", value), text becomes ("Child", text).
void Flat(const XNode& n, const std::string& path, Attrs& out, int depth) {
    for (auto& k : n.kids) {
        std::string pth = path.empty() ? k.name : path + "/" + k.name;
        for (auto& a : k.attrs) if (a.first.compare(0, 5, "xmlns") != 0) out.push_back({ pth + "@" + a.first, a.second });
        std::string t = Trim(k.text); if (!t.empty() && k.kids.empty()) out.push_back({ pth, t });
        if (depth < 6) Flat(k, pth, out, depth + 1);
    }
}

static void Classes(const XNode& n, const std::string& kind, const std::string& server, const std::string& exe, const std::string& ext, AppxPackage& p) {
    for (auto& k : n.kids) {
        std::string kd = kind, sv = server, ex = exe;
        if (k.name == "InProcessServer") { kd = "inProcessServer"; sv = ""; for (auto& c : k.kids) if (c.name == "Path") sv = Trim(c.text); }
        else if (k.name == "OutOfProcessServer") { kd = "outOfProcessServer"; sv = k.get("ServerName"); ex = ""; for (auto& c : k.kids) if (c.name == "Path") ex = Trim(c.text); }
        else if (k.name == "ExeServer") { kd = "comExeServer"; sv = k.get("Executable"); ex = sv; }
        else if (k.name == "SurrogateServer") { kd = "comSurrogate"; sv = k.get("DisplayName"); }
        if (k.name == "ActivatableClass") p.activations.push_back({ k.get("ActivatableClassId"), kd, sv, ex, k.get("ThreadingModel"), ext });
        else if (k.name == "Class" && (k.attr("Id") || k.attr("ClassId"))) {
            std::string s = kd == "comSurrogate" ? k.get("Path", sv) : sv;
            p.activations.push_back({ k.get("Id", k.get("ClassId")), kd.empty() ? "comServer" : kd, s, ex, k.get("ThreadingModel"), ext });
        }
        Classes(k, kd, sv, ex, ext, p);
    }
}

void FillExtension(const XNode& e, const std::string& appId, AppxPackage& p) {
    AppxExt x; x.category = e.get("Category"); x.appId = appId; x.entryPoint = e.get("EntryPoint"); x.executable = e.get("Executable");
    Flat(e, "", x.attrs, 0);
    for (auto& a : x.attrs) {
        const std::string& k = a.first, &v = a.second;
        if (x.category == "windows.protocol" && k == "Protocol@Name") p.protocols.push_back(v);
        else if (x.category == "windows.fileTypeAssociation" && k.find("FileType") != std::string::npos && k.find('@') == std::string::npos) p.fileTypes.push_back(v);
        else if (x.category == "windows.service" && k == "Service@Name") {
            std::string st, ac; for (auto& b : x.attrs) { if (b.first == "Service@StartupType") st = b.second; if (b.first == "Service@StartAccount") ac = b.second; }
            p.services.push_back(v + " (" + (st.empty() ? "?" : st) + ", " + (ac.empty() ? "?" : ac) + (x.executable.empty() ? "" : ", " + x.executable) + ")");
        }
    }
    if (x.category.compare(0, 24, "windows.activatableClass") == 0 || x.category == "windows.comServer" || x.category == "windows.comInterface")
        Classes(e, "", "", "", x.category, p);
    if (x.category == "windows.comServer" && !e.kids.empty()) {}
    p.exts.push_back(std::move(x));
}

} // namespace wa
