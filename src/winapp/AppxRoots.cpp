// winapp/AppxRoots.cpp -- .GamingRoot, Content/ and broken WindowsApps junctions (AppxRoots.h).
#include "winapp/AppxRoots.h"
#include "winapp/WaPath.h"
#include <filesystem>
#include <fstream>
#include <set>
namespace fs = std::filesystem;

namespace wa {

std::vector<std::string> GamingRootFolders(const std::string& volRoot) {
    std::vector<std::string> out;
    std::string f = ResolveCI(volRoot + "/.GamingRoot");
    if (f.empty()) return out;
    std::ifstream in(f, std::ios::binary);
    std::vector<uint8_t> b((std::istreambuf_iterator<char>(in)), std::istreambuf_iterator<char>());
    if (b.size() < 8 || memcmp(b.data(), "RGBX", 4) != 0) return out;
    uint32_t n = R32(&b[4]); size_t p = 8;
    for (uint32_t k = 0; k < n && k < 64 && p + 2 <= b.size(); ++k) {
        size_t e = p; while (e + 1 < b.size() && (b[e] | b[e + 1])) e += 2;
        std::string s = Utf16To8(&b[p], (e - p) / 2);
        for (auto& c : s) if (c == '\\') c = '/';
        while (!s.empty() && s[0] == '/') s.erase(0, 1);
        if (s.size() > 2 && s[1] == ':') s.erase(0, 2);   // (a drive-qualified path: relative to this volume all the same)
        while (!s.empty() && s[0] == '/') s.erase(0, 1);
        if (!s.empty()) out.push_back(s);
        p = e + 2;
    }
    return out;
}

std::vector<std::string> WindowsVolumes(const std::vector<std::string>& extra) {
    std::set<std::string> seen; std::vector<std::string> v;
    auto add = [&](std::string m) {
        while (m.size() > 1 && m.back() == '/') m.pop_back();
        std::error_code ec; if (m.empty() || !fs::is_directory(m, ec)) return;
        if (seen.insert(m).second) v.push_back(m);
    };
    for (auto& e : extra) add(e);
    std::ifstream mounts("/proc/mounts");
    for (std::string l; std::getline(mounts, l);) {
        auto f = Split(l, ' ');
        if (f.size() < 3) continue;
        std::string mp, t = f[2];
        for (size_t i = 0; i < f[1].size(); ++i) {   // /proc/mounts escapes space as \040
            if (f[1][i] == '\\' && i + 3 < f[1].size()) { mp += (char)strtol(f[1].substr(i + 1, 3).c_str(), nullptr, 8); i += 3; }
            else mp += f[1][i];
        }
        bool ntfs = t == "ntfs3" || t == "ntfs" || t == "ntfs-3g";
        if (t == "fuseblk") {   // ntfs-3g mounts report fuseblk: a Windows volume has one of these at its root
            std::error_code ec;
            for (const char* k : { "$Recycle.Bin", "System Volume Information", ".GamingRoot", "WindowsApps", "Windows" }) if (fs::exists(mp + "/" + k, ec)) { ntfs = true; break; }
        }
        if (ntfs) add(mp);
    }
    std::sort(v.begin(), v.end(), [](const std::string& a, const std::string& b) { return a.size() > b.size(); });
    return v;
}

// a link text's volume-relative tail: `./../../WindowsApps/X/` -> `WindowsApps/X`, `\??\D:\WindowsApps\X` -> `WindowsApps/X`
static std::string LinkTail(std::string t) {
    for (auto& c : t) if (c == '\\') c = '/';
    if (t.compare(0, 4, "/??/") == 0) t.erase(0, 4);
    if (t.size() >= 2 && t[1] == ':') t.erase(0, 2);
    std::vector<std::string> parts;
    bool lead = true;
    for (auto& c : Split(t, '/')) {
        if (c.empty() || c == ".") continue;
        if (c == ".." && lead) continue;
        lead = false;
        if (c == "..") { if (!parts.empty()) parts.pop_back(); continue; }
        parts.push_back(c);
    }
    return Join(parts, "/");
}

std::string FollowLink(const std::string& path, const std::vector<std::string>& volumes, std::string* note) {
    if (note) note->clear();
    std::error_code ec;
    std::string cur = path;
    for (int depth = 0; depth < 8; ++depth) {
        if (!fs::is_symlink(cur, ec)) return cur;
        if (fs::exists(cur, ec)) { fs::path c = fs::canonical(cur, ec); return ec ? cur : c.string(); }
        std::string text = fs::read_symlink(cur, ec).string();
        if (ec) return "";
        std::string tail = LinkTail(text);
        if (tail.empty()) return "";
        std::string hit;
        for (auto& v : volumes) { std::string r = ResolveCI(v + "/" + tail); if (!r.empty()) { hit = r; break; } }
        if (hit.empty()) {
            if (note) *note = fs::path(path).filename().string() + " -> " + text + ": broken, and " + tail + " is on none of the Windows volumes (" + Join(volumes, ", ") + ")";
            return "";
        }
        if (note) *note = fs::path(path).filename().string() + " -> " + text + ": broken here (a junction to another drive); found " + hit;
        cur = hit;
    }
    return cur;
}

std::string PackageDirOf(const std::string& dir) {
    for (const char* sub : { "", "/Content" }) {
        std::string d = dir + sub;
        if (!ResolveCI(d + "/AppxManifest.xml").empty() || !ResolveCI(d + "/MicrosoftGame.config").empty()) return ResolveCI(d);
    }
    return "";
}

std::vector<std::string> PackageDirs(const std::string& dir0, const std::vector<std::string>& volumes,
                                     std::vector<std::string>& notes, std::vector<std::string>& skipped) {
    std::vector<std::string> out; std::set<std::string> seen;
    auto push = [&](const std::string& d) { std::error_code ec; fs::path c = fs::canonical(d, ec); if (seen.insert(ec ? d : c.string()).second) out.push_back(d); };
    std::string note;
    std::string dir = FollowLink(ResolveCI(dir0), volumes, &note);
    if (!note.empty()) notes.push_back(note);
    if (dir.empty()) { skipped.push_back(dir0 + ": " + (note.empty() ? "not found" : note)); return out; }
    if (std::string p = PackageDirOf(dir); !p.empty()) { push(p); return out; }
    // a folder of package folders: each subfolder (or link), its manifest here or under Content/
    auto children = [&](const std::string& d) {
        std::vector<std::string> subs; std::error_code ec;
        for (fs::directory_iterator it(d, ec), e; !ec && it != e; it.increment(ec)) {
            std::error_code e2;
            if (it->is_symlink(e2) || it->is_directory(e2)) subs.push_back(it->path().string());
        }
        std::sort(subs.begin(), subs.end());
        for (auto& s : subs) {
            std::string n2; std::string r = FollowLink(s, volumes, &n2);
            if (!n2.empty() && !r.empty()) notes.push_back(n2);
            std::string name = fs::path(s).filename().string();
            if (r.empty()) { skipped.push_back(name + ": " + n2); continue; }
            std::string p = PackageDirOf(r);
            if (p.empty()) { skipped.push_back(name + ": no AppxManifest.xml or MicrosoftGame.config (here or in Content/)"); continue; }
            push(p);
        }
    };
    std::vector<std::string> roots = GamingRootFolders(dir);
    bool volumeRoot = !roots.empty();
    for (auto& r : roots) {
        std::string d = ResolveCI(dir + "/" + r);
        if (d.empty()) { notes.push_back(".GamingRoot names " + r + ", which is not on this volume"); continue; }
        notes.push_back(".GamingRoot: games in " + d);
        children(d);
    }
    if (volumeRoot || !ResolveCI(dir + "/$Recycle.Bin").empty()) {   // a volume root: its WindowsApps folders too
        for (const char* w : { "WindowsApps", "Program Files/WindowsApps" }) {
            std::string d = ResolveCI(dir + "/" + w);
            if (!d.empty()) { notes.push_back("packages in " + d); children(d); volumeRoot = true; }
        }
    }
    if (!volumeRoot) children(dir);
    return out;
}

} // namespace wa
