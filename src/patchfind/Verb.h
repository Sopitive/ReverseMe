#pragma once
// patchfind/Verb.h -- `patches <module> --find | --against <original> | --live <program.exe or pid>`. `patches <module>` alone stays the list
// of the patches the user recorded (PatchVerb.h). Included INTO Cli.cpp after PatchVerb.h (cmtverb::Resolve, rmnames, live::).
#include "patchfind/PatchFind.h"

namespace patchfind {

inline bool Wanted(int argc, char** argv) { for (int i = 2; i < argc; ++i) { const std::string a = argv[i]; if (a == "--find" || a == "--against" || a == "--live") return true; } return false; }

inline int Run(int argc, char** argv) {
    std::vector<std::string> pos; std::string dll, against, pidArg; bool json = false, all = false, find = false, live = false; FindOptions fo;
    auto bad = [](const std::string& why) { std::cerr << "[ERROR] patches: " << why << "\nusage: reverseme patches <module> --find | --against <original file> | --live <program.exe | pid>  [--all] [--json]\n"; rmhelp::UsageHint("patches"); return 2; };
    for (int i = 2; i < argc; ++i) {
        const std::string a = argv[i]; const bool more = i + 1 < argc;
        if (a == "--json") json = true; else if (a == "--all") all = true; else if (a == "--find") find = true;
        else if (a == "--against" || a == "--live" || a == "--dll" || a == "--jobs") {
            if (!more) return bad(a + " needs a value"); const std::string v = argv[++i];
            if (a == "--against") against = v; else if (a == "--live") { live = true; pidArg = v; } else if (a == "--dll") dll = v; else fo.jobs = std::clamp(atoi(v.c_str()), 1, 64);
        } else if (a.rfind("--", 0) == 0) return bad("unknown option " + a);
        else pos.push_back(a);
    }
    if (pos.size() != 1) return bad("one module is needed");
    if (find + !against.empty() + live != 1) return bad("use one of --find, --against and --live");
    Report r; std::string err, modName, path; uint64_t base = 0; std::string sha;
    if (live) {
        int pid = pidArg.find_first_not_of("0123456789") == std::string::npos ? atoi(pidArg.c_str()) : 0;
#if RM_LIVE
        if (!pid) pid = live::FindWinePid(pidArg);
#endif
        if (pid <= 0) { std::cerr << "[ERROR] no running process is called " << pidArg << "\n"; return 3; }
        modName = pos[0].substr(pos[0].find_last_of("/\\") == std::string::npos ? 0 : pos[0].find_last_of("/\\") + 1);
        if (!LiveFile(pid, modName, path, base, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
        uint64_t fileBase = 0; auto wide = WidenUtf8(path); if (!ReadPeImageBase(wide, fileBase)) { std::cerr << "[ERROR] cannot read " << path << "\n"; return 3; }
        auto& names = rmnames::For(modName, path, fileBase);
        if (!Live(pid, modName, [&](uint32_t a) { return names.nameOf(a); }, r, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    } else {
        std::error_code ec;   // a mod is mostly not in a folder the tool knows: a path, or a file right here, is taken as it is
        if (dll.empty() && std::filesystem::is_regular_file(pos[0], ec)) { dll = pos[0]; pos[0] = std::filesystem::path(pos[0]).filename().string(); }
        if (!cmtverb::Resolve(pos[0], dll, modName, path, base, sha)) return 2;
        Mod m, o; if (!Load(WideToUtf8(path), m, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
        if (!against.empty() && !Load(against, o, err)) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
        // names belong to one build: for a patched copy those of the original, where the user's work is, else its own
        auto& own = rmnames::For(modName, WideToUtf8(path), base); std::map<uint32_t, std::string> names;
        if (!against.empty()) { const size_t s = against.find_last_of("/\\"); const std::string on = s == std::string::npos ? against : against.substr(s + 1); names = own.asMap(); rmnames::Invalidate(); for (auto& n : rmnames::For(on, against, o.im.base).asMap()) names[n.first] = n.second; }
        else names = own.asMap();
        auto name = [&](uint32_t a) { auto it = names.find(a); return it == names.end() ? std::string() : it->second; };
        if (!(find ? Find(m, name, fo, r, err) : Against(m, o, name, r, err))) { std::cerr << "[ERROR] " << err << "\n"; return 3; }
    }
    if (json) printf("%s\n", Json(r, modName, all).c_str()); else PrintText(r, all);
    return 0;
}

} // namespace patchfind
