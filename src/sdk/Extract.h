#pragma once
// sdk/Extract.h -- `sdk extract`: decompile the members through the same dc pipeline as `decompile-all`
// and lay the result out as a tree (one file per class / source directory / address block).
#include "Cmds3.h"
#include "TypesApply.h"
#include <filesystem>
#include <regex>

namespace sdkverb {

namespace fs = std::filesystem;
inline void WriteFile(const std::string& p, const std::string& t) { fs::create_directories(fs::path(p).parent_path()); std::ofstream f(p, std::ios::binary); f << t; }
inline std::string ReadFile(const std::string& p) { std::ifstream f(p, std::ios::binary); return std::string((std::istreambuf_iterator<char>(f)), {}); }
inline std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

// sub_<VA> / unk_<VA> / qword_<VA>: swap every auto name that has a real name for it
inline std::string Rename(const std::string& text, uint64_t base, const std::map<uint32_t, std::string>& nm) {
    static const std::regex re(R"(\b(sub|FUN|unk|off|qword|dword|byte|word|xmmword|stru|asc|flt|dbl)_([0-9A-Fa-f]{8,12})\b)");
    std::string out; auto b = std::sregex_iterator(text.begin(), text.end(), re); size_t last = 0;
    for (auto it = b; it != std::sregex_iterator(); ++it) {
        uint64_t v = strtoull((*it)[2].str().c_str(), nullptr, 16); auto f = v >= base && v - base < 0xFFFFFFFFull ? nm.find((uint32_t)(v - base)) : nm.end();
        out.append(text, last, (size_t)it->position() - last); out += f != nm.end() ? f->second : it->str(); last = (size_t)(it->position() + it->length());
    }
    out.append(text, last, std::string::npos); return out;
}

inline bool RunDecompile(const Args& a, Ctx& C, const std::string& work, const std::vector<uint32_t>& rvas, std::string& err) {
    const sdk::Input& I = C.L.in; std::string list;
    for (uint32_t r : rvas) list += Hex(r) + "\n";
    WriteFile(work + "/list.txt", list);
    emitall::Ctx ec; ec.module = C.L.modName; ec.pe = WideToUtf8(C.L.path); ec.base = I.base;
    for (size_t f = 0; f < I.n(); ++f) ec.functions.push_back({ I.fb[f], I.fe[f] });
    typescli::g_skipUserTypes = false; UseUserTypes(ec.module, C.L.path);
    if (const types::Db* d = SdkDb(C)) dcbridge::SetTypes(d);                    // the recovered Havok-style structs (TypesApply.h)
    if (!a.compilable) setenv("REVERSEME_EMIT_READABLE", "1", 1);
    std::vector<std::string> av = { "rm", "decompile-all", ec.module, "--out", work, "--list", work + "/list.txt", "--timeout", std::to_string((int)a.timeout) };
    if (a.jobs > 0) { av.push_back("--jobs"); av.push_back(std::to_string(a.jobs)); }
    std::vector<char*> argv; for (auto& s : av) argv.push_back(const_cast<char*>(s.c_str()));
    fflush(stdout); int saved = dup(1); dup2(2, 1);                         // decompile-all's progress goes to stderr
    int rc = emitall::DecompileAll(ec, (int)argv.size(), argv.data());
    fflush(stdout); dup2(saved, 1); close(saved);
    if (rc != 0) err = "decompile-all failed (rc " + std::to_string(rc) + ")";
    return rc == 0;
}

} // namespace sdkverb
