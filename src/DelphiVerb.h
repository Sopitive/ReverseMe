#pragma once
// DelphiVerb.h -- `delphi`: programs made with Delphi or Free Pascal / Lazarus (src/delphi/, docs/release/DELPHI.md).
//
// Included INTO Cli.cpp after Il2cppVerb.h (uses FindModulePath, ResolveModuleName, RunImport).
//
//   reverseme delphi <file|module> [--units | --classes [--c] | --interfaces | --funcs | --forms | --events] [--match TEXT] [--json]
//   reverseme delphi <file|module> --apply [--dry-run] [--force]
#include "delphi/Delphi.h"

namespace delphiverb {

inline int Run(int argc, char** argv) {
    delphi::Options o; std::string err;
    if (!delphi::ParseArgs(std::vector<std::string>(argv + 2, argv + argc), o, err)) { std::cerr << "[ERROR] delphi: " << err << "\n"; return rmhelp::UsageHint("delphi"); }
    std::string path = o.file; std::error_code ec;
    if (!std::filesystem::is_regular_file(std::filesystem::path(path), ec)) { uint64_t b = 0; std::string q; if (!FindModulePath(ResolveModuleName(TrimCopy(path)), q, b)) { std::cerr << "[ERROR] delphi: no file or module " << path << "\n"; return 2; } path = WideToUtf8(q); }
    if (char m[4] = {}; o.apply && std::ifstream(std::filesystem::path(path), std::ios::binary).read(m, 4) && !memcmp(m, "\x7f" "ELF", 4)) { std::cerr << "[ERROR] delphi --apply: the names store keys PE builds; " << path << " is an ELF program (the lists work on it)\n"; return 2; }
    if (o.apply) {                                                         // names, prototypes and layouts go the way of any import
        std::vector<std::string> a = { argv[0], "import", "--dll", path, "--from", "delphi" }; if (o.dry) a.push_back("--dry-run"); if (o.force) a.push_back("--force"); if (o.json) a.push_back("--json");
        std::vector<char*> v; for (auto& s : a) v.push_back(s.data()); return importverb::Run((int)v.size(), v.data()); }
    delphi::Program p; if (!p.load(path, err)) { std::cerr << "[ERROR] delphi: " << err << "\n"; return 2; }
    std::cout << delphi::Report(p, path, o.file, o); return 0;
}

} // namespace delphiverb
