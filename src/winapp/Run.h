#pragma once
// winapp/Run.h -- entry points of the Windows app-stack verbs (docs/WINAPP.md). argv[1] is the verb.
#include <string>
#include <vector>
namespace wa {
int RunInventory(int argc, char** argv);   // inventory <dir|glob>... | inventory services ...
int RunReg(int argc, char** argv);         // reg <hive> ls|get|find|info
int RunWinmd(int argc, char** argv);       // winmd <file.winmd|dll>
int TryBytecode(int argc, char** argv); // negative if the native dispatcher should continue
int RunCil(int argc, char** argv);         // cil <assembly.dll> -- disassemble method IL (Cil.cpp)
int RunCom(int argc, char** argv);         // com <clsid|name|iid>
int RunAppx(int argc, char** argv);        // appx <package|folder|manifest|config>
int RunToken(int argc, char** argv);
int RunUwp(int argc, char** argv);         // uwp gaps <package> -- WinRT classes the binaries activate vs what Wine has (UwpGaps.cpp)       // token inspect <file|->

// `db --winapp DIR`: the standalone Windows app-stack database (tables wa_*, sql/WinappSchema.h).
struct WinappDbOpts {
    std::string winDir, out, softwareHive, systemHive; std::vector<std::string> extraDirs;   // extraDirs: more PE folders (recursive) for wa_files
    bool inventory = true, services = true, com = true, winmd = true, appx = true, rpc = true, quiet = false; int jobs = 8;
};
int BuildWinappDb(const WinappDbOpts& o, std::string& err);       // writes o.out (replaced atomically)
} // namespace wa
