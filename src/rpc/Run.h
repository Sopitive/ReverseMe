#pragma once
// rpc/Run.h -- the `rpc` verb (docs/RPC.md).
#include "rpc/Out.h"
#include <functional>

namespace rpcx {

// Resolves a bare module name ("TokenBroker.dll") the way the other verbs do (dllpaths.txt, REVERSEME_DLL_ROOTS); set by Cli.cpp.
using ModuleResolver = std::function<bool(const std::string& name, std::string& path)>;
void SetModuleResolver(ModuleResolver r);

int RunRpc(int argc, char** argv);                       // rpc <module> [uuid|name] | rpc scan <dir|glob>...
int RunScan(int argc, char** argv);                      // rpc scan ...   (RunScan.cpp)
bool ResolveModule(const std::string& arg, const std::string& winDir, std::string& path, std::string& err);

// `rpc scan`: one row per analysed binary
struct ScanRow { std::string path, name; std::vector<std::string> services; Result res; bool analysed = false; std::string err; };
struct ScanSet { std::vector<ScanRow> rows; size_t scanned = 0, noRpc = 0, failed = 0; bool haveServices = false; };
void PrintScan(const ScanSet& s, const OutOpts& o, bool procs);       // ScanOut.cpp
bool ScanFiles(const std::vector<std::string>& patterns, bool recursive, const std::string& win, const std::vector<std::string>& match, int jobs, bool strings,
               ScanSet& out, std::string& err);                       // RunScan.cpp (also used by `db --rpc`)

// label-derived names (by=label) of every analysed module of a set -> the annotation store (apply) or a dry run; prints one line per module
int ApplyScanLabels(const ScanSet& S, bool apply);

// `--win DIR`: names for COM interfaces the proxy tables leave unnamed (WinRT proxies), from HKLM\\SOFTWARE\\Classes\\Interface of the offline install.
size_t JoinRegistryNames(Result& r, const std::string& winDir);

// names: proposals -> the annotation store (by=rpc); an existing real name always wins. Returns records written.
struct ApplyStats { size_t proposed = 0, written = 0, keptExisting = 0, same = 0, notInImage = 0; std::vector<std::string> examples; };
bool ApplyNames(const Result& r, bool dryRun, ApplyStats& st, std::string& err);

} // namespace rpcx
