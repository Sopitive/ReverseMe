#pragma once
//
// EmitAll.h — whole-binary decompile + emit + compile pipeline (docs/EMIT.md).
//
//   decompile-all <module> --out <dir> [--jobs N] [--sample K | --range a-b] [--resume]
//       every function through dc (forked workers, per-function timeout, shared
//       on-disk summary cache). Writes <dir>/fn/<RVA>.c (auto names, so the text
//       never depends on the name store) and <dir>/status.jsonl.
//   emit <module> --out <dir> [--compile] [--fix] [--jobs N]
//       turns <dir>/fn/ into a source tree: prelude.h, externs.h, globals.c,
//       one .c per recovered source file, groups.json; --compile runs clang per
//       function and records pass/fail by error class; --fix runs the automatic
//       fix passes until they stop helping.
//
// The CLI (Cli.cpp) only resolves the module and gathers the function list and
// names; everything else lives in EmitDecompile.cpp / EmitLayout.cpp / EmitCompile.cpp.
//
#include <filesystem>
#include <cstdint>
#include <functional>
#include <map>
#include <string>
#include <vector>

namespace emitall {

struct FnExtent { uint32_t begin = 0, end = 0; };

struct Ctx {
    std::string module;                  // e.g. "haloreach.dll"
    std::string pe;                      // path on disk (UTF-8)
    uint64_t base = 0;                   // image base
    std::vector<FnExtent> functions;     // every function the analyzer knows (sorted by begin)
    std::map<uint32_t, std::string> names;   // rva -> stored name (function or data), from the name provider
};

// argv/argc are the full command line; options start at argv[3] (argv[2] = module).
int DecompileAll(const Ctx& c, int argc, char** argv);
int Emit(const Ctx& c, int argc, char** argv);
#ifdef _WIN32
// Windows only: body of the hidden `__emitworker` verb (decompile-all's worker process).
int WorkerMain(const std::string& pe, const std::string& fnDir, int protoFd);
#endif

// EmitRecompile.cpp: the recompile round trip without Python
int RunMsvcBuildVerb(int argc, char** argv);   // `reverseme msvcbuild <emit dir> <work dir> ...`
int RunByteCmpVerb(const std::string& pePath, const std::string& module, const std::vector<std::pair<uint32_t, uint32_t>>& fns, int argc, char** argv);   // `reverseme bytecmp`
int RunBehaveVerb(const std::string& pePath, const std::string& module, int argc, char** argv);
int RunRecomp1Verb(const std::string& pePath, const std::string& module, const std::vector<std::pair<uint32_t, uint32_t>>& fns, int argc, char** argv);   // `reverseme recomp1` (EmitRecompile.cpp)
int RunPtrFeatVerb(const std::string& pePath, const std::string& module, int argc, char** argv);   // `reverseme ptrfeat` (PtrFeat.cpp)   // `reverseme behavecmp` (EmitBehave.cpp)
int RunRebuildVerb(const std::string& module, const std::string& dll, int argc, char** argv);   // `reverseme rebuild` (EmitWork.cpp): the whole loop
int RunTodoVerb(int argc, char** argv);                                    // `reverseme todo` (EmitWork.cpp): what to fix next
bool WriteVsProject(const std::filesystem::path& dir, std::string& report);   // <stem>.sln / .vcxproj / rm.props / compile_commands.json (EmitProject.cpp)
int RunProjectVerb(int argc, char** argv);   // `reverseme project <emit dir>`
// EmitVerify.cpp: the rebuild / hybrid checks without Python (were tools/emit/relocverify.py, initcmp.py, bytesverify.py)
int RunRelocVerifyVerb(int argc, char** argv);   // `reverseme relocverify <orig> <tree> <rebuilt> <lld map>`
int RunInitCmpVerb(int argc, char** argv);       // `reverseme initcmp <orig> <tree> <lld map> <orig.dump> <rebuilt.dump>`
int RunBytesVerifyVerb(int argc, char** argv);   // `reverseme bytesverify <emit dir> <orig> <linked> <map>`

} // namespace emitall
