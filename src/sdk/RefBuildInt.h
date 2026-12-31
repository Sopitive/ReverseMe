#pragma once
// sdk/RefBuildInt.h -- the steps of `sdk refbuild` (RefBuild.cpp) that `sdk match` (LibMatch.cpp) uses too: recipes,
// fetching and preparing a library's source, and compiling it with one of the installed toolsets.
#include "sdk/RefBuildIo.h"
#include <cstring>     // rm_json.h uses strlen
#include "rm_json.h"
#include <map>
#include <string>
#include <utility>
#include <vector>

namespace refbuild {

struct Fail { std::string msg; };                         // why a library cannot be had or built
[[noreturn]] void Die(const std::string& m);

std::string Home();
std::string CacheRoot();                                  // $RM_SDKNAMES_CACHE, else ~/.cache/reverseme-sdknames
std::string MsvcRoot();                                   // $RM_MSVC_DIR, else ~/tools/msvc
std::string ToolsDir(const char* argv0);                  // the folder holding sdk/recipes, or ""
std::string Abs(const std::string& p);
std::string Join(const std::string& a, const std::string& b);
std::string Basename(const std::string& p);
bool IsFile(const std::string& p);
std::string ReadText(const std::string& p);
void WriteText(const std::string& p, const std::string& t);
std::string Replace(std::string s, const std::string& a, const std::string& b);   // every a
std::string JStr(const std::string& utf8);                // a JSON string literal, ASCII only
std::vector<std::string> StrList(const rmjson::Value& v);
std::vector<std::string> StrList(const rmjson::Value& obj, const char* key, std::vector<std::string> d);

struct Recipe { rmjson::Value v; std::string path, firstVersion; std::string name() const { return v["name"].str(); } };
Recipe LoadRecipe(const std::string& tools, const std::string& lib, const std::string& path);
std::string FetchSource(const Recipe& rec, const std::string& ver, const std::string& srcOverride);   // -> the source folder (cached)
void RunPrep(const Recipe& rec, const std::string& ver, const std::string& root, bool marker);        // marker: once per folder
std::vector<std::string> ResolveSources(const Recipe& rec, const std::string& root);

using Deps = std::vector<std::pair<std::string, std::vector<std::string>>>;                          // folder, its include folders
struct Compiled { std::map<std::string, std::string> objs; std::vector<std::string> failed, errors; };
Compiled CompileAll(const Recipe& rec, const std::string& root, const std::vector<std::string>& srcs, const std::string& outdir,
                    const std::string& toolset, const std::string& opt, const std::vector<std::string>& extra, int jobs,
                    const Deps& deps, const std::string& tools, bool quiet);

} // namespace refbuild
