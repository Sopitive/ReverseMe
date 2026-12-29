#pragma once
// YaraLib.h -- libyara behind a neutral API (no <yara.h>, no <windows.h>): YaraLib.cpp implements it.
#include <cstdint>
#include <string>
#include <utility>
#include <vector>

namespace yaralib {

struct CompileLog { std::vector<std::string> errors, warnings; };
struct StrHit { std::string id; uint64_t off; uint32_t len; std::string data; };
struct RuleHit { std::string ns, rule; std::vector<std::string> tags; std::vector<std::pair<std::string, std::string>> meta; std::vector<StrHit> strings; };

bool Init();                                                              // yr_initialize once; false = unusable
void* LoadRules(const std::vector<std::string>& srcs, CompileLog& log, size_t& nFiles);   // files / dirs / compiled
void* CompileString(const std::string& text, CompileLog& log);
bool Scan(void* rules, const uint8_t* data, size_t n, int timeoutSec, std::vector<RuleHit>& out, std::string& err);
int CountRules(void* rules);
void Destroy(void* rules);

} // namespace yaralib
