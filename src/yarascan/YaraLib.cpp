// YaraLib.cpp -- the only file that includes <yara.h> (vendored libyara, third_party/yara). On Windows yara.h pulls in
// <windows.h>, so this file is built natively (build.sh WIN_TUS) while Cli.cpp keeps its POSIX-shim build.
#include "YaraLib.h"
#include <cstdio>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <algorithm>
#include <yara.h>

namespace yaralib {

struct Lib { bool ok = false; Lib() { ok = yr_initialize() == ERROR_SUCCESS; } ~Lib() { if (ok) yr_finalize(); } };

static void OnCompile(int level, const char* file, int line, const YR_RULE*, const char* msg, void* u) {
    auto* log = (CompileLog*)u; char b[1024];
    snprintf(b, sizeof b, "%s(%d): %s", file ? file : "<rules>", line, msg);
    (level == YARA_ERROR_LEVEL_ERROR ? log->errors : log->warnings).push_back(b);
}

// rules from files, directories (*.yar, *.yara, recursive) or one compiled-rules file (yarac output)
static YR_RULES* LoadRulesImpl(const std::vector<std::string>& srcs, CompileLog& log, size_t& nFiles) {
    namespace fs = std::filesystem; nFiles = 0;
    if (srcs.size() == 1 && fs::is_regular_file(srcs[0])) {
        std::ifstream f(srcs[0], std::ios::binary); char m[4] = {}; f.read(m, 4);
        if (!memcmp(m, "YARA", 4)) { YR_RULES* r = nullptr; if (yr_rules_load(srcs[0].c_str(), &r) == ERROR_SUCCESS) { nFiles = 1; return r; } log.errors.push_back(srcs[0] + ": cannot load compiled rules (built by another YARA version?)"); return nullptr; }
    }
    YR_COMPILER* c = nullptr; if (yr_compiler_create(&c) != ERROR_SUCCESS) { log.errors.push_back("cannot create the YARA compiler"); return nullptr; }
    yr_compiler_set_callback(c, OnCompile, &log);
    auto addFile = [&](const fs::path& p) {
        FILE* f = fopen(p.string().c_str(), "rb"); if (!f) { log.errors.push_back(p.string() + ": cannot open"); return; }
        // each file in its own namespace, so two rule sets can reuse a rule name
        yr_compiler_add_file(c, f, p.stem().string().c_str(), p.string().c_str()); fclose(f); ++nFiles;
    };
    for (auto& s : srcs) {
        std::error_code ec;
        if (fs::is_directory(s, ec)) {
            std::vector<fs::path> v;
            for (auto& e : fs::recursive_directory_iterator(s, fs::directory_options::skip_permission_denied, ec)) {
                auto ext = e.path().extension().string(); for (auto& ch : ext) ch = (char)tolower((unsigned char)ch);
                if (e.is_regular_file() && (ext == ".yar" || ext == ".yara")) v.push_back(e.path());
            }
            std::sort(v.begin(), v.end());
            for (auto& p : v) { addFile(p); if (!log.errors.empty()) break; }
        } else addFile(s);
        if (!log.errors.empty()) break;
    }
    YR_RULES* rules = nullptr;
    if (log.errors.empty() && yr_compiler_get_rules(c, &rules) != ERROR_SUCCESS) log.errors.push_back("cannot build the rules");
    yr_compiler_destroy(c);
    return log.errors.empty() ? rules : nullptr;
}
static YR_RULES* CompileStringImpl(const std::string& text, CompileLog& log) {
    YR_COMPILER* c = nullptr; if (yr_compiler_create(&c) != ERROR_SUCCESS) return nullptr;
    yr_compiler_set_callback(c, OnCompile, &log);
    YR_RULES* r = nullptr;
    if (yr_compiler_add_string(c, text.c_str(), nullptr) == 0) yr_compiler_get_rules(c, &r);
    yr_compiler_destroy(c); return r;
}


static int OnScan(YR_SCAN_CONTEXT* ctx, int msg, void* data, void* u) {
    if (msg != CALLBACK_MSG_RULE_MATCHING) return CALLBACK_CONTINUE;
    auto* out = (std::vector<RuleHit>*)u; auto* rule = (YR_RULE*)data;
    RuleHit h; h.rule = rule->identifier; h.ns = rule->ns && rule->ns->name ? rule->ns->name : "";
    const char* tag; yr_rule_tags_foreach(rule, tag) h.tags.push_back(tag);
    YR_META* m; yr_rule_metas_foreach(rule, m) {
        std::string v = m->type == META_TYPE_STRING ? std::string(m->string) : m->type == META_TYPE_BOOLEAN ? (m->integer ? "true" : "false") : std::to_string(m->integer);
        h.meta.push_back({ m->identifier, v });
    }
    YR_STRING* s; yr_rule_strings_foreach(rule, s) {
        YR_MATCH* mt; int n = 0;
        yr_string_matches_foreach(ctx, s, mt) {
            if (n++ >= 50) break;
            StrHit x; x.id = s->identifier; x.off = (uint64_t)(mt->base + mt->offset); x.len = (uint32_t)mt->match_length;
            x.data.assign((const char*)mt->data, (size_t)std::min<int32_t>(mt->data_length, 64));
            h.strings.push_back(x);
        }
    }
    out->push_back(h);
    return CALLBACK_CONTINUE;
}


bool Init() { static Lib l; return l.ok; }
void* LoadRules(const std::vector<std::string>& srcs, CompileLog& log, size_t& nFiles) { return LoadRulesImpl(srcs, log, nFiles); }
void* CompileString(const std::string& text, CompileLog& log) { return CompileStringImpl(text, log); }
bool Scan(void* rules, const uint8_t* d, size_t n, int timeout, std::vector<RuleHit>& out, std::string& err) {
    int rc = yr_rules_scan_mem((YR_RULES*)rules, d, n, 0, OnScan, &out, timeout);
    if (rc == ERROR_SUCCESS) return true;
    err = rc == ERROR_SCAN_TIMEOUT ? "timeout" : "error " + std::to_string(rc); return false;
}
int CountRules(void* rules) { int n = 0; YR_RULES* rs = (YR_RULES*)rules; YR_RULE* r; yr_rules_foreach(rs, r) ++n; return n; }
void Destroy(void* rules) { if (rules) yr_rules_destroy((YR_RULES*)rules); }

} // namespace yaralib
