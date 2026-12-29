#pragma once
#include "platform_compat.h"
#include "help/Help.h"   // UsageHint: usage errors exit 2 and point at `reverseme help <verb>`
// ---------------------------------------------------------------------------
// Script.h - `rm script <file.rms>` and `rm repl [--json]`.
//
// THE PROBLEM THIS SOLVES
// ----------------------
// A real investigation is 30-80 sequential ReverseMe commands. Every one is a
// separate process launch that re-parses the PE, rebuilds the .pdata function
// table, re-runs whatever analysis the verb needs, and then throws all of it
// away. The analysis cost is paid 40 times for the same image, and a human or
// an LLM has to sit in the loop between every launch.
//
// `script` and `repl` fix that by dispatching IN-PROCESS. Both run every line
// through RunCli() - the SAME verb table every other verb is registered in -
// so the PE is loaded, parsed and indexed once and that state is shared across
// every line (NativeDecompile/NativeAnalyze cache the loaded Pe process-wide by
// --dll path; see ReAnalysis.h, "The PE is loaded once and cached process-wide").
//
// Dispatching through RunCli (rather than a private verb table) is deliberate:
// verbs and flags added by anyone else - `digest --where`, `find --tag`,
// `tag`/`show`, ... - work in scripts the moment they work on the command line.
// Nothing here enumerates verbs.
//
// HONESTY
// -------
// A line that fails says so, keeps its exit code, and reports whatever the verb
// wrote to stderr. A failing line does not abort the run (use --stop-on-error
// for the opposite). Nothing is truncated; counts printed are true counts.
// ---------------------------------------------------------------------------

#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <cctype>
#include <algorithm>
#include <string>
#include <vector>
#include <map>
#include <set>
#include <chrono>
#include <iostream>
#include <fstream>
#include <sstream>

// NOTE: <io.h> (MSVC) is gone. The fd-level CRT names the capture below relies
// on — _dup/_dup2/_close/_fileno/_isatty/_chsize_s — are provided as clean POSIX
// mappings by platform_compat.h (included above). <fcntl.h> stays for O_* flags.
#include <fcntl.h>

#include "Cli.h"

namespace rmscript {

// ---------------------------------------------------------------------------
// stdout/stderr capture.
//
// Verbs print with a mix of printf(), std::cout and std::cerr, so the only
// capture that catches all of them is at the file-descriptor level. We _dup the
// real fds aside, point stdout/stderr at a scratch file, run the verb, then put
// the fds back and read the file. This is the same mechanism main.cpp already
// uses for the global `--out` flag, so it is known to work for every verb.
// ---------------------------------------------------------------------------
class OutCapture {
public:
    ~OutCapture() { shutdown(); }

    bool init() {
        // Narrow UTF-8 temp paths under $TMPDIR (fallback /tmp). These are
        // filename builders, not PE-string compares, so plain char is correct —
        // no wchar_t / char16_t is involved. (Windows used GetTempPathW +
        // wchar_t[MAX_PATH]; libstdc++ has no _wfopen and paths are UTF-8 here.)
        const char* tmp = getenv("TMPDIR");
        std::string dir = (tmp && *tmp) ? tmp : "/tmp";
        if (dir.empty() || dir.back() != '/') dir += '/';
        char a[MAX_PATH]{}, b[MAX_PATH]{};
        snprintf(a, sizeof a, "%srm_script_%lu_out.tmp", dir.c_str(), (unsigned long)GetCurrentProcessId());
        snprintf(b, sizeof b, "%srm_script_%lu_err.tmp", dir.c_str(), (unsigned long)GetCurrentProcessId());
        pathOut_ = a; pathErr_ = b;
        if (fopen_s(&fOut_, a, "w+") != 0 || !fOut_) return false;
        if (fopen_s(&fErr_, b, "w+") != 0 || !fErr_) return false;
        return true;
    }

    void start() {
        std::cout.flush(); std::fflush(stdout);
        std::cerr.flush(); std::fflush(stderr);
        savedOut_ = _dup(_fileno(stdout));
        savedErr_ = _dup(_fileno(stderr));
        truncate(fOut_); truncate(fErr_);
        _dup2(_fileno(fOut_), _fileno(stdout));
        _dup2(_fileno(fErr_), _fileno(stderr));
    }

    void stop(std::string& outText, std::string& errText) {
        std::cout.flush(); std::fflush(stdout);
        std::cerr.flush(); std::fflush(stderr);
        if (savedOut_ >= 0) { _dup2(savedOut_, _fileno(stdout)); _close(savedOut_); savedOut_ = -1; }
        if (savedErr_ >= 0) { _dup2(savedErr_, _fileno(stderr)); _close(savedErr_); savedErr_ = -1; }
        // std::cout/std::cerr keep working because their fds are back in place;
        // clear any error state a mid-capture failure may have left behind.
        std::cout.clear(); std::cerr.clear();
        outText = slurp(fOut_);
        errText = slurp(fErr_);
    }

    void shutdown() {
        if (savedOut_ >= 0) { _dup2(savedOut_, _fileno(stdout)); _close(savedOut_); savedOut_ = -1; }
        if (savedErr_ >= 0) { _dup2(savedErr_, _fileno(stderr)); _close(savedErr_); savedErr_ = -1; }
        if (fOut_) { std::fclose(fOut_); fOut_ = nullptr; std::remove(pathOut_.c_str()); }
        if (fErr_) { std::fclose(fErr_); fErr_ = nullptr; std::remove(pathErr_.c_str()); }
    }

private:
    static void truncate(std::FILE* f) {
        if (!f) return;
        std::fflush(f);
        _chsize_s(_fileno(f), 0);
        std::fseek(f, 0, SEEK_SET);
    }
    static std::string slurp(std::FILE* f) {
        if (!f) return {};
        std::fflush(f);
        std::fseek(f, 0, SEEK_SET);
        std::string s; char buf[8192]; size_t got;
        while ((got = std::fread(buf, 1, sizeof buf, f)) > 0) s.append(buf, got);
        return s;
    }
    std::FILE* fOut_ = nullptr;
    std::FILE* fErr_ = nullptr;
    std::string pathOut_, pathErr_;
    int savedOut_ = -1, savedErr_ = -1;
};

// ---------------------------------------------------------------------------
// Small text helpers (kept local so this header stays self-contained and does
// not collide with the helpers other agents are adding to Cli.cpp).
// ---------------------------------------------------------------------------
inline std::string Trim(const std::string& s) {
    size_t a = s.find_first_not_of(" \t\r\n");
    if (a == std::string::npos) return {};
    size_t b = s.find_last_not_of(" \t\r\n");
    return s.substr(a, b - a + 1);
}
inline std::string Lower(std::string s) {
    for (auto& c : s) c = (char)tolower((unsigned char)c);
    return s;
}
inline std::string JEsc(const std::string& s) {
    std::string o; o.reserve(s.size() + 16);
    for (unsigned char c : s) {
        switch (c) {
        case '"':  o += "\\\""; break;
        case '\\': o += "\\\\"; break;
        case '\n': o += "\\n";  break;
        case '\r': o += "\\r";  break;
        case '\t': o += "\\t";  break;
        default:
            if (c < 0x20) { char b[8]; snprintf(b, sizeof b, "\\u%04x", c); o += b; }
            else o += (char)c;
        }
    }
    return o;
}

// Split a script line into argv-style tokens. Quotes group; everything else is
// literal, so Windows paths (C:\foo\bar) survive unescaped.
inline std::vector<std::string> Tokenize(const std::string& line) {
    std::vector<std::string> out;
    std::string cur; bool have = false;
    for (size_t i = 0; i < line.size(); ++i) {
        char c = line[i];
        if (c == '"' || c == '\'') {
            char q = c; have = true;
            for (++i; i < line.size(); ++i) {
                if (line[i] == '\\' && q == '"' && i + 1 < line.size() && line[i + 1] == '"') { cur += '"'; ++i; continue; }
                if (line[i] == q) break;
                cur += line[i];
            }
            continue;
        }
        if (c == ' ' || c == '\t') {
            if (have) { out.push_back(cur); cur.clear(); have = false; }
            continue;
        }
        cur += c; have = true;
    }
    if (have) out.push_back(cur);
    return out;
}

// $name / ${name} substitution.
inline std::string Expand(const std::string& tok, const std::map<std::string, std::string>& vars,
                          std::string& missing) {
    if (tok.find('$') == std::string::npos) return tok;
    std::string o;
    for (size_t i = 0; i < tok.size(); ++i) {
        if (tok[i] != '$') { o += tok[i]; continue; }
        size_t j = i + 1; bool braced = (j < tok.size() && tok[j] == '{');
        if (braced) ++j;
        size_t s = j;
        while (j < tok.size() && (isalnum((unsigned char)tok[j]) || tok[j] == '_')) ++j;
        std::string name = tok.substr(s, j - s);
        if (braced && j < tok.size() && tok[j] == '}') ++j;
        if (name.empty()) { o += '$'; continue; }
        auto it = vars.find(name);
        if (it == vars.end()) { if (missing.empty()) missing = name; o += "$" + name; }
        else o += it->second;
        i = j - 1;
    }
    return o;
}

// Looks like a module token rather than an address/flag: "foo.dll", "foo.exe".
inline bool LooksLikeModule(const std::string& t) {
    if (t.empty() || t[0] == '-') return false;
    std::string l = Lower(t);
    auto ends = [&](const char* e) {
        size_t n = strlen(e);
        return l.size() >= n && l.compare(l.size() - n, n, e) == 0;
    };
    return ends(".dll") || ends(".exe") || ends(".sys") || ends(".bin");
}

// ---------------------------------------------------------------------------
// Verbs that must not run inside a script/repl, with the honest reason.
// This is not a verb table - it is a list of three things that would terminate
// or hang the shared process. Every other verb, including ones that do not
// exist yet, is dispatched blind through RunCli.
// ---------------------------------------------------------------------------
inline const char* BlockedReason(const std::string& verb) {
    if (verb == "script" || verb == "rms")   return "nested script is not supported (would re-enter the runner)";
    if (verb == "repl")                      return "nested repl is not supported (would fight over stdin)";
    if (verb == "attach" || verb == "detach") return "this verb calls ExitProcess and would kill the shared analysis process; run it separately";
    if (verb == "watch")                     return "this verb loops forever; run it separately";
    return nullptr;
}

// Verbs whose first positional is NOT a module, so the declared module must not
// be injected in front of it.
inline bool TakesNoModule(const std::string& verb) {
    return verb == "symbols" || verb == "sym" || verb == "help" || verb == "howto" ||
           verb == "apropos" || verb == "docs" || verb == "version" ||
           verb == "--help" || verb == "-h" || verb == "status" ||
           verb == "resume" || verb == "getlogs";
}

// ---------------------------------------------------------------------------
// Runner state: the module + --dll declared once, plus variables.
// ---------------------------------------------------------------------------
struct RunnerCfg {
    std::string module;        // e.g. HaloSimulation_tag_release.dll
    std::string dllPath;       // explicit on-disk PE
    bool json = false;
    bool stopOnError = false;
    bool echo = true;          // human mode: echo each command before its output
    bool dllOneShot = false;   // the injected --dll is the caller's resolved path, not the
                               // user's: run it unrecorded and leave it out of the transcript
};

struct StepResult {
    int lineNo = 0;
    std::string cmd;           // the command as executed (after expansion)
    bool ok = false;
    int exitCode = 0;
    long long ms = 0;
    std::string out;
    std::string err;
};

// Build the argv for one command line and dispatch it through RunCli.
inline StepResult ExecOne(const std::vector<std::string>& toksIn, const RunnerCfg& cfg,
                          int lineNo, const std::string& rawLine) {
    StepResult r; r.lineNo = lineNo; r.cmd = rawLine;

    std::vector<std::string> toks = toksIn;
    bool raw = false;
    if (!toks.empty() && toks[0].size() > 1 && toks[0][0] == '!') {
        raw = true; toks[0] = toks[0].substr(1);
    }
    if (toks.empty()) { r.ok = true; return r; }

    const std::string verb = toks[0];
    if (const char* why = BlockedReason(Lower(verb))) {
        r.ok = false; r.exitCode = 2;
        r.err = std::string("[script] refused `") + verb + "`: " + why + "\n";
        return r;
    }

    // ---- assemble argv: exe, verb, [module], args..., [--dll path] ----------
    std::vector<std::string> av;
    av.push_back("ReverseMe.exe");
    av.push_back(verb);

    bool haveDllFlag = false, firstPosIsModule = false;
    for (size_t i = 1; i < toks.size(); ++i) if (toks[i] == "--dll") haveDllFlag = true;
    for (size_t i = 1; i < toks.size(); ++i) {
        if (!toks[i].empty() && toks[i][0] == '-') { if (toks[i] == "--dll") ++i; continue; }
        firstPosIsModule = LooksLikeModule(toks[i]);
        break;
    }

    const bool injectModule = !raw && !cfg.module.empty() && !firstPosIsModule &&
                              !TakesNoModule(Lower(verb));
    if (injectModule) av.push_back(cfg.module);
    for (size_t i = 1; i < toks.size(); ++i) av.push_back(toks[i]);
    size_t shownArgs = 0;      // av entries the transcript shows (a one-shot --dll is hidden)
    if (!raw && !haveDllFlag && !cfg.dllPath.empty() && !TakesNoModule(Lower(verb))) {
        shownArgs = av.size();
        av.push_back("--dll"); av.push_back(cfg.dllPath);
    }
    if (!cfg.dllOneShot || shownArgs == 0) shownArgs = av.size();

    // Rebuild the effective command for the transcript, so a reader can see
    // exactly what ran (module + --dll included) rather than the shorthand.
    // A one-shot --dll (`ask`) is left out: pasting it would record the path.
    { std::ostringstream e; for (size_t i = 1; i < shownArgs; ++i) {
          if (i > 1) e << ' ';
          e << (av[i].find(' ') != std::string::npos ? ("\"" + av[i] + "\"") : av[i]); }
      r.cmd = e.str(); }

    std::vector<char*> argv;
    argv.reserve(av.size() + 1);
    for (auto& s : av) argv.push_back(const_cast<char*>(s.c_str()));
    argv.push_back(nullptr);

    static OutCapture cap;
    static bool capReady = cap.init();
    const auto t0 = std::chrono::steady_clock::now();
    int rc = 0;
    struct OneShot { bool on; explicit OneShot(bool o) : on(o) { if (on) ++g_dllRecordSuppress; }
                     ~OneShot() { if (on) --g_dllRecordSuppress; } } oneShot(cfg.dllOneShot);
    if (capReady) {
        cap.start();
        // A verb that throws must not take the whole run down: catch, report,
        // and let the next line run against the still-warm analysis state.
        try { rc = RunCli((int)av.size(), argv.data()); }
        catch (const std::exception& ex) { rc = 90; std::fprintf(stderr, "[script] exception: %s\n", ex.what()); }
        catch (...)                      { rc = 90; std::fprintf(stderr, "[script] unknown C++ exception\n"); }
        cap.stop(r.out, r.err);
    } else {
        // Capture unavailable (no temp dir?): run uncaptured rather than lie
        // about having output. Say so, do not silently drop the transcript.
        std::fprintf(stderr, "[script] WARNING: output capture unavailable; line %d output goes straight to the console\n", lineNo);
        try { rc = RunCli((int)av.size(), argv.data()); }
        catch (...) { rc = 90; }
    }
    const auto t1 = std::chrono::steady_clock::now();

    r.ms = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();
    r.exitCode = rc;
    r.ok = (rc == 0);
    return r;
}

// Does `s` look like exactly one JSON value (object or array)?
inline bool LooksLikeOneJsonValue(const std::string& s) {
    return s.size() > 1 &&
        ((s.front() == '{' && s.back() == '}') || (s.front() == '[' && s.back() == ']'));
}

// Emit `result` as embedded JSON when the verb produced JSON (it was invoked
// with --json), otherwise as a {"text": ...} wrapper. Either way the caller
// gets the FULL output; nothing is trimmed.
//
// A verb's own --json output is not always a single JSON value: `func --raw
// --json` (and others) print one JSON object per line -- JSON Lines, not one
// blob. The naive whole-string check below ("does the trimmed output start
// with { and end with }") is true for that case too, since the LAST line's
// closing brace satisfies it, but blindly re-emitting the multi-line text
// after `"result":` produces several JSON objects back to back with no
// separator -- invalid JSON for the overall script line. Detect that case
// (every non-empty line independently looks like one JSON value, and there's
// more than one such line) and wrap them in a JSON array instead.
inline void EmitJsonLine(std::ostream& os, const StepResult& r) {
    std::string t = Trim(r.out);

    std::vector<std::string> jsonLines;
    bool allLinesAreJson = !t.empty();
    {
        std::istringstream iss(t);
        std::string line;
        while (std::getline(iss, line)) {
            std::string tl = Trim(line);
            if (tl.empty()) continue;
            if (!LooksLikeOneJsonValue(tl)) { allLinesAreJson = false; break; }
            jsonLines.push_back(tl);
        }
    }

    os << "{\"line\":" << r.lineNo
       << ",\"cmd\":\"" << JEsc(r.cmd) << "\""
       << ",\"ok\":" << (r.ok ? "true" : "false")
       << ",\"exit\":" << r.exitCode
       << ",\"ms\":" << r.ms
       << ",\"result\":";
    if (allLinesAreJson && jsonLines.size() > 1) {
        os << "[";
        for (size_t i = 0; i < jsonLines.size(); ++i) { if (i) os << ","; os << jsonLines[i]; }
        os << "]";
    } else if (allLinesAreJson && jsonLines.size() == 1) {
        os << jsonLines[0];
    } else if (LooksLikeOneJsonValue(t)) {
        os << t;
    } else {
        os << "{\"text\":\"" << JEsc(r.out) << "\",\"bytes\":" << r.out.size()
           << ",\"lines\":" << (r.out.empty() ? 0 : (int)std::count(r.out.begin(), r.out.end(), '\n') + (r.out.empty() || r.out.back() == '\n' ? 0 : 1))
           << "}";
    }
    if (!r.err.empty()) os << ",\"error\":\"" << JEsc(r.err) << "\"";
    os << "}\n";
    os.flush();
}

// ---------------------------------------------------------------------------
// Directive handling: `module <name>`, `dll <path>`, `$x = <value>`.
// Returns true when the line was a directive (and was consumed).
// ---------------------------------------------------------------------------
inline bool HandleDirective(const std::vector<std::string>& toks, RunnerCfg& cfg,
                            std::map<std::string, std::string>& vars, std::string& err) {
    if (toks.empty()) return true;
    const std::string head = Lower(toks[0]);

    if ((head == "module" || head == ".module" || head == "use") && toks.size() >= 2) {
        cfg.module = toks[1]; return true;
    }
    if ((head == "dll" || head == ".dll") && toks.size() >= 2) {
        std::string p = toks[1];
        for (size_t i = 2; i < toks.size(); ++i) { p += " "; p += toks[i]; }  // unquoted path with spaces
        cfg.dllPath = p; return true;
    }
    // `$x = value`  |  `$x=value`  |  `set x = value`
    if (toks[0].size() > 1 && toks[0][0] == '$') {
        std::string name = toks[0].substr(1), val;
        size_t eq = name.find('=');
        if (eq != std::string::npos) { val = name.substr(eq + 1); name = name.substr(0, eq); }
        size_t i = 1;
        if (val.empty()) {
            if (i < toks.size() && toks[i] == "=") ++i;
            else if (i < toks.size() && !toks[i].empty() && toks[i][0] == '=') { val = toks[i].substr(1); ++i; }
        }
        for (; i < toks.size(); ++i) { if (!val.empty()) val += " "; val += toks[i]; }
        if (name.empty()) { err = "variable assignment has no name"; return true; }
        vars[name] = Trim(val);
        return true;
    }
    if (head == "set" && toks.size() >= 3) {
        std::string name = toks[1];
        if (!name.empty() && name[0] == '$') name = name.substr(1);
        size_t i = 2; std::string val;
        if (toks[i] == "=") ++i;
        for (; i < toks.size(); ++i) { if (!val.empty()) val += " "; val += toks[i]; }
        vars[name] = Trim(val);
        return true;
    }
    return false;
}

// ---------------------------------------------------------------------------
// The shared driver for both `script` and `repl`.
// ---------------------------------------------------------------------------
struct RunStats { int total = 0, ok = 0, failed = 0; long long ms = 0; };

inline bool RunLine(const std::string& rawLine, int lineNo, RunnerCfg& cfg,
                    std::map<std::string, std::string>& vars, RunStats& st,
                    std::ostream& os) {
    std::string line = Trim(rawLine);
    if (line.empty()) return true;
    if (line[0] == '#' || line.compare(0, 2, "//") == 0) {
        if (!cfg.json && cfg.echo) os << line << "\n";
        return true;
    }

    std::vector<std::string> toks = Tokenize(line);
    if (toks.empty()) return true;

    // Variable expansion happens before directives so `dll $p` works.
    std::string missing;
    for (auto& t : toks) t = Expand(t, vars, missing);

    { std::string derr;
      if (HandleDirective(toks, cfg, vars, derr)) {
          if (!derr.empty()) {
              // A malformed directive is a failure like any other line.
              st.total++; st.failed++;
              StepResult r; r.lineNo = lineNo; r.cmd = line; r.ok = false; r.exitCode = 2;
              r.err = "[script] " + derr + "\n";
              if (cfg.json) EmitJsonLine(os, r);
              else os << "!! line " << lineNo << " FAILED: " << derr << "\n";
              return !cfg.stopOnError;
          }
          if (!cfg.json && cfg.echo) os << "// " << line << "\n";
          return true;
      } }

    if (!missing.empty()) {
        st.total++; st.failed++;
        StepResult r; r.lineNo = lineNo; r.cmd = line; r.ok = false; r.exitCode = 2;
        r.err = "[script] undefined variable $" + missing + "\n";
        if (cfg.json) EmitJsonLine(os, r);
        else os << "\n$ " << line << "\n!! line " << lineNo << " FAILED (exit 2): undefined variable $" << missing << "\n";
        return !cfg.stopOnError;
    }

    StepResult r = ExecOne(toks, cfg, lineNo, line);
    st.total++;
    st.ms += r.ms;
    if (r.ok) st.ok++; else st.failed++;

    if (cfg.json) {
        EmitJsonLine(os, r);
    } else {
        if (cfg.echo) os << "\n$ " << r.cmd << "\n";
        os << r.out;
        if (!r.out.empty() && r.out.back() != '\n') os << "\n";
        if (!r.err.empty()) os << r.err;
        if (!r.ok) os << "!! line " << lineNo << " FAILED (exit " << r.exitCode << ")\n";
        os << "// [" << r.ms << " ms]\n";
        os.flush();
    }
    return r.ok || !cfg.stopOnError;
}

inline void EmitSummary(std::ostream& os, const RunnerCfg& cfg, const RunStats& st,
                        long long wallMs, bool aborted, const char* what) {
    if (cfg.json) {
        os << "{\"summary\":true"
           << ",\"kind\":\"" << what << "\""
           << ",\"commands\":" << st.total
           << ",\"ok\":" << st.ok
           << ",\"failed\":" << st.failed
           << ",\"command_ms\":" << st.ms
           << ",\"elapsed_ms\":" << wallMs
           << ",\"aborted\":" << (aborted ? "true" : "false")
           << ",\"shared_analysis\":true}\n";
        os.flush();
    } else {
        os << "\n=== " << what << " summary: " << st.total << " command(s), "
           << st.ok << " ok, " << st.failed << " failed"
           << (aborted ? ", ABORTED on error" : "")
           << " - " << wallMs << " ms total (one process, analysis shared) ===\n";
        os.flush();
    }
}

// ---------------------------------------------------------------------------
// Flag parsing shared by `script` and `repl`.
// ---------------------------------------------------------------------------
inline void ParseCommonFlags(int argc, char** argv, int start, RunnerCfg& cfg,
                             std::vector<std::string>& pos) {
    for (int i = start; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json")            { cfg.json = true; continue; }
        if (a == "--stop-on-error")   { cfg.stopOnError = true; continue; }
        if (a == "--no-echo")         { cfg.echo = false; continue; }
        if (a == "--dll" && i + 1 < argc) { cfg.dllPath = argv[++i]; continue; }
        if (a == "--module" && i + 1 < argc) { cfg.module = argv[++i]; continue; }
        if (a.size() > 1 && a[0] == '-') { std::fprintf(stderr, "[script] ignoring unknown flag %s\n", a.c_str()); continue; }
        pos.push_back(a);
    }
}

inline void ScriptUsage() {
    std::cerr <<
        "usage: reverseme script <file.rms|-> [<module>] [--dll <path>] [--json] [--stop-on-error]\n"
        "       reverseme repl [<module>] [--dll <path>] [--json]\n"
        "\n"
        "  One verb per line, exactly the CLI syntax minus the module and --dll.\n"
        "  `#` / `//` start a comment. Blank lines are ignored. `-` reads the script from stdin.\n"
        "  Directives (anywhere, usually at the top):\n"
        "     module <name.dll>      the module every line applies to\n"
        "     dll <path>             the on-disk PE to analyse\n"
        "     $x = <value>           a variable; use $x or ${x} in later lines\n"
        "  Prefix a line with `!` to pass it through verbatim (no module/--dll injection).\n";
}

// ---------------------------------------------------------------------------
// `rm script <file.rms>`
// ---------------------------------------------------------------------------
inline int RunScript(int argc, char** argv) {
    RunnerCfg cfg;
    std::vector<std::string> pos;
    ParseCommonFlags(argc, argv, 2, cfg, pos);
    if (pos.empty()) { ScriptUsage(); return rmhelp::UsageHint("script"); }

    const std::string file = pos[0];
    if (pos.size() >= 2 && cfg.module.empty()) cfg.module = pos[1];

    std::vector<std::string> lines;
    if (file == "-") {
        std::string l;
        while (std::getline(std::cin, l)) lines.push_back(l);
    } else {
        std::ifstream f(file);
        if (!f) { std::cerr << "[ERROR] cannot open script file: " << file << "\n"; return 2; }
        std::string l;
        while (std::getline(f, l)) lines.push_back(l);
    }

    std::map<std::string, std::string> vars;
    RunStats st;
    const auto t0 = std::chrono::steady_clock::now();
    bool aborted = false;
    int lineNo = 0;
    for (auto& raw : lines) {
        ++lineNo;
        if (!RunLine(raw, lineNo, cfg, vars, st, std::cout)) { aborted = true; break; }
    }
    const auto t1 = std::chrono::steady_clock::now();
    const long long wall = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    EmitSummary(std::cout, cfg, st, wall, aborted, "script");
    return (st.failed == 0) ? 0 : 1;
}

// ---------------------------------------------------------------------------
// `rm repl [--json]` - persistent process, analysis stays warm between commands.
// ---------------------------------------------------------------------------
// A machine-drivable marker the GUI's warm backend reads to find the end of one command's output.
// It begins with a 0x01 byte, which never appears in decompiled C / disassembly / JSON output, so it
// cannot collide with a command's own text. Format: "\x01RM_REPL_DONE <ok|fail>\n".
static const char* kReplRpcMarker = "\x01RM_REPL_DONE";

inline int RunRepl(int argc, char** argv) {
    RunnerCfg cfg;
    std::vector<std::string> pos;
    ParseCommonFlags(argc, argv, 2, cfg, pos);
    if (!pos.empty() && cfg.module.empty()) cfg.module = pos[0];

    // `--rpc`: no banner / prompt / summary; after each command print the end marker + flush, so a
    // persistent parent (the GUI's warm process) can send a command and read its output to completion
    // without paging and without re-paying the per-process load the fork-per-call path costs.
    bool rpc = false;
    for (int i = 2; i < argc; ++i) if (std::string(argv[i]) == "--rpc") rpc = true;

    const bool tty = !rpc && _isatty(_fileno(stdin)) != 0;
    if (!cfg.json && !rpc) {
        std::cout << "reverseme repl - one verb per line, same grammar as `script`. "
                     "`quit` or EOF to exit.\n";
        if (!cfg.module.empty()) std::cout << "// module " << cfg.module << "\n";
        if (!cfg.dllPath.empty()) std::cout << "// dll " << cfg.dllPath << "\n";
        std::cout.flush();
    }

    std::map<std::string, std::string> vars;
    RunStats st;
    const auto t0 = std::chrono::steady_clock::now();
    int lineNo = 0;
    std::string raw;
    bool aborted = false;
    while (true) {
        if (!cfg.json && tty) { std::cout << "rm> "; std::cout.flush(); }
        if (!std::getline(std::cin, raw)) break;          // clean EOF
        ++lineNo;
        std::string t = Lower(Trim(raw));
        if (t == "quit" || t == "exit" || t == ".quit" || t == ":q") break;
        bool ok = RunLine(raw, lineNo, cfg, vars, st, std::cout);
        if (rpc) { std::cout << kReplRpcMarker << (ok ? " ok" : " fail") << "\n"; std::cout.flush(); }
        else if (!ok) { aborted = true; break; }
    }
    const auto t1 = std::chrono::steady_clock::now();
    const long long wall = std::chrono::duration_cast<std::chrono::milliseconds>(t1 - t0).count();

    if (!rpc) EmitSummary(std::cout, cfg, st, wall, aborted, "repl");
    return (st.failed == 0) ? 0 : 1;
}

} // namespace rmscript
