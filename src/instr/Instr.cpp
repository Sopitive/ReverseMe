// instr/Instr.cpp — `reverseme instrument <exe|pid> <script.js>`: attach, run the script, always detach.
#include "instr/Common.h"
#include "instr/Js.h"

#include <cstdio>
#include <cstdlib>
#include <fstream>
#include <sstream>

namespace instr {

static const char* kUsage =
    "usage: reverseme instrument <exe|pid> <script.js> [--timeout <seconds>] [--json]\n"
    "       reverseme instrument <exe|pid> --eval '<javascript>' [--timeout <seconds>] [--json]\n"
    "  runs a JavaScript (Frida-compatible subset) against a live process; `reverseme help instrument`\n";

int RunInstrument(int argc, char** argv, const StaticHost& host) {
    std::string target, scriptPath, code; int timeout = 0; bool json = false, haveEval = false;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--timeout" && i + 1 < argc) timeout = atoi(argv[++i]);
        else if (a == "--json") json = true;
        else if (a == "--eval" && i + 1 < argc) { code = argv[++i]; haveEval = true; }
        else if (a == "-q") {}
        else if (a.size() > 1 && a[0] == '-' && a[1] == '-') { fprintf(stderr, "[ERROR] instrument: unknown option %s\n%s", a.c_str(), kUsage); return 2; }
        else if (target.empty()) target = a;
        else if (scriptPath.empty()) scriptPath = a;
        else { fprintf(stderr, "[ERROR] instrument: unexpected argument '%s'\n%s", a.c_str(), kUsage); return 2; }
    }
    if (target.empty() || (scriptPath.empty() && !haveEval)) { fputs(kUsage, stderr); return 2; }
    if (!haveEval) {
        std::ifstream f(scriptPath, std::ios::binary);
        if (!f) { fprintf(stderr, "[ERROR] instrument: cannot read %s\n", scriptPath.c_str()); return 2; }
        std::stringstream ss; ss << f.rdbuf(); code = ss.str();
    }
    Attached at;
    if (int rc = Attach(target, at)) return rc;
    Target tg(*at.session, host);
    int rc = 0;
    {
        Js js(tg, json);
        std::string err;
        if (!js.eval(code, haveEval ? "<eval>" : scriptPath, err)) {
            fprintf(stderr, "[ERROR] script: %s\n", err.c_str()); rc = 1;
        } else {
            InstallStopHandler();
            rc = js.run(timeout, &g_stop);
            if (js.hookErrors()) fprintf(stderr, "[instrument] %d script error(s) in hooks (the target kept running)\n", js.hookErrors());
        }
        js.detachAll();
    }
    at.session->close();
    return rc;
}

} // namespace instr
