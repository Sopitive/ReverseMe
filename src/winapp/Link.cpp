// winapp/Link.cpp -- see Link.h.
#include "winapp/Link.h"
#include "mcp/McpPlatform.h"
#include <cstdlib>

namespace wa {

std::string LinkClasses(const std::string& dll, const std::string& pattern, const std::string& ind) {
    size_t sl = dll.find_last_of("/\\"); std::string dir = sl == std::string::npos ? "." : dll.substr(0, sl), base = sl == std::string::npos ? dll : dll.substr(sl + 1);
    std::string out = ind + "next: REVERSEME_DLL_ROOTS=\"" + dir + "\" reverseme classes " + base + " " + pattern + "   |   reverseme exports " + base + "\n";
    const char* old = getenv("REVERSEME_DLL_ROOTS"); std::string saved = old ? old : "";
    rmmcp::plat::SetEnv("REVERSEME_DLL_ROOTS", dir);
    rmmcp::plat::ProcResult r = rmmcp::plat::RunProcess({ rmmcp::plat::SelfExe(), "classes", base, pattern, "--max", "12" }, 120000, nullptr, 1 << 20);
    rmmcp::plat::SetEnv("REVERSEME_DLL_ROOTS", saved);
    if (r.exitCode == 0 && !r.out.empty()) {
        out += ind + "RTTI classes matching '" + pattern + "' in " + base + ":\n"; size_t p = 0; int n = 0;
        while (p < r.out.size() && n++ < 14) { size_t e = r.out.find('\n', p); if (e == std::string::npos) e = r.out.size(); out += ind + "  " + r.out.substr(p, e - p) + "\n"; p = e + 1; }
    } else out += ind + "(no RTTI class matches '" + pattern + "' in " + base + (r.exitCode == 0 ? "" : "; classes exit " + std::to_string(r.exitCode)) + "; WinRT ABI classes are often unnamed: start from DllGetActivationFactory)\n";
    return out;
}

} // namespace wa
