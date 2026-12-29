#include "PpcUc.h"
#include <cstdlib>
#include <dlfcn.h>
#ifndef _WIN32
#include <glob.h>
#endif
#include <vector>

namespace ppc {
namespace uc {

const Api& GetApi() {
    static Api a; static bool tried = false;
    if (tried) return a;
    tried = true;
    std::vector<std::string> cands;
    if (const char* e = getenv("REVERSEME_UNICORN")) cands.push_back(e);
#ifdef _WIN32
    cands.push_back("unicorn.dll");
#else
    cands.push_back("libunicorn.so.2"); cands.push_back("libunicorn.so");
    for (const char* root : { (const char*)getenv("REVERSEME_ROOT"), (const char*)"." }) {
        if (!root) continue;
        glob_t g; std::string pat = std::string(root) + "/tools/.uvenv/lib/python3*/site-packages/unicorn/lib/libunicorn.so.2";
        if (glob(pat.c_str(), 0, nullptr, &g) == 0) for (size_t i = 0; i < g.gl_pathc; ++i) cands.push_back(g.gl_pathv[i]);
        globfree(&g);
    }
#endif
    void* h = nullptr;
    for (auto& c : cands) if ((h = dlopen(c.c_str(), RTLD_NOW | RTLD_LOCAL))) break;
    if (!h) { a.why = "libunicorn not found (set REVERSEME_UNICORN=/path/libunicorn.so.2, or pip install unicorn into tools/.uvenv)"; return a; }
    auto S = [&](const char* n) { return dlsym(h, n); };
    a.open = (decltype(a.open))S("uc_open"); a.close = (decltype(a.close))S("uc_close");
    a.mem_map = (decltype(a.mem_map))S("uc_mem_map"); a.mem_write = (decltype(a.mem_write))S("uc_mem_write");
    a.mem_read = (decltype(a.mem_read))S("uc_mem_read"); a.reg_write = (decltype(a.reg_write))S("uc_reg_write");
    a.reg_read = (decltype(a.reg_read))S("uc_reg_read"); a.emu_start = (decltype(a.emu_start))S("uc_emu_start");
    a.ctl = (decltype(a.ctl))S("uc_ctl");
    a.ok = a.open && a.close && a.mem_map && a.mem_write && a.mem_read && a.reg_write && a.reg_read && a.emu_start && a.ctl;
    if (!a.ok) a.why = "libunicorn is missing symbols";
    return a;
}

void* NewEngine(std::string& err) {
    const Api& U = GetApi();
    if (!U.ok) { err = U.why; return nullptr; }
    void* e = nullptr;
    if (U.open(ARCH_PPC, MODE_PPC64 | MODE_BIG_ENDIAN, &e) != 0) { err = "uc_open(PPC64) failed"; return nullptr; }
    // UC_CTL_WRITE(UC_CTL_CPU_MODEL, 1): type | (nargs << 26) | (IO_WRITE << 30)
    int ctl = 7 | (1 << 26) | (1 << 30);
    if (U.ctl(e, ctl, (int)CPU_POWER7_V2_1) != 0) { err = "setting the POWER7 CPU model failed"; U.close(e); return nullptr; }
    return e;
}

}  // namespace uc
}  // namespace ppc
