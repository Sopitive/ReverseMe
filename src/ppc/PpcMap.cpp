#include "PpcMap.h"
#include <cstdio>
#include <cstring>

namespace ppc {

bool ReadMapFunctions(const std::string& path, std::map<uint32_t, MapSym>& out) {
    FILE* f = fopen(path.c_str(), "rb");
    if (!f) return false;
    std::string line;
    char buf[8192];
    while (fgets(buf, sizeof buf, f)) {
        unsigned seg, off, va; char name[4096], flag[16] = "", obj[2048] = "";
        if (buf[0] != ' ') continue;
        int n = sscanf(buf, " %x:%x %4095s %x %15s %2047s", &seg, &off, name, &va, flag, obj);
        if (n < 5 || strcmp(flag, "f")) continue;
        MapSym s; s.name = name; s.obj = n >= 6 ? obj : "";
        if (!strcmp(obj, "i")) {   // "f i  lib:obj" -- inline marker precedes the object
            char o2[2048] = ""; const char* p = strstr(buf, " i "); if (p && sscanf(p + 3, "%2047s", o2) == 1) s.obj = o2;
        }
        s.funclet = IsFuncletName(s.name);
        out[va] = s;
    }
    fclose(f);
    return !out.empty();
}

}  // namespace ppc
