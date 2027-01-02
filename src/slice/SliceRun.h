#pragma once
// slice/SliceRun.h -- the `slice` verb without the CLI's module lookup: options, the decompile, the output.
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace slicer {

struct Options {
    std::string module, fn, dll;
    std::string at, var, to; int line = 0;
    bool forward = false, json = false, noClass = false, noUserTypes = false, noProject = false;
};
bool Parse(int argc, char** argv, Options& o, std::string& err);   // argv[0] = program, argv[1] = the verb

struct Where {
    std::string pe; uint64_t base = 0; uint32_t rva = 0;           // the file, its image base, the function
    std::function<std::string(uint32_t)> name;                     // display names ("" = the default)
    uint32_t to = 0;                                               // --to when it resolved to a function
    int offset = 0;                                                // lines `func --linemap` prints before the function's own text
};
int Run(const Options& o, const Where& w, std::string& out, std::string& err);   // the verb's exit status

} // namespace slicer
