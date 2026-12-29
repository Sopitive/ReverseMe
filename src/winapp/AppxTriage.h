#pragma once
// winapp/AppxTriage.h -- `appx --triage` (AppxTriage.cpp): what state each executable file of a package is in.
#include "winapp/Wa.h"

namespace wa {

struct TriageRow {
    std::string path, rel;     // full path; relative to the package folder
    uint64_t size = 0;
    std::string status;        // plain | encrypted | placeholder | packed | damaged | not-pe | unreadable
    std::string detail;        // why: header state, section entropy, packer
    std::string packer;        // packer / DRM section family seen ("" none)
    double codeEntropy = 0;    // bits/byte of the first code section sample (0 = not measured)
};

TriageRow TriageFile(const std::string& path);
// Every .exe / .dll / .sys / .winmd under `dir` (at most `cap`), sorted by relative path.
std::vector<TriageRow> TriageDir(const std::string& dir, size_t cap = 20000);

} // namespace wa
