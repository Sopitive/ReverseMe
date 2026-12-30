#pragma once
// winapp/WaPath.h -- file lookup against a (possibly case-sensitive) mount of a Windows volume.
#include "winapp/Wa.h"

namespace wa {

// The file or directory `path` names, matched case-insensitively component by component when the exact
// spelling does not exist (an NTFS volume mounted case-sensitively). "" when nothing matches.
std::string ResolveCI(const std::string& path);

// Wildcards `*` and `?` (case-insensitive) in any component. A directory expands to the files inside it
// (all levels with `recursive`). A non-wildcard file is returned as given (resolved case-insensitively).
std::vector<std::string> ExpandPaths(const std::vector<std::string>& patterns, bool recursive, std::string& err);
bool WildMatch(const std::string& pat, const std::string& s);   // case-insensitive * ?

// A Windows install on disk (read-only): the volume root (may be empty), the Windows directory, System32
// and the registry hive directory. Accepts the volume root, the Windows directory or System32 itself.
struct WinRoot {
    std::string root, windows, system32, config;
    bool ok() const { return !system32.empty(); }
    // C:\Windows\System32\x.dll, %SystemRoot%\..., \SystemRoot\..., \??\C:\..., System32\drivers\x.sys -> host path ("" if unknown)
    std::string MapPath(const std::string& winPath) const;
    std::string Hive(const std::string& name) const;       // SYSTEM, SOFTWARE, ... resolved case-insensitively; "" if absent
};
WinRoot FindWinRoot(const std::string& dir);

} // namespace wa
