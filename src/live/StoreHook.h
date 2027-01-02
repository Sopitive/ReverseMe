#pragma once
// live/StoreHook.h -- the live server's window on the ReverseMe store (names, comments, bookmarks), filled in by the
// CLI (Cli.cpp: LiveStoreLoad / LiveStoreSet) so labels and comments set in reverseme-live are the static GUI's too.
#include <cstdint>
#include <functional>
#include <map>
#include <set>
#include <string>

namespace liveserver {

struct StoreData {
    std::string sha;
    std::map<uint32_t, std::string> names;      // rva -> name (light: the store's own records; full: every source)
    std::map<uint32_t, std::string> comments;   // rva -> comment (yours, then imported ones)
    std::set<uint32_t> marks;                    // bookmarked rvas (the store tag "bookmark")
};

// light: no name providers beyond the store's records (exports, PDB, ...): fast enough for every module at once.
using StoreLoadFn = std::function<bool(const std::string& module, const std::string& path, bool light, StoreData& out, std::string& err)>;
// kind: "label" (text = the name, "" removes it), "comment" ("" removes), "bookmark" (text non-empty = on).
using StoreSetFn = std::function<bool(const std::string& module, const std::string& path, uint32_t rva, const std::string& kind, const std::string& text, std::string& err)>;
void SetStore(StoreLoadFn load, StoreSetFn set);

// Debugging sessions: a module file's breakpoints (JSON, "" = none), kept in the store beside its annotations.
using SessionLoadFn = std::function<std::string(const std::string& module, const std::string& path)>;
using SessionSaveFn = std::function<bool(const std::string& module, const std::string& path, const std::string& json)>;
void SetSessions(SessionLoadFn load, SessionSaveFn save);

// Where the user types of a module file are (types/User.h: the directory and the build's sha256), for live/DataCmds.h.
using TypeStoreFn = std::function<bool(const std::string& path, std::string& dir, std::string& sha, std::string& err)>;
void SetTypeStore(TypeStoreFn f);

} // namespace liveserver
