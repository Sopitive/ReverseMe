#pragma once
// types/UserVerb.h — `types <module> import|apply|set-*|unset|applied|check` (UserVerb*.cpp).
#include "types/Inputs.h"
#include "types/User.h"
#include <string>
#include <vector>

namespace types {

struct FactSet;

// Subcommands that need no facts. Returns -1 when `sub` is not one of them.
int RunUserVerb(Inputs& in, const std::string& sub, const std::vector<std::string>& pos, bool json, bool force, bool dryRun);
// `types <m> check`: accesses in the facts that conflict with the user types.
int RunUserCheck(Inputs& in, const FactSet& fs, const std::vector<std::string>& pos, bool json, size_t maxN);

// shared helpers (UserVerb*.cpp)
bool LoadUser(const Inputs& in, UserStore& s, bool quiet = false);
bool ParseArgIndex(const std::string& tok, int& idx);           // "a2" / "arg2" / "2" -> 1
bool ParseGlobal(const Inputs& in, const std::string& tok, uint32_t& rva);   // hex rva / VA / dword_180X
bool ApplyOne(const Inputs& in, UserStore& s, const std::string& kind, const std::string& fn, const std::string& which,
              const std::string& type, std::string& err);         // kind: arg ret global local tls
std::string AppliedText(const Inputs& in, const UserStore& s);

} // namespace types
