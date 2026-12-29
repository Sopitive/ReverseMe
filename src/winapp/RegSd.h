#pragma once
// winapp/RegSd.h -- decode a self-relative SECURITY_DESCRIPTOR stored in a registry value (DCOM
// LaunchPermission / AccessPermission, service Security): owner, group, and the DACL as readable ACEs.
#include "winapp/Wa.h"

namespace wa {

struct SdAce { std::string type, sid, who, rights; uint32_t mask = 0; uint8_t flags = 0; };
struct SdInfo { bool ok = false; std::string owner, group, ownerName, groupName; bool daclPresent = false, daclNull = false; std::vector<SdAce> dacl; std::string err; };

std::string SidName(const std::string& sid);                           // "NT AUTHORITY\SYSTEM" or "" when unknown
enum class SdKind { Generic, Com, Service };                           // how access masks are spelled
SdInfo DecodeSd(const std::vector<uint8_t>& data, SdKind kind);
std::vector<std::string> SdLines(const SdInfo& sd);                    // human lines, one per ACE

} // namespace wa
