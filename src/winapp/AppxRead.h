#pragma once
// winapp/AppxRead.h -- internals of the appx reader (manifest/blockmap/config parsing, container headers).
#include "winapp/AppxModel.h"
#include "winapp/AppxXml.h"

namespace wa {

typedef std::vector<std::pair<std::string, std::string>> Attrs;
void Flat(const XNode& n, const std::string& path, Attrs& out, int depth);   // descendants as ("A/B@attr", value)

std::string PublisherId(const std::string& publisher);                 // 13 chars, e.g. 8wekyb3d8bbwe
bool FillManifest(const XNode& root, AppxPackage& p, std::string& err);   // <Package> or <Bundle>
void FillBlockMap(const XNode& root, AppxPackage& p);                  // <BlockMap>
bool FillGameConfig(const XNode& root, AppxPackage& p, std::string& err);   // MicrosoftGame.config <Game>
bool ReadXvcHeader(const std::string& path, AppxPackage& p, std::string& err);   // identification only
bool ReadFile(const std::string& path, std::string& out, std::string& err, size_t maxBytes = 64u << 20);
void FinishIdentity(AppxPackage& p);                                   // familyName / fullName from the identity

} // namespace wa
