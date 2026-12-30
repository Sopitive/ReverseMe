#pragma once
// hermes/HbcUrls.h -- endpoint inventory: URLs, bare host names and path templates found in the string table.
#include "hermes/HbcIndex.h"
#include <map>

namespace hbc {

struct UrlEnt {
    std::string host;                 // "" for path templates; "${...}" placeholders stay in the text
    std::string text;                 // the URL / host / path as it appears (embedded URLs are cut out of their string)
    std::string kind;                 // url | host | path
    uint32_t strId = 0;
    std::vector<uint32_t> funcs;      // functions that load the string
    std::vector<std::string> nearHosts;   // paths only: hosts loaded by the same functions
};

std::vector<UrlEnt> ExtractUrls(const Bundle& b, const Index& ix);
bool IsHostName(const std::string& s);
bool IsPathTemplate(const std::string& s);
std::string HostOfUrl(const std::string& url, size_t* pathStart = nullptr);

} // namespace hbc
