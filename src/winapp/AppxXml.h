#pragma once
// winapp/AppxXml.h -- a small tolerant XML reader for package manifests (elements, attributes, text; namespace
// prefixes are kept apart from local names and never resolved). UTF-8 / UTF-16 (BOM) input, entities, CDATA.
#include "winapp/Wa.h"

namespace wa {

struct XNode {
    std::string name, prefix, text;                       // local name, namespace prefix, concatenated text
    std::vector<std::pair<std::string, std::string>> attrs;   // local attribute names (prefix dropped)
    std::vector<XNode> kids;
    const std::string* attr(const std::string& n) const {   // case-sensitive local name
        for (auto& a : attrs) if (a.first == n) return &a.second;
        return nullptr;
    }
    std::string get(const std::string& n, const std::string& def = "") const { auto p = attr(n); return p ? *p : def; }
    const XNode* first(const std::string& n) const { for (auto& k : kids) if (k.name == n) return &k; return nullptr; }
    std::vector<const XNode*> all(const std::string& n) const { std::vector<const XNode*> r; for (auto& k : kids) if (k.name == n) r.push_back(&k); return r; }
};

// Parse `bytes` (any of UTF-8, UTF-8+BOM, UTF-16LE/BE with BOM). False + err on malformed XML (mismatched tags,
// unterminated constructs, no root element).
bool ParseXml(const std::string& bytes, XNode& root, std::string& err);
std::string XmlToUtf8(const std::string& bytes);

} // namespace wa
