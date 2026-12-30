#pragma once
// sdk/Tidy.h -- put every function under its best class and subsystem, and order the dump for reading.
//   class       vtable slot / `this` type / reflected-field affinity (given), then the class most of its neighbours belong to
//   subsystem   class name keywords (physics: collision, dynamics, constraint solver, broadphase, serialization, memory ...) or the
//               first token of a function's name (EVP_, BN_, FMOD_ ...), spread to unlabeled functions by call-graph consensus
//   reading     bottom-up topological order of the call graph's strongly connected components: leaf helpers come first
#include "Stitch.h"
#include <functional>

namespace sdkverb {

struct Tidy {
    std::vector<std::string> cls, sub;                // by function number: refined class / subsystem ("" = none)
    std::vector<int> scc; std::vector<uint32_t> order; // scc id per function; reading order (function numbers)
    std::vector<size_t> fanIn, fanOut;
    std::map<std::string, std::pair<size_t, size_t>> subSize;   // subsystem -> (functions, bytes)
    size_t classProp = 0, subProp = 0;
};

inline std::string KeywordSubsystem(const std::string& cls) {
    std::string l = cls; for (auto& c : l) c = (char)tolower((unsigned char)c);
    struct K { const char* sub; const char* kw[14]; };
    static const K ks[] = { { "constraint-solver", { "constraint", "solver", "jacobian", "atom", "motor", "limit", "pulley", "ragdoll" } }, { "broadphase", { "broadphase", "kdtree", "sweepandprune", "aabbtree", "overlap", "phantom" } },
        { "collision", { "shape", "collid", "collision", "agent", "narrowphase", "bvtree", "mopp", "contact", "cdbody", "convex", "filter" } }, { "dynamics", { "world", "simulation", "island", "motion", "rigidbody", "entity", "action", "integrate", "toi" } },
        { "serialization", { "packfile", "reflection", "classnameregistry", "typeinfo", "xml", "stream", "serializ", "attribute", "variant", "versioning", "resource", "class" } }, { "memory", { "memory", "allocator", "pool", "heap", "freelist", "refcount", "referencedobject", "baseobject", "array" } },
        { "vehicle", { "vehicle", "wheel", "tyre", "tyremark" } }, { "character", { "character", "proxy", "controller", "rigidbodycharacter" } }, { "animation-math", { "transform", "vector", "matrix", "quaternion", "aabb", "localframe", "sweptransform" } } };
    for (auto& k : ks) for (auto w : k.kw) if (w && *w && l.find(w) != std::string::npos) return k.sub;
    return "";
}

inline std::string NamePrefix(const std::string& n) {
    if (n.size() > 8 && n.compare(0, 2, "vt") == 0 && isxdigit((unsigned char)n[2]) && isxdigit((unsigned char)n[7])) return "";            // vtXXXXXX_: an unlabeled table, not a subsystem                       // EVP_, BN_, FMOD_, std::, hkpWorld:: -> the leading token
    size_t p = n.find("::"); if (p != std::string::npos && p > 1) return n.substr(0, p);
    p = n.find('_'); if (p != std::string::npos && p >= 2 && p <= 8 && !(n.compare(0, 3, "sub") == 0)) return n.substr(0, p);
    return "";
}

} // namespace sdkverb
#include "Tidy2.h"
