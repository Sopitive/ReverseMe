#pragma once
// types/Solve.h — the unification engine behind Db::Build (internal to src/types).
//
// Steensgaard-style unification with offsets: every abstract pointer is (node, delta);
// a node is a struct type variable with a field map. unify(A+dA, B+dB) makes one node
// an alias of the other at a fixed offset and merges the field maps (recursively for
// the pointer fields). Unlike plain Steensgaard every merge is checked first: two
// nodes with incompatible evidence (different RTTI classes / tag structs, a float
// field against a pointer field, too many size clashes) are NOT merged; the rejection
// is recorded with its evidence and both stay separate types.
#include "types/Facts.h"
#include "types/Inputs.h"
#include <map>
#include <set>
#include <string>
#include <unordered_map>
#include <unordered_set>
#include <vector>

namespace types {

struct FInfo {
    uint8_t sizes = 0;        // bit i = width 1<<i seen (1,2,4,8,16)
    uint8_t kinds = 0;        // K_* bits
    uint8_t seed = 0;         // 1 = exact seeded field (tagdefs)
    uint32_t r = 0, w = 0;
    int ptr = -1;             // pointee node (value of this field used as a pointer)
    int64_t pdelta = 0;
    int name = -1;            // index into Solver::names_
    uint32_t count = 1;       // seeded inline array count
};

enum OriginKind : uint8_t { O_PARAM, O_RET, O_GLOBAL, O_FIELD, O_STACK, O_TLS, O_SEED, O_ELEM };
struct Origin { uint8_t kind = 0; uint8_t score = 0; uint32_t a = 0; int64_t b = 0; };  // param: a=fn,b=idx; field: a=parent node,b=off

struct Node {
    int parent = -1; int64_t off = 0;        // union-find with offsets: this == parent + off
    std::map<int64_t, FInfo> f;
    std::map<int64_t, int> label;            // offset -> label id (RTTI class / tag struct)
    std::map<int64_t, uint32_t> stride;      // offset -> array stride seen
    uint32_t nfns = 0, stamp = 0xFFFFFFFFu;
    uint32_t recvPtr = 0;                    // pointer arguments received while opaque
    uint8_t deref = 0;
    uint8_t vt = 0;                          // a vtable (RTTI): only 8-byte code-pointer slots belong here
    uint32_t seedSize = 0;                   // exact sizeof from a seed
    std::vector<Origin> origins;             // best few
};

struct Label { uint8_t kind = 0; /*1 rtti, 2 tag*/ std::string name; int tagStruct = -1; };

class Solver {
public:
    explicit Solver(const Inputs& in) : in_(in) {}
    void run(const FactSet& fs);

    // results (read by Db::Build)
    std::vector<Node> n_;
    std::vector<Label> labels_;
    std::vector<std::string> names_;
    std::unordered_map<uint64_t, int> paramNode_;     // (fn<<8 | idx) -> node
    std::unordered_map<uint32_t, int> retNode_, globalNode_;
    int tlsNode_ = -1;
    std::vector<std::string> rejected_;               // evidence lines (capped)
    size_t nRejected_ = 0, nUnified_ = 0;

    std::pair<int, int64_t> find(int x);
    bool hasEvidence(int root) const { const Node& n = n_[root]; return !n.f.empty() || !n.label.empty() || n.deref; }

private:
    const Inputs& in_;
    const FactSet* fs_ = nullptr;
    uint32_t curFn_ = 0, curCallee_ = 0;
public:
    std::vector<uint16_t> scalarOf_;
    std::unordered_set<uint64_t> generic_;            // (fn<<8 | idx): an opaque `void *` parameter (memcpy/free/debug wrappers)                  // Db::Build: root -> (kind<<8 | size) of the scalar it points to (0 = n/a)
    bool trace_ = false; std::string traceLabel_;
    // anti-collapse rules (REVERSEME_TYPES_NORULES=<mask> turns some off for A/B scoring)
    enum : uint32_t { R_EMBED = 1, R_GENERIC = 2, R_EXTENT = 4, R_SCALAR = 8, R_VTABLE = 16, R_GLOBALS = 32, R_FRESHRET = 64, R_RETEV = 128, R_SEEDBOUND = 256, R_CLASSES = 512, R_ALLOCSIZE = 1024 };
    uint32_t rules_ = ~(uint32_t)R_ALLOCSIZE;   // alloc sizes: off (9 classes on reach_tag_test, doubles solve time)
    std::map<std::pair<std::string, uint32_t>, uint32_t> bigJoins_;   // debug (REVERSEME_TYPES_TRACE): (why, fn) -> joins of two rich nodes
private:
    std::unordered_map<uint32_t, int> vtLabel_;
    std::unordered_map<uint32_t, int> vtAny_;
    std::set<std::pair<int, int>> baseOf_;
    bool allowSub_ = false;                            // embed(): a base-class label may sit under a derived one             // (base label, derived label): base subobject at offset 0
    bool sameOrBase(int a, int b) const { return a == b || baseOf_.count({ a, b }) || baseOf_.count({ b, a }); }
    void unifyByLabel();
    // class sizes from allocation sites (p = alloc(N) of an RTTI-labelled p), a first solve's
    // result fed to the second one as exact sizeofs (R_SEEDBOUND then holds the layout in)
    std::vector<std::pair<int, uint32_t>> allocs_;
    void applyClassSize(int root, int label) {
        auto it = classSize_.find(labels_[label].name);
        if (it != classSize_.end() && !n_[root].seedSize) n_[root].seedSize = it->second; }
public:
    std::unordered_map<std::string, uint32_t> classSize_;   // in: RTTI class -> sizeof (from a previous solve)
    std::unordered_map<std::string, uint32_t> classSizes(); // out: votes of this solve
private:                               // one type per RTTI class / tag struct (when compatible)          // every RTTI vtable rva (any subobject offset)        // vtable rva -> label (offset-0 vtables)
    std::unordered_map<uint32_t, int> thisLabel_;      // virtual fn -> label of its `this`
    std::unordered_map<uint32_t, int> tagGetter_;      // fn -> 1 (returns the tag struct of carg0's group)
    std::unordered_map<uint32_t, int> groupNode_;      // group tag -> seeded root node
    std::unordered_map<uint32_t, uint8_t> retMode_;    // fn -> 0 normal, 1 identity(param), 2 accessor(param 0)
    std::unordered_map<uint32_t, uint8_t> retParam_;
    std::map<std::tuple<uint32_t, int, int64_t>, int> accessorNode_;
    std::unordered_map<uint32_t, uint32_t> nsites_;
    std::vector<uint32_t> gAddrs_;                     // every global address some function takes (sorted)    // callee -> number of call sites

    int newNode(const Origin& o);
    int paramNode(uint32_t fn, int idx);
    int retNode(uint32_t fn);
    int globalNode(uint32_t rva);
    FInfo& field(int root, int64_t off);
    bool unify(int a, int64_t da, int b, int64_t db, const char* why, bool force = false);
    // Copy (not alias) the layout of node p into root r at offset `at`: an interior
    // pointer passed to a function embeds the callee's struct, it is not the same type.
    bool embed(int p, int r, int64_t at);
    int64_t extent(int root) const;            // bytes spanned by the root's fields (>= seeded size)
    bool compatible(int ra, int rb, int64_t k, std::string& why) const;
    void merge(int dst, int src, int64_t shift, std::vector<std::tuple<int, int64_t, int, int64_t>>& pend);
    void addOrigin(Node& n, const Origin& o);
    void seedRtti();
    void seedTags();
    int seedTagStruct(int ts, std::map<int, int>& made);
    void classifyCallees();
    void processFn(const FnFacts& f);
    void reject(const std::string& s) { ++nRejected_; if (rejected_.size() < 2000) rejected_.push_back(s); }
};

class Db;
// DbBuild2.cpp: names, signatures, globals and stats (called by Db::Build).
void BuildRest(Db& db, const Inputs& in, const FactSet& fs, Solver& S, const std::vector<int>& typeOf);

} // namespace types
