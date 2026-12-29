// cls/InferNames.cpp -- the name pass: `Class::method` names (and, weakly, `Class_method`) name their class.
#include "cls/Infer.h"

namespace rmcls {

bool SplitQualified(const std::string& n, std::string& cls, std::string& leaf) {
    int depth = 0; size_t cut = std::string::npos;
    for (size_t i = 0; i < n.size(); ++i) {
        char ch = n[i];
        if (depth == 0 && n.compare(i, 8, "operator") == 0 && (i == 0 || n[i - 1] == ':')) break;      // everything after is the operator's spelling
        if (ch == '<' || ch == '(' || ch == '`') ++depth; else if ((ch == '>' || ch == ')' || ch == '\'') && depth > 0) --depth;
        else if (depth == 0 && ch == ':' && i + 1 < n.size() && n[i + 1] == ':') { cut = i; ++i; }
    }
    if (cut == std::string::npos || cut == 0 || cut + 2 >= n.size()) return false;
    cls = n.substr(0, cut); leaf = n.substr(cut + 2); return true;
}

static std::string Last(const std::string& cls) {          // "a::b<c::d>" -> "b"
    std::string c, l; if (SplitQualified(cls, c, l)) { size_t t = l.find('<'); return t == std::string::npos ? l : l.substr(0, t); }
    size_t t = cls.find('<'); return t == std::string::npos ? cls : cls.substr(0, t);
}

static Role RoleOf(const std::string& cls, const std::string& leaf) {
    std::string cl = Last(cls); size_t t = leaf.find('<'); std::string lb = t == std::string::npos ? leaf : leaf.substr(0, t);
    if (leaf.find("deleting destructor") != std::string::npos || leaf.find("deleting_destructor") != std::string::npos) return Role::DeletingDtor;
    if (leaf.compare(0, 8, "operator") == 0) return Role::Operator;
    if (lb == cl) return Role::Ctor;
    if (!lb.empty() && lb[0] == '~' && lb.substr(1) == cl) return Role::Dtor;
    if (!leaf.empty() && leaf[0] == '`') return Role::Unknown;      // compiler-generated (`vftable', `dynamic initializer')
    return Role::Method;
}

void InferNames(const std::vector<NameEntry>& names, const std::set<std::string>& known, std::vector<Rec>& out, bool includeGuesses) {
    struct Q { uint32_t rva; std::string cls, leaf; bool guess; };
    std::vector<Q> qs; std::map<std::string, size_t> count; std::vector<const NameEntry*> plain;
    for (auto& e : names) {
        if (e.guess && !includeGuesses) continue;
        std::string cls, leaf;
        if (SplitQualified(e.name, cls, leaf)) {
            if (cls[0] == '<' || cls.find("lambda") != std::string::npos || cls.find("anonymous") != std::string::npos || cls[0] == '`') continue;
            qs.push_back({ e.rva, cls, leaf, e.guess }); ++count[cls];
        } else plain.push_back(&e);
    }
    std::set<std::string> made;
    auto emit = [&](uint32_t rva, const std::string& cls, Role role, const char* src, const char* conf, const std::string& ev) {
        Rec r; r.kind = Rec::MemberSet; r.m.fn = rva; r.m.cls = cls; r.m.role = role; r.m.src = src; r.m.conf = conf; r.m.by = "infer"; r.m.evidence = ev; out.push_back(r); };
    for (auto& q : qs) {
        bool kn = known.count(q.cls) > 0; if (!kn && count[q.cls] < 2) continue;
        Role role = RoleOf(q.cls, q.leaf); if (role == Role::Unknown) continue;
        if (!kn && made.insert(q.cls).second) { Rec r; r.kind = Rec::ClassDef; r.c.name = q.cls; r.c.src = "name"; r.c.conf = "med"; r.c.by = "infer"; out.push_back(r); }
        emit(q.rva, q.cls, role, "name", q.guess ? "low" : (kn ? "high" : "med"), "named " + q.cls + "::" + q.leaf);
    }
    for (auto* e : plain) {                                 // Class_method / Class__method for a class that exists
        const std::string& n = e->name;
        for (size_t i = n.size(); i-- > 4;) {
            if (n[i] != '_' || i + 1 >= n.size()) continue;
            size_t j = i; while (j > 0 && n[j - 1] == '_') --j; if (j < 4) continue;
            std::string k = n.substr(0, j); size_t skip = i + 1;
            if (!known.count(k) || skip >= n.size()) continue;
            emit(e->rva, k, RoleOf(k, n.substr(skip)) == Role::Ctor ? Role::Method : RoleOf(k, n.substr(skip)), "prefix", "low", "name prefix " + k + "_"); break;
        }
    }
}

}  // namespace rmcls
