// types/DbUser.cpp — user-supplied types overlaid on the type DB (docs/TYPES.md "User-supplied types").
#include "types/Db.h"
#include <functional>
#include <set>

namespace types {

void Db::attachUser(std::shared_ptr<const UserStore> u) {
    if (!u) return;
    user_ = u;
    userTid_.assign(u->t.structs.size(), -1);
    userSid_.assign(types_.size(), -1);
    for (size_t s = 0; s < u->t.structs.size(); ++s) {
        const UStruct& S = u->t.structs[s];
        auto clash = byName_.find(S.name);   // an inferred type of the same name yields its name
        if (clash != byName_.end() && userSid(clash->second) < 0) {
            Type& old = types_[clash->second];
            byName_.erase(clash);
            old.name += "_inferred";
            byName_[old.name] = old.id;
        }
        Type T; T.id = (int)types_.size(); T.name = S.name; T.origin = "user"; T.size = S.size; T.sizeExact = S.defined;
        if (!S.base.empty()) T.seed = S.base;
        T.evidence.push_back("user types" + (u->t.source.empty() ? std::string() : " (" + u->t.source + ")"));
        userTid_[s] = T.id;
        if (!S.anon) byName_[S.name] = T.id;
        types_.push_back(T);
        userSid_.push_back((int)s);
        decl_.emplace_back();
        declSize_.push_back(S.size);
    }
    // the members as Fields (list / dump / fieldAt); never declared to the printer's inferred path (decl_ stays empty)
    std::function<void(int, int, int32_t)> flat = [&](int t, int sid, int32_t base) {
        for (auto& m : u->t.structs[sid].m) {
            if (m.anon >= 0) { flat(t, m.anon, base + (int32_t)m.off); continue; }
            Field f; f.off = base + (int32_t)m.off; f.size = m.elemSize; f.count = m.count(); f.flags = F_SEED | (m.count() > 1 ? F_ARRAY : 0);
            f.name = m.name; f.kind = m.ty.isPtr() ? K_PTR : m.ty.bfloat ? K_FLOAT : K_INT;
            if (m.ty.ptr == 1 && m.ty.sid >= 0) f.pointee = userTid_[m.ty.sid];
            if (m.ty.isStructVal()) { f.flags |= F_BASE; f.embedded = userTid_[m.ty.sid]; f.kind = 0; }
            types_[t].fields.push_back(f);
        }
    };
    for (size_t s = 0; s < u->t.structs.size(); ++s) flat(userTid_[s], (int)s, 0);
    for (auto& [alias, s] : u->t.byName) if (!byName_.count(alias)) byName_[alias] = userTid_[s];
    userTls_ = -1;
    if (u->a.tlsIndex) if (const UTy* t = userParse(u->a.tlsType)) if (t->ptr == 1 && t->sid >= 0) userTls_ = userTid_[t->sid];
}

std::unique_ptr<Db> Db::UserOnly(std::shared_ptr<const UserStore> u) {
    auto db = std::make_unique<Db>();
    db->userOnly = true;
    db->buildDecl();
    db->attachUser(std::move(u));
    return db;
}

const UTy* Db::userParse(const std::string& ct) const {
    if (!user_ || ct.empty()) return nullptr;
    std::lock_guard<std::mutex> lk(*userMu_);
    auto it = userParsed_.find(ct);
    if (it != userParsed_.end()) return it->second.get();
    UTy t; std::string err;
    std::unique_ptr<UTy> p;
    if (user_->t.parseType(ct, t, err)) p = std::make_unique<UTy>(t);
    return (userParsed_[ct] = std::move(p)).get();
}

int Db::userCode(const UTy& t) const {
    if (!user_ || !t.isPtr()) return -1;
    if (t.ptr == 1 && t.sid >= 0 && !t.fnptr) return userTid(t.sid);
    std::string s = user_->t.spell(t);
    if (s == "void *") return -3;   // dc::Decompiler::kVoidPtr
    std::lock_guard<std::mutex> lk(*userMu_);
    for (size_t i = 0; i < userCts_.size(); ++i) if (userCts_[i] == s) return kUserCt - (int)i;
    userCts_.push_back(s);
    return kUserCt - (int)(userCts_.size() - 1);
}

std::string Db::userCType(int code) const {
    std::lock_guard<std::mutex> lk(*userMu_);
    int i = kUserCt - code;
    return i >= 0 && i < (int)userCts_.size() ? userCts_[i] : "";
}

const UTy* Db::userArg(uint32_t fn, int idx) const {
    if (!user_) return nullptr;
    auto it = user_->a.args.find({ fn, idx });
    return it == user_->a.args.end() ? nullptr : userParse(it->second);
}
const UTy* Db::userRet(uint32_t fn) const {
    if (!user_) return nullptr;
    auto it = user_->a.rets.find(fn);
    return it == user_->a.rets.end() ? nullptr : userParse(it->second);
}
const UTy* Db::flowArg(uint32_t fn, int idx) const {
    if (flow_.empty()) return nullptr;
    auto it = flow_.find({ fn, idx });
    return it == flow_.end() ? nullptr : userParse(it->second);
}
std::vector<uint32_t> Db::userSeeds() const {
    std::set<uint32_t> s;
    if (user_) { for (auto& [k, t] : user_->a.args) s.insert(k.first); for (auto& [k, p] : user_->a.protos) s.insert(k); }
    return std::vector<uint32_t>(s.begin(), s.end());
}
const UProto* Db::userProto(uint32_t fn) const {
    if (!user_) return nullptr;
    auto it = user_->a.protos.find(fn);
    return it == user_->a.protos.end() ? nullptr : &it->second;
}
const UTy* Db::userLocal(uint32_t fn, const std::string& v) const {
    if (!user_) return nullptr;
    auto it = user_->a.locals.find({ fn, v });
    return it == user_->a.locals.end() ? nullptr : userParse(it->second);
}
// A user-chosen NAME for a local/argument, keyed by the decompiler's auto-name (vN / aN), or "".
std::string Db::userLocalName(uint32_t fn, const std::string& autoName) const {
    if (!user_ || user_->a.localNames.empty()) return "";
    auto it = user_->a.localNames.find({ fn, autoName });
    return it == user_->a.localNames.end() ? "" : it->second;
}
bool Db::hasLocalNames() const { return user_ && !user_->a.localNames.empty(); }
// the raw user type TEXT of argument idx (as stored, e.g. the enum typedef name "BEventClassType"), or "".
std::string Db::userArgType(uint32_t fn, int idx) const {
    if (!user_) return "";
    auto it = user_->a.args.find({ fn, idx }); return it == user_->a.args.end() ? "" : it->second;
}
// enumerator name for a value passed to an enum-typed slot, or "" (the enum was degraded to an int
// typedef but keeps its value->name map). `typeName` is the slot's spelled C type (the typedef name).
std::string Db::userEnumerator(const std::string& typeName, int64_t value) const {
    if (!user_ || typeName.empty()) return "";
    std::string n = typeName;                       // strip a trailing " *"/const (an enum slot is a scalar, but be safe)
    while (!n.empty() && (n.back() == ' ' || n.back() == '*')) n.pop_back();
    if (const std::string* e = user_->t.enumerator(n, value)) return *e;
    return "";
}
// virtual method at (class C name, vtable byte offset), for devirtualizing an indirect vtable call, or nullptr.
const UserTypes::UVMethod* Db::userVMethod(const std::string& className, int64_t slot) const {
    if (!user_ || className.empty()) return nullptr;
    return user_->t.vmethod(className, slot);
}
bool Db::userHasVMethods() const { return user_ && !user_->t.vmethods.empty(); }
const UTy* Db::userGlobal(uint32_t rva, uint32_t* start) const {
    if (!user_ || user_->a.globals.empty()) return nullptr;
    auto it = user_->a.globals.upper_bound(rva);
    if (it == user_->a.globals.begin()) return nullptr;
    --it;
    const UTy* t = userParse(it->second);
    if (!t) return nullptr;
    uint32_t n = t->isStructVal() ? user_->t.structs[t->sid].size : 8;
    if (rva >= it->first + std::max<uint32_t>(1, n)) return nullptr;
    if (start) *start = it->first;
    return t;
}

} // namespace types
