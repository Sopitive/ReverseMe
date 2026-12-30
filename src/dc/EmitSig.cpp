// dc/EmitSig.cpp — readable output for a build whose prototypes came from the user (`types <m> import`,
// `import --from ida|ghidra`): the declared signature (return type, parameter names and types, C++ names)
// and Hex-Rays-style local names (a local loaded from a member takes the member's name).
// Printing only; the IR and the semantic gate never see any of it. Inert unless the DB carries user types
// and the output is not `--compilable` (names and spellings that are not C identifiers stay out of emit).
#include "dc/EmitC.h"
#include "types/Db.h"
#include "dc/RetUse.h"
#include <algorithm>
#include <functional>

namespace dc {

namespace {
bool Keyword(const std::string& s) {
    static const char* k[] = { "auto", "break", "case", "char", "const", "continue", "default", "do", "double", "else", "enum",
        "extern", "float", "for", "goto", "if", "int", "long", "register", "return", "short", "signed", "sizeof", "static",
        "struct", "switch", "typedef", "union", "unsigned", "void", "volatile", "while", "bool", "true", "false" };
    for (auto x : k) if (s == x) return true;
    return false;
}
bool Ident(const std::string& s) {
    if (s.empty() || isdigit((unsigned char)s[0])) return false;
    for (char c : s) if (!isalnum((unsigned char)c) && c != '_') return false;
    return true;
}
}  // namespace

// the width and signedness of a scalar type as the database spells it ("unsigned __int64", "int", "unsigned char", "_DWORD")
static bool ScalarOfText(std::string t, uint8_t& size, bool& uns) {
    if (t.empty() || t.find('*') != std::string::npos || t.find('(') != std::string::npos) return false;
    while (t.compare(0, 6, "const ") == 0) t = t.substr(6);
    static const struct { const char* n; uint8_t sz; bool u; } k[] = {
        { "char", 1, false }, { "signed char", 1, false }, { "unsigned char", 1, true }, { "__int8", 1, false }, { "unsigned __int8", 1, true }, { "_BYTE", 1, true },
        { "short", 2, false }, { "unsigned short", 2, true }, { "__int16", 2, false }, { "unsigned __int16", 2, true }, { "_WORD", 2, true },
        { "int", 4, false }, { "unsigned int", 4, true }, { "unsigned", 4, true }, { "__int32", 4, false }, { "unsigned __int32", 4, true }, { "long", 4, false },
        { "unsigned long", 4, true }, { "_DWORD", 4, true }, { "__int64", 8, false }, { "unsigned __int64", 8, true }, { "long long", 8, false },
        { "unsigned long long", 8, true }, { "_QWORD", 8, true }, { "size_t", 8, true }, { "uint64_t", 8, true }, { "int64_t", 8, false },
        { "uint32_t", 4, true }, { "int32_t", 4, false } };
    for (auto& e : k) if (t == e.n) { size = e.sz; uns = e.u; return true; }
    return false;
}

const types::UProto* CPrinter::uproto() const {
    if (castArgs || !dec.typeDb || !dec.typeDb->hasUser()) return nullptr;
    return dec.typeDb->userProto(fn.rva);
}

// Calls whose result is read nowhere: `v = f(x)` -> `f(x)`; the declared `void` return drops `return v;`.
// Backward liveness over the variables (webs), so a variable that is dead on one path only loses just that definition.
void UserVoidFix(Decompiler& d, Function& fn) {
    if (!d.typeDb || !d.typeDb->hasUser()) return;
    const types::UProto* me = d.typeDb->userProto(fn.rva);
    // (not over a result the machine code computes only to return it: an imported prototype's `void` is a guess -- IDA's for
    //  c_game_state_consumer_datum_array::vf5 made its checksum loop dead code, sub_1405AB790)
    // (nor where a caller's machine code reads rax after calling it (RetUse.h callersRead): the imported `void` is then
    //  plainly wrong, and voiding it turns every caller's use of the result into an undefined value -- printed 0. FMOD's
    //  MemPool::alloc sub_140F067A0: `p = alloc(..); *a1 = p; if (!p) return 0x1199;` became `*a1 = 0; if (0 == 0)`)
    auto callersRead = [&](uint32_t rva) { return ReturnUse(d.image(), rva).directRead; };
    bool selfVoid = me && me->ret == "void" && fn.retSize != 0 && !fn.computedRet && !callersRead(fn.rva);
    auto calleeVoid = [&](const Stmt& s) {
        if (s.k != SK::Call || s.dst < 0 || !s.val || s.val->op != Op::Call || !s.val->name.empty() || s.val->a.empty() || s.val->a[0]->op != Op::Global) return false;
        const types::UProto* p = d.typeDb->userProto((uint32_t)s.val->a[0]->k);
        if (!p || p->ret != "void") return false;
        if (callersRead((uint32_t)s.val->a[0]->k)) return false;
        // (an imported prototype's `void` is a guess: where dc's own analysis of the callee finds a result, the caller's use of
        //  it stands -- IDA's `void` for FMOD's alloc wrapper sub_140F06AF0 turned `p = alloc(..); if (p) { p->x = .. }` into
        //  `if (0 != 0)`, and MSVC deleted the whole initialisation, sub_140F467A0)
        const Summary* cs = d.summary((uint32_t)s.val->a[0]->k, 1);
        return !(cs && cs->known && cs->retSize != 0);
    };
    bool any = selfVoid;
    if (!any) for (auto& B : fn.b) { if (B.dead) continue; for (auto& s : B.st) if (calleeVoid(s)) { any = true; break; } if (any) break; }
    if (!any) return;
    if (selfVoid) {
        fn.retSize = 0; fn.retFloat = false; fn.foldTailReturn = true;
        for (auto& B : fn.b) {
            // a returned call (`return f(x);`, a tail call) is still made: it becomes a statement
            EP c = B.t.retVal;
            while (c && (c->op == Op::Low || c->op == Op::ZExt || c->op == Op::SExt) && c->a[0]->op == Op::Call) c = c->a[0];
            if (!B.dead && B.t.k == TK::Ret && c && c->op == Op::Call) { Stmt st; st.k = SK::Call; st.val = c; st.ip = B.t.ip; B.st.push_back(st); }
            B.t.retVal = nullptr; B.t.retXmm = nullptr;
        }
    }
    auto W = [&](int v) { return fn.vars[v].web >= 0 ? fn.vars[v].web : v; };
    size_t nb = fn.b.size();
    std::vector<std::set<int>> use(nb), def(nb), liveIn(nb), liveOut(nb);
    for (size_t b = 0; b < nb; ++b) {
        if (fn.b[b].dead) continue;
        std::function<void(const EP&, std::set<int>&)> rd = [&](const EP& e, std::set<int>& u) {
            if (!e) return;
            if (e->op == Op::Var) u.insert(W((int)e->k));
            for (auto& x : e->a) rd(x, u);
        };
        std::set<int> u, df;
        auto addUses = [&](Stmt& s) { ForEachExpr(s, [&](EP& e) { std::set<int> t; rd(e, t); for (int x : t) if (!df.count(x)) u.insert(x); }); };
        for (auto& s : fn.b[b].st) {
            if (s.k == SK::Nop) continue;
            addUses(s);
            for (int dd : StmtDefs(s)) df.insert(W(dd));
        }
        ForEachExpr(fn.b[b].t, [&](EP& e) { std::set<int> t; rd(e, t); for (int x : t) if (!df.count(x)) u.insert(x); });
        use[b] = u; def[b] = df;
    }
    for (bool ch = true; ch;) {
        ch = false;
        for (size_t b = nb; b-- > 0;) {
            if (fn.b[b].dead) continue;
            std::set<int> out;
            for (int s : fn.b[b].succ) if (s >= 0 && s < (int)nb) out.insert(liveIn[s].begin(), liveIn[s].end());
            std::set<int> in = use[b];
            for (int x : out) if (!def[b].count(x)) in.insert(x);
            if (out != liveOut[b] || in != liveIn[b]) { liveOut[b] = out; liveIn[b] = in; ch = true; }
        }
    }
    for (size_t b = 0; b < nb; ++b) {
        if (fn.b[b].dead) continue;
        std::set<int> live = liveOut[b];
        std::function<void(const EP&, std::set<int>&)> rd = [&](const EP& e, std::set<int>& u) {
            if (!e) return;
            if (e->op == Op::Var) u.insert(W((int)e->k));
            for (auto& x : e->a) rd(x, u);
        };
        ForEachExpr(fn.b[b].t, [&](EP& e) { rd(e, live); });
        for (size_t i = fn.b[b].st.size(); i-- > 0;) {
            Stmt& s = fn.b[b].st[i];
            if (s.k == SK::Nop) continue;
            if (calleeVoid(s) || (selfVoid && s.k == SK::Call && s.dst >= 0 && !live.count(W(s.dst)))) {
                if (!live.count(W(s.dst))) s.dst = -1;
            }
            for (int dd : StmtDefs(s)) live.erase(W(dd));
            ForEachExpr(s, [&](EP& e) { rd(e, live); });
        }
    }
}

std::string CPrinter::userDisplay(const std::string& t) const {
    if (castArgs || !tdb || !tdb->hasUser() || t.empty()) return t;
    const types::UserTypes& U = tdb->user()->t;
    std::string o; size_t i = 0;
    while (i < t.size()) {
        if (isalpha((unsigned char)t[i]) || t[i] == '_') {
            size_t j = i; while (j < t.size() && (isalnum((unsigned char)t[j]) || t[j] == '_')) ++j;
            std::string w = t.substr(i, j - i);
            int sid = U.find(w);
            o += sid >= 0 && !U.structs[sid].orig.empty() ? U.structs[sid].orig : w;
            i = j;
        } else o += t[i++];
    }
    return o;
}

bool CPrinter::userScalarArg(uint32_t callee, size_t idx) const {
    if (!tdb || !tdb->hasUser()) return false;
    const types::UTy* u = tdb->userArg(callee, (int)idx);
    return u && !u->isPtr();
}

bool CPrinter::userScalarRet(uint32_t callee) const {
    if (!tdb || !tdb->hasUser()) return false;
    const types::UTy* u = tdb->userRet(callee);
    return u && !u->isPtr();
}

// A parameter nobody typed that is handed, unchanged, to a callee parameter of a user struct pointer type is that pointer
// (Hex-Rays retypes the function's own argument the same way); several callees that disagree leave it as it was.
void CPrinter::typeParamsFromCalls() {
    if (!tdb || !tdb->hasUser() || castArgs) return;   // readable output only: callers see a callee's declared parameter, not what its body implies
    auto W = [&](int v) { return fn.vars[v].web >= 0 ? fn.vars[v].web : v; };
    std::map<int, std::map<int, int>> votes;   // param web -> user struct type id -> uses
    std::function<void(const EP&)> walk = [&](const EP& e) {
        if (!e) return;
        if (e->op == Op::Call && e->name.empty() && !e->a.empty() && e->a[0]->op == Op::Global) {
            uint32_t callee = (uint32_t)e->a[0]->k;
            const Summary* sm = dec.summary(callee, 1);
            for (size_t i = 1; i < e->a.size() && sm; ++i) {
                if (e->a[i]->op != Op::Var || e->a[i]->size != 8) continue;
                int code = dec.typedParam(callee, i - 1, sm->params);
                const types::UTy* ut = code >= 0 ? tdb->userParse(dec.ptrTypeName(code)) : nullptr;
                if (ut && ut->sid >= 0 && ut->ptr == 1) votes[W((int)e->a[i]->k)][code]++;
            }
        }
        for (auto& x : e->a) walk(x);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Nop) ForEachExpr(s, [&](EP& e) { walk(e); });
    }
    for (size_t i = 0; i < fn.params.size(); ++i) {
        const ParamInfo& p = fn.params[i];
        if (p.var < 0 || p.isFloat || p.size != 8) continue;
        int w = W(p.var);
        auto it = votes.find(w);
        if (it == votes.end() || it->second.size() != 1) continue;
        if (dec.typedParam(fn.rva, i, fn.params) >= 0) continue;   // the user typed it
        int code = it->second.begin()->first;
        webTy[w] = code; webCT[w] = dec.ptrTypeName(code);
    }
}

// What this function passes to direct callees: for every argument that prints as a user struct pointer, the callee, the
// position and the C type (EmitSig: Bridge.cpp's PropagateTypes aggregates them over the functions it runs).
void CPrinter::observeFlow(std::map<std::pair<uint32_t, int>, std::map<std::string, int>>& obs) {
    if (!tdb || !tdb->hasUser()) return;
    std::function<void(const EP&)> walk = [&](const EP& e) {
        if (!e) return;
        if (e->op == Op::Call && e->name.empty() && !e->a.empty() && e->a[0]->op == Op::Global) {
            uint32_t callee = (uint32_t)e->a[0]->k;
            for (size_t i = 1; i < e->a.size(); ++i) {
                if (e->a[i]->size != 8) continue;
                std::string ct = ptrCType(e->a[i]);
                const types::UTy* ut = ct.empty() ? nullptr : tdb->userParse(ct);
                if (ut && ut->sid >= 0 && ut->ptr == 1 && !ut->fnptr) obs[{ callee, (int)i - 1 }][tdb->userSpell(*ut)]++;
            }
        }
        for (auto& x : e->a) walk(x);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) if (s.k != SK::Nop) ForEachExpr(s, [&](EP& e) { walk(e); });
    }
}

// Parameter names from the prototype, and Hex-Rays-style local names. Called after typeVars.
void CPrinter::applyUserNames(bool nameLocals) {
    if (castArgs || !tdb || !tdb->hasUser()) return;
    const types::UProto* up = uproto();
    auto W = [&](int v) { return fn.vars[v].web >= 0 ? fn.vars[v].web : v; };
    std::set<std::string> used;
    for (auto& [w, wi] : webs) if (!wi.name.empty()) used.insert(wi.name);
    for (auto& s : stackVars) used.insert(s.name);
    auto fresh = [&](const std::string& base, const std::string& self) {
        std::string n = base;
        for (int k = 2; Keyword(n) || (used.count(n) && n != self); ++k) n = base + "_" + std::to_string(k);
        return n;
    };
    // ---- parameters
    if (up) {
        for (size_t i = 0; i < fn.params.size() && i < up->pname.size(); ++i) {
            const ParamInfo& p = fn.params[i];
            if (p.var < 0 || !Ident(up->pname[i])) continue;
            auto it = webs.find(W(p.var));
            if (it == webs.end()) continue;
            std::string old = it->second.name, n = fresh(up->pname[i], old);
            used.erase(old); used.insert(n); it->second.name = n;
        }
    }
    if (!nameLocals) return;
    // is any pointer in this function typed by the user? (the proto counts: its types are the user's)
    bool userTyped = up != nullptr;
    for (auto& [w, ct] : webCT) { types::UTy t; if (const types::UTy* u = tdb->userParse(ct)) if (u->sid >= 0) userTyped = true; (void)t; }
    if (!userTyped) return;
    // ---- locals: name from the member they are loaded from / the callee parameter they are passed as / `result`
    struct Cand { std::map<std::string, int> names; bool other = false; };
    std::map<int, Cand> cand;
    std::map<int, std::map<int, int>> argSign;   // web -> 1 unsigned / 2 signed callee parameter type -> uses
    std::set<int> retWebs;
    auto leafName = [&](const EP& v0, std::string& out, int* sign = nullptr) {
        EP v = v0;
        while (v && (v->op == Op::ZExt || v->op == Op::SExt || v->op == Op::Low)) v = v->a[0];
        if (!v || v->op != Op::Load) return false;
        UAcc a;
        if (!uResolve(v->a[0], v->size, v->ty == Ty::Float, false, a) || !a.exact || a.path.empty() || a.kind == 4) return false;
        std::string p = a.path;
        if (!p.empty() && p.back() == ']') { size_t b = p.rfind('['); if (b != std::string::npos) p.resize(b); }
        size_t dot = p.rfind('.'); if (dot != std::string::npos) p = p.substr(dot + 1);
        if (!Ident(p)) return false;
        out = p;
        if (sign) *sign = (!a.leaf.isPtr() && a.leaf.sid < 0 && !a.leaf.bfloat && a.leaf.bsize >= 1) ? (a.leaf.bsigned ? 2 : 1) : 0;
        return true;
    };
    std::function<void(const EP&)> calls = [&](const EP& e) {
        if (!e) return;
        if (e->op == Op::Call && e->name.empty() && !e->a.empty() && e->a[0]->op == Op::Global) {
            const types::UProto* cp = dec.typeDb->userProto((uint32_t)e->a[0]->k);
            for (size_t i = 1; cp && i < e->a.size(); ++i) {
                if (e->a[i]->op != Op::Var || i - 1 >= cp->ptext.size()) continue;
                int w = W((int)e->a[i]->k); uint8_t sz = 0; bool uns = false;
                if (ScalarOfText(cp->ptext[i - 1], sz, uns) && sz == webs[w].width) argSign[w][uns ? 1 : 2]++;
            }
        }
        for (auto& x : e->a) calls(x);
    };
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k == SK::Nop) continue;
            if ((s.k == SK::Assign || s.k == SK::Call) && s.dst >= 0) {
                auto wit = webs.find(W(s.dst));
                if (wit != webs.end() && !wit->second.isParam) {
                    std::string nm;
                    int sg = 0;
                    if (s.k == SK::Assign && s.val && leafName(s.val, nm, &sg)) { cand[W(s.dst)].names[nm]++; if (sg && s.val->size == wit->second.width) argSign[W(s.dst)][sg]++; }
                    else cand[W(s.dst)].other = true;
                }
            }
            ForEachExpr(s, [&](EP& e) { calls(e); });
        }
        if (B.t.k == TK::Ret && B.t.retVal && B.t.retVal->op == Op::Var) retWebs.insert(W((int)B.t.retVal->k));
    }
    // deterministic order: by first appearance (WebInfo::order)
    std::vector<std::pair<int, int>> order;
    for (auto& [w, wi] : webs) if (!wi.isParam && wi.used && !wi.name.empty() && wi.name[0] == 'v') order.push_back({ wi.order, w });
    std::sort(order.begin(), order.end());
    for (auto& [w, sg] : argSign) {   // an integer local passed to a callee with a declared scalar parameter takes its signedness
        WebInfo& wi = webs[w];
        if (wi.isParam || wi.isFloat || wi.isBool || sg.size() != 1 || webCT.count(w) || (wi.width != 1 && wi.width != 2 && wi.width != 4 && wi.width != 8)) continue;
        bool u = sg.begin()->first == 1;
        if (u ? wi.signedVotes > 0 : wi.unsignedVotes > 0) continue;   // the comparisons and shifts that read it already decided
        wi.type = typeName(wi.width, false, u);
    }
    for (auto& [o, w] : order) {
        WebInfo& wi = webs[w];
        std::string base;
        auto c = cand.find(w);
        if (c != cand.end() && !c->second.other && c->second.names.size() == 1) base = c->second.names.begin()->first;
        else if (c != cand.end() && !c->second.other && !c->second.names.empty()) {
            int best = 0; for (auto& [n, k] : c->second.names) if (k > best) { best = k; base = n; }
            // several different members: the name is not the variable's
            base.clear();
        }
        if (base.empty() && retWebs.count(w) && fn.retSize) base = "result";
        if (base.empty()) continue;
        std::string old = wi.name;
        // Hex-Rays names the first variable that earns a name and leaves later ones with the same name as vN
        std::string n = base;
        if (Keyword(n) || used.count(n)) continue;
        used.erase(old); used.insert(n);
        wi.seq = atoi(old.c_str() + 1);
        wi.name = n;
    }
}

// `*(T *)(p + k)` with p a `void *` variable (a user-declared `const void *` parameter): Hex-Rays writes the access through
// a cast of the pointer, `*((_DWORD *)p + 2)`, or `*(_BYTE *)p` at offset 0; an offset that is not a multiple of the width
// keeps the byte form `*(_DWORD *)((char *)p + 5)` (the generic path).
bool CPrinter::voidPtrMem(const EP& addr, uint8_t size, bool fl, bool sgn, std::string& out, int& prec) {
    if (castArgs || !tdb || !tdb->hasUser() || calleeAddr || size == 16 || size == 0) return false;
    EP b = addr; int64_t k = 0; uint64_t c = 0;
    if (addr->op == Op::Add && IsConst(addr->a[1], &c)) { b = addr->a[0]; k = SignExt(c, addr->a[1]->size); }
    else if (addr->op == Op::Sub && IsConst(addr->a[1], &c)) { b = addr->a[0]; k = -SignExt(c, addr->a[1]->size); }
    if (b->op != Op::Var || b->size != 8 || webCType((int)b->k) != "void *" || k < 0) return false;
    std::string t = fl ? memType(size, true) : sgn ? (size == 1 ? "char" : size == 2 ? "__int16" : size == 4 ? "int" : "__int64") : memType(size, false);
    std::string name = expr(b, 14);
    if (k == 0) { prec = 14; out = "*(" + t + " *)" + name; return true; }
    if (k % size) return false;
    prec = 14; out = "*((" + t + " *)" + name + " + " + std::to_string(k / size) + ")";
    return true;
}

// "ret __fastcall name(params)" of a function with a user prototype; "" = not handled (dc's own signature)
std::string CPrinter::userSignature() {
    const types::UProto* up = uproto();
    if (!up) return std::string();
    std::string ret = fn.retSize ? typeName(fn.retSize, fn.retFloat) : "void";
    if (!retC.empty()) ret = retC;
    if (!up->ret.empty()) ret = up->ret;
    else if (const types::UTy* u = tdb->userRet(fn.rva)) { std::string t = UserScalarText(*tdb, u, fn.retSize, fn.retFloat); if (!t.empty()) ret = t; }
    std::string cc = up->cc.empty() ? "__fastcall" : up->cc;
    if (up->variadic && cc == "__cdecl") cc.clear();   // Hex-Rays leaves the default convention of a variadic function unsaid
    if (up->noret) cc += cc.empty() ? "__noreturn" : " __noreturn";
    std::string o = ret + (ret.back() == '*' || cc.empty() ? "" : " ") + (cc.empty() ? "" : cc + " ");
    if (cc.empty() && ret.back() != '*') o = ret + " ";
    o += fnName(fn.rva) + "(";
    size_t n = std::max(fn.params.size(), up->ptext.size());
    for (size_t i = 0; i < n; ++i) {
        std::string t, nm;
        if (i < up->ptext.size() && !up->ptext[i].empty()) t = up->ptext[i];
        else if (i < fn.params.size()) {
            const ParamInfo& p = fn.params[i];
            t = p.var >= 0 && web(p.var) ? web(p.var)->type : typeName(p.size ? p.cw() : 8, p.isFloat);
        } else t = "__int64";
        nm = i < up->pname.size() && Ident(up->pname[i]) ? up->pname[i] : "a" + std::to_string(i + 1);
        if (i < fn.params.size() && fn.params[i].var >= 0 && web(fn.params[i].var)) nm = web(fn.params[i].var)->name;
        else if (i < up->pname.size() && Ident(up->pname[i]) && Keyword(nm)) nm += "_";
        size_t fp = t.find("*)");   // a function pointer declares its name inside: `void (__cdecl *fn)(int)`
        if (fp != std::string::npos && t.find('(') != std::string::npos && t.find('(') < fp) o += (i ? ", " : "") + t.substr(0, fp + 1) + nm + t.substr(fp + 1);
        else o += (i ? ", " : "") + t + (t.back() == '*' ? "" : " ") + nm;
    }
    if (up->variadic) o += n ? ", ..." : "...";
    return o + ")";
}

}  // namespace dc
