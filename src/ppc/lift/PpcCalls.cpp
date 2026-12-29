// Call resolution for PowerPC: which of r3..r10 / f1..f13 are arguments, what is returned (Xbox 360 ABI).
#include "PpcAbi.h"

namespace ppc {
namespace lift {

using namespace dc;

void ResolvePpcCalls(Function& fn, const std::function<const Summary*(uint32_t)>& sum) {
    std::vector<const Stmt*> def(fn.vars.size(), nullptr);
    for (auto& B : fn.b) if (!B.dead) for (auto& s : B.st) for (int d : StmtDefs(s)) def[d] = &s;
    // a value this function computed (not an incoming register, not undefined)
    std::function<bool(const EP&, std::vector<char>&)> freshRec = [&](const EP& a, std::vector<char>& seen) -> bool {
        if (a->op != Op::Var) return a->op != Op::Undef;
        int v = (int)a->k;
        const Stmt* s = def[v];
        if (!s || seen[v]) return false;
        seen[v] = 1;
        if (s->k == SK::Phi) { for (int p : s->phi) if (freshRec(VarE(p, fn.vars[p].size), seen)) return true; return false; }
        if (s->dst != v) return false;                                   // a call's clobber
        if (s->k == SK::Call) return true;                               // the previous call's result
        return s->k == SK::Assign && s->val && s->val->op != Op::Undef;
    };
    auto fresh = [&](const EP& a) { std::vector<char> seen(fn.vars.size(), 0); return freshRec(a, seen); };
    UseInfo U = ComputeUses(fn);
    for (auto& B : fn.b) {
        if (B.dead) continue;
        for (auto& s : B.st) {
            if (s.k != SK::Call || !s.call) continue;
            auto ci = s.call;
            const Summary* S = (ci->targetRva && sum) ? sum(ci->targetRva) : nullptr;
            if (S && !S->known) S = nullptr;
            int ni = 0, nf = 0; std::vector<bool> isF;
            if (S && !S->variadic) {
                for (auto& p : S->params) { isF.push_back(p.isFloat); (p.isFloat ? nf : ni)++; }
            } else {
                for (int i = 0; i < 8; i++) if (fresh(ci->candArgs[i]) || (ci->tail && ci->candArgs[i]->op == Op::Var && fn.vars[(int)ci->candArgs[i]->k].version == 0)) ni = i + 1;
                for (int i = 0; i < 13; i++) if (fresh(ci->candArgs[8 + i])) nf = i + 1;
                if (ci->tail && !S) { /* a thunk forwards what it was given */ }
                for (int i = 0; i < ni; i++) isF.push_back(false);
                for (int i = 0; i < nf; i++) isF.push_back(true);
            }
            std::vector<EP> args; int ii = 0, ff = 0;
            for (size_t k = 0; k < isF.size(); k++) {
                EP a = isF[k] ? (ff < 13 ? ci->candArgs[8 + ff] : UndefE(8)) : (ii < 8 ? ci->candArgs[ii] : UndefE(8));
                (isF[k] ? ff : ii)++;
                if (S && k < S->params.size() && !isF[k] && S->params[k].cw() < 8 && a->size > S->params[k].cw()) a = Mk(Op::Low, S->params[k].cw(), { a });
                args.push_back(a);
            }
            ci->args = args; ci->arityKnown = (int)args.size(); ci->arityGuessed = !S;
            int r3 = s.defs.size() > 0 ? s.defs[0] : -1, f1 = s.defs.size() > 1 ? s.defs[1] : -1;
            uint8_t rsz = S ? S->retSize : 8; bool rf = S ? S->retFloat : false;
            if (!S && f1 >= 0 && r3 >= 0 && U.uses[f1] > 0 && U.uses[r3] == 0) rf = true;
            int dst = rsz ? (rf ? f1 : r3) : -1;
            std::vector<EP> ops; ops.push_back(ci->target); for (auto& a : args) ops.push_back(a);
            EP call = Mk(Op::Call, rsz ? rsz : 8, ops, ci->targetRva);
            { auto m = std::const_pointer_cast<Expr>(call); m->name = ci->importName; m->ip = s.ip; m->ty = rf ? Ty::Float : S ? Ty::Int : Ty::Unk; }
            if (dst >= 0) s.defs.erase(std::find(s.defs.begin(), s.defs.end(), dst));
            s.dst = dst; s.val = call;
            ci->retSize = rsz; ci->retFloat = rf;
            s.call = nullptr;
        }
    }
}

}  // namespace lift
}  // namespace ppc
