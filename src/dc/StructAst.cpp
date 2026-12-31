// dc/StructAst.cpp — region-based structuring of the prepared CFG.
//
// Natural loops come from back edges (target dominates source). The emitter
// walks the CFG from the entry: a conditional branch becomes an if/else whose
// arms run until the branch's immediate post-dominator (the join); loops run
// until their follow block (edges to it are `break`, edges to the header are
// `continue`); switches run each case until the switch's join. A block that
// is reached a second time becomes a `goto`, except tiny return blocks, which
// are duplicated the way Hex-Rays does.
#include "dc/Struct.h"
#include "dc/Passes.h"
#include <algorithm>
#include <array>
#include <map>
#include <functional>

namespace dc {

namespace {

struct Loop {
    int header = -1, follow = -1;
    std::vector<char> body;
    std::vector<int> viaJmp;                  // short exit blocks that jump to the follow: copied before the break
    std::vector<std::pair<int, int>> alias;   // exit -> the equivalent exit that is the follow
};

struct Ctx {
    const Loop* loop = nullptr;    // innermost loop
    int switchFollow = -2;         // >= -1 when the innermost breakable is a switch
    bool inSwitch = false;
};

class Structurer {
public:
    Function& fn;
    std::vector<char>& gotoT;
    DomInfo dom;
    std::vector<int> ipdom;
    std::vector<Loop> loops;
    std::vector<int> loopOf;          // header -> index into loops (-1)
    std::vector<char> emitted;
    int N;
    int dupBudget = 0;
    std::vector<int> aliased;   // exits replaced by a `break` to an equivalent exit

    Structurer(Function& f, std::vector<char>& g) : fn(f), gotoT(g) {
        N = (int)fn.b.size();
        dom = ComputeDom(fn);
        ipdom = ComputePostDom(fn);
        emitted.assign(N, 0);
        gotoT.assign(N, 0);
        findLoops();
        dupBudget = 2 * N + 8;
    }

    bool smallExit(int b) const {
        const Block& B = fn.b[b];
        if (B.t.k != TK::Ret && B.t.k != TK::Unreachable) return false;
        size_t n = 0; for (auto& s : B.st) if (s.k != SK::Nop) ++n;
        return n <= 3;
    }

    // a small block that only jumps on: reaching it again duplicates it instead of jumping to its label
    bool smallJmp(int b) const {
        const Block& B = fn.b[b];
        if (B.t.k != TK::Jmp || B.succ.size() != 1 || B.succ[0] == b) return false;
        size_t n = 0; for (auto& s : B.st) if (s.k != SK::Nop) ++n;
        return n <= 3;
    }

    // two exits that print the same: same statements (up to the web each variable lives in) and the same return value
    int webOf(int v) const { return fn.vars[v].web >= 0 ? fn.vars[v].web : v; }
    bool eqW(const EP& x, const EP& y) const {
        if (!x || !y) return !x && !y;
        if (x->op != y->op || x->size != y->size || x->a.size() != y->a.size()) return false;
        if (x->op == Op::Var) return webOf((int)x->k) == webOf((int)y->k);
        if (x->op == Op::Const || x->op == Op::Global || x->op == Op::StackAddr || x->op == Op::CC) { if (x->k != y->k) return false; }
        else if (x->op == Op::Call || x->op == Op::Intrin || x->op == Op::FConst) return false;
        for (size_t i = 0; i < x->a.size(); ++i) if (!eqW(x->a[i], y->a[i])) return false;
        return true;
    }
    bool sameExit(int a, int b) const {
        if (a == b) return true;
        const Block &A = fn.b[a], &B = fn.b[b];
        if (!smallExit(a) || !smallExit(b) || A.t.k != B.t.k) return false;
        if (A.t.k == TK::Ret && (!eqW(A.t.retVal, B.t.retVal) || !eqW(A.t.retXmm, B.t.retXmm))) return false;
        std::vector<const Stmt*> sa, sb;
        for (auto& s : A.st) if (s.k != SK::Nop) sa.push_back(&s);
        for (auto& s : B.st) if (s.k != SK::Nop) sb.push_back(&s);
        if (sa.size() != sb.size()) return false;
        for (size_t i = 0; i < sa.size(); ++i) {
            if (sa[i]->k != SK::Assign || sb[i]->k != SK::Assign || sa[i]->dst < 0 || sb[i]->dst < 0) return false;
            if (webOf(sa[i]->dst) != webOf(sb[i]->dst) || !eqW(sa[i]->val, sb[i]->val)) return false;
        }
        return true;
    }

    void findLoops() {
        loopOf.assign(N, -1);
        for (int b : dom.rpo) {
            for (int s : fn.b[b].succ) {
                if (!dom.dominates(s, b)) continue;    // back edge b -> s
                int li = loopOf[s];
                if (li < 0) { li = (int)loops.size(); loops.push_back(Loop{}); loops[li].header = s; loops[li].body.assign(N, 0); loops[li].body[s] = 1; loopOf[s] = li; }
                Loop& L = loops[li];
                std::vector<int> work;
                if (!L.body[b]) { L.body[b] = 1; work.push_back(b); }
                while (!work.empty()) {
                    int x = work.back(); work.pop_back();
                    for (int p : fn.b[x].pred) if (dom.order[p] >= 0 && !L.body[p]) { L.body[p] = 1; work.push_back(p); }
                }
            }
        }
        for (auto& L : loops) {
            std::vector<int> exits; std::vector<int> cnt(N, 0);
            for (int x = 0; x < N; ++x) if (L.body[x]) for (int s : fn.b[x].succ) if (!L.body[s]) { if (!cnt[s]++) exits.push_back(s); }
            if (exits.empty()) { L.follow = -1; continue; }
            if (exits.size() >= 2) {
                // every exit is the join J itself or a short block that only jumps to J: J is the follow,
                // and the short blocks run inside the loop right before the `break`
                std::vector<int> opts;
                for (int e : exits) { opts.push_back(e); if (smallJmp(e)) opts.push_back(fn.b[e].succ[0]); }
                int J = -1;
                for (int o : opts) {
                    if (L.body[o]) continue;
                    bool ok = true;
                    for (int e : exits) if (e != o && !(smallJmp(e) && fn.b[e].succ[0] == o)) ok = false;
                    if (ok) { J = o; break; }
                }
                if (J >= 0) {
                    L.follow = J;
                    for (int e : exits) if (e != J) L.viaJmp.push_back(e);
                    continue;
                }
            }
            std::vector<int> cand; for (int e : exits) if (!smallExit(e)) cand.push_back(e);
            if (cand.empty()) {
                cand = exits;
                // every exit is a small return: the ones that print alike are one exit
                std::vector<int> uniq;
                for (int e : cand) { bool dup = false; for (int u : uniq) if (sameExit(u, e)) { dup = true; { L.alias.push_back({ e, u }); aliased.push_back(e); } } if (!dup) uniq.push_back(e); }
                cand = uniq;
            }
            if (cand.size() == 1) { L.follow = cand[0]; continue; }
            int f = ipdom[L.header];
            for (int guard = 0; f >= 0 && f < N && L.body[f] && guard < N; ++guard) f = ipdom[f];
            if (f >= 0 && f < N && std::find(cand.begin(), cand.end(), f) != cand.end()) { L.follow = f; continue; }
            // an exit that other paths reach too is the join the loop leaves to; the exits only the loop reaches are
            // laid out inside the loop, before their own `break`
            { int outside = -1, nOut = 0;
              for (int e : cand) if (!onlyFromLoop(e, L)) { outside = e; ++nOut; }
              if (nOut == 1 && cand.size() == 2) {
                  int other = cand[0] == outside ? cand[1] : cand[0], region = 0;
                  for (int x = 0; x < N; ++x) if (!L.body[x] && !fn.b[x].dead && dom.dominates(other, x)) ++region;
                  if (region <= 12) { L.follow = outside; continue; }   // small enough to sit inside the loop
              } }
            int best = cand[0]; for (int e : cand) if (cnt[e] > cnt[best]) best = e;
            L.follow = best;
        }
    }

    bool inLoop(const Ctx& c, int b) const { return c.loop && c.loop->body[b]; }
    bool onlyFromLoop(int b, const Loop& L) const {
        for (int p : fn.b[b].pred) if (!L.body[p]) return false;
        return true;
    }

    Node leaf(NK k, int block = -1) { Node n; n.k = k; n.block = block; return n; }
    Node gotoOrCopy(int b, const Ctx& c) {
        if (smallExit(b)) return copyExit(b);
        if (smallJmp(b) && dupBudget > 0 && !gotoT[b]) {   // a short jump-only block: copy it and leave the same way it does
            --dupBudget;
            Node s; s.k = NK::Seq;
            s.kids.push_back(leaf(NK::Block, b));
            if (!exitEdge(fn.b[b].succ[0], c, s)) s.kids.push_back(gotoOrCopy(fn.b[b].succ[0], c));
            return s;
        }
        gotoT[b] = 1;
        return leaf(NK::Goto, b);
    }
    Node copyExit(int b) {
        Node s; s.k = NK::Seq;
        s.kids.push_back(leaf(NK::Block, b));
        s.kids.push_back(leaf(fn.b[b].t.k == TK::Ret ? NK::Return : NK::Unreachable, b));
        return s;
    }

    // leaving the current region to block b (not inside it)
    bool exitEdge(int b, const Ctx& c, Node& out) {
        if (c.inSwitch && b == c.switchFollow) { out.kids.push_back(leaf(NK::Break)); return true; }
        if (c.loop) {
            if (b == c.loop->header) {
                out.kids.push_back(leaf(NK::Continue));   // `continue` inside a switch continues the loop
                return true;
            }
            if (!c.loop->body[b]) {
                if (!c.inSwitch) for (int v : c.loop->viaJmp) if (v == b) { out.kids.push_back(leaf(NK::Block, b)); out.kids.push_back(leaf(NK::Break)); return true; }
                bool isFollow = b == c.loop->follow;
                for (auto& al : c.loop->alias) if (al.first == b && al.second == c.loop->follow) isFollow = true;
                if (isFollow && !c.inSwitch) out.kids.push_back(leaf(NK::Break));
                else if (!emitted[b] && !smallExit(b) && onlyFromLoop(b, *c.loop)) out.kids.push_back(seq(b, -1, c, true));
                else out.kids.push_back(gotoOrCopy(b, c));
                return true;
            }
        }
        return false;
    }

    // When the branch has no usable post-dominator (some arm returns or leaves
    // the loop), join at the earliest block dominated by the branch that the
    // most arms reach; arms that never get there end in their own jumps.
    int regionJoin(int b, const Ctx& c, const std::vector<int>& arms, bool funnel = false) {
        auto inS = [&](int x) {
            if (x < 0 || x >= N || x == b || fn.b[x].dead || !dom.dominates(b, x)) return false;
            if (c.loop && (!c.loop->body[x] || x == c.loop->header)) return false;
            if (c.inSwitch && x == c.switchFollow) return false;
            return true;
        };
        std::vector<int> hits(N, 0);
        std::vector<int> mark(N, -1);
        for (size_t ai = 0; ai < arms.size(); ++ai) {
            int a = arms[ai];
            if (!inS(a) || mark[a] == (int)ai) continue;
            std::vector<int> st{ a }; mark[a] = (int)ai;
            while (!st.empty()) {
                int x = st.back(); st.pop_back();
                hits[x]++;
                for (int y : fn.b[x].succ) if (inS(y) && mark[y] != (int)ai) { mark[y] = (int)ai; st.push_back(y); }
            }
        }
        int best = -1, bestScore = -1;
        for (int x : dom.rpo) {
            if (hits[x] < 2 || emitted[x]) continue;
            if (funnel) {
                // the merge most blocks of the region run into (a decision tree's common continuation), not a
                // default leaf only a few of them reach; duplicable exits do not count (they are copied)
                if (smallExit(x)) continue;
                int score = 0; for (int p : fn.b[x].pred) if (hits[p] > 0) ++score;
                if (best < 0 || hits[x] > hits[best] || (hits[x] == hits[best] && score > bestScore)) { best = x; bestScore = score; }
                continue;
            }
            if (best < 0 || hits[x] > hits[best]) best = x;
        }
        return best;
    }

    // is `to` reachable from b without passing through `avoid`?
    bool reaches(int b, int to, int avoid) const {
        std::vector<char> seen(N, 0); std::vector<int> st{ b }; seen[b] = 1;
        while (!st.empty()) {
            int x = st.back(); st.pop_back();
            for (int y : fn.b[x].succ) {
                if (y == to) return true;
                if (y == avoid || seen[y] || fn.b[y].dead) continue;
                seen[y] = 1; st.push_back(y);
            }
        }
        return false;
    }

    // where control goes after try block t (entered at the exception edge b): what follows its body and its catch blocks
    bool loudE(const EP& e) const { if (!e) return false; if (e->op == Op::Call && !fn.quiet.count(e->ip)) return true; for (auto& a : e->a) if (loudE(a)) return true; return false; }
    bool loud(int x) const {   // a call that can throw
        for (auto& s : fn.b[x].st) if ((s.k == SK::Call && !fn.quiet.count(s.ip)) || loudE(s.val) || loudE(s.addr)) return true;
        return loudE(fn.b[x].t.cond) || loudE(fn.b[x].t.retVal);
    }
    std::vector<int> inTry;   // the try blocks whose bodies are being built
    std::map<int, std::vector<char>> outer;   // try block -> what is not in it and must stay outside: calls that can throw, and what the code after them runs into
    bool leavesTry(int b) {
        for (int t : inTry) {
            if (fn.b[b].tryMask >> t & 1) continue;
            std::vector<char>& o = outer[t];
            if (o.empty()) {
                o.assign(N, 0); std::vector<int> st;
                for (int x = 0; x < N; ++x) if (!fn.b[x].dead && !(fn.b[x].tryMask >> t & 1) && loud(x)) { o[x] = 1; st.push_back(x); }
                while (!st.empty()) { int x = st.back(); st.pop_back(); for (int y : fn.b[x].succ) if (!o[y] && !fn.b[y].dead && !(fn.b[y].tryMask >> t & 1) && !smallExit(y)) { o[y] = 1; st.push_back(y); } }
            }
            if (o[b]) return true;
        }
        return false;
    }
    int tryJoin(int b, int t) const {
        auto calls = [&](int x) { for (auto& s : fn.b[x].st) if (s.k == SK::Call || (s.val && HasSideEffects(s.val))) return true; return false; };
        std::vector<char> in(N, 0);
        for (int x = 0; x < N; ++x) if (!fn.b[x].dead && (fn.b[x].tryMask >> t & 1)) in[x] = 1;
        for (int x = b, t2 = t; CatchBranch(fn.b[x].t, &t2) && t2 == t; x = fn.b[x].succ[1]) {
            in[x] = 1;
            const int h = fn.b[x].succ[0]; bool empty = false;
            for (int q : fn.b[h].pred) if (!fn.b[q].dead && (fn.b[q].tryMask >> t & 1) && !CatchBranch(fn.b[q].t)) empty = true;   // `catch (...) { }`: straight on to where the try block goes too
            if (!empty) for (int y = 0; y < N; ++y) if (!fn.b[y].dead && dom.dominates(h, y)) in[y] = 1;
        }
        std::map<int, int> outs;
        for (int x = 0; x < N; ++x) if (in[x]) for (int s : fn.b[x].succ) {
            for (int hop = 0; hop < 4 && s >= 0 && !in[s] && fn.b[s].t.k == TK::Jmp && fn.b[s].pred.size() == 1 && !calls(s); ++hop) s = fn.b[s].succ[0];   // copies on the edge
            if (!in[s]) ++outs[s];
        }
        if (outs.empty()) return -1;
        if (outs.size() == 1) return outs.begin()->first;
        // a way out that runs through a call which can throw is no part of the body
        auto loudTo = [&](int o, int s) { for (int x = 0; x < N; ++x) if (!in[x] && !fn.b[x].dead && x != s && (x == o || reaches(o, x, s)) && loud(x)) return true; return false; };
        // several ways out: the one the most of the others run into (then: not a copied return, then the most used)
        int best = -1; std::array<int, 5> top{};
        for (auto& [s, n] : outs) {
            int into = 0, from = 0, bad = 0;
            for (auto& [o, m] : outs) if (o != s) { bad += loudTo(o, s); into += reaches(o, s, -1); from += reaches(s, o, -1); }
            std::array<int, 5> q{ -bad, into, -from, !smallExit(s), n };
            if (best < 0 || q > top) { best = s; top = q; }
        }
        return best;
    }

    int joinOf(int b, const Ctx& c) {
        int j = ipdom[b];
        if (j < 0 || j >= N) return -1;
        if (c.loop && (!c.loop->body[j] || j == c.loop->header)) return -1;
        if (c.inSwitch && j == c.switchFollow) return -1;
        return j;
    }

    // `stops`: the blocks at which this arm ends (the join of the enclosing branch, plus, when that branch has no
    // join of its own, the joins it inherited: control falls out of the arm into them).
    uint64_t srcIp = 0;   // see seqS
    Node seq(int b, int stop, const Ctx& c, bool atHeader = false) { return seqS(b, stop >= 0 ? std::vector<int>{ stop } : std::vector<int>{}, c, atHeader); }
    static bool isStop(const std::vector<int>& st, int b) { for (int x : st) if (x == b) return true; return false; }
    Node seqS(int b, const std::vector<int>& stops, const Ctx& c, bool atHeader = false) {
        Node out; out.k = NK::Seq;
        bool first = true;
        srcIp = 0;
        while (b >= 0 && !isStop(stops, b)) {
            const uint64_t mySrc = srcIp; srcIp = 0;   // the `jmp` that led here: the break / continue / goto it becomes (provenance only)
            auto tag = [&] { if (!out.kids.empty() && (out.kids.back().k == NK::Break || out.kids.back().k == NK::Continue || out.kids.back().k == NK::Goto)) out.kids.back().ip = mySrc; };
            if (!(first && atHeader) && exitEdge(b, c, out)) { tag(); return out; }
            first = false;
            // (a few statements the body and the catch blocks all end with, `v = 0;` on the way to what follows: a copy in each -- laid out
            //  once it would be in the first catch block, where nothing else can jump)
            if (!inTry.empty() && !emitted[b] && !gotoT[b] && dupBudget > 0 && smallJmp(b) && !loud(b) && isStop(stops, fn.b[b].succ[0]) && leavesTry(b)) {
                --dupBudget; out.kids.push_back(leaf(NK::Block, b)); b = fn.b[b].succ[0]; continue;
            }
            if (!inTry.empty() && leavesTry(b)) { gotoT[b] = 1; out.kids.push_back(leaf(NK::Goto, b)); tag(); return out; }   // not a part of the try block, nor a copy in it
            if (emitted[b]) {
                if (smallJmp(b) && dupBudget > 0 && !gotoT[b]) { --dupBudget; out.kids.push_back(leaf(NK::Block, b)); b = fn.b[b].succ[0]; continue; }
                out.kids.push_back(gotoOrCopy(b, c)); tag(); return out;
            }
            int li = loopOf[b];
            if (li >= 0 && !(c.loop && c.loop->header == b)) {
                const Loop& L = loops[li];
                Ctx lc; lc.loop = &L;
                Node lp; lp.k = NK::While; lp.hdr = fn.b[b].start; lp.hdrBlock = b;
                for (size_t q = 0; q < L.body.size(); ++q)   // the back edges: a body block that branches to the header
                    if (q < L.body.size() && L.body[q] && !fn.b[q].dead) for (int sc : fn.b[q].succ) if (sc == b) ProvAdd(lp.back, fn.b[q].t.ip);
                lp.kids.push_back(seq(b, -1, lc, true));
                out.kids.push_back(std::move(lp));
                if (L.follow < 0) return out;
                b = L.follow;
                continue;
            }
            emitted[b] = 1;
            out.kids.push_back(leaf(NK::Block, b));
            const Block& B = fn.b[b];
            switch (B.t.k) {
            case TK::Jmp: srcIp = B.t.ip; b = B.succ[0]; continue;
            case TK::Ret: out.kids.push_back(leaf(NK::Return, b)); return out;
            case TK::Br: {
                if (int t = -1; CatchBranch(B.t, &t)) {
                    Node n; n.k = NK::Try; n.block = t; n.kids.emplace_back();
                    int j = tryJoin(b, t), x = b;
                    std::vector<int> as = j >= 0 ? std::vector<int>{ j } : stops, handlers;
                    for (int t2 = -1;;) {
                        handlers.push_back(fn.b[x].succ[0]); x = fn.b[x].succ[1];
                        if (!CatchBranch(fn.b[x].t, &t2) || t2 != t || emitted[x]) break;
                        emitted[x] = 1; out.kids.push_back(leaf(NK::Block, x));   // (the next catch block's edge: a block without statements)
                    }
                    inTry.push_back(t); n.kids[0] = seqS(x, as, c);
                    for (bool more = j >= 0; more;) {   // its blocks only a goto leads to stay in it
                        more = false;
                        for (int q = 0; q < N && !more; ++q) {
                            if (!gotoT[q] || emitted[q] || fn.b[q].dead || !(fn.b[q].tryMask >> t & 1)) continue;
                            gotoT[j] = 1; n.kids[0].kids.push_back(leaf(NK::Goto, j));
                            n.kids[0].kids.push_back(seqS(q, as, c)); more = true;
                        }
                    }
                    inTry.pop_back();
                    for (int h : handlers) n.kids.push_back(seqS(h, as, c));
                    out.kids.push_back(std::move(n));
                    if (j < 0) return out;
                    b = j; continue;
                }
                int j = joinOf(b, c);
                if (j < 0) j = regionJoin(b, c, { B.succ[0], B.succ[1] });
                else if (smallExit(j)) {
                    // the post-dominator is a duplicable exit: join at the nearer merge of the arms and
                    // let the arms that bypass it return on their own (no goto into the other arm)
                    int r = regionJoin(b, c, { B.succ[0], B.succ[1] }, true);
                    if (r < 0) for (int st : stops) if (st != j && st < N && reaches(b, st, j)) { r = st; break; }   // an enclosing branch's join the arms run into
                    if (r >= 0 && r != j && dom.order[r] < dom.order[j]) j = r;
                }
                // the then-arm is the FALL-THROUGH block, under the negated jump condition: a compiler lays `if (c) T else E`
                // out as `test; j!c E; T` (MSVC always: T follows the test). Built the other way round (then = the jump
                // target) a two-armed if printed its arms swapped and the condition inverted, and MSVC, compiling that C,
                // laid the arms out swapped (`je` for the original's `jne`: 29 one-hunk mismatches). One-armed ifs already
                // came out this way through Rewrite's empty-then swap; the break / jump hoisting rules are unchanged. (Keeping the
                // jump-target arm first where BOTH arms leave was measured: 78 gained, 637 lost -- MSVC lays those out fall-first too.)
                Node n; n.k = NK::If; n.cond = Simplify(Mk(Op::LNot, 1, { B.t.cond })); n.ip = B.t.ip; n.src = B.t.src;
                std::vector<int> as = j >= 0 ? std::vector<int>{ j } : stops;
                n.kids.push_back(seqS(B.succ[1], as, c));
                n.kids.push_back(seqS(B.succ[0], as, c));
                out.kids.push_back(std::move(n));
                if (j < 0) return out;
                b = j; continue;
            }
            case TK::Switch: {
                int j = ipdom[b];
                if (j >= N || (c.loop && (!c.loop->body[j] || j == c.loop->header))) j = -1;
                if (j < 0) j = regionJoin(b, c, B.succ);
                Ctx sc = c; sc.inSwitch = true; sc.switchFollow = j;
                std::vector<int> as = j >= 0 ? std::vector<int>{ j } : stops;
                Node sw; sw.k = NK::Switch; sw.cond = B.t.idx; sw.block = b; sw.ip = B.t.ip; sw.src = B.t.src;
                for (auto& cs : B.t.cases) {
                    Node cn; cn.k = NK::Case; cn.vals = cs.first; cn.hdr = fn.b[B.succ[cs.second]].start;
                    if (cs.second == B.t.defaultSucc) cn.isDefault = true;
                    cn.kids.push_back(seqS(B.succ[cs.second], as, sc));
                    sw.kids.push_back(std::move(cn));
                }
                bool hasDef = false; for (auto& k : sw.kids) hasDef |= k.isDefault;
                if (B.t.defaultSucc >= 0 && !hasDef) {
                    Node cn; cn.k = NK::Case; cn.isDefault = true; cn.hdr = fn.b[B.succ[B.t.defaultSucc]].start;
                    cn.kids.push_back(seqS(B.succ[B.t.defaultSucc], as, sc));
                    sw.kids.push_back(std::move(cn));
                }
                out.kids.push_back(std::move(sw));
                if (j < 0) return out;
                b = j; continue;
            }
            default: out.kids.push_back(leaf(NK::Unreachable, b)); return out;
            }
        }
        return out;
    }
};

} // namespace

Node Structure(Function& fn, std::vector<char>& gotoTargets) {
    Structurer S(fn, gotoTargets);
    Ctx c;
    Node root = S.seq(fn.entry, -1, c);
    // goto targets that no structured path emitted (e.g. secondary loop exits)
    for (bool more = true; more;) {
        more = false;
        for (int b = 0; b < (int)fn.b.size(); ++b) {
            if (!gotoTargets[b] || S.emitted[b]) continue;
            Node r = S.seq(b, -1, c);
            for (auto& k : r.kids) root.kids.push_back(std::move(k));
            more = true;
        }
    }
    // exits that were folded into an equivalent one need no code of their own
    std::vector<char> seen(fn.b.size(), 0);
    std::function<void(const Node&)> walk = [&](const Node& n) { if ((n.k == NK::Block || n.k == NK::Return) && n.block >= 0) seen[n.block] = 1; for (auto& k : n.kids) walk(k); };
    walk(root);
    for (int e : S.aliased) if (!seen[e] && !gotoTargets[e]) fn.b[e].dead = true;
    return root;
}

} // namespace dc
