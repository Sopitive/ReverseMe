// dc/IrPrint.cpp — debug dump of the IR (`func --engine dc --ir`).
#include "dc/Dc.h"
#include <sstream>
#include <algorithm>

namespace dc {

static const char* OpName(Op o) {
    switch (o) {
    case Op::Add: return "+"; case Op::Sub: return "-"; case Op::Mul: return "*"; case Op::UDiv: return "/u"; case Op::SDiv: return "/s";
    case Op::URem: return "%u"; case Op::SRem: return "%s"; case Op::And: return "&"; case Op::Or: return "|"; case Op::Xor: return "^";
    case Op::Shl: return "<<"; case Op::Shr: return ">>u"; case Op::Sar: return ">>s"; case Op::Rol: return "rol"; case Op::Ror: return "ror";
    case Op::Eq: return "=="; case Op::Ne: return "!="; case Op::Ult: return "<u"; case Op::Ule: return "<=u"; case Op::Ugt: return ">u";
    case Op::Uge: return ">=u"; case Op::Slt: return "<s"; case Op::Sle: return "<=s"; case Op::Sgt: return ">s"; case Op::Sge: return ">=s";
    case Op::LAnd: return "&&"; case Op::LOr: return "||"; case Op::FAdd: return "+f"; case Op::FSub: return "-f"; case Op::FMul: return "*f";
    case Op::FDiv: return "/f"; case Op::FEq: return "==f"; case Op::FNe: return "!=f"; case Op::FLt: return "<f"; case Op::FLe: return "<=f";
    case Op::FGt: return ">f"; case Op::FGe: return ">=f"; case Op::UMulHi: return "umulhi"; case Op::SMulHi: return "smulhi";
    case Op::FUEq: return "ueq"; case Op::FONe: return "one";
    case Op::FMin: return "fmin"; case Op::FMax: return "fmax"; case Op::FUnord: return "unord"; case Op::FOrd: return "ord";
    default: return nullptr;
    }
}

static std::string VarName(const Function& fn, int v) {
    if (v < 0 || v >= (int)fn.vars.size()) return "v?";
    const VarInfo& vi = fn.vars[v];
    const Loc& l = fn.locs[vi.loc];
    std::string n;
    switch (l.kind) {
    case LocKind::Reg: n = GprName((int)l.idx); break;
    case LocKind::Xmm: n = "xmm" + std::to_string(l.idx); break;
    case LocKind::Flags: n = "fl"; break;
    case LocKind::Stack: { char b[32]; snprintf(b, sizeof b, "stk%s%llX", l.idx < 0 ? "_m" : "_", (unsigned long long)(l.idx < 0 ? -l.idx : l.idx)); n = b; break; }
    case LocKind::Tmp: n = "t"; break;
    case LocKind::PGpr: n = "r" + std::to_string(l.idx); break;
    case LocKind::PFpr: n = "f" + std::to_string(l.idx); break;
    case LocKind::PVr: n = "v" + std::to_string(l.idx); break;
    case LocKind::PCr: { static const char* bn[] = {"lt", "gt", "eq", "so"}; n = "cr" + std::to_string(l.idx / 4) + "_" + bn[l.idx & 3]; break; }
    case LocKind::PSpr: n = l.idx == 8 ? "lr" : l.idx == 9 ? "ctr" : l.idx == 0x100 ? "ca" : l.idx == 0x101 ? "ov" : "xer"; break;
    }
    return n + "." + std::to_string(vi.version) + "#" + std::to_string(v);
}

std::string FormatExpr(const Function& fn, const EP& e) {
    if (!e) return "<null>";
    char b[64];
    switch (e->op) {
    case Op::Const: snprintf(b, sizeof b, "0x%llX:%d", (unsigned long long)e->k, e->size); return b;
    case Op::FConst: snprintf(b, sizeof b, "%g:f%d", e->f, e->size); return b;
    case Op::Var: return VarName(fn, (int)e->k);
    case Op::Undef: return "undef";
    case Op::Global: snprintf(b, sizeof b, "&g_%X", (unsigned)e->k); return b;
    case Op::StackAddr: snprintf(b, sizeof b, "&frame[%lld]", (long long)(int64_t)e->k); return b;
    case Op::Load: return "[" + FormatExpr(fn, e->a[0]) + "]:" + std::to_string(e->size);
    case Op::Flags: { std::string s = "flags" + std::to_string(e->k) + "("; for (size_t i = 0; i < e->a.size(); ++i) s += (i ? ", " : "") + FormatExpr(fn, e->a[i]); return s + ")"; }
    case Op::CC: return "cc" + std::to_string(e->k) + "(" + FormatExpr(fn, e->a[0]) + ")";
    case Op::Call: case Op::Intrin: {
        std::string s = e->op == Op::Call ? "call " + FormatExpr(fn, e->a[0]) + (e->name.empty() ? "" : " <" + e->name + ">") + "(" : e->name + "(";
        for (size_t i = e->op == Op::Call ? 1 : 0; i < e->a.size(); ++i) s += (i > (e->op == Op::Call ? 1u : 0u) ? ", " : "") + FormatExpr(fn, e->a[i]);
        return s + ")";
    }
    default: break;
    }
    const char* on = OpName(e->op);
    if (on && e->a.size() == 2) return "(" + FormatExpr(fn, e->a[0]) + " " + on + " " + FormatExpr(fn, e->a[1]) + ")";
    static const char* names[] = { "Const","Var","Undef","Global","StackAddr","FConst","Load","Add","Sub","Mul","UMulHi","SMulHi","UDiv","SDiv","URem","SRem",
        "And","Or","Xor","Shl","Shr","Sar","Rol","Ror","Neg","Not","LNot","Eq","Ne","Ult","Ule","Ugt","Uge","Slt","Sle","Sgt","Sge","LAnd","LOr","Ite",
        "ZExt","SExt","Low","High8","Concat","FAdd","FSub","FMul","FDiv","FNeg","FAbs","FSqrt","FMin","FMax","FEq","FNe","FLt","FLe","FGt","FGe","FUnord","FOrd",
        "IToF","UToF","FToI","FToIRound","FConv","Bitcast","Flags","CC","Call","Intrin" };
    std::string s = names[(int)e->op]; s += std::to_string(e->size) + "(";
    for (size_t i = 0; i < e->a.size(); ++i) s += (i ? ", " : "") + FormatExpr(fn, e->a[i]);
    return s + ")";
}

std::string FormatIr(const Function& fn, LineMap* map) {
    if (map) {
        map->entry = fn.base + fn.rva;
        map->ranges = fn.liftRanges;
        map->lines.assign(2, LineMapLine{}); // function and signature
    }
    auto mark = [&](uint64_t ip, const Prov& src) {
        if (!map) return;
        LineMapLine row;
        row.insns = src;
        if (ip) row.insns.push_back(ip);
        std::sort(row.insns.begin(), row.insns.end());
        row.insns.erase(std::unique(row.insns.begin(), row.insns.end()), row.insns.end());
        if (!row.insns.empty()) {
            row.primary = ip ? ip : row.insns.front();
            row.kind = row.insns.size() == 1 ? 'e' : 'm';
        }
        map->lines.push_back(std::move(row));
    };
    std::ostringstream o;
    char b[96];
    snprintf(b, sizeof b, "// fn 0x%X  blocks=%zu vars=%zu insns=%zu entry=%d\n", fn.rva, fn.b.size(), fn.vars.size(), fn.ninsns, fn.entry);
    o << b;
    o << "// params:"; for (auto& p : fn.params) o << " " << (p.isFloat ? "f" : "i") << (int)p.size; o << "  ret " << (int)fn.retSize << (fn.retFloat ? "f" : "") << "\n";
    for (size_t i = 0; i < fn.b.size(); ++i) {
        const Block& B = fn.b[i];
        if (B.dead) continue;
        snprintf(b, sizeof b, "B%zu @0x%llX:", i, (unsigned long long)B.start); o << b;
        o << " preds"; for (int p : B.pred) o << " " << p;
        o << "\n";
        if (map) map->lines.emplace_back();
        for (auto& s : B.st) {
            mark(s.ip, s.src);
            o << "    ";
            switch (s.k) {
            case SK::Assign: o << VarName(fn, s.dst) << " = " << FormatExpr(fn, s.val); break;
            case SK::Store: o << "[" << FormatExpr(fn, s.addr) << "]:" << (int)s.size << " = " << FormatExpr(fn, s.val); break;
            case SK::Phi: o << VarName(fn, s.dst) << " = phi("; for (size_t k = 0; k < s.phi.size(); ++k) o << (k ? ", " : "") << VarName(fn, s.phi[k]); o << ")"; break;
            case SK::Call:
                if (s.dst >= 0) o << VarName(fn, s.dst) << " = ";
                if (s.val) o << FormatExpr(fn, s.val);
                else if (s.call) { o << "call " << FormatExpr(fn, s.call->target) << " cand(" << s.call->candArgs.size() << ")"; }
                if (!s.defs.empty()) { o << "  clobbers"; for (int d : s.defs) o << " " << VarName(fn, d); }
                break;
            case SK::Asm: o << "asm \"" << s.text << "\""; if (s.val) o << " " << FormatExpr(fn, s.val); break;
            case SK::Nop: o << "nop"; break;
            }
            o << "\n";
        }
        const Term& t = B.t;
        mark(t.ip, t.src);
        o << "    ";
        switch (t.k) {
        case TK::Jmp: o << "goto B" << B.succ[0]; break;
        case TK::Br: o << "if " << FormatExpr(fn, t.cond) << " goto B" << B.succ[0] << " else B" << B.succ[1]; break;
        case TK::Ret: o << "return"; if (t.retVal) o << " " << FormatExpr(fn, t.retVal); if (t.retXmm) o << " xmm:" << FormatExpr(fn, t.retXmm); break;
        case TK::Switch: o << "switch " << FormatExpr(fn, t.idx) << " (" << t.cases.size() << " targets, default " << t.defaultSucc << ")"; break;
        case TK::Unreachable: o << "unreachable"; break;
        case TK::IndirJmp: o << "indirect jump"; break;
        default: o << "?term"; break;
        }
        o << "\n";
    }
    if (map) map->lines.resize(map->lines.size() + fn.warnings.size());
    for (auto& w : fn.warnings) o << "// warning: " << w << "\n";
    return o.str();
}

} // namespace dc
