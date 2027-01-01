// live/Record.cpp -- see Record.h.
#include "live/Record.h"
#include <capstone/capstone.h>
#include <algorithm>
#include <cstring>

namespace livedbg {

static const char* const kNames[kRegCount] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15", "rflags",
    "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15" };

const char* RegName(int r) { return r >= 0 && r < kRegCount ? kNames[r] : "?"; }

int RegIndex(const std::string& n) {
    static const std::unordered_map<std::string, int> all = [] {
        std::unordered_map<std::string, int> m;
        for (int i = 0; i < kRegCount; ++i) m[kNames[i]] = i;
        static const char* const low[8][4] = { {"eax","ax","al","ah"}, {"ecx","cx","cl","ch"}, {"edx","dx","dl","dh"}, {"ebx","bx","bl","bh"},
            {"esp","sp","spl",""}, {"ebp","bp","bpl",""}, {"esi","si","sil",""}, {"edi","di","dil",""} };
        for (int i = 0; i < 8; ++i) for (auto s : low[i]) if (*s) m[s] = i;
        for (int i = 8; i < 16; ++i) for (auto s : { "d", "w", "b" }) m[std::string(kNames[i]) + s] = i;
        for (int i = 0; i < 16; ++i) m["ymm" + std::to_string(i)] = m["zmm" + std::to_string(i)] = kXmm0 + i;
        m["eflags"] = kFlagsReg;
        return m;
    }();
    auto it = all.find(n);
    return it == all.end() ? -1 : it->second;
}

namespace {
struct Cs { csh h = 0; bool ok = false; Cs() { ok = cs_open(CS_ARCH_X86, CS_MODE_64, &h) == CS_ERR_OK; if (ok) cs_option(h, CS_OPT_DETAIL, CS_OPT_ON); } ~Cs() { if (ok) cs_close(&h); } };

// Instructions that hand one value on unchanged (widening counts: the value is the same one).
bool IsCopy(const std::string& m) {
    static const char* const names[] = { "mov", "movabs", "movzx", "movsx", "movsxd", "movss", "movsd", "movaps", "movups", "movapd", "movupd", "movdqa", "movdqu", "movd", "movq",
        "movsb", "movsw", "movsq", "stosb", "stosw", "stosd", "stosq", "lodsb", "lodsw", "lodsd", "lodsq", "push", "pop" };
    std::string s = m.compare(0, 4, "rep ") == 0 ? m.substr(4) : m;
    if (s.size() > 1 && s[0] == 'v') s.erase(0, 1);
    for (auto n : names) if (s == n) return true;
    return false;
}
} // namespace

bool DecodeInsn(const uint8_t* b, size_t n, uint64_t at, InsnInfo& o) {
    static thread_local Cs cs;
    if (!cs.ok) return false;
    cs_insn* in = nullptr;
    if (cs_disasm(cs.h, b, n, at, 1, &in) != 1) return false;
    o = InsnInfo{};
    const cs_x86& x = in->detail->x86;
    const std::string m = in->mnemonic;
    o.len = (uint8_t)in->size; o.text = m + (in->op_str[0] ? " " : "") + in->op_str;
    o.call = cs_insn_group(cs.h, in, CS_GRP_CALL); o.ret = cs_insn_group(cs.h, in, CS_GRP_RET);
    o.sys = in->id == X86_INS_SYSCALL || in->id == X86_INS_SYSENTER || in->id == X86_INS_INT;
    o.rep = x.prefix[0] == X86_PREFIX_REP || x.prefix[0] == X86_PREFIX_REPNE;
    auto reg = [&](unsigned id) { const char* s = id ? cs_reg_name(cs.h, id) : nullptr; return s ? RegIndex(s) : -1; };
    cs_regs rd, wr; uint8_t nr = 0, nw = 0;
    if (cs_regs_access(cs.h, in, rd, &nr, wr, &nw) == CS_ERR_OK) {
        for (int i = 0; i < nr; ++i) if (int r = reg(rd[i]); r >= 0) o.reads |= 1ull << r;
        for (int i = 0; i < nw; ++i) if (int r = reg(wr[i]); r >= 0) o.writes |= 1ull << r;
    }
    const bool noAccess = in->id == X86_INS_LEA || in->id == X86_INS_NOP || m.compare(0, 8, "prefetch") == 0 || m.compare(0, 7, "clflush") == 0;
    std::vector<int> memOf(x.op_count, -1);
    for (int i = 0; i < x.op_count; ++i) {
        const cs_x86_op& op = x.operands[i];
        if (op.type == X86_OP_REG) {
            int r = reg(op.reg);
            if (r >= kXmm0) o.xmm = true;
            if (r >= 0 && (op.access & CS_AC_WRITE)) o.writes |= 1ull << r;
        }
        if (op.type != X86_OP_MEM || noAccess) continue;
        MemOp k; k.a32 = x.addr_size == 4;
        if (op.mem.base == X86_REG_RIP || op.mem.base == X86_REG_EIP) k.ripRel = true; else k.base = reg(op.mem.base);
        if (op.mem.index && op.mem.index != X86_REG_RIZ && op.mem.index != X86_REG_EIZ) { k.index = reg(op.mem.index); if (k.index >= kXmm0) { o.blind = true; continue; } }
        k.scale = op.mem.scale ? op.mem.scale : 1; k.disp = op.mem.disp; k.size = op.size;
        k.fs = op.mem.segment == X86_REG_FS; k.gs = op.mem.segment == X86_REG_GS;
        k.rd = op.access & CS_AC_READ; k.wr = op.access & CS_AC_WRITE;
        if (!op.access || !k.size) { k.rd = k.wr = false; if (!k.size) k.size = 8; }   // not known: the recorder compares the bytes
        memOf[(size_t)i] = (int)o.mem.size(); o.mem.push_back(k);
    }
    if (m.compare(0, 6, "xrstor") == 0 || m.compare(0, 7, "fxrstor") == 0) o.xmm = true;
    if (m.compare(0, 5, "xsave") == 0 || m.compare(0, 6, "vmaskm") == 0 || m.compare(0, 5, "vpcom") == 0) o.blind = true;
    // the stack accesses that are not operands
    const bool push = m.compare(0, 4, "push") == 0, pop = m.compare(0, 3, "pop") == 0 && m != "popcnt";
    const uint16_t slot = (push || pop) && x.op_count && x.operands[0].size == 2 ? 2 : 8;
    int stackMem = -1;
    if (push || o.call) { MemOp k; k.base = 4; k.disp = -(int64_t)slot; k.size = slot; k.wr = true; stackMem = (int)o.mem.size(); o.mem.push_back(k); }
    if (pop || o.ret) { MemOp k; k.base = 4; k.size = slot; k.rd = true; stackMem = (int)o.mem.size(); o.mem.push_back(k); }
    if (in->id == X86_INS_LEAVE) { MemOp k; k.base = 5; k.size = 8; k.rd = true; o.mem.push_back(k); }

    // one value, handed on
    if (IsCopy(m)) {
        const cs_x86_op* s = nullptr; int si = -1;
        if (push && x.op_count == 1) si = 0; else if (!push && !pop && x.op_count == 2) si = 1;
        if (pop && x.op_count == 1) { o.copy = true; o.srcMem = stackMem; }
        else if (si >= 0) {
            s = &x.operands[si]; o.copy = true;
            if (s->type == X86_OP_IMM) o.constant = true;
            else if (s->type == X86_OP_REG) o.src = reg(s->reg);
            else o.srcMem = memOf[(size_t)si];
            if (!o.constant && o.src < 0 && o.srcMem < 0) o.copy = false;   // a segment register
        }
    } else if ((m == "xor" || m == "sub" || m == "pxor" || m == "xorps" || m == "xorpd") && x.op_count == 2 && x.operands[0].type == X86_OP_REG && x.operands[1].type == X86_OP_REG
               && x.operands[0].reg == x.operands[1].reg) { o.copy = o.constant = true; }
    cs_free(in, 1);
    return true;
}

uint64_t EffAddr(const MemOp& m, const RegBlock& r, uint64_t next, uint64_t fsBase, uint64_t gsBase) {
    uint64_t a = (uint64_t)m.disp;
    if (m.ripRel) a += next;
    if (m.base >= 0 && m.base < 16) a += r.g[m.base];
    if (m.index >= 0 && m.index < 16) a += r.g[m.index] * (uint64_t)m.scale;
    if (m.a32) a &= 0xFFFFFFFFu;
    return a + (m.fs ? fsBase : 0) + (m.gs ? gsBase : 0);
}

// ---- the recording -----------------------------------------------------------------------------------------------
void Recording::clear() { uint64_t k = keep_; *this = Recording(); keep_ = k; }

void Recording::begin(const RegBlock& start, int tid, uint64_t fs, uint64_t gs) { clear(); tid_ = tid; last_ = start; fsBase = fs; gsBase = gs; }

void Recording::push(const RegBlock& after, Step s) {
    if (steps_.size() % kKey == 0) keys_.push_back(last_);
    s.rip = last_.rip; s.regOff = regPool_.size();
    for (int r = 0; r < 16; ++r) if (after.g[r] != last_.g[r]) { s.mask |= 1ull << r; regPool_.push_back(after.g[r]); }
    if (after.fl != last_.fl) { s.mask |= 1ull << kFlagsReg; regPool_.push_back(after.fl); }
    for (int r = 0; r < 16; ++r) if (after.x[2 * r] != last_.x[2 * r] || after.x[2 * r + 1] != last_.x[2 * r + 1]) {
        s.mask |= 1ull << (kXmm0 + r); regPool_.push_back(after.x[2 * r]); regPool_.push_back(after.x[2 * r + 1]);
    }
    steps_.push_back(s);
    last_ = after;
}

void Recording::append(const RegBlock& after, const std::vector<Access>& acc) {
    Step s; s.acc = (uint32_t)acc_.size(); s.accN = (uint8_t)std::min<size_t>(acc.size(), 255);
    for (size_t i = 0; i < s.accN; ++i) {
        const Access& a = acc[i];
        Acc k; k.step = steps_.size(); k.addr = a.addr; k.off = bytes_.size(); k.size = a.size; k.wr = a.wr;
        bytes_.insert(bytes_.end(), a.before.begin(), a.before.end());
        if (a.wr) bytes_.insert(bytes_.end(), a.after.begin(), a.after.end());
        acc_.push_back(k); index((uint32_t)acc_.size() - 1);
    }
    push(after, s);
    if (steps_.size() >= 2 * keep_) trim();
}

void Recording::appendOpaque(const RegBlock& after, bool free, bool rets, bool gap) {
    Step s; s.acc = (uint32_t)acc_.size(); s.opaque = true; s.free = free; s.rets = rets;
    push(after, s);
    if (gap && (gaps_.empty() || gaps_.back() != steps_.size() - 1)) gaps_.push_back(steps_.size() - 1);
    if (steps_.size() >= 2 * keep_) trim();
}

void Recording::disturb() {
    if (steps_.empty()) return;
    if (gaps_.empty() || gaps_.back() != steps_.size() - 1) gaps_.push_back(steps_.size() - 1);
}

void Recording::index(uint32_t a) {
    const Acc& k = acc_[a];
    for (uint64_t l = k.addr >> 6; l <= (k.addr + k.size - 1) >> 6; ++l) byLine_[l].push_back(a);
}

// Drop the oldest steps: whole blocks of kKey, so the register copies stay in step.
void Recording::trim() {
    const uint64_t cut = (steps_.size() - keep_) / kKey * kKey;
    if (!cut) return;
    const uint64_t regCut = steps_[cut].regOff; const uint32_t accCut = steps_[cut].acc;
    const uint64_t byteCut = accCut < acc_.size() ? acc_[accCut].off : bytes_.size();
    steps_.erase(steps_.begin(), steps_.begin() + (ptrdiff_t)cut);
    keys_.erase(keys_.begin(), keys_.begin() + (ptrdiff_t)(cut / kKey));
    regPool_.erase(regPool_.begin(), regPool_.begin() + (ptrdiff_t)regCut);
    acc_.erase(acc_.begin(), acc_.begin() + (ptrdiff_t)accCut);
    bytes_.erase(bytes_.begin(), bytes_.begin() + (ptrdiff_t)byteCut);
    for (auto& s : steps_) { s.regOff -= regCut; s.acc -= accCut; }
    for (auto& a : acc_) { a.step -= cut; a.off -= byteCut; }
    gaps_.erase(gaps_.begin(), std::lower_bound(gaps_.begin(), gaps_.end(), cut));
    for (auto& g : gaps_) g -= cut;
    byLine_.clear();
    for (uint32_t i = 0; i < acc_.size(); ++i) index(i);
    dropped_ += cut; trim_ += cut;
}

RegBlock Recording::at(uint64_t pos) const {
    if (pos >= steps_.size()) return last_;
    RegBlock r = keys_[pos / kKey];
    for (uint64_t i = pos / kKey * kKey; i < pos; ++i) {
        const Step& s = steps_[i]; const uint64_t* v = regPool_.data() + s.regOff;
        for (uint64_t m = s.mask; m; m &= m - 1) {
            int k = __builtin_ctzll(m);
            if (k < 16) r.g[k] = *v++; else if (k == kFlagsReg) r.fl = *v++; else { r.x[2 * (k - kXmm0)] = v[0]; r.x[2 * (k - kXmm0) + 1] = v[1]; v += 2; }
        }
    }
    r.rip = steps_[pos].rip;
    return r;
}

std::vector<uint8_t> Recording::bytes(const Acc& a, bool after) const {
    const uint8_t* p = bytes_.data() + a.off + (after && a.wr ? a.size : 0);
    return std::vector<uint8_t>(p, p + a.size);
}

bool Recording::gapIn(uint64_t from, uint64_t to) const {
    auto it = std::lower_bound(gaps_.begin(), gaps_.end(), from);
    return it != gaps_.end() && *it < to;
}

size_t Recording::memory(uint64_t pos, uint64_t addr, uint8_t* buf, size_t n) const {
    if (!n) return 0;
    const uint64_t end = steps_.size(); size_t unsure = 0;
    const bool gapToNow = gapIn(pos, end);
    for (uint64_t l = addr >> 6; l <= (addr + n - 1) >> 6; ++l) {
        const uint64_t lo = std::max(addr, l << 6), hi = std::min(addr + n, (l << 6) + 64);
        auto it = byLine_.find(l);
        if (it == byLine_.end()) { if (gapToNow) unsure += (size_t)(hi - lo); continue; }
        const auto& v = it->second;
        const size_t mid = (size_t)(std::lower_bound(v.begin(), v.end(), pos, [&](uint32_t a, uint64_t p) { return acc_[a].step < p; }) - v.begin());
        uint64_t open = 0;   // bytes of the line not known yet
        for (uint64_t a = lo; a < hi; ++a) open |= 1ull << (a & 63);
        uint64_t guess = 0;  // known only across a gap
        // forward: the next access saw the byte as it is at pos, if nothing out of sight came in between
        for (size_t k = mid; k < v.size() && (open & ~guess); ++k) {
            const Acc& a = acc_[v[k]]; const bool gap = gapToNow && gapIn(pos, a.step);
            for (uint64_t x = std::max(lo, a.addr); x < std::min(hi, a.addr + a.size); ++x) {
                const uint64_t bit = 1ull << (x & 63);
                if (!(open & bit) || (guess & bit)) continue;
                buf[x - addr] = bytes_[a.off + (x - a.addr)];
                if (gap) guess |= bit; else open &= ~bit;
            }
        }
        if (gapToNow) {      // backward: the last access before pos left the byte like this
            for (size_t k = mid; k-- > 0 && open;) {
                const Acc& a = acc_[v[k]];
                if (gapIn(a.step, pos)) break;
                for (uint64_t x = std::max(lo, a.addr); x < std::min(hi, a.addr + a.size); ++x) {
                    const uint64_t bit = 1ull << (x & 63);
                    if (!(open & bit)) continue;
                    buf[x - addr] = bytes_[a.off + (a.wr ? a.size : 0) + (x - a.addr)];
                    open &= ~bit;
                }
            }
            unsure += (size_t)__builtin_popcountll(open);
        }
    }
    return unsure;
}

int64_t Recording::lastWrite(uint64_t pos, uint64_t addr, size_t n, int64_t& gap) const {
    int64_t best = -1; gap = -1;
    for (uint64_t l = addr >> 6; l <= (addr + n - 1) >> 6; ++l) {
        auto it = byLine_.find(l); if (it == byLine_.end()) continue;
        const auto& v = it->second;
        size_t k = (size_t)(std::lower_bound(v.begin(), v.end(), pos, [&](uint32_t a, uint64_t p) { return acc_[a].step < p; }) - v.begin());
        while (k-- > 0) {
            const Acc& a = acc_[v[k]];
            if ((int64_t)a.step <= best) break;
            if (a.wr && a.addr < addr + n && addr < a.addr + a.size) { best = (int64_t)a.step; break; }
        }
    }
    auto it = std::lower_bound(gaps_.begin(), gaps_.end(), pos);
    if (it != gaps_.begin() && (int64_t)*(it - 1) >= std::max<int64_t>(best, 0)) gap = (int64_t)*(it - 1);
    return best;
}

int64_t Recording::lastRegWrite(uint64_t pos, int reg) {
    for (uint64_t i = std::min<uint64_t>(pos, steps_.size()); i-- > 0;) {
        if (steps_[i].mask >> reg & 1) return (int64_t)i;
        if (steps_[i].opaque) continue;
        InsnInfo* in = insn(steps_[i].rip);
        if (in && (in->writes >> reg & 1)) return (int64_t)i;
    }
    return -1;
}

uint64_t Recording::backOver(uint64_t pos) {
    if (!pos) return 0;
    uint64_t i = pos - 1;
    if (!isRet(i)) return i;
    for (int depth = 1; i-- > 0;) {
        if (steps_[i].free) return i + 1;
        if (isRet(i)) ++depth; else if (isCall(i) && !--depth) return i;
    }
    return 0;
}

uint64_t Recording::backOut(uint64_t pos) {
    int depth = 0;
    for (uint64_t i = pos; i-- > 0;) {
        if (steps_[i].free) return i + 1 < pos ? i + 1 : i;
        if (isRet(i)) ++depth; else if (isCall(i) && depth-- == 0) return i;
    }
    return 0;
}

uint64_t Recording::forwardOver(uint64_t pos) {
    if (pos >= size()) return size();
    if (!isCall(pos)) return pos + 1;
    int depth = 0;
    for (uint64_t i = pos; i < size(); ++i) {
        if (steps_[i].free) return i;
        if (isCall(i)) ++depth; else if (isRet(i) && !--depth) return i + 1;
    }
    return size();
}

uint64_t Recording::forwardOut(uint64_t pos) {
    int depth = 0;
    for (uint64_t i = pos; i < size(); ++i) {
        if (steps_[i].free) return i > pos ? i : i + 1;
        if (isCall(i)) ++depth; else if (isRet(i) && depth-- == 0) return i + 1;
    }
    return size();
}

} // namespace livedbg
