#pragma once
// sql/Insns.h -- the optional instruction-level tables of `reverseme db` (docs/SQL.md):
//   db <m> --insns       insns + immediates  (every instruction of every function, capstone)
//   db <m> --immediates  immediates only     (the instructions that carry an immediate)
//   db <m> --fieldio DIR field_access        (struct-field accesses of a `decompile-all --types` tree)
// They are separate from the default build because they are large; they live in the same
// database file as optional tables (like bytecmp / emit) and survive a rebuild (CarryOver).
//
// Included by Cli.cpp through sql/SqlDb.h after Build.h (uses nbridge, OpenIndexFor, fieldpp).
#include <capstone/capstone.h>
#include <atomic>
#include <thread>
#include <unordered_map>
#include <vector>

namespace sqldb {

struct InsnRow {
    uint32_t func, rva;
    uint16_t id, r1, r2;
    uint8_t k1, k2, size, width;      // k: 0 none, 1 reg, 2 imm, 3 mem
    bool hasImm, hasDisp;
    int64_t imm;
    int32_t disp;
};

// One function range decoded like sqlscan::ScanRange (same clipping, one cs_disasm over the range).
inline void DecodeRange(csh h, const std::vector<uint8_t>& img, const std::vector<ExSec>& secs, uint64_t base,
                        uint32_t b, uint32_t e, std::vector<InsnRow>& out) {
    const ExSec* sec = nullptr;
    for (auto& s : secs) { uint32_t vs = s.vs > s.rs ? s.vs : s.rs; if (b >= s.va && b < s.va + vs) { sec = &s; break; } }
    if (!sec || !(sec->ch & 0x20000000u)) return;
    uint32_t off = b - sec->va; if (off >= sec->rs) return;
    size_t fo = (size_t)sec->rp + off;
    size_t clen = (std::min)((size_t)(e - b), (size_t)(sec->rs - off));
    if (fo + clen > img.size()) clen = img.size() > fo ? img.size() - fo : 0;
    if (!clen) return;
    cs_insn* ins = nullptr;
    size_t n = cs_disasm(h, img.data() + fo, clen, base + b, 0, &ins);
    for (size_t i = 0; i < n; ++i) {
        cs_insn& in = ins[i];
        InsnRow r{}; r.func = b; r.rva = (uint32_t)(in.address - base); r.id = (uint16_t)in.id; r.size = (uint8_t)in.size;
        if (in.detail) {
            const cs_x86& d = in.detail->x86;
            const bool branch = in.id == X86_INS_CALL || in.id == X86_INS_JMP || fieldpp::isJcc(in.id);
            auto kind = [](const cs_x86_op& o) -> uint8_t { return o.type == X86_OP_REG ? 1 : o.type == X86_OP_IMM ? 2 : o.type == X86_OP_MEM ? 3 : 0; };
            if (d.op_count >= 1) { r.k1 = kind(d.operands[0]); if (r.k1 == 1) r.r1 = d.operands[0].reg; else if (r.k1 == 3) r.r1 = d.operands[0].mem.base; }
            if (d.op_count >= 2) { r.k2 = kind(d.operands[1]); if (r.k2 == 1) r.r2 = d.operands[1].reg; else if (r.k2 == 3) r.r2 = d.operands[1].mem.base; }
            for (int k = 0; k < d.op_count; ++k) {
                const cs_x86_op& o = d.operands[k];
                if (o.type == X86_OP_IMM && !r.hasImm) {
                    r.hasImm = true; r.imm = branch ? (int64_t)((uint64_t)o.imm - base) : o.imm; r.width = o.size ? o.size : 1;   // `rcl r, 1`: no encoded size
                } else if (o.type == X86_OP_MEM && !r.hasDisp) { r.hasDisp = true; r.disp = (int32_t)o.mem.disp; }
            }
            if (branch) r.width = 0;       // a branch target is not an immediate (immediates skips width 0 / branches)
        }
        out.push_back(r);
    }
    if (n) cs_free(ins, n);
}

inline bool BuildInsns(const Target& T, bool wantInsns, int jobs, size_t& nInsns, size_t& nImm, std::string& err) {
    nbridge::Target nt;
    if (!nbridge::Open(T.modName, "", nt, false)) { err = "cannot open " + T.modName; return false; }
    bincache::View view; std::string sha2; uint64_t b2 = 0;
    if (!OpenIndexFor(T.modName, T.path, view, sha2, b2)) { err = "no usable index"; return false; }
    csh h0 = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h0) != CS_ERR_OK) { err = "capstone failed"; return false; }
    std::vector<std::string> mnem(X86_INS_ENDING + 1);
    for (unsigned i = 0; i < X86_INS_ENDING; ++i) { const char* nm = cs_insn_name(h0, i); mnem[i] = nm ? nm : "?"; }
    auto regName = [&](unsigned r) -> const char* { return r ? cs_reg_name(h0, r) : nullptr; };
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err)) return false;
    if (!db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; PRAGMA cache_size=-262144; BEGIN", err)) return false;
    if (wantInsns && !ReplaceTable(db, "insns", "db --insns", err)) return false;
    if (!ReplaceTable(db, "immediates", wantInsns ? "db --insns" : "db --immediates", err)) return false;
    rmsql::Stmt si, sm;
    if ((wantInsns && !si.prepare(db.get(), "INSERT INTO insns VALUES(?,?,?,?,?,?,?,?,?,?)", err)) ||
        !sm.prepare(db.get(), "INSERT INTO immediates VALUES(?,?,?,?,?)", err)) return false;
    static const char* const kKind[] = { nullptr, "reg", "imm", "mem" };
    const uint32_t n = view.hdr->fnCount, kBatch = 1500;
    nInsns = nImm = 0;
    int nt2 = idx::JobsDefault(jobs);
    for (uint32_t lo = 0; lo < n; lo += kBatch) {
        uint32_t hi = (std::min)(n, lo + kBatch);
        std::vector<std::vector<InsnRow>> part(hi - lo);
        std::atomic<uint32_t> next{ lo }; std::atomic<bool> ok{ true };
        auto worker = [&] {
            csh h = 0; if (cs_open(CS_ARCH_X86, CS_MODE_64, &h) != CS_ERR_OK) { ok = false; return; }
            cs_option(h, CS_OPT_DETAIL, CS_OPT_ON);
            for (uint32_t i; (i = next.fetch_add(1)) < hi; )
                DecodeRange(h, nt.g.img, nt.g.secs, nt.g.base, view.fns[i].begin, view.fns[i].end, part[i - lo]);
            cs_close(&h); };
        std::vector<std::thread> th; for (int j = 1; j < nt2; ++j) th.emplace_back(worker);
        worker(); for (auto& t : th) t.join();
        if (!ok) { err = "capstone failed"; return false; }
        for (auto& v : part) for (const InsnRow& r : v) {
            const std::string& m = mnem[r.id < X86_INS_ENDING ? r.id : X86_INS_ENDING];
            if (wantInsns) {
                si.i(1, r.func).i(2, r.rva).t(3, m);
                if (r.k1) si.t(4, kKind[r.k1]); else si.n(4);
                if (const char* x = r.k1 == 1 || r.k1 == 3 ? regName(r.r1) : nullptr) si.t(5, x); else si.n(5);
                if (r.k2) si.t(6, kKind[r.k2]); else si.n(6);
                if (const char* x = r.k2 == 1 || r.k2 == 3 ? regName(r.r2) : nullptr) si.t(7, x); else si.n(7);
                if (r.hasImm) si.i(8, r.imm); else si.n(8);
                if (r.hasDisp) si.i(9, r.disp); else si.n(9);
                si.i(10, r.size);
                if (!si.run(err)) return false;
                ++nInsns;
            }
            if (r.hasImm && r.width) {
                sm.i(1, r.func).i(2, r.rva).t(3, m).i(4, r.imm).i(5, r.width);
                if (!sm.run(err)) return false;
                ++nImm;
            }
        }
    }
    if (wantInsns) {
        if (!db.exec("CREATE INDEX insns_mn ON insns(mnemonic, imm)", err) || !db.exec("CREATE INDEX insns_func ON insns(func)", err)) return false;
    }
    if (!db.exec("CREATE INDEX immediates_imm ON immediates(imm, mnemonic)", err)) return false;
    cs_close(&h0);
    return db.exec("COMMIT", err);
}


// ---- field_access: `p->member` in a typed decompile (db --fieldio DIR) -------------------------------------
namespace fieldio {
struct Mem { uint32_t off = 0, size = 0; std::string ctype; };
using StructMap = std::unordered_map<std::string, std::unordered_map<std::string, Mem>>;

inline bool IsId(char c) { return isalnum((unsigned char)c) || c == '_'; }
inline std::string StructOf(std::string t) {   // "const struct s_x *" / "t_a1 *" -> "s_x" / "t_a1"
    for (const char* w : { "const ", "struct ", "volatile " }) for (size_t p; (p = t.find(w)) != std::string::npos;) t.erase(p, strlen(w));
    while (!t.empty() && (t.back() == '*' || t.back() == ' ')) t.pop_back();
    while (!t.empty() && t[0] == ' ') t.erase(0, 1);
    return t;
}
inline uint32_t WidthOf(const std::string& t) {
    if (t.find('*') != std::string::npos) return 8;
    static const struct { const char* n; uint32_t w; } k[] = { { "_BYTE", 1 }, { "char", 1 }, { "bool", 1 }, { "_BOOL1", 1 }, { "uint8_t", 1 }, { "int8_t", 1 },
        { "_WORD", 2 }, { "short", 2 }, { "__int16", 2 }, { "uint16_t", 2 }, { "int16_t", 2 }, { "_QWORD", 8 }, { "__int64", 8 }, { "double", 8 },
        { "uint64_t", 8 }, { "int64_t", 8 }, { "long long", 8 }, { "_DWORD", 4 }, { "int", 4 }, { "float", 4 }, { "uint32_t", 4 }, { "int32_t", 4 }, { "long", 4 } };
    for (auto& e : k) if (t.find(e.n) != std::string::npos) return e.w;
    return 0;
}
// types.h: `struct NAME {` ... `  TYPE name[dims]; // +0xOFF ...` (inferred and user structs print this way)
inline void ParseTypesH(const std::string& h, StructMap& out) {
    std::unordered_map<std::string, Mem>* cur = nullptr;
    size_t a = 0;
    while (a < h.size()) {
        size_t e = h.find('\n', a); if (e == std::string::npos) e = h.size();
        const char* l = h.c_str() + a; size_t n = e - a; a = e + 1;
        if (n > 9 && !strncmp(l, "struct ", 7) && l[n - 1] == '{') {
            size_t b = 7, c = b; while (c < n && IsId(l[c])) ++c;
            cur = &out[std::string(l + b, c - b)]; continue; }
        if (!cur) continue;
        if (n && l[0] == '}') { cur = nullptr; continue; }
        if (n < 8 || l[0] != ' ' || l[1] != ' ') continue;
        std::string line(l, n); size_t pp = line.find("; // +0x"); if (pp == std::string::npos) continue;
        std::string decl = line.substr(2, pp - 2); uint32_t off = (uint32_t)strtoul(line.c_str() + pp + 8, nullptr, 16);
        std::string dims; size_t br = decl.find('['); if (br != std::string::npos) { dims = decl.substr(br); decl.erase(br); }
        size_t q = decl.size(); while (q && IsId(decl[q - 1])) --q;
        if (q == decl.size()) continue;                               // a function-pointer member etc.
        Mem m; m.off = off; m.ctype = decl.substr(0, q); m.size = WidthOf(m.ctype);
        for (size_t d = 0; (d = dims.find('[', d)) != std::string::npos; ++d) { unsigned long c = strtoul(dims.c_str() + d + 1, nullptr, 0); if (c) m.size *= (uint32_t)c; }
        (*cur)[decl.substr(q)] = m;
    }
}
inline void Param(const std::string& d, std::unordered_map<std::string, std::string>& vars, const StructMap& S) {
    size_t q = d.size(); while (q && IsId(d[q - 1])) --q;
    if (q == d.size() || q == 0 || d.find('*') == std::string::npos) return;
    std::string st = StructOf(d.substr(0, q)); if (S.count(st)) vars[d.substr(q)] = st;
}
// One function's text -> rows (func rva, struct, offset, size, rw, member, line)
struct Row { uint32_t off, size, line; std::string st, rw, member; };
inline void ScanText(const std::string& t, const StructMap& S, std::vector<Row>& rows) {
    std::unordered_map<std::string, std::string> vars;
    size_t nl = t.find('\n'), body = t.find("\n\n");
    std::string head = t.substr(0, nl == std::string::npos ? t.size() : nl);
    size_t lp = head.find('('), rp = head.rfind(')');
    if (lp != std::string::npos && rp != std::string::npos && rp > lp) {          // parameters
        int depth = 0; std::string cur; std::string ps = head.substr(lp + 1, rp - lp - 1);
        for (char c : ps) { if (c == '(') ++depth; if (c == ')') --depth; if (c == ',' && !depth) { Param(cur, vars, S); cur.clear(); } else cur += c; }
        Param(cur, vars, S);
    }
    for (size_t a = nl == std::string::npos ? t.size() : nl + 1; a < t.size() && (body == std::string::npos || a < body);) {   // declarations
        size_t e = t.find('\n', a); if (e == std::string::npos) e = t.size();
        std::string l = t.substr(a, e - a); a = e + 1;
        if (l.size() > 3 && l.compare(0, 2, "  ") == 0 && l.back() == ';') Param(l.substr(2, l.size() - 3), vars, S);
    }
    uint32_t line = 1; size_t lastNl = 0;
    for (size_t p = t.find("->"); p != std::string::npos; p = t.find("->", p + 2)) {
        // the chain's first hop only: skip a `->` that continues a chain we already handled
        std::string st;
        size_t b = p;
        if (b > 0 && t[b - 1] == ')') {                                              // ((T *)v1)->x / (*(T **)(..))->x
            int depth = 0; size_t k = b - 1;
            for (;; --k) { if (t[k] == ')') ++depth; else if (t[k] == '(' && --depth == 0) break; if (k == 0) { k = std::string::npos; break; } }
            if (k == std::string::npos) continue;
            std::string in = t.substr(k + 1, b - 2 - k);
            size_t cs = in.compare(0, 2, "*(") == 0 ? 2 : in.compare(0, 1, "(") == 0 ? 1 : std::string::npos;
            if (cs == std::string::npos) continue;
            size_t ce = in.find(" *)", cs); size_t ce2 = in.find(" **)", cs);
            if (ce2 != std::string::npos && (ce == std::string::npos || ce2 + 1 == ce)) ce = ce2;
            if (ce == std::string::npos || ce - cs > 60) continue;
            st = StructOf(in.substr(cs, ce - cs)); if (!S.count(st)) continue;
        } else {
            size_t k = b; while (k > 0 && IsId(t[k - 1])) --k;
            auto v = vars.find(t.substr(k, b - k)); if (v == vars.end()) continue;
            if (k > 0 && (t[k - 1] == '>' && k > 1 && t[k - 2] == '-')) continue;          // a member named like a variable
            if (k > 0 && t[k - 1] == '.') continue;
            st = v->second;
        }
        // walk the chain `->a`, `->a->b`, `->a.b`, `->a[i]->b`: one row per hop, each offset relative to the struct it is in
        size_t q = p + 2; std::string cur = st;
        for (;;) {
            size_t m0 = q; while (q < t.size() && IsId(t[q])) ++q;
            if (q == m0) break;
            std::string mem = t.substr(m0, q - m0);
            auto sit = S.find(cur); if (sit == S.end()) break;
            auto mit = sit->second.find(mem); if (mit == sit->second.end()) break;
            const Mem& M = mit->second;
            size_t after = q;
            if (after < t.size() && t[after] == '[') { int d = 0; for (; after < t.size(); ++after) { if (t[after] == '[') ++d; else if (t[after] == ']' && --d == 0) { ++after; break; } } }
            const bool arrow = after + 1 < t.size() && t[after] == '-' && t[after + 1] == '>';
            const bool dot = after + 1 < t.size() && t[after] == '.' && IsId(t[after + 1]);
            std::string rw = "r";
            if (!arrow && !dot) {
                size_t z = after; while (z < t.size() && t[z] == ' ') ++z;
                if (z + 1 < t.size() && ((t[z] == '+' && t[z + 1] == '+') || (t[z] == '-' && t[z + 1] == '-'))) rw = "rw";
                else if (z + 1 < t.size() && t[z + 1] == '=' && strchr("+-*/%&|^", t[z])) rw = "rw";
                else if (z + 2 < t.size() && (t.compare(z, 3, "<<=") == 0 || t.compare(z, 3, ">>=") == 0)) rw = "rw";
                else if (z + 1 < t.size() && t[z] == '=' && t[z + 1] != '=') rw = "w";
                size_t y = p; while (y > 0 && IsId(t[y - 1])) --y;
                size_t u = y; while (u > 0 && t[u - 1] == '(') --u;
                if (u > 0 && t[u - 1] == '&' && (u < 2 || t[u - 2] != '&')) rw = "addr";
            }
            while (lastNl < p) { size_t f = t.find('\n', lastNl); if (f == std::string::npos || f >= p) break; ++line; lastNl = f + 1; }
            Row r; r.st = cur; r.off = M.off; r.size = M.size; r.line = line; r.rw = rw; r.member = mem;
            rows.push_back(r);
            if (!arrow && !dot) break;
            cur = StructOf(M.ctype);
            q = after + (arrow ? 2 : 1);
        }
    }
}
}  // namespace fieldio

inline bool ImportFieldIo(const Target& T, const std::string& dir, const std::string& onlyStruct, size_t& n, std::string& err) {
    std::string th; { std::ifstream f(dir + "/types.h", std::ios::binary); if (!f) { err = dir + "/types.h not found (a `decompile-all --types` tree)"; return false; }
                      std::stringstream ss; ss << f.rdbuf(); th = ss.str(); }
    fieldio::StructMap S; fieldio::ParseTypesH(th, S);
    if (S.empty()) { err = dir + "/types.h declares no structs"; return false; }
    std::vector<std::pair<uint32_t, std::string>> files;
    std::error_code ec;
    for (auto& e : std::filesystem::directory_iterator(dir + "/fn", ec)) {
        std::string nm = e.path().filename().string();
        if (nm.size() > 2 && nm.compare(nm.size() - 2, 2, ".c") == 0) files.push_back({ (uint32_t)strtoul(nm.c_str(), nullptr, 16), e.path().string() });
    }
    if (files.empty()) { err = dir + "/fn has no .c files"; return false; }
    std::sort(files.begin(), files.end());
    rmsql::Db db; if (!db.open(T.dbPath, SQLITE_OPEN_READWRITE, err) || !db.exec("PRAGMA journal_mode=OFF; PRAGMA synchronous=OFF; BEGIN", err)) return false;
    if (!ReplaceTable(db, "field_access", dir + (onlyStruct.empty() ? "" : " (struct " + onlyStruct + ")"), err)) return false;
    rmsql::Stmt s; if (!s.prepare(db.get(), "INSERT INTO field_access VALUES(?,?,?,?,?,?,?,?)", err)) return false;
    n = 0;
    for (auto& [rva, path] : files) {
        std::string text; { std::ifstream f(path, std::ios::binary); std::stringstream ss; ss << f.rdbuf(); text = ss.str(); }
        std::vector<fieldio::Row> rows; fieldio::ScanText(text, S, rows);
        for (auto& r : rows) {
            if (!onlyStruct.empty() && r.st != onlyStruct) continue;
            s.i(1, rva).n(2).t(3, r.st).i(4, r.off).i(5, r.size).t(6, r.rw).t(7, r.member).i(8, r.line);
            if (!s.run(err)) return false; ++n;
        }
    }
    if (!db.exec("CREATE INDEX field_access_loc ON field_access(struct, offset, rw)", err) || !db.exec("CREATE INDEX field_access_func ON field_access(func)", err)) return false;
    return db.exec("COMMIT", err);
}

}  // namespace sqldb
