// wasm/WasmDis.cpp -- read and disassemble WebAssembly (.wasm) modules.
//
// Web games, Unity WebGL builds and ported titles ship WebAssembly. This parses the module sections
// (types, imports, functions, tables, memories, globals, exports, code, data, and the "name" custom
// section) and disassembles function bodies into the standard text opcodes with operands resolved.
// Done natively, with no WABT / external toolchain. Covers the MVP (core) + 0xFC (bulk/saturating)
// opcodes; a 0xFD SIMD / 0xFE atomic op is named and stops that function's listing (rare in C/Rust).
//
#include <algorithm>
#include <cstdint>
#include <cstdio>
#include <cstring>
#include <string>
#include <vector>
#include <map>

namespace wasmv {
namespace {

// ---------- LEB128 reader over a byte span ----------
struct Rd {
    const uint8_t* p; size_t n, pos = 0; bool bad = false;
    Rd(const uint8_t* d, size_t len) : p(d), n(len) {}
    bool eof() const { return pos >= n; }
    uint8_t u8() { if (pos >= n) { bad = true; return 0; } return p[pos++]; }
    uint64_t uleb() { uint64_t v = 0; int sh = 0; while (true) { uint8_t b = u8(); v |= (uint64_t)(b & 0x7F) << sh; if (!(b & 0x80)) break; sh += 7; if (sh > 63) { bad = true; break; } } return v; }
    int64_t sleb() { int64_t v = 0; int sh = 0; uint8_t b; do { b = u8(); if (sh < 64) v |= (int64_t)((uint64_t)(b & 0x7F) << sh); sh += 7; } while ((b & 0x80) && !bad); if (sh < 64 && (b & 0x40)) v |= -(int64_t)(1ULL << sh); return v; }
    uint32_t u32() { return (uint32_t)uleb(); }
    std::string name() { uint32_t len = u32(); std::string s; for (uint32_t i = 0; i < len && !bad; i++) s.push_back((char)u8()); return s; }
    void take(size_t k) { if (k > n - pos) { bad = true; pos = n; } else pos += k; }
};

const char* valType(int t) {
    switch (t) { case 0x7F: return "i32"; case 0x7E: return "i64"; case 0x7D: return "f32"; case 0x7C: return "f64";
        case 0x7B: return "v128"; case 0x70: return "funcref"; case 0x6F: return "externref"; case 0x40: return "void"; }
    return "?";
}

struct FuncType { std::vector<uint8_t> params, results; };
struct Import { std::string module, field; int kind; uint32_t index; };  // kind 0 func,1 table,2 mem,3 global
struct Export { std::string name; int kind; uint32_t index; };
struct Module {
    std::vector<FuncType> types;
    std::vector<Import> imports;
    std::vector<uint32_t> funcTypes;              // type index per DEFINED function
    uint32_t importedFuncs = 0;
    std::vector<Export> exports;
    std::map<uint32_t, std::string> funcNames;    // from the "name" section
    std::string moduleName;
    int memories = 0, tables = 0, globals = 0, dataSegs = 0, elemSegs = 0;
    bool hasStart = false; uint32_t startFunc = 0;
    // code bodies: (fileOffsetOfBody, size)
    struct Body { size_t off, size; };
    std::vector<Body> bodies;
    std::vector<std::string> sectionLog;          // "id name size"
};

std::string typeStr(const Module& m, uint32_t ti) {
    if (ti >= m.types.size()) return "(?)";
    const FuncType& f = m.types[ti];
    std::string s = "(";
    for (size_t i = 0; i < f.params.size(); i++) { if (i) s += ", "; s += valType(f.params[i]); }
    s += ") -> ";
    if (f.results.empty()) s += "void";
    for (size_t i = 0; i < f.results.size(); i++) { if (i) s += ", "; s += valType(f.results[i]); }
    return s;
}
std::string funcName(const Module& m, uint32_t fi) {
    auto it = m.funcNames.find(fi);                                   // the "name" custom section wins
    if (it != m.funcNames.end() && !it->second.empty()) return it->second;
    if (fi < m.importedFuncs) {                                      // an imported func: module.field
        uint32_t seen = 0; for (auto& im : m.imports) if (im.kind == 0) { if (seen == fi) return im.module + "." + im.field; seen++; }
    }
    for (auto& e : m.exports) if (e.kind == 0 && e.index == fi) return e.name;   // else an export name, if any
    return "func" + std::to_string(fi);
}

// ---------- module parse ----------
bool parse(const uint8_t* buf, size_t len, Module& m, std::string& err) {
    if (len < 8 || memcmp(buf, "\0asm", 4) != 0) { err = "not a WebAssembly module (missing \\0asm magic)"; return false; }
    uint32_t ver; memcpy(&ver, buf + 4, 4);
    if (ver != 1) { err = "unsupported wasm version " + std::to_string(ver) + " (only 1)"; return false; }
    Rd r(buf, len); r.pos = 8;
    const char* secNames[] = {"custom","type","import","function","table","memory","global","export","start","element","code","data","datacount"};
    while (!r.eof() && !r.bad) {
        uint8_t id = r.u8();
        uint32_t size = r.u32();
        size_t end = r.pos + size;
        if (end > len) { err = "section " + std::to_string(id) + " runs past end of file"; return false; }
        { char b[64]; snprintf(b, sizeof b, "%u %-9s %u bytes", id, id < 13 ? secNames[id] : "?", size); m.sectionLog.push_back(b); }
        switch (id) {
            case 1: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) { FuncType ft; uint8_t form = r.u8(); (void)form; uint32_t np = r.u32(); for (uint32_t k = 0; k < np && !r.bad; k++) ft.params.push_back(r.u8()); uint32_t nr = r.u32(); for (uint32_t k = 0; k < nr && !r.bad; k++) ft.results.push_back(r.u8()); m.types.push_back(std::move(ft)); } break; }
            case 2: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) { Import im; im.module = r.name(); im.field = r.name(); im.kind = r.u8();
                        if (im.kind == 0) { im.index = r.u32(); m.importedFuncs++; }       // func: type index
                        else if (im.kind == 1) { r.u8(); uint32_t fl = r.u32(); r.u32(); if (fl & 1) r.u32(); m.tables++; }  // table
                        else if (im.kind == 2) { uint32_t fl = r.u32(); r.u32(); if (fl & 1) r.u32(); m.memories++; }        // mem limits
                        else if (im.kind == 3) { r.u8(); r.u8(); m.globals++; }             // global: valtype + mut
                        m.imports.push_back(std::move(im)); } break; }
            case 3: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) m.funcTypes.push_back(r.u32()); break; }
            case 4: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) { r.u8(); uint32_t fl = r.u32(); r.u32(); if (fl & 1) r.u32(); m.tables++; } break; }
            case 5: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) { uint32_t fl = r.u32(); r.u32(); if (fl & 1) r.u32(); m.memories++; } break; }
            case 6: { uint32_t n = r.u32(); m.globals += (int)n; r.pos = end; break; }      // globals: skip bodies (init exprs)
            case 7: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) { Export e; e.name = r.name(); e.kind = r.u8(); e.index = r.u32(); m.exports.push_back(std::move(e)); } break; }
            case 8: { m.hasStart = true; m.startFunc = r.u32(); break; }
            case 9: { m.elemSegs = (int)r.u32(); r.pos = end; break; }
            case 10: { uint32_t n = r.u32(); for (uint32_t i = 0; i < n && !r.bad; i++) { uint32_t bsz = r.u32(); if (bsz > len - r.pos) { r.bad = true; break; } m.bodies.push_back({r.pos, bsz}); r.pos += bsz; } break; }
            case 11: { m.dataSegs = (int)r.u32(); r.pos = end; break; }
            case 0: {   // custom section
                std::string cn = r.name();
                if (cn == "name") {
                    while (r.pos < end && !r.bad) {
                        uint8_t sub = r.u8(); uint32_t ssz = r.u32(); size_t sEnd = r.pos + ssz;
                        if (sub == 0) { m.moduleName = r.name(); }
                        else if (sub == 1) { uint32_t cnt = r.u32(); for (uint32_t i = 0; i < cnt && !r.bad; i++) { uint32_t idx = r.u32(); m.funcNames[idx] = r.name(); } }
                        if (sEnd > end) break;
                        r.pos = sEnd;
                    }
                }
                r.pos = end; break;
            }
            default: r.pos = end; break;
        }
        if (r.pos != end) r.pos = end;   // keep sections aligned even if a body read was short
    }
    return !r.bad;
}

// ---------- function disassembly ----------
enum OpK { K_NONE, K_BLOCK, K_LABEL, K_BRTABLE, K_CALL, K_CALLIND, K_IDX, K_TABLEIDX, K_MEMARG, K_MEMOP,
           K_I32, K_I64, K_F32, K_F64, K_REFNULL, K_REFFUNC, K_SELECTT, K_FC };
struct Op { const char* name; OpK k; };

Op coreOp(uint8_t op) {
    switch (op) {
        case 0x00: return {"unreachable", K_NONE}; case 0x01: return {"nop", K_NONE};
        case 0x02: return {"block", K_BLOCK}; case 0x03: return {"loop", K_BLOCK}; case 0x04: return {"if", K_BLOCK};
        case 0x05: return {"else", K_NONE}; case 0x0B: return {"end", K_NONE};
        case 0x0C: return {"br", K_LABEL}; case 0x0D: return {"br_if", K_LABEL}; case 0x0E: return {"br_table", K_BRTABLE};
        case 0x0F: return {"return", K_NONE}; case 0x10: return {"call", K_CALL}; case 0x11: return {"call_indirect", K_CALLIND};
        case 0x1A: return {"drop", K_NONE}; case 0x1B: return {"select", K_NONE}; case 0x1C: return {"select", K_SELECTT};
        case 0x20: return {"local.get", K_IDX}; case 0x21: return {"local.set", K_IDX}; case 0x22: return {"local.tee", K_IDX};
        case 0x23: return {"global.get", K_IDX}; case 0x24: return {"global.set", K_IDX};
        case 0x25: return {"table.get", K_TABLEIDX}; case 0x26: return {"table.set", K_TABLEIDX};
        case 0x3F: return {"memory.size", K_MEMOP}; case 0x40: return {"memory.grow", K_MEMOP};
        case 0x41: return {"i32.const", K_I32}; case 0x42: return {"i64.const", K_I64}; case 0x43: return {"f32.const", K_F32}; case 0x44: return {"f64.const", K_F64};
        case 0xD0: return {"ref.null", K_REFNULL}; case 0xD1: return {"ref.is_null", K_NONE}; case 0xD2: return {"ref.func", K_REFFUNC};
        case 0xFC: return {"", K_FC};
        default: break;
    }
    if (op >= 0x28 && op <= 0x3E) {   // loads (0x28-0x35) + stores (0x36-0x3E): all memarg
        static const char* mem[] = {"i32.load","i64.load","f32.load","f64.load","i32.load8_s","i32.load8_u","i32.load16_s","i32.load16_u",
            "i64.load8_s","i64.load8_u","i64.load16_s","i64.load16_u","i64.load32_s","i64.load32_u",
            "i32.store","i64.store","f32.store","f64.store","i32.store8","i32.store16","i64.store8","i64.store16","i64.store32"};
        return {mem[op - 0x28], K_MEMARG};
    }
    if (op >= 0x45 && op <= 0xC4) {   // all numeric/comparison/conversion ops: no immediate operand
        static const char* num[] = {
            "i32.eqz","i32.eq","i32.ne","i32.lt_s","i32.lt_u","i32.gt_s","i32.gt_u","i32.le_s","i32.le_u","i32.ge_s","i32.ge_u",
            "i64.eqz","i64.eq","i64.ne","i64.lt_s","i64.lt_u","i64.gt_s","i64.gt_u","i64.le_s","i64.le_u","i64.ge_s","i64.ge_u",
            "f32.eq","f32.ne","f32.lt","f32.gt","f32.le","f32.ge","f64.eq","f64.ne","f64.lt","f64.gt","f64.le","f64.ge",
            "i32.clz","i32.ctz","i32.popcnt","i32.add","i32.sub","i32.mul","i32.div_s","i32.div_u","i32.rem_s","i32.rem_u",
            "i32.and","i32.or","i32.xor","i32.shl","i32.shr_s","i32.shr_u","i32.rotl","i32.rotr",
            "i64.clz","i64.ctz","i64.popcnt","i64.add","i64.sub","i64.mul","i64.div_s","i64.div_u","i64.rem_s","i64.rem_u",
            "i64.and","i64.or","i64.xor","i64.shl","i64.shr_s","i64.shr_u","i64.rotl","i64.rotr",
            "f32.abs","f32.neg","f32.ceil","f32.floor","f32.trunc","f32.nearest","f32.sqrt","f32.add","f32.sub","f32.mul","f32.div","f32.min","f32.max","f32.copysign",
            "f64.abs","f64.neg","f64.ceil","f64.floor","f64.trunc","f64.nearest","f64.sqrt","f64.add","f64.sub","f64.mul","f64.div","f64.min","f64.max","f64.copysign",
            "i32.wrap_i64","i32.trunc_f32_s","i32.trunc_f32_u","i32.trunc_f64_s","i32.trunc_f64_u",
            "i64.extend_i32_s","i64.extend_i32_u","i64.trunc_f32_s","i64.trunc_f32_u","i64.trunc_f64_s","i64.trunc_f64_u",
            "f32.convert_i32_s","f32.convert_i32_u","f32.convert_i64_s","f32.convert_i64_u","f32.demote_f64",
            "f64.convert_i32_s","f64.convert_i32_u","f64.convert_i64_s","f64.convert_i64_u","f64.promote_f32",
            "i32.reinterpret_f32","i64.reinterpret_f64","f32.reinterpret_i32","f64.reinterpret_i64",
            "i32.extend8_s","i32.extend16_s","i64.extend8_s","i64.extend16_s","i64.extend32_s"};
        size_t i = op - 0x45;
        if (i < sizeof(num)/sizeof(num[0])) return {num[i], K_NONE};
        return {"num?", K_NONE};
    }
    return {nullptr, K_NONE};   // unknown
}

std::string disasmBody(const Module& m, const uint8_t* buf, size_t off, size_t size) {
    Rd r(buf, off + size); r.pos = off;
    std::string out;
    // locals
    uint32_t nl = r.u32();
    std::string loc;
    for (uint32_t i = 0; i < nl && !r.bad; i++) { uint32_t cnt = r.u32(); uint8_t t = r.u8(); loc += (loc.empty() ? "" : ", ") + (std::to_string(cnt) + "x " + valType(t)); }
    out += "  locals: " + (loc.empty() ? std::string("(none)") : loc) + "\n";
    int depth = 1;
    char line[128];
    while (r.pos < off + size && !r.bad) {
        size_t ip = r.pos - off;
        uint8_t op = r.u8();
        Op o = coreOp(op);
        if (op == 0x05 || op == 0x0B) depth = depth > 1 ? depth - 1 : depth;   // else/end dedents
        snprintf(line, sizeof line, "  %4zX: %*s", ip, std::min(depth - 1, 40) * 2, "");
        out += line;
        if (o.name == nullptr) { snprintf(line, sizeof line, "0x%02X ??\n", op); out += line; break; }
        if (o.k == K_FC) {
            uint32_t sub = r.u32();
            static const char* fc[] = {"i32.trunc_sat_f32_s","i32.trunc_sat_f32_u","i32.trunc_sat_f64_s","i32.trunc_sat_f64_u",
                "i64.trunc_sat_f32_s","i64.trunc_sat_f32_u","i64.trunc_sat_f64_s","i64.trunc_sat_f64_u",
                "memory.init","data.drop","memory.copy","memory.fill","table.init","elem.drop","table.copy","table.grow","table.size","table.fill"};
            out += (sub < 18 ? fc[sub] : "fc?");
            if (sub == 8) { r.u32(); r.u8(); }        // memory.init: dataidx + 0
            else if (sub == 9) r.u32();               // data.drop
            else if (sub == 10) { r.u8(); r.u8(); }   // memory.copy: 0 0
            else if (sub == 11) r.u8();               // memory.fill: 0
            else if (sub >= 12) { r.u32(); if (sub == 12 || sub == 14) r.u32(); }  // table ops (best effort)
            out += "\n"; continue;
        }
        if (op == 0xFD || op == 0xFE) { out += (op == 0xFD ? "v128/SIMD" : "atomic"); out += " op - listing stopped (not yet decoded)\n"; break; }
        out += o.name;
        switch (o.k) {
            case K_NONE: break;
            case K_BLOCK: { int64_t bt = r.sleb();
                if (bt >= 0) out += " (type " + std::to_string(bt) + ")";
                else { uint8_t vt = (uint8_t)(bt + 128); if (vt != 0x40) { out += std::string(" ") + valType(vt); } }  // 0x40 = empty/void
                depth++; break; }
            case K_LABEL: snprintf(line, sizeof line, " %u", r.u32()); out += line; break;
            case K_BRTABLE: { uint32_t cnt = r.u32(); out += " ["; for (uint32_t i = 0; i < cnt && !r.bad; i++) { if (i) out += " "; out += std::to_string(r.u32()); } out += "] "; out += std::to_string(r.u32()); break; }
            case K_CALL: { uint32_t fi = r.u32(); out += " " + std::to_string(fi) + " <" + funcName(m, fi) + ">"; break; }
            case K_CALLIND: { uint32_t ti = r.u32(); r.u32(); out += " (type " + std::to_string(ti) + " " + typeStr(m, ti) + ")"; break; }
            case K_IDX: snprintf(line, sizeof line, " %u", r.u32()); out += line; break;
            case K_TABLEIDX: snprintf(line, sizeof line, " %u", r.u32()); out += line; break;
            case K_MEMARG: { uint32_t a = r.u32(), of = r.u32(); snprintf(line, sizeof line, " align=%llu offset=%u", a < 64 ? 1ull << a : 0ull, of); out += line; break; }
            case K_MEMOP: r.u8(); break;
            case K_I32: snprintf(line, sizeof line, " %lld", (long long)r.sleb()); out += line; break;
            case K_I64: snprintf(line, sizeof line, " %lld", (long long)r.sleb()); out += line; break;
            case K_F32: { r.take(4); out += " <f32>"; break; }
            case K_F64: { r.take(8); out += " <f64>"; break; }
            case K_REFNULL: { uint8_t t = r.u8(); out += std::string(" ") + valType(t); break; }
            case K_REFFUNC: { uint32_t fi = r.u32(); out += " " + std::to_string(fi) + " <" + funcName(m, fi) + ">"; break; }
            case K_SELECTT: { uint32_t cnt = r.u32(); for (uint32_t i = 0; i < cnt && !r.bad; i++) { out += std::string(" ") + valType(r.u8()); } break; }
            case K_FC: break;
        }
        out += "\n";
    }
    return out;
}

bool icontains(const std::string& h, const std::string& n) { if (n.empty()) return true;
    auto lo = [](std::string s){ for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; };
    return lo(h).find(lo(n)) != std::string::npos; }

} // namespace

// `wasm <file.wasm> [--dis <idx|name>] [--funcs [--match RE]] [--imports] [--exports] [--strings]`
int RunWasm(int argc, char** argv) {
    std::string path, dis, match; bool funcs = false, imports = false, exports = false, strings = false;
    for (int i = 2; i < argc; i++) { std::string a = argv[i];
        if (a == "--dis" && i + 1 < argc) dis = argv[++i];
        else if (a == "--match" && i + 1 < argc) match = argv[++i];
        else if (a == "--funcs") funcs = true;
        else if (a == "--imports") imports = true;
        else if (a == "--exports") exports = true;
        else if (a == "--strings") strings = true;
        else if (a.size() && a[0] != '-') path = a;
    }
    if (path.empty()) { fprintf(stderr, "usage: reverseme wasm <file.wasm> [--dis <func>] [--funcs] [--imports] [--exports] [--strings]\n"); return 1; }
    FILE* fp = fopen(path.c_str(), "rb"); if (!fp) { fprintf(stderr, "[ERROR] cannot open %s\n", path.c_str()); return 2; }
    std::vector<uint8_t> buf; { fseek(fp, 0, SEEK_END); long sz = ftell(fp); fseek(fp, 0, SEEK_SET); if (sz > 0) { buf.resize(sz); size_t rd = fread(buf.data(), 1, sz, fp); buf.resize(rd); } fclose(fp); }
    Module m; std::string err;
    if (!parse(buf.data(), buf.size(), m, err)) { fprintf(stderr, "[ERROR] %s\n", err.c_str()); return 2; }

    auto typeOfFunc = [&](uint32_t fi) -> uint32_t {
        if (fi < m.importedFuncs) { uint32_t seen = 0; for (auto& im : m.imports) if (im.kind == 0) { if (seen == fi) return im.index; seen++; } return 0; }
        uint32_t d = fi - m.importedFuncs; return d < m.funcTypes.size() ? m.funcTypes[d] : 0;
    };
    auto findFunc = [&](const std::string& q) -> int {
        if (!q.empty() && (q[0] >= '0' && q[0] <= '9')) return atoi(q.c_str());
        for (auto& e : m.exports) if (e.kind == 0 && e.name == q) return (int)e.index;
        for (auto& kv : m.funcNames) if (kv.second == q) return (int)kv.first;
        return -1;
    };

    if (imports) { for (auto& im : m.imports) { const char* kn[] = {"func","table","memory","global"}; printf("%s.%s  %s%s\n", im.module.c_str(), im.field.c_str(), kn[im.kind & 3], im.kind == 0 ? ("  " + typeStr(m, im.index)).c_str() : ""); } return 0; }
    if (exports) { for (auto& e : m.exports) { const char* kn[] = {"func","table","memory","global"}; printf("%-28s %s %u%s\n", e.name.c_str(), kn[e.kind & 3], e.index, e.kind == 0 ? ("  " + typeStr(m, typeOfFunc(e.index))).c_str() : ""); } return 0; }
    if (strings) {
        // printable runs in data sections are the usual first look; we skipped data bodies, so scan the file.
        int count = 0; std::string cur;
        for (uint8_t c : buf) { if (c >= 32 && c < 127) { cur.push_back((char)c); } else { if (cur.size() >= 5) { printf("  %s\n", cur.c_str()); count++; } cur.clear(); } }
        if (cur.size() >= 5) { printf("  %s\n", cur.c_str()); count++; }
        printf("// %d printable run(s) >= 5 chars\n", count); return 0;
    }
    if (!dis.empty()) {
        int fi = findFunc(dis);
        if (fi < 0) { fprintf(stderr, "[ERROR] no function '%s' (try an index, an export name, or a name-section name)\n", dis.c_str()); return 1; }
        if ((uint32_t)fi < m.importedFuncs) { printf("// func %d <%s> is imported (no body)\n", fi, funcName(m, fi).c_str()); return 0; }
        uint32_t d = (uint32_t)fi - m.importedFuncs;
        if (d >= m.bodies.size()) { fprintf(stderr, "[ERROR] function %d has no body\n", fi); return 1; }
        printf("// func %d <%s>  %s\n", fi, funcName(m, fi).c_str(), typeStr(m, typeOfFunc(fi)).c_str());
        fputs(disasmBody(m, buf.data(), m.bodies[d].off, m.bodies[d].size).c_str(), stdout);
        return 0;
    }
    if (funcs) {
        uint32_t total = m.importedFuncs + (uint32_t)m.funcTypes.size();
        for (uint32_t fi = 0; fi < total; fi++) {
            std::string nm = funcName(m, fi);
            if (!icontains(nm, match)) continue;
            printf("%5u  %-32s %s%s\n", fi, nm.c_str(), typeStr(m, typeOfFunc(fi)).c_str(), fi < m.importedFuncs ? "  [import]" : "");
        }
        return 0;
    }
    // default: overview
    printf("// %s\n// WebAssembly module (version 1)%s\n", path.c_str(), m.moduleName.empty() ? "" : ("  name: " + m.moduleName).c_str());
    printf("// sections:\n"); for (auto& s : m.sectionLog) printf("//   %s\n", s.c_str());
    uint32_t defined = (uint32_t)m.funcTypes.size();
    printf("types: %zu   functions: %u (%u imported, %u defined)   exports: %zu   imports: %zu\n",
           m.types.size(), m.importedFuncs + defined, m.importedFuncs, defined, m.exports.size(), m.imports.size());
    printf("memories: %d   tables: %d   globals: %d   data segments: %d   element segments: %d%s\n",
           m.memories, m.tables, m.globals, m.dataSegs, m.elemSegs, m.hasStart ? ("   start: func " + std::to_string(m.startFunc)).c_str() : "");
    if (!m.imports.empty()) { printf("\nimports:\n"); for (auto& im : m.imports) { const char* kn[] = {"func","table","memory","global"}; printf("  %s.%s  %s%s\n", im.module.c_str(), im.field.c_str(), kn[im.kind & 3], im.kind == 0 ? ("  " + typeStr(m, im.index)).c_str() : ""); } }
    if (!m.exports.empty()) { printf("\nexports:\n"); for (auto& e : m.exports) { const char* kn[] = {"func","table","memory","global"}; printf("  %-28s %s %u%s\n", e.name.c_str(), kn[e.kind & 3], e.index, e.kind == 0 ? ("  " + typeStr(m, typeOfFunc(e.index))).c_str() : ""); } }
    printf("\n// `wasm %s --funcs` lists functions;  `--dis <idx|name>` disassembles one.\n", path.c_str());
    return 0;
}

} // namespace wasmv
