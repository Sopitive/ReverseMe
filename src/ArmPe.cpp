// Shared static ARM analysis for PE, ELF and Mach-O images.
#include "ArmImage.h"
#include "PeFile.h"
#include "rm_json.h"
#include "sql/Sqlite.h"
#include "sql/Schema.h"
#include <algorithm>
#include <capstone/capstone.h>
#include <cctype>
#include <charconv>
#include <compare>
#include <filesystem>
#include <fstream>
#include <set>
#include <sstream>
#include <tuple>

namespace armpe {
std::string ProfilePath(const std::string &);
std::string IndexPath(const std::string &);
int Query(rmsql::Db &, uint64_t, const std::string &, bool, bool, bool, long);
namespace {
using armanalysis::Function;
using armanalysis::Image;
using armanalysis::Region;
using std::string;
struct WindowsImage : pefile::Pe {
    std::map<uint32_t, Function> functions;
    bool thumb() const { return machine == 0x1c4; }
    uint32_t normalize(uint32_t r) const { return thumb() ? r & ~1u : r; }
    Region region(uint32_t r, bool code = false) const {
        for (auto &s : secs) {
            if (r < s.va || (code && !(s.ch & 0x20000000)))
                continue;
            uint32_t delta = r - s.va, span = s.vsize ? std::min(s.rawsize, s.vsize) : s.rawsize;
            size_t pos = size_t(s.raw) + delta;
            if (delta < span && pos < d.size())
                return {pos, std::min<size_t>(span - delta, d.size() - pos)};
        }
        return {};
    }
    void discover() {
        // Both formats use 8-byte .pdata entries. Length units are instructions
        // on AArch64 and halfwords on Thumb. Flag 0 points into .xdata.
        auto table = region(dir[3][0]);
        size_t limit = std::min<size_t>(table.bytes, dir[3][1]);
        for (size_t i = 0; i + 8 <= limit; i += 8) {
            uint32_t r = normalize(u32(table.offset + i)), data = u32(table.offset + i + 4);
            if (!r || !data || (data & 3) == 3)
                continue;
            uint32_t units = (data >> 2) & 0x7ff;
            if (!(data & 3)) {
                auto x = region(data);
                if (x.bytes < 4)
                    continue;
                units = u32(x.offset) & 0x3ffff;
            }
            uint32_t bytes = units * (thumb() ? 2 : 4);
            if (bytes && bytes <= region(r, true).bytes)
                functions[r].size = bytes;
        }
        uint32_t entry = normalize(u32(nt + 40));
        if (entry && region(entry, true).bytes)
            functions[entry].name = "entry";
        auto exp = region(dir[0][0]);
        if (dir[0][1] < 40 || exp.bytes < 40)
            return;
        auto eat = region(u32(exp.offset + 28)), names = region(u32(exp.offset + 32)),
             ord = region(u32(exp.offset + 36));
        size_t count = std::min<size_t>(u32(exp.offset + 20), eat.bytes / 4);
        size_t named = std::min<size_t>({u32(exp.offset + 24), names.bytes / 4, ord.bytes / 2});
        auto exported = [&](size_t i) {
            uint32_t r = u32(eat.offset + i * 4);
            if (!r || (r >= dir[0][0] && r - dir[0][0] < dir[0][1]))
                return 0u; // forwarder
            return normalize(r);
        };
        for (size_t i = 0; i < count; i++) {
            uint32_t r = exported(i);
            if (r && region(r, true).bytes)
                functions.try_emplace(r);
        }
        for (size_t i = 0; i < named; i++) {
            size_t index = u16(ord.offset + i * 2);
            if (index >= count)
                continue;
            auto it = functions.find(exported(index));
            if (it == functions.end())
                continue;
            auto str = region(u32(names.offset + i * 4));
            if (!str.bytes)
                continue;
            const char *p = (const char *)d.data() + str.offset;
            size_t n = std::min<size_t>(str.bytes, 4096), len = strnlen(p, n);
            if (len && len < n)
                it->second.name.assign(p, len);
        }
    }
};
string hex(uint64_t v) {
    char buf[24];
    snprintf(buf, sizeof buf, "0x%llX", (unsigned long long)v);
    return buf;
}
string lower(string s) {
    for (char &c : s)
        c = (char)std::tolower((unsigned char)c);
    return s;
}
bool number(const string &s, uint64_t &v, int base) {
    const char *p = s.data(), *end = p + s.size();
    if (base == 16 && (s.find("0x") == 0 || s.find("0X") == 0))
        p += 2;
    auto result = std::from_chars(p, end, v, base);
    return result.ec == std::errc{} && result.ptr == end;
}
int error(const string &why) {
    fprintf(stderr, "[ERROR] %s\n", why.c_str());
    return 2;
}
struct Instruction {
    uint32_t site;
    string op, args;
    uint32_t target = 0;
    bool tail = false;
    unsigned length = 0;
    bool returns() const {
        return (op == "ret" && args.empty()) || (op == "bx" && args == "lr") ||
               ((op == "pop" || op == "pop.w") && args.ends_with("pc}"));
    }
};
using Body = std::vector<Instruction>;

// One decoder per invocation. Graph building streams the instructions instead
// of retaining a full disassembly of every function.
struct Decoder {
    const Image &pe;
    csh h = 0;
    cs_insn *ins = nullptr;
    explicit Decoder(const Image &image) : pe(image) {
        if (cs_open(pe.intel   ? CS_ARCH_X86
                    : pe.arm32 ? CS_ARCH_ARM
                               : CS_ARCH_AARCH64,
                    pe.intel ? CS_MODE_64 : CS_MODE_ARM, &h) == CS_ERR_OK &&
            cs_option(h, CS_OPT_DETAIL, CS_OPT_ON) == CS_ERR_OK)
            ins = cs_malloc(h);
    }
    ~Decoder() {
        if (ins)
            cs_free(ins, 1);
        if (h)
            cs_close(&h);
    }
    template <class Emit> bool decode(uint32_t r, uint32_t size, Emit emit) const {
        auto code = pe.region(r);
        if (!ins || !code.bytes || r % (pe.intel ? 1 : pe.thumb(r) ? 2 : 4))
            return false;
        if (pe.arm32 && cs_option(h, CS_OPT_MODE, pe.thumb(r) ? CS_MODE_THUMB : CS_MODE_ARM) != CS_ERR_OK)
            return false;
        size_t n = std::min<size_t>(code.bytes, size ? size : 256);
        auto next = pe.functions.upper_bound(r);
        if (next != pe.functions.end())
            n = std::min<size_t>(n, next->first - r);
        const uint8_t *p = pe.d.data() + code.offset;
        uint64_t addr = pe.imageBase + r;
        uint64_t lastTarget = addr;
        bool any = false;
        while (n && cs_disasm_iter(h, &p, &n, &addr, ins)) {
            any = true;
            Instruction i{uint32_t(ins->address - pe.imageBase), ins->mnemonic, ins->op_str};
            i.length = ins->size;
            bool branch = i.op == "b" || i.op == "b.w" || i.op == "jmp";
            if (branch || i.op == "bl" || i.op == "blx" || i.op == "call") {
                uint64_t va = 0;
                if (pe.intel) {
                    const auto &a = ins->detail->x86;
                    if (a.op_count == 1 && a.operands[0].type == X86_OP_IMM)
                        va = a.operands[0].imm;
                } else if (pe.arm32) {
                    const auto &a = ins->detail->arm;
                    if (a.op_count == 1 && a.operands[0].type == ARM_OP_IMM)
                        va = uint32_t(a.operands[0].imm);
                } else {
                    const auto &a = ins->detail->aarch64;
                    if (a.op_count == 1 && a.operands[0].type == AARCH64_OP_IMM)
                        va = a.operands[0].imm;
                }
                if (va >= pe.imageBase && va - pe.imageBase <= UINT32_MAX) {
                    uint32_t dest = pe.normalize(uint32_t(va - pe.imageBase));
                    if (dest && pe.region(dest).bytes &&
                        (!branch || (dest != r && (pe.functions.count(dest) || pe.stubs.count(dest))))) {
                        i.target = dest;
                        i.tail = branch;
                    }
                }
            }
            if (!size && !pe.arm32 && !pe.intel &&
                (i.op == "cbz" || i.op == "cbnz" || i.op == "tbz" || i.op == "tbnz" ||
                 i.op.starts_with("b."))) {
                const auto &a = ins->detail->aarch64;
                if (a.op_count && a.operands[a.op_count - 1].type == AARCH64_OP_IMM) {
                    uint64_t target = a.operands[a.op_count - 1].imm;
                    if (target >= addr && target - addr < n)
                        lastTarget = std::max(lastTarget, target);
                }
            }
            emit(i);
            if (!size && addr > lastTarget && (i.returns() || branch || i.op == "br" || i.op == "bx"))
                return true;
        }
        return any && (!size || !n);
    }
};

string nameOf(const Image &pe, uint32_t r) {
    if (pe.stubs.count(r))
        return pe.stubs.at(r);
    auto it = pe.functions.find(r);
    return it == pe.functions.end() || it->second.name.empty() ? "sub_" + hex(pe.imageBase + r).substr(2)
                                                               : it->second.name;
}
uint32_t owner(const Image &pe, uint32_t r) {
    auto it = pe.functions.upper_bound(r);
    if (it == pe.functions.begin())
        return r;
    --it;
    return r - it->first < it->second.size ? it->first : r;
}
// Tagged frames are an ABI hint. Only report an address as a continuation
// after observing its use in a context header or a runtime task switch.
bool swiftFrame(const Body &body) {
    return !body.empty() && body.front().op == "orr" &&
           body.front().args == "x29, x29, #0x1000000000000000" &&
           std::any_of(body.begin(), body.end(), [](const Instruction &i) {
               return i.op == "and" && i.args == "x29, x29, #0xefffffffffffffff";
           });
}
struct ResumeRef {
    uint32_t site, dest, use;
    string kind, condition;
};
struct FieldUse {
    uint32_t site, offset, width;
    string base, reg, role;
    bool store;
};
struct SwiftInfo {
    std::vector<ResumeRef> refs, other;
    std::vector<FieldUse> fields;
};
std::vector<string> operands(const string &text) {
    std::vector<string> result;
    for (size_t p = 0; p < text.size();) {
        size_t q = text.find(", ", p);
        result.push_back(text.substr(p, q - p));
        if (q == string::npos)
            break;
        p = q + 2;
    }
    return result;
}
bool unsignedImmediate(string s, uint64_t &value) {
    if (!s.starts_with("#"))
        return false;
    s.erase(0, 1);
    return number(s, value, s.starts_with("0x") ? 16 : 10);
}
unsigned gpr(const string &name) {
    uint64_t n;
    return (name.starts_with("x") || name.starts_with("w")) && number(name.substr(1), n, 10) && n <= 30
               ? unsigned(n)
               : 31;
}
struct SwiftState {
    // Register provenance at each instruction. Keep alternate definitions
    // through a merge, e.g. two different resumes sharing one STP.
    uint32_t context = 1u << 22, parent = 0;
    enum Role { Incoming, Callback, Unknown } role = Incoming;
    int errorTest = 0;
    unsigned codeReg = 31;
    uint32_t codeSite = 0, dest = 0;
    auto operator<=>(const SwiftState &) const = default;
    void kill(unsigned reg) {
        context &= ~(1u << reg);
        parent &= ~(1u << reg);
        if (reg == 20)
            role = Unknown;
        if (reg == codeReg) {
            codeReg = 31;
            codeSite = dest = 0;
        }
    }
};
SwiftInfo analyzeSwift(const Image &im, const Body &body) {
    SwiftInfo info;
    if (!swiftFrame(body))
        return info;
    std::vector<std::pair<size_t, SwiftState>> queue{{0, {}}};
    std::set<std::pair<size_t, SwiftState>> seen;
    std::map<uint32_t, ResumeRef> other;
    std::set<std::tuple<uint32_t, uint32_t, int>> emitted;
    std::set<std::tuple<uint32_t, unsigned, string, string>> accesses;
    auto index = [&](const string &s) {
        uint64_t va, first = im.imageBase + body.front().site;
        if (!number(s, va, 16) || va < first || (va - first) % 4 || (va - first) / 4 >= body.size())
            return body.size();
        return size_t((va - first) / 4);
    };
    for (size_t next = 0; next < queue.size() && next < 32 * body.size(); ++next) {
        auto [k, state] = queue[next];
        if (k >= body.size() || !seen.emplace(k, state).second)
            continue;
        const auto &i = body[k];
        auto a = operands(i.args);
        auto branch = [&](size_t idx, const SwiftState &s) {
            if (idx < body.size())
                queue.emplace_back(idx, s);
        };
        auto record = [&](const string &kind) {
            if (state.codeReg < 31 && emitted.emplace(state.codeSite, i.site, state.errorTest).second)
                info.refs.push_back({state.codeSite, state.dest, i.site, kind,
                                     state.errorTest > 0   ? "x20 != 0"
                                     : state.errorTest < 0 ? "x20 == 0"
                                                           : ""});
        };
        if (i.returns() || i.op == "br" || i.op == "brk")
            continue;
        if (i.op == "b" || i.op == "bl" || i.op == "blr") {
            auto stub = im.stubs.find(i.target);
            string name = stub == im.stubs.end() ? "" : stub->second;
            if (state.codeReg == 0 && name == "_swift_task_switch")
                record("task_switch");
            else if (state.codeReg < 8 && other.count(state.codeSite)) {
                other[state.codeSite].kind = "possible_call_argument";
                other[state.codeSite].use = i.site;
            }
            if (i.op == "b") {
                if (!i.target)
                    branch(index(i.args), state);
                continue;
            }
            for (unsigned j = 0; j < 19; j++)
                state.kill(j);
            // Ordinary retain/release and task storage helpers preserve x20.
            if (name != "_swift_task_dealloc" && name != "_swift_task_alloc" && name != "_swift_retain" &&
                name != "_swift_release" && name != "_swift_bridgeObjectRelease" &&
                name != "_swift_bridgeObjectRetain" && name != "_swift_errorRelease" &&
                name != "_swift_errorRetain")
                state.kill(20);
        } else if ((i.op == "cbz" || i.op == "cbnz" || i.op == "tbz" || i.op == "tbnz" ||
                    i.op.starts_with("b.")) &&
                   !a.empty()) {
            SwiftState taken = state;
            if (a[0] == "x20" && state.role == SwiftState::Incoming && (i.op == "cbz" || i.op == "cbnz")) {
                taken.errorTest = i.op == "cbz" ? -1 : 1;
                state.errorTest = -taken.errorTest;
            }
            branch(index(a.back()), taken);
        } else if (!a.empty()) {
            bool pair = i.op == "ldp" || i.op == "stp";
            bool load = i.op.starts_with("ld"), store = i.op.starts_with("st");
            unsigned n = pair ? 2 : 1;
            if ((load || store) && a.size() > n && a[n].starts_with("[")) {
                string base = a[n].substr(1);
                uint64_t offset = 0;
                bool simple = base.ends_with("]");
                if (simple)
                    base.pop_back();
                else if (a.size() == n + 2 && a.back().ends_with("]"))
                    simple = unsignedImmediate(a.back().substr(0, a.back().size() - 1), offset);
                unsigned src = gpr(base);
                string origin = (state.context >> src & 1)  ? "context"
                                : (state.parent >> src & 1) ? "parent"
                                                            : "";
                if (i.op == "stp" && a[0] == "x22" && a[1].starts_with("x") && gpr(a[1]) == state.codeReg &&
                    src < 31 && simple && !offset && (state.context & (1u << 22)))
                    record("context_store");
                for (unsigned j = 0; j < n; j++) {
                    unsigned reg = gpr(a[j]);
                    unsigned width = i.op.ends_with("b")     ? 1
                                     : i.op.ends_with("h")   ? 2
                                     : a[j].starts_with("w") ? 4
                                                             : 8;
                    if (simple && !origin.empty() && offset <= UINT32_MAX - 16 &&
                        (reg < 31 || a[j].ends_with("zr"))) {
                        string role;
                        if (store && reg == 20)
                            role = state.role == SwiftState::Incoming   ? "incoming_x20"
                                   : state.role == SwiftState::Callback ? "callback_context"
                                                                        : "";
                        if (accesses.emplace(i.site, j, origin, role).second)
                            info.fields.push_back(
                                {i.site, uint32_t(offset + j * width), width, origin, a[j], role, store});
                    }
                    if (load) {
                        state.kill(reg);
                        if (simple && origin == "context" && !offset && !j && width == 8 && reg < 31)
                            state.parent |= 1u << reg;
                        if (pair && reg == 20 && j == 1 && src < 29 && a[0].starts_with("x"))
                            state.role = SwiftState::Callback;
                    }
                }
            } else if (!store && i.op != "cmp" && i.op != "tst" && i.op != "cmn") {
                unsigned reg = gpr(a[0]);
                if (reg < 31) {
                    SwiftState old = state;
                    state.kill(reg);
                    if (i.op == "mov" && a.size() == 2 && a[0].starts_with("x")) {
                        auto src = gpr(a[1]);
                        if (old.context >> src & 1)
                            state.context |= 1u << reg;
                        if (old.parent >> src & 1)
                            state.parent |= 1u << reg;
                        if (src < 31 && old.codeReg == src) {
                            state.codeReg = reg;
                            state.codeSite = old.codeSite;
                            state.dest = old.dest;
                        }
                    }
                    if (i.op == "add" && k && a.size() == 3 && body[k - 1].op == "adrp" &&
                        a[0].starts_with("x")) {
                        auto pageOp = operands(body[k - 1].args);
                        uint64_t page, offset;
                        if (pageOp.size() == 2 && pageOp[0] == a[1] && number(pageOp[1], page, 16) &&
                            unsignedImmediate(a[2], offset) && offset < 4096 && page <= UINT64_MAX - offset) {
                            uint64_t dest = page + offset - im.imageBase;
                            if (dest <= UINT32_MAX && im.functions.count(uint32_t(dest))) {
                                state.codeReg = reg;
                                state.codeSite = i.site;
                                state.dest = uint32_t(dest);
                                other[i.site] = {i.site, uint32_t(dest), 0, "unresolved", ""};
                            }
                        }
                    }
                }
            }
        }
        branch(k + 1, state);
    }
    for (const auto &ref : info.refs)
        other.erase(ref.site);
    for (const auto &[site, ref] : other)
        info.other.push_back(ref);
    std::sort(info.refs.begin(), info.refs.end(), [](auto &a, auto &b) { return a.site < b.site; });
    std::sort(info.fields.begin(), info.fields.end(), [](auto &a, auto &b) { return a.site < b.site; });
    return info;
}

// Some linkers place a separate LC_FUNCTION_STARTS entry on a jump table.
// Require a matching indexed dispatch and verify every destination before
// treating a range as data. Preserve all original starts in the inventory.
struct JumpTable {
    uint32_t function = 0, dispatch = 0;
    std::vector<uint32_t> targets;
};
bool jumpTable(const Decoder &decoder, uint32_t r, JumpTable &result) {
    const Image &im = decoder.pe;
    if (im.format != "Mach-O" || im.intel || im.arm32 || !decoder.ins)
        return false;
    auto table = im.functions.find(r);
    if (table == im.functions.end() || table == im.functions.begin())
        return false;
    auto prev = std::prev(table);
    uint32_t size = table->second.size, start = prev->first;
    auto region = im.region(r);
    if (size < 8 || size % 4 || size > region.bytes || prev->second.size != r - start)
        return false;
    std::vector<int32_t> offsets;
    for (size_t k = 0; k < size; k += 4) {
        int32_t offset;
        memcpy(&offset, im.d.data() + region.offset + k, 4);
        if (offset % 4 || int64_t(offset) <= -int64_t(r - start) || int64_t(offset) >= r - start)
            return false;
        offsets.push_back(offset);
    }
    Body code;
    if (!decoder.decode(start, r - start, [&](const Instruction &i) { code.push_back(i); }))
        return false;
    for (size_t k = 3; k < code.size(); ++k) {
        if (code[k].op != "br" || code[k - 1].op != "add" || code[k - 2].op != "ldrsw" ||
            code[k - 3].op != "adr")
            continue;
        auto base = operands(code[k - 3].args), read = operands(code[k - 2].args),
             add = operands(code[k - 1].args);
        uint64_t anchor;
        if (base.size() != 2 || read.size() != 4 || add.size() != 3 || add[0] != code[k].args ||
            add[1] != base[0] || add[2] != read[0] || !read[1].starts_with("[x") || read[3] != "lsl #2]" ||
            !number(base[1], anchor, 16) || anchor < im.imageBase + start || anchor >= im.imageBase + r)
            continue;
        string reg = read[1].substr(1);
        // The table base may be hoisted above the bounds check.
        bool referenced = false;
        for (size_t j = k - 3; j > 1;) {
            --j;
            auto a = operands(code[j].args);
            if (a.empty() || a[0] != reg || code[j].op.starts_with("st") || code[j].op == "cmp")
                continue;
            if (code[j].op == "add" && a.size() == 3 && code[j - 1].op == "adrp") {
                auto page = operands(code[j - 1].args);
                uint64_t va, off;
                referenced = page.size() == 2 && page[0] == a[1] && number(page[1], va, 16) &&
                             unsignedImmediate(a[2], off) && off < 4096 && va <= UINT64_MAX - off &&
                             va + off == im.imageBase + r;
            }
            break;
        }
        if (!referenced)
            continue;
        JumpTable candidate{start, code[k].site, {}};
        for (int32_t offset : offsets) {
            int64_t target = int64_t(anchor - im.imageBase) + offset;
            if (target < start || target >= r || target % 4)
                break;
            candidate.targets.push_back(uint32_t(target));
        }
        if (candidate.targets.size() == offsets.size()) {
            result = std::move(candidate);
            return true;
        }
    }
    return false;
}
int showTable(const Image &im, uint32_t r, const JumpTable &t, bool json, bool assembly) {
    auto va = [&](uint32_t addr) { return hex(im.imageBase + addr); };
    if (json)
        printf("{\"status\":\"jump_table\",\"format\":\"Mach-O\",\"arch\":\"ARM64\",\"va\":\"%s\",\"rva\":\"%"
               "s\",\"owner\":\"%s\",\"dispatch\":\"%s\",\"size\":%zu,\"instructions\":[],\"c\":null,"
               "\"targets\":[",
               va(r).c_str(), hex(r).c_str(), va(t.function).c_str(), va(t.dispatch).c_str(),
               t.targets.size() * 4);
    else
        printf("// Jump table %s for %s, dispatch at %s\n", va(r).c_str(), va(t.function).c_str(),
               va(t.dispatch).c_str());
    for (size_t k = 0; k < t.targets.size(); ++k) {
        if (json)
            printf("%s\"%s\"", k ? "," : "", va(t.targets[k]).c_str());
        else
            printf("  [%zu] %s\n", k, va(t.targets[k]).c_str());
    }
    if (json)
        puts("]}");
    return assembly ? 0 : 3;
}

struct Edge {
    uint32_t from, site, to;
    bool tail;
};
struct Graph {
    std::map<uint32_t, std::vector<Edge>> out, in;
    std::map<uint32_t, std::vector<std::pair<uint32_t, ResumeRef>>> incoming;
    size_t incomplete = 0;
    Graph(const Decoder &decoder, uint32_t root, bool resumes) {
        const Image &pe = decoder.pe;
        std::set<uint32_t> queued{root};
        for (auto &[r, fn] : pe.functions)
            queued.insert(r);
        std::vector<uint32_t> work(queued.begin(), queued.end());
        for (size_t k = 0; k < work.size(); ++k) {
            uint32_t r = work[k];
            auto it = pe.functions.find(r);
            JumpTable table;
            if (jumpTable(decoder, r, table))
                continue;
            Body tagged;
            if (!decoder.decode(r, it == pe.functions.end() ? 0 : it->second.size, [&](const Instruction &i) {
                    if (resumes && (!tagged.empty() ||
                                    (i.site == r && i.op == "orr" && i.args.starts_with("x29, x29,"))))
                        tagged.push_back(i);
                    if (!i.target)
                        return;
                    Edge edge{r, i.site, i.target, i.tail};
                    out[r].push_back(edge);
                    in[i.target].push_back(edge);
                    if (!pe.stubs.count(i.target) && queued.insert(i.target).second)
                        work.push_back(i.target);
                }))
                ++incomplete;
            else if (!tagged.empty())
                for (auto &ref : analyzeSwift(pe, tagged).refs)
                    incoming[ref.dest].emplace_back(r, ref);
        }
    }
};
struct Annotation {
    string label, source;
};
using Notes = std::map<uint32_t, std::vector<Annotation>>;
bool pageAddress(const Instruction &page, const Instruction &use, uint64_t &address) {
    if (page.op != "adrp" || (use.op != "ldr" && use.op != "ldrsw" && use.op != "add"))
        return false;
    auto a = operands(page.args), b = operands(use.args);
    if (a.size() != 2 || b.size() < 2 || b.size() > 3)
        return false;
    uint64_t va, off = 0;
    if (!number(a[1], va, 16))
        return false;
    if (use.op == "add") {
        if (b.size() != 3 || b[1] != a[0] || !unsignedImmediate(b[2], off))
            return false;
    } else if (b.size() == 2) {
        if (b[1] != "[" + a[0] + "]")
            return false;
    } else if (b[1] != "[" + a[0] || !b[2].ends_with("]") ||
               !unsignedImmediate(b[2].substr(0, b[2].size() - 1), off))
        return false;
    if (va > UINT64_MAX - off)
        return false;
    address = va + off;
    return true;
}

// Scope enum labels to an instruction, never to a numeric value alone.
// A dynamic ivar is identified by its slot address, not the value on disk.
bool addAnnotations(const Image &image, const Body &body, const string &path, Notes &notes, string &err) {
    std::ifstream file(path, std::ios::binary);
    if (!file) {
        err = "cannot open annotations: " + path;
        return false;
    }
    string text((std::istreambuf_iterator<char>(file)), {});
    rmjson::Value root;
    if (!rmjson::Parse(text, root, err))
        return false;
    if (!root.isArr()) {
        err = "expected an array of annotations";
        return false;
    }
    std::map<uint64_t, std::vector<Annotation>> slots;
    for (auto &entry : root.a) {
        uint64_t addr;
        bool slot = entry.has("slot");
        Annotation note{entry["label"].str(), entry["source"].str()};
        if (slot == entry.has("va") || !number(entry[slot ? "slot" : "va"].str(), addr, 16) ||
            note.label.empty() || note.source.empty()) {
            err = "each annotation needs a hex va or slot, label and source";
            return false;
        }
        if (slot)
            slots[addr].push_back(note);
        else if (addr >= image.imageBase && addr - image.imageBase <= UINT32_MAX)
            notes[uint32_t(addr - image.imageBase)].push_back(note);
    }
    if (slots.empty() || image.arm32 || image.intel)
        return true;
    for (size_t k = 1; k < body.size(); k++) {
        auto &page = body[k - 1], &use = body[k];
        uint64_t address;
        if (!pageAddress(page, use, address))
            continue;
        auto hit = slots.find(address);
        if (hit != slots.end())
            for (auto note : hit->second) {
                note.source += " at slot " + hex(address);
                notes[use.site].push_back(note);
            }
    }
    return true;
}

const char *architecture(const Image &im) { return im.intel ? "x86_64" : im.arm32 ? "ARM" : "ARM64"; }
const armanalysis::Section *sectionAt(const Image &im, uint32_t r) {
    for (const auto &s : im.sections)
        if (r >= s.rva && r - s.rva < s.size)
            return &s;
    return nullptr;
}

// Apple clang can put unsigned offsets in __const, relative to a separate
// code label. The table is not a function start and may share destinations.
std::map<uint32_t, JumpTable> halfwordTables(const Image &im, const Body &code) {
    std::map<uint32_t, JumpTable> tables;
    if (im.format != "Mach-O" || im.arm32 || im.intel)
        return tables;
    for (size_t k = 7; k < code.size(); ++k) {
        if (code[k].op != "br" || code[k - 1].op != "add" || code[k - 2].op != "ldrh" ||
            code[k - 3].op != "adr" || code[k - 4].op != "add" || code[k - 5].op != "adrp" ||
            code[k - 6].op != "b.hi" || code[k - 7].op != "cmp")
            continue;
        auto bound = operands(code[k - 7].args), page = operands(code[k - 5].args),
             data = operands(code[k - 4].args), base = operands(code[k - 3].args),
             load = operands(code[k - 2].args), add = operands(code[k - 1].args);
        uint64_t limit, va, offset, anchor, skip;
        if (bound.size() != 2 || page.size() != 2 || data.size() != 3 || base.size() != 2 ||
            load.size() != 4 || add.size() != 4 || !unsignedImmediate(bound[1], limit) || limit > 4095 ||
            !number(code[k - 6].args, skip, 16) || skip <= im.imageBase + code[k].site ||
            skip > im.imageBase + code.back().site || skip % 4 || !number(page[1], va, 16) ||
            !unsignedImmediate(data[2], offset) || offset >= 4096 || va > UINT64_MAX - offset ||
            va + offset < im.imageBase || va + offset - im.imageBase > UINT32_MAX ||
            !number(base[1], anchor, 16) || anchor < im.imageBase || anchor - im.imageBase > UINT32_MAX)
            continue;
        unsigned index = gpr(load[2]);
        if (index >= 31 || !load[2].starts_with("x") || index != gpr(bound[0]) ||
            (bound[0].starts_with("w") &&
             (k < 8 || code[k - 8].op != "sub" || !code[k - 8].args.starts_with(bound[0] + ", "))) ||
            page[0] != data[1] || load[1] != "[" + data[0] || load[3] != "lsl #1]" || index == gpr(data[0]) ||
            index == gpr(page[0]) || index == gpr(base[0]) || base[0] == data[0] ||
            gpr(base[0]) == gpr(load[0]) || !load[0].starts_with("w") || add[0] != code[k].args ||
            add[1] != base[0] || add[2] != "x" + load[0].substr(1) || add[3] != "lsl #2")
            continue;
        uint32_t r = uint32_t(va + offset - im.imageBase);
        auto section = sectionAt(im, r);
        if (!section || section->writable)
            continue;
        size_t pos = r - section->rva, bytes = 2 * (limit + 1);
        if (pos > section->file.bytes || bytes > section->file.bytes - pos || bytes > section->size - pos)
            continue;
        const auto *entries = im.d.data() + section->file.offset + pos;
        JumpTable t{code.front().site, code[k].site, {}};
        for (size_t j = 0; j < bytes; j += 2) {
            uint64_t dest = anchor - im.imageBase + 4u * (entries[j] + 256u * entries[j + 1]);
            if (dest < code.front().site || dest > code.back().site || dest % 4 ||
                (dest - code.front().site) / 4 >= code.size() ||
                code[(dest - code.front().site) / 4].site != dest)
                break;
            t.targets.push_back(uint32_t(dest));
        }
        if (t.targets.size() == limit + 1)
            tables.emplace(t.dispatch, std::move(t));
    }
    return tables;
}

struct TableOptions {
    bool index = false, force = false, quiet = false;
    bool json = false, csv = false, raw = false, ascii = false, wide = false, code = false;
    long limit = -1;
    size_t minimum = 4;
    string section, pattern;
};

// Scan file-backed section bytes only. Do not cross a section or slice boundary.
template <class Visitor> bool literals(const Image &im, const TableOptions &opt, Visitor visit) {
    for (auto &s : im.sections) {
        if (!s.file.bytes || (s.executable && !opt.code) || (!opt.section.empty() && s.name != opt.section))
            continue;
        auto p = im.d.data() + s.file.offset;
        for (unsigned step : {1u, 2u}) {
            if ((opt.ascii != opt.wide) && (opt.ascii != (step == 1)))
                continue;
            for (size_t i = 0; i < s.file.bytes;) {
                size_t start = i;
                while (step <= s.file.bytes - i && p[i] >= 32 && p[i] <= 126 && (step == 1 || !p[i + 1]))
                    i += step;
                if (i == start) {
                    ++i;
                    continue;
                }
                size_t n = (i - start) / step;
                if (n < opt.minimum)
                    continue;
                string text;
                text.reserve(n);
                for (size_t j = start; j < i; j += step)
                    text += char(p[j]);
                if (!opt.pattern.empty() && lower(text).find(lower(opt.pattern)) == string::npos)
                    continue;
                if (!visit(s.rva + uint32_t(start), s.name, step == 1 ? "ascii" : "utf16", text))
                    return false;
            }
        }
    }
    return true;
}

string quote(const string &s);
// Direct Swift relative references are signed displacements from the word
// containing the reference. Never follow a tagged indirect context as data.
struct SwiftDescriptor {
    uint32_t rva, accessor, fields;
    string kind, name, qualified;
};
struct SwiftReflection {
    const Image &im;
    const uint8_t *bytes(uint32_t r, size_t n, const char *section = nullptr) const {
        auto s = sectionAt(im, r);
        if (!s || (section && s->name != section) || r - s->rva > s->file.bytes ||
            n > s->file.bytes - (r - s->rva) || n > uint64_t(UINT32_MAX) - r + 1)
            return nullptr;
        return im.d.data() + s->file.offset + (r - s->rva);
    }
    static uint32_t word(const uint8_t *p) {
        uint32_t v;
        memcpy(&v, p, 4);
        return v;
    }
    static uint32_t relative(uint32_t at, const uint8_t *p) {
        int32_t delta;
        memcpy(&delta, p, 4);
        int64_t dst = int64_t(at) + delta;
        return delta && dst > 0 && dst <= UINT32_MAX ? uint32_t(dst) : 0;
    }
    string label(uint32_t r) const {
        if (!r)
            return {};
        auto p = bytes(r, 1);
        if (!p)
            return {};
        auto s = sectionAt(im, r);
        size_t n = std::min<size_t>(1024, s->file.bytes - (r - s->rva));
        for (size_t k = 0; k < n; ++k) {
            if (!p[k])
                return string(reinterpret_cast<const char *>(p), k);
            if (p[k] < 32 || p[k] == 127)
                break;
        }
        return {};
    }
    template <class Callback> void types(Callback visit) const {
        if (im.format != "Mach-O")
            return;
        std::set<uint32_t> seen;
        for (const auto &s : im.sections) {
            if (s.name != "__swift5_types")
                continue;
            for (size_t i = 0; i + 4 <= s.file.bytes && i <= UINT32_MAX - s.rva; i += 4) {
                auto r = relative(s.rva + uint32_t(i), im.d.data() + s.file.offset + i);
                if (!r || r % 4 || seen.count(r))
                    continue;
                auto p = bytes(r, 20);
                if (!p)
                    continue;
                unsigned kind = p[0] & 31;
                if (kind < 16 || kind > 18)
                    continue;
                string name = label(relative(r + 8, p + 8));
                if (name.empty())
                    continue;
                seen.insert(r);
                string qualified = name;
                auto parent = relative(r + 4, p + 4);
                std::set<uint32_t> chain{r};
                for (unsigned depth = 0; parent && !(parent % 4) && depth < 16 && chain.insert(parent).second;
                     ++depth) {
                    auto ctx = bytes(parent, 12);
                    if (!ctx)
                        break;
                    unsigned k = ctx[0] & 31;
                    // Anonymous contexts carry a parent but no type name.
                    if (k == 2) {
                        parent = relative(parent + 4, ctx + 4);
                        continue;
                    }
                    if (k && (k < 16 || k > 18))
                        break;
                    auto prefix = label(relative(parent + 8, ctx + 8));
                    if (prefix.empty())
                        break;
                    qualified = prefix + "." + qualified;
                    if (!k)
                        break;
                    parent = relative(parent + 4, ctx + 4);
                }
                auto access = relative(r + 12, p + 12);
                if (!im.functions.count(access))
                    access = 0;
                visit(SwiftDescriptor{r, access, relative(r + 16, p + 16),
                                      kind == 16   ? "class"
                                      : kind == 17 ? "struct"
                                                   : "enum",
                                      name, qualified});
            }
        }
    }
    template <class Callback> void fields(const SwiftDescriptor &type, Callback visit) const {
        auto r = type.fields;
        if (!r || r % 4)
            return;
        auto p = bytes(r, 16, "__swift5_fieldmd");
        if (!p)
            return;
        unsigned stride = word(p + 8) >> 16, count = word(p + 12);
        if (stride < 12 || stride % 4 || count > (UINT32_MAX - 16) / stride ||
            !bytes(r, 16 + count * stride, "__swift5_fieldmd"))
            return;
        for (unsigned j = 0; j < count; ++j) {
            unsigned off = 16 + j * stride;
            auto name = label(relative(r + off + 8, p + off + 8));
            if (!name.empty())
                visit(j, name, word(p + off));
        }
    }
};

// Non-generic Swift struct metadata stores a vector of 32-bit offsets.
// The descriptor gives its position in pointer-sized words, not bytes.
// Require a local value witness table to bound the last member as well.
struct SwiftLayout {
    uint32_t metadata, size;
    std::vector<uint32_t> offsets;
};
uint64_t localPointer(const Image &im, uint64_t v) {
    if (v >= im.imageBase && v - im.imageBase <= UINT32_MAX)
        return v - im.imageBase;
    // Exclude binds and high address bits from chained offset rebases.
    return (v & 0x8007ffff00000000ULL) ? UINT64_MAX : uint32_t(v);
}
// Index every local entry, including roles that cannot type a direct value
// pointer. Reuse across roles or descriptors makes an entry ambiguous.
using SwiftWitnesses = std::map<uint32_t, std::set<std::pair<uint32_t, unsigned>>>;
constexpr const char *witnessRoles[] = {"initializeBufferWithCopyOfBuffer",
                                        "destroy",
                                        "initializeWithCopy",
                                        "assignWithCopy",
                                        "initializeWithTake",
                                        "assignWithTake",
                                        "getEnumTagSinglePayload",
                                        "storeEnumTagSinglePayload"};
std::map<uint32_t, SwiftLayout> structLayouts(const SwiftReflection &swift,
                                              SwiftWitnesses *entries = nullptr) {
    const auto &im = swift.im;
    std::map<uint32_t, SwiftLayout> result;
    if (im.format != "Mach-O" || im.arm32)
        return result;
    using R = SwiftReflection;
    auto wide = [](const uint8_t *p) {
        uint64_t x;
        memcpy(&x, p, 8);
        return x;
    };
    std::set<uint32_t> seen, ambiguous;
    for (auto &s : im.sections) {
        if ((s.name != "__const" && !(entries && s.name == "__data")) || s.segment == "__TEXT")
            continue;
        for (size_t k = 8; k + 16 <= s.file.bytes && k <= UINT32_MAX - s.rva; k += 8) {
            auto meta = im.d.data() + s.file.offset + k;
            if (wide(meta) != 0x200 && !(entries && (wide(meta) == 0x201 || wide(meta) == 0x202)))
                continue;
            uint64_t desc = localPointer(im, wide(meta + 8)), witness = localPointer(im, wide(meta - 8));
            if (!desc || desc > UINT32_MAX || desc % 4 || !witness || witness > UINT32_MAX || witness % 8)
                continue;
            uint32_t r = uint32_t(desc);
            auto p = swift.bytes(r, 28);
            auto table = swift.bytes(uint32_t(witness), 88);
            if (entries && p && table && (p[0] & 31) == (wide(meta) == 0x200 ? 17 : 18)) {
                for (unsigned slot = 0; slot < 8; ++slot) {
                    auto entry = localPointer(im, wide(table + 8 * slot));
                    if (entry && entry <= UINT32_MAX && im.functions.count(uint32_t(entry)) &&
                        !im.stubs.count(uint32_t(entry)))
                        (*entries)[uint32_t(entry)].emplace(r, slot);
                }
            }
            if (s.name != "__const" || wide(meta) != 0x200 || !p || (p[0] & 0x9f) != 17)
                continue;
            if (!seen.insert(r).second) {
                ambiguous.insert(r);
                continue;
            }
            auto fields = R::relative(r + 16, p + 16);
            auto header = swift.bytes(fields, 16, "__swift5_fieldmd");

            auto count = R::word(p + 20), index = R::word(p + 24);
            if (!header || (R::word(header + 8) & 65535) != 0 || !count || count != R::word(header + 12) ||
                index < 2 || uint64_t(index) * 8 + uint64_t(count) * 4 > s.file.bytes - k || !table)
                continue;
            unsigned recordSize = R::word(header + 8) >> 16;
            if (recordSize < 12 || recordSize % 4 || count > (UINT32_MAX - 16) / recordSize ||
                !swift.bytes(fields, 16 + recordSize * count, "__swift5_fieldmd"))
                continue;
            uint64_t size = wide(table + 64), stride = wide(table + 72), flags = wide(table + 80);
            if (!size || size > UINT32_MAX || stride < size || stride - size > (flags & 255) ||
                (stride & (flags & 255)) || (flags & 0x400000))
                continue;
            SwiftLayout layout{s.rva + uint32_t(k), uint32_t(size), {}};
            auto vector = meta + uint64_t(index) * 8;
            for (unsigned j = 0; j < count; ++j) {
                auto off = R::word(vector + 4ULL * j);
                if (off >= size || (!j && off) || (j && off <= layout.offsets.back()))
                    break;
                layout.offsets.push_back(off);
            }
            if (layout.offsets.size() == count)
                result.emplace(r, std::move(layout));
        }
    }
    for (auto r : ambiguous)
        result.erase(r);
    return result;
}

string selectorStub(const Decoder &, uint32_t);
bool reflectionTables(const Image &im, rmsql::Db &db, string &err) {
    rmsql::Stmt type, field, witness;
    if (!type.prepare(db.get(), "INSERT INTO swift_types VALUES(?,?,?,?,?,?,?)", err) ||
        !field.prepare(db.get(), "INSERT INTO swift_fields VALUES(?,?,?,?,?)", err))
        return false;
    SwiftReflection swift{im};
    SwiftWitnesses entries;
    auto layouts = structLayouts(swift, &entries);
    if (!witness.prepare(db.get(), "INSERT INTO swift_witnesses VALUES(?,?,?,?)", err))
        return false;
    std::set<uint32_t> reflected;
    bool ok = true;
    swift.types([&](const SwiftDescriptor &t) {
        if (!ok)
            return;
        reflected.insert(t.rva);
        type.i(1, t.rva).t(2, t.kind).t(3, t.name).t(4, t.qualified);
        if (t.accessor)
            type.i(5, t.accessor);
        else
            type.n(5);
        auto layout = layouts.find(t.rva);
        if (layout != layouts.end())
            type.i(6, layout->second.metadata).i(7, layout->second.size);
        else
            type.n(6).n(7);
        ok = type.run(err);
        swift.fields(t, [&](unsigned ordinal, const string &name, unsigned flags) {
            if (!ok)
                return;
            field.i(1, t.rva).i(2, ordinal).t(3, name).i(4, flags);
            if (layout != layouts.end())
                field.i(5, layout->second.offsets.at(ordinal));
            else
                field.n(5);
            ok = field.run(err);
        });
    });
    if (!ok)
        return false;
    for (auto &[fn, uses] : entries)
        for (auto [desc, slot] : uses)
            if (reflected.count(desc) && layouts.count(desc) &&
                !witness.i(1, fn).i(2, desc).t(3, witnessRoles[slot]).i(4, uses.size() > 1).run(err))
                return false;
    return true;
}

int imageSql(const Image &im, const string &module, const string &path, const TableOptions &opt) {
    rmsql::Db db;
    rmsql::Stmt row;
    string err;
    auto fail = [&]() { return error("sql: " + err); };
    const string cache = IndexPath(path);
    auto report = [&]() {
        if (opt.json)
            printf("{\"path\":%s,\"functions\":%zu}\n", quote(cache).c_str(), im.functions.size());
        else if (!opt.quiet)
            printf("// %zu functions indexed in %s\n", im.functions.size(), cache.c_str());
        return 0;
    };
    if (!cache.empty() && !opt.force && db.open(cache, SQLITE_OPEN_READONLY, err) &&
        db.scalar("SELECT value FROM meta WHERE key='arm_schema'") == "4" &&
        db.scalar("SELECT value FROM meta WHERE key='path'") == path &&
        db.scalar("SELECT value FROM meta WHERE key='module'") == module) {
        if (opt.index)
            return report();
        return Query(db, im.imageBase, opt.pattern, opt.json, opt.csv, opt.raw, opt.limit);
    }
    err.clear();
    if (!db.open(":memory:", SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, err) ||
        !db.exec("PRAGMA temp_store=MEMORY; BEGIN", err))
        return fail();
    std::set<string> tables{"meta",  "sections", "functions",   "names",      "exports",
                            "xrefs", "strings",  "string_refs", "import_refs"};
    for (const auto &table : rmsql::kTables)
        if (tables.count(table.name) && !db.exec(table.ddl, err))
            return fail();
    if (!db.exec("CREATE TABLE swift_types(rva INTEGER PRIMARY KEY,kind TEXT,name TEXT,qualified "
                 "TEXT,accessor_rva INTEGER,metadata_rva INTEGER,byte_size INTEGER);"
                 "CREATE TABLE swift_fields(type_rva INTEGER,ordinal INTEGER,name TEXT,flags "
                 "INTEGER,byte_offset INTEGER,PRIMARY "
                 "KEY(type_rva,ordinal));"
                 "CREATE TABLE swift_witnesses(func_rva INTEGER,type_rva INTEGER,role TEXT,shared INTEGER);"
                 "CREATE TABLE objc_selectors(stub_rva INTEGER PRIMARY KEY,name TEXT)",
                 err))
        return fail();
    // Multiple undefined symbols can lack a local stub. Preserve NULL addresses.
    if (!db.exec("CREATE TABLE imports(dll TEXT,name TEXT,ordinal INTEGER,iat_rva INTEGER,iat_va INTEGER)",
                 err))
        return fail();
    auto prepare = [&](const string &q) { return row.prepare(db.get(), q, err); };
    if (!prepare("INSERT INTO meta VALUES(?,?)"))
        return fail();
    for (const auto &[k, v] : std::map<string, string>{{"module", module},
                                                       {"arm_schema", "4"},
                                                       {"path", path},
                                                       {"image_base_int", std::to_string(im.imageBase)},
                                                       {"image_base", hex(im.imageBase)},
                                                       {"format", im.format},
                                                       {"arch", architecture(im)},
                                                       {"entry", hex(im.entry)}})
        if (!row.t(1, k).t(2, v).run(err))
            return fail();
    if (!prepare("INSERT INTO sections VALUES(?,?,?,?,?,NULL,?,?)"))
        return fail();
    for (auto &s : im.sections)
        if (!row.t(1, s.name)
                 .i(2, s.rva)
                 .i(3, im.imageBase + s.rva)
                 .i(4, s.size)
                 .i(5, s.file.bytes)
                 .i(6, s.executable)
                 .i(7, s.writable)
                 .run(err))
            return fail();
    if (!prepare(
            "INSERT INTO functions(rva,va,size,end,name,display,section,in_index) VALUES(?,?,?,?,?,?,?,1)"))
        return fail();
    for (auto &[r, f] : im.functions) {
        auto s = sectionAt(im, r);
        row.i(1, r).i(2, im.imageBase + r).i(3, f.size).i(4, uint64_t(r) + f.size);
        if (f.name.starts_with("sub_"))
            row.n(5);
        else
            row.t(5, f.name);
        if (!row.t(6, f.name).tn(7, s ? s->name : "").run(err))
            return fail();
    }
    if (!db.exec("INSERT INTO names(rva,name,display,source,is_function,section) SELECT "
                 "rva,name,display,'symbol',1,section FROM functions WHERE name IS NOT NULL",
                 err))
        return fail();
    if (!prepare("INSERT INTO imports VALUES(?,?,NULL,?,?)"))
        return fail();
    for (auto &sym : im.imports) {
        row.t(1, sym.library).t(2, sym.name);
        if (sym.rva)
            row.i(3, sym.rva).i(4, im.imageBase + sym.rva);
        else
            row.n(3).n(4);
        if (!row.run(err))
            return fail();
    }
    if (!prepare("INSERT INTO exports(rva,name) VALUES(?,?)"))
        return fail();
    for (auto &sym : im.exports)
        if (!row.i(1, sym.rva).t(2, sym.name).run(err))
            return fail();
    string query = lower(opt.pattern);
    if (opt.index || query.find(".tables") != string::npos)
        query += " strings string_refs xrefs import_refs swift_types objc_selectors";
    if ((query.find("swift_types") != string::npos || query.find("swift_fields") != string::npos ||
         query.find("swift_witnesses") != string::npos) &&
        !reflectionTables(im, db, err))
        return fail();
    if (query.find("objc_selectors") != string::npos && im.format == "Mach-O" && !im.intel && !im.arm32) {
        Decoder decoder(im);
        if (!decoder.ins)
            return error("decoder unavailable");
        if (!prepare("INSERT INTO objc_selectors VALUES(?,?)"))
            return fail();
        for (auto &s : im.sections)
            if (s.name == "__objc_stubs") {
                for (size_t off = 0; off + 20 <= s.file.bytes && off <= UINT32_MAX - s.rva; off += 4) {
                    auto r = s.rva + uint32_t(off);
                    auto selector = selectorStub(decoder, r);
                    if (!selector.empty() && !row.i(1, r).t(2, selector).run(err))
                        return fail();
                }
            }
    }
    if (query.find("strings") != string::npos || query.find("string_refs") != string::npos) {
        if (!prepare("INSERT INTO strings VALUES(?,?,?,?,?,?)"))
            return fail();
        if (!literals(im, {}, [&](uint32_t r, const string &sec, const char *enc, const string &text) {
                return row.i(1, r)
                    .i(2, im.imageBase + r)
                    .t(3, text)
                    .t(4, enc)
                    .i(5, text.size())
                    .t(6, sec)
                    .run(err);
            }))
            return fail();
    }
    if (query.find("xrefs") != string::npos || query.find("import_refs") != string::npos ||
        query.find("string_refs") != string::npos) {
        Decoder decoder(im);
        if (!decoder.ins)
            return error("decoder unavailable");
        rmsql::Stmt imports, strings;
        if (!prepare("INSERT INTO xrefs(src_func,src_rva,dst,kind) VALUES(?,?,?,?)") ||
            !imports.prepare(db.get(), "INSERT INTO import_refs VALUES(?,?,?,?,?)", err) ||
            !strings.prepare(db.get(), "INSERT INTO string_refs VALUES(?,?,?,0)", err))
            return fail();
        std::set<uint32_t> starts;
        if (query.find("string_refs") != string::npos) {
            rmsql::Stmt list;
            if (!list.prepare(db.get(), "SELECT rva FROM strings", err))
                return fail();
            while (list.step() == SQLITE_ROW)
                starts.insert(uint32_t(list.int64(0)));
        }
        for (auto &[r, f] : im.functions) {
            JumpTable jt;
            if (jumpTable(decoder, r, jt))
                continue;
            Instruction previous{};
            bool ok = true;
            decoder.decode(r, f.size, [&](const Instruction &i) {
                if (!ok)
                    return;
                if (i.target) {
                    string kind = i.tail ? "tail" : "call";
                    ok = row.i(1, r).i(2, i.site).i(3, i.target).t(4, kind).run(err);
                    if (ok && im.stubs.count(i.target))
                        ok = imports.i(1, r)
                                 .i(2, i.site)
                                 .i(3, i.target)
                                 .t(4, im.stubs.at(i.target))
                                 .t(5, kind)
                                 .run(err);
                }
                if (!starts.empty()) {
                    uint64_t va;
                    if (ok && i.op == "add" && pageAddress(previous, i, va) && va >= im.imageBase &&
                        va - im.imageBase <= UINT32_MAX && starts.count(uint32_t(va - im.imageBase)))
                        ok = strings.i(1, r).i(2, i.site).i(3, va - im.imageBase).run(err);
                    previous = i;
                }
            });
            if (!ok)
                return fail();
        }
    }
    if (!db.exec("CREATE INDEX xrefs_dst ON xrefs(dst); COMMIT", err))
        return fail();
    if (opt.index) {
        if (cache.empty())
            return error("could not hash the image");
        std::error_code ec;
        std::filesystem::create_directories(std::filesystem::path(cache).parent_path(), ec);
        if (ec)
            return error(ec.message());
        rmsql::Db destination;
        if (!destination.open(cache, SQLITE_OPEN_READWRITE | SQLITE_OPEN_CREATE, err))
            return fail();
        auto backup = sqlite3_backup_init(destination.get(), "main", db.get(), "main");
        if (!backup)
            return error(sqlite3_errmsg(destination.get()));
        int rc = sqlite3_backup_step(backup, -1);
        int finish = sqlite3_backup_finish(backup);
        if (rc != SQLITE_DONE || finish != SQLITE_OK)
            return error(sqlite3_errmsg(destination.get()));
        return report();
    }
    return Query(db, im.imageBase, opt.pattern, opt.json, opt.csv, opt.raw, opt.limit);
}
string quote(const string &s) { return "\"" + rmjson::Esc(s) + "\""; }
int imageTable(const Image &im, const string &path, const string &module, const string &cmd, int argc,
               char **argv) {
    TableOptions o;
    o.index = cmd == "index" || cmd == "reindex";
    o.force = cmd == "reindex";
    for (int k = 3; k < argc; ++k) {
        string a = argv[k];
        if (a == "--json")
            o.json = true;
        else if (a == "--csv" && cmd == "sql")
            o.csv = true;
        else if (a == "--raw" && cmd == "sql")
            o.raw = true;
        else if (a == "--ascii")
            o.ascii = true;
        else if (a == "--utf16")
            o.wide = true;
        else if (a == "--code")
            o.code = true;
        else if (a == "--all")
            o.limit = 0;
        else if (a == "-q" || a == "--quiet")
            o.quiet = true;
        else if (o.index && (a == "--force" || a == "--rebuild"))
            o.force = true;
        else if (a == "--max" || a == "--limit" || a == "--min" || a == "--cols") {
            uint64_t n;
            if (++k >= argc || !number(argv[k], n, 10) || n > INT32_MAX)
                return error("expected numeric option");
            if (a == "--min")
                o.minimum = std::max<uint64_t>(1, n);
            else if (a != "--cols")
                o.limit = long(n);
        } else if (a == "--dll" || a == "--section") {
            if (++k >= argc)
                return error("missing value for " + a);
            if (a == "--section")
                o.section = argv[k];
        } else if (!a.empty() && a[0] == '-' && !(cmd == "sql" && a.starts_with("-- ")))
            return error("unsupported option: " + a);
        else
            o.pattern += (o.pattern.empty() ? "" : " ") + a;
    }
    if (o.index)
        return imageSql(im, module, path, o);
    if (cmd == "sql") {
        if (o.pattern.empty())
            return error("expected SQL query");
        return imageSql(im, module, path, o);
    }
    if (cmd == "strings" && o.limit < 0)
        o.limit = 500;
    string header = "{\"module\":" + quote(module) + ",\"format\":" + quote(im.format) +
                    ",\"arch\":" + quote(architecture(im)) + ",\"image_base\":" + quote(hex(im.imageBase)) +
                    ",\"entry_rva\":" + quote(hex(im.entry));
    bool triage = cmd == "triage" || cmd == "peinfo";
    if (o.json)
        printf("%s,", header.c_str());
    else
        printf("// %s %s %s, base %s, entry RVA %s\n", module.c_str(), im.format.c_str(), architecture(im),
               hex(im.imageBase).c_str(), hex(im.entry).c_str());
    if (triage) {
        if (o.json)
            printf("\"kind\":%s,\"size\":%zu,", quote(im.format + " " + architecture(im)).c_str(),
                   im.sliceSize);
        if (o.json)
            printf("\"path\":%s,\"file_size\":%zu,\"functions\":%zu,\"imports\":%zu,\"exports\":%zu,",
                   quote(path).c_str(), im.sliceSize, im.functions.size(), im.imports.size(),
                   im.exports.size());
        else
            printf("// %zu bytes, %zu functions, %zu imports, %zu exports\n", im.sliceSize,
                   im.functions.size(), im.imports.size(), im.exports.size());
    }
    if (o.json)
        printf("\"%s\":[", triage ? "sections" : cmd.c_str());
    long count = 0;
    bool capped = false;
    auto emit = [&](const string &json, const string &text) {
        if (o.limit > 0 && count >= o.limit) {
            capped = true;
            return false;
        }
        if (o.json)
            printf("%s%s", count ? "," : "", json.c_str());
        else
            puts(text.c_str());
        ++count;
        return true;
    };
    if (cmd == "strings") {
        literals(im, o, [&](uint32_t r, const string &section, const char *encoding, const string &text) {
            return emit("{\"rva\":" + quote(hex(r)) + ",\"va\":" + quote(hex(im.imageBase + r)) +
                            ",\"section\":" + quote(section) + ",\"encoding\":" + quote(encoding) +
                            ",\"text\":" + quote(text) + "}",
                        hex(r) + "  " + section + "  " + encoding + "  " + text);
        });
    } else if (triage || cmd == "sections") {
        for (auto &s : im.sections) {
            string flags = string("R") + (s.writable ? "W" : "-") + (s.executable ? "X" : "-");
            if (!emit("{\"name\":" + quote(s.name) + ",\"segment\":" + quote(s.segment) +
                          ",\"rva\":" + quote(hex(s.rva)) + ",\"virtual_address\":" + quote(hex(s.rva)) +
                          ",\"virtual_size\":" + quote(hex(s.size)) +
                          ",\"raw_size\":" + quote(hex(s.file.bytes)) +
                          ",\"ptr_to_raw\":" + quote(hex(s.file.offset)) + ",\"flags\":" + quote(flags) +
                          ",\"read\":true,\"execute\":" + (s.executable ? "true" : "false") +
                          ",\"write\":" + (s.writable ? "true" : "false") + "}",
                      hex(s.rva) + "  " + flags + "  " + s.name + "  " + hex(s.size)))
                break;
        }
    } else {
        bool imports = cmd == "imports";
        for (auto &sym : imports ? im.imports : im.exports) {
            if (!o.pattern.empty() &&
                lower(sym.name + " " + sym.library).find(lower(o.pattern)) == string::npos)
                continue;
            string addr = imports && !sym.rva ? "null" : quote(hex(sym.rva));
            if (!emit("{\"name\":" + quote(sym.name) + ",\"rva\":" + addr +
                          (imports ? ",\"dll\":" + quote(sym.library) + ",\"stub_rva\":" + addr : "") + "}",
                      (imports && !sym.rva ? "-" : hex(sym.rva)) + "  " + sym.name + "  " + sym.library))
                break;
        }
    }
    if (o.json)
        printf("],\"count\":%ld,\"capped\":%s}\n", count, capped ? "true" : "false");
    return 0;
}

int describeAddress(const Image &im, const string &cmd, uint32_t r, uint64_t length, bool json,
                    uint64_t cap) {
    auto s = sectionAt(im, r);
    if (!s)
        return error("address outside mapped sections");
    size_t delta = r - s->rva;
    if (cmd == "readstatic") {
        if (!length || length > 16777216 || delta >= s->file.bytes || length > s->file.bytes - delta)
            return error("range must fit one file-backed section (maximum 16 MiB)");
        size_t offset = s->file.offset + delta;
        if (json)
            printf("{\"rva\":\"%s\",\"offset\":%zu,\"hex\":\"", hex(r).c_str(), offset);
        else
            printf("// file offset %s\n", hex(offset).c_str());
        for (size_t k = 0; k < length; k++) {
            if (!json && k % 16 == 0)
                printf("%s ", hex(r + k).c_str());
            printf(json ? "%02X" : "%02X ", im.d[offset + k]);
            if (!json && (k % 16 == 15 || k + 1 == length))
                puts("");
        }
        if (json)
            puts("\"}");
        return 0;
    }
    uint32_t start = owner(im, r);
    if (im.stubs.count(r))
        start = r;
    string name = im.stubs.count(r) ? im.stubs.at(r) : im.functions.count(start) ? nameOf(im, start) : "";
    if (name.empty()) {
        for (const auto &sym : im.exports)
            if (sym.rva == r) {
                name = sym.name;
                start = r;
                break;
            }
    }
    uint32_t size = im.functions.count(start) ? im.functions.at(start).size : 0;
    std::map<uint32_t, string> calls, callers, strings, selectors;
    if (im.functions.count(start) || im.stubs.count(start)) {
        Decoder decoder(im);
        if (!decoder.ins)
            return error("decoder unavailable");
        Graph graph(decoder, start, false);
        for (auto &edge : graph.out[start])
            calls[edge.to] = nameOf(im, edge.to);
        for (const auto &[target, _] : calls) {
            auto selector = selectorStub(decoder, target);
            if (!selector.empty())
                selectors[target] = selector;
        }
        for (auto &edge : graph.in[start])
            callers[edge.from] = nameOf(im, edge.from);
        Instruction prev{};
        std::set<uint32_t> references;
        decoder.decode(start, size, [&](const Instruction &i) {
            uint64_t va;
            if (i.op == "add" && pageAddress(prev, i, va) && va >= im.imageBase &&
                va - im.imageBase <= UINT32_MAX)
                references.insert(uint32_t(va - im.imageBase));
            prev = i;
        });
        if (!references.empty())
            literals(im, {}, [&](uint32_t pos, const string &, const char *, const string &text) {
                if (references.count(pos))
                    strings[pos] = text;
                return strings.size() < references.size();
            });
    }
    if (json)
        printf("{\"format\":%s,\"arch\":%s,\"rva\":%s,\"va\":%s,\"section\":%s,\"name\":%s,\"offset\":%s,"
               "\"file_offset\":%s,\"size\":%u",
               quote(im.format).c_str(), quote(architecture(im)).c_str(), quote(hex(r)).c_str(),
               quote(hex(im.imageBase + r)).c_str(), quote(s->name).c_str(), quote(name).c_str(),
               quote(hex(name.empty() ? delta : r - start)).c_str(),
               delta < s->file.bytes ? quote(hex(s->file.offset + delta)).c_str() : "null", size);
    else
        printf("%s %s %s %s + %s\n", im.format.c_str(), architecture(im), hex(im.imageBase + r).c_str(),
               name.empty() ? s->name.c_str() : name.c_str(), hex(name.empty() ? delta : r - start).c_str());
    auto summarize = [&](const string &key, const auto &items) {
        if (json)
            printf(",\"%s\":[", key.c_str());
        size_t shown = 0;
        for (auto &[addr, value] : items) {
            if (cap && shown >= cap)
                break;
            if (json)
                printf("%s{\"rva\":%s,\"%s\":%s}", shown ? "," : "", quote(hex(addr)).c_str(),
                       key == "strings" ? "text" : "name", quote(value).c_str());
            else
                printf("  %-8s %s  %s\n", key.c_str(), hex(addr).c_str(), value.c_str());
            ++shown;
        }
        if (json)
            printf("]");
    };
    summarize("calls", calls);
    summarize("callers", callers);
    summarize("strings", strings);
    if (im.format == "Mach-O") {
        summarize("objc_selectors", selectors);
        SwiftReflection reflection{im};
        auto layouts = structLayouts(reflection);
        size_t shown = 0;
        if (json)
            printf(",\"swift_types\":[");
        reflection.types([&](const SwiftDescriptor &t) {
            auto layout = layouts.find(t.rva);
            if ((cap && shown >= cap) ||
                (t.rva != r && !(layout != layouts.end() && layout->second.metadata == r) &&
                 !(t.accessor && (t.accessor == start || calls.count(t.accessor)))))
                return;
            if (json)
                printf("%s{\"rva\":%s,\"kind\":%s,\"qualified\":%s,\"accessor_rva\":%s,\"fields\":[",
                       shown ? "," : "", quote(hex(t.rva)).c_str(), quote(t.kind).c_str(),
                       quote(t.qualified).c_str(), t.accessor ? quote(hex(t.accessor)).c_str() : "null");
            else
                printf("  Swift %s %s (descriptor %s)\n", t.kind.c_str(), t.qualified.c_str(),
                       hex(t.rva).c_str());
            ++shown;
            size_t members = 0;
            reflection.fields(t, [&](unsigned ordinal, const string &name, unsigned) {
                if (cap && members >= cap)
                    return;
                string off =
                    layout != layouts.end() ? std::to_string(layout->second.offsets.at(ordinal)) : "";
                if (json)
                    printf("%s{\"ordinal\":%u,\"name\":%s,\"byte_offset\":%s}", members ? "," : "", ordinal,
                           quote(name).c_str(), off.empty() ? "null" : off.c_str());
                else
                    printf("    [%u] %s%s\n", ordinal, name.c_str(), off.empty() ? "" : (" +" + off).c_str());
                ++members;
            });
            if (json)
                printf("]}");
        });
        if (json)
            printf("]");
    }
    if (json)
        puts("}");
    return 0;
}

struct Options {
    string annotationPath, module, around;
    std::map<unsigned, string> swiftArguments;
    bool types = false, lineMap = false, raw = false;
    uint64_t context = 20;
    bool json = false, up = false, assembly = false, direct = false;
    uint64_t cap = 500, depth = 3;
};
string quotedName(const Image &pe, uint32_t r) { return "\"" + rmjson::Esc(nameOf(pe, r)) + "\""; }
int showGraph(const Decoder &decoder, const string &cmd, uint32_t root, const Options &opt, uint32_t goal) {
    const auto &pe = decoder.pe;
    if (!pe.region(root).bytes ||
        root % (pe.intel         ? 1
                : pe.thumb(root) ? 2
                                 : 4) ||
        (cmd == "callpath" && !pe.region(goal).bytes))
        return error("expected an executable address");
    Graph graph(decoder, root, cmd == "xref" && !opt.direct);
    if (graph.incomplete)
        fprintf(stderr, "[ARM] %zu incomplete function decodes\n", graph.incomplete);
    bool up = opt.up || cmd == "xref" || cmd == "callers";
    auto &adj = up ? graph.in : graph.out;
    auto dest = [&](const Edge &e) { return up ? e.from : e.to; };
    if (cmd == "callpath") {
        std::map<uint32_t, uint32_t> parent{{root, root}};
        std::vector<std::pair<uint32_t, unsigned>> q{{root, 0}};
        for (size_t k = 0; k < q.size() && !parent.count(goal); k++) {
            auto [r, depth] = q[k];
            if (depth >= opt.depth)
                continue;
            for (auto &e : adj[r])
                if (parent.emplace(dest(e), r).second)
                    q.emplace_back(dest(e), depth + 1);
        }
        if (!parent.count(goal)) {
            puts(opt.json ? "{\"found\":false,\"path\":[]}" : "// no direct path found");
            return 3;
        }
        std::vector<uint32_t> path;
        for (uint32_t r = goal;; r = parent[r]) {
            path.push_back(r);
            if (r == root)
                break;
        }
        std::reverse(path.begin(), path.end());
        if (opt.json)
            printf("{\"found\":true,\"path\":[");
        for (auto r : path) {
            if (opt.json)
                printf("%s{\"name\":%s,\"rva\":\"%s\"}", r == root ? "" : ",", quotedName(pe, r).c_str(),
                       hex(r).c_str());
            else
                printf("%s%s", r == root ? "" : " -> ", nameOf(pe, r).c_str());
        }
        puts(opt.json ? "]}" : "");
        return 0;
    }
    size_t shown = 0;
    bool truncated = false;
    if (cmd == "calltree") {
        if (opt.json)
            printf("{\"direction\":\"%s\",\"root\":%s,\"depth\":%llu,\"nodes\":[", up ? "in" : "out",
                   quotedName(pe, root).c_str(), (unsigned long long)opt.depth);
        else
            printf("// direct calltree %s\n", up ? "IN" : "OUT");
        std::set<uint32_t> seen;
        auto walk = [&](auto &&self, uint32_t r, unsigned depth) -> void {
            if (opt.cap && shown >= opt.cap) {
                truncated = true;
                return;
            }
            bool repeat = !seen.insert(r).second;
            if (opt.json)
                printf("%s{\"depth\":%u,\"fn\":%s,\"rva\":\"%s\",\"seen\":%s}", shown ? "," : "", depth,
                       quotedName(pe, r).c_str(), hex(r).c_str(), repeat ? "true" : "false");
            else
                printf("%*s%s  %s%s\n", int(depth * 2), "", hex(r).c_str(), nameOf(pe, r).c_str(),
                       repeat ? " (seen above)" : "");
            ++shown;
            if (repeat || depth >= opt.depth)
                return;
            std::set<uint32_t> children;
            for (auto &e : adj[r]) {
                if (children.insert(dest(e)).second)
                    self(self, dest(e), depth + 1);
                if (truncated)
                    break;
            }
        };
        walk(walk, root, 0);
    } else {
        if (opt.json)
            printf("{\"root\":%s,\"%s\":[", quotedName(pe, root).c_str(),
                   cmd == "xref" ? "refs" : cmd.c_str());
        else
            printf("// direct %s for %s\n", cmd.c_str(), nameOf(pe, root).c_str());
        std::set<uint32_t> seen;
        for (auto &e : adj[root]) {
            uint32_t other = dest(e);
            if (cmd != "xref" && !seen.insert(other).second)
                continue;
            if (opt.cap && shown >= opt.cap) {
                truncated = true;
                break;
            }
            const char *kind = e.tail ? "tail" : "call";
            if (opt.json)
                printf("%s{\"name\":%s,\"rva\":\"%s\",\"site\":\"%s\",\"kind\":\"%s\"}", shown ? "," : "",
                       quotedName(pe, other).c_str(), hex(other).c_str(), hex(e.site).c_str(), kind);
            else
                printf("  %s  %-4s  %s  %s\n", hex(e.site).c_str(), kind, hex(other).c_str(),
                       nameOf(pe, other).c_str());
            ++shown;
        }
    }
    if (cmd == "xref") {
        if (opt.json)
            printf("],\"continuations\":[");
        else if (!graph.incoming[root].empty())
            puts("// Incoming Swift continuations");
        bool comma = false;
        for (auto &[from, ref] : graph.incoming[root]) {
            if (opt.cap && shown >= opt.cap) {
                truncated = true;
                break;
            }
            if (opt.json)
                printf("%s{\"name\":%s,\"rva\":\"%s\",\"site\":\"%s\",\"use\":\"%s\",\"kind\":\"%s\","
                       "\"condition\":\"%s\"}",
                       comma ? "," : "", quotedName(pe, from).c_str(), hex(from).c_str(),
                       hex(ref.site).c_str(), hex(ref.use).c_str(), ref.kind.c_str(), ref.condition.c_str());
            else
                printf("  %s  %s  %s  %s %s\n", hex(ref.site).c_str(), ref.kind.c_str(), hex(from).c_str(),
                       nameOf(pe, from).c_str(), ref.condition.c_str());
            ++shown;
            comma = true;
        }
    }
    if (opt.json)
        printf("],\"truncated\":%s}\n", truncated ? "true" : "false");
    else if (truncated)
        puts("// TRUNCATED");
    return 0;
}
// Conservative straight-line integer lifter. A failed translation discards the
// whole result, including partial signatures inferred from calls.
struct Value {
    string expr;
    unsigned bits = 32;
    // Only propagate addresses materialized by ADR/ADRP and exact copies
    // or immediate additions. A memory read does not prove a call target.
    uint64_t address = 0;
};
string typeName(unsigned bits) { return bits == 64 ? "uint64_t" : "uint32_t"; }
string castTo(const Value &v, unsigned bits) {
    return bits == v.bits ? v.expr : "(" + typeName(bits) + ")(" + v.expr + ")";
}
string identifier(string name) {
    for (auto &c : name)
        if (!std::isalnum((unsigned char)c))
            c = '_';
    if (std::isdigit((unsigned char)name.front()))
        name = "fn_" + name;
    return name;
}
struct Signature {
    unsigned result = 0;
    bool fourWords = false, metadata = false, indirectResult = false, projection = false;
    bool context = false, errorInput = false, incomingX20 = false;
    std::vector<unsigned> params;
    string declaration(const string &name, const std::map<string, string> &pointers = {}) const {
        auto param = [&](unsigned bits, string arg) {
            return pointers.count(arg) ? pointers.at(arg) + "ptr_" + arg : typeName(bits) + " " + arg;
        };
        string text = (fourWords  ? "struct rm_words4"
                       : metadata ? "struct rm_metadata"
                       : result   ? typeName(result)
                                  : string("void")) +
                      " " + identifier(name) + "(";
        if (projection)
            return text + "void *value, const void *metadata)";
        for (size_t k = 0; k < params.size(); ++k)
            text += (k ? ", " : "") + param(params[k], "a" + std::to_string(k));
        if (context)
            text += (params.empty() ? "" : string(", ")) + param(64, "swiftContext");
        if (errorInput)
            text += string(params.empty() && !context ? "" : ", ") + "uint64_t swiftError";
        if (incomingX20)
            text += string(params.empty() ? "" : ", ") + param(64, "incomingX20");
        if (indirectResult)
            text += string(params.empty() && !context && !errorInput && !incomingX20 ? "" : ", ") +
                    param(64, "resultX8");
        return text +
               (params.empty() && !context && !errorInput && !incomingX20 && !indirectResult ? "void)" : ")");
    }
};
enum class SwiftCall {
    Other,
    Check,
    Cancelled,
    Metadata,
    Shared,
    Executor,
    Observation,
    Mutation,
    ErrorValue,
    Description,
    StringCompare
};
SwiftCall swiftCall(const string &name) {
    if (name == "_$sScTss5NeverORszABRs_rlE17checkCancellationyyKFZ")
        return SwiftCall::Check;
    if (name == "_$sScTss5NeverORszABRs_rlE11isCancelledSbvgZ")
        return SwiftCall::Cancelled;
    if (name == "_$sScMMa")
        return SwiftCall::Metadata;
    if (name == "_$sScM6sharedScMvgZ")
        return SwiftCall::Shared;
    if (name == "_$sScA15unownedExecutorScevgTj")
        return SwiftCall::Executor;
    if (name == "_$s11Observation0A9RegistrarV6access_7keyPathyx_s03KeyE0Cyxq_GtAA10ObservableRzr0_lF")
        return SwiftCall::Observation;
    if (name == "_$s11Observation0A9RegistrarV12withMutation2of7keyPath_q0_x_s03KeyG0Cyxq_Gq0_"
                "yKXEtKAA10ObservableRzr1_lF")
        return SwiftCall::Mutation;
    if (name == "_swift_getErrorValue")
        return SwiftCall::ErrorValue;
    if (name == "_$ss5ErrorP10FoundationE20localizedDescriptionSSvg")
        return SwiftCall::Description;
    if (name == "_$ss27_stringCompareWithSmolCheck__9expectingSbs11_StringGutsV_ADs01_G16ComparisonResultOtF")
        return SwiftCall::StringCompare;
    return SwiftCall::Other;
}
// Describe the consumer only when the branch immediately tests the
// correct return register. Subsequent instructions may overwrite it.
struct CancellationSite {
    uint32_t site;
    bool throws;
    uint64_t target = 0;
    string condition;
};
std::vector<CancellationSite> cancellationSites(const Image &im, const Body &body) {
    std::vector<CancellationSite> sites;
    if (im.arm32 || im.intel)
        return sites;
    for (size_t k = 0; k < body.size(); k++) {
        const auto &i = body[k];
        if (i.op != "bl" || !im.stubs.count(i.target))
            continue;
        auto call = swiftCall(im.stubs.at(i.target));
        if (call != SwiftCall::Check && call != SwiftCall::Cancelled)
            continue;
        CancellationSite site{i.site, call == SwiftCall::Check, 0, {}};
        if (k + 1 < body.size()) {
            const auto &branch = body[k + 1];
            auto a = operands(branch.args);
            bool zero = branch.op == "cbz" || branch.op == "tbz";
            if (site.throws && a.size() == 2 && a[0] == "x21" && (branch.op == "cbz" || branch.op == "cbnz"))
                site.condition = zero ? "no_error" : "error";
            if (!site.throws && a.size() == 3 && a[0] == "w0" && a[1] == "#0" &&
                (branch.op == "tbz" || branch.op == "tbnz"))
                site.condition = zero ? "not_cancelled" : "cancelled";
            if (!site.condition.empty() && !number(a.back(), site.target, 16))
                site.condition.clear();
        }
        sites.push_back(site);
    }
    return sites;
}

// Swift's lazy witness cache calls a metadata accessor only on a miss.
// Recognize the complete data flow, including the skip over the release
// store. A lone indirect call supplies no evidence of this signature.
bool witnessCache(const Image &image, const Body &body, size_t load) {
    if (!load || load + 9 >= body.size())
        return false;
    auto is = [&](size_t n, const char *op, const string &args) {
        return body[load + n].op == op && body[load + n].args == args;
    };
    const auto &save = body[load - 1];
    auto cache = operands(save.args), descriptor = operands(body[load + 2].args);
    auto saved = [](const string &reg) { return reg.starts_with("x") && gpr(reg) >= 19 && gpr(reg) <= 28; };
    if (save.op != "mov" || cache.size() != 2 || !saved(cache[0]) || cache[1] != "x0" ||
        body[load + 2].op != "mov" || descriptor.size() != 2 || !saved(descriptor[0]) ||
        descriptor[0] == cache[0] || descriptor[1] != "x2")
        return false;
    auto branch = operands(body[load + 1].args);
    uint64_t target;
    const auto &call = body[load + 7];
    return is(0, "ldr", "x0, [x0]") && body[load + 1].op == "cbnz" && branch.size() == 2 &&
           branch[0] == "x0" && number(branch[1], target, 16) &&
           target == image.imageBase + body[load + 9].site && is(3, "mov", "w0, #0xff") &&
           is(4, "blr", "x1") && is(5, "mov", "x1, x0") && is(6, "mov", "x0, " + descriptor[0]) &&
           call.op == "bl" && image.stubs.count(call.target) &&
           image.stubs.at(call.target) == "_swift_getWitnessTable" && is(8, "stlr", "x0, [" + cache[0] + "]");
}

// A fixed witness cache either loads metadata directly or requests it
// from a local accessor. Verify both the hit and publication addresses.
bool staticWitnessCache(const Image &image, const Body &body, uint64_t &slot) {
    if (body.size() != 16 && body.size() != 17)
        return false;
    const size_t call = body.size() - 6;
    if (body[1].op != "ldr" || !body[1].args.starts_with("x0, ") || body[2].op != "cbz" ||
        !body[3].returns() || body[4].op != "stp" || body[5].op != "mov" || body[5].args != "x29, sp" ||
        body[call].op != "bl" || !image.stubs.count(body[call].target) ||
        image.stubs.at(body[call].target) != "_swift_getWitnessTable" || body[call + 3].op != "stlr" ||
        body[call + 4].op != "ldp" || !body.back().returns())
        return false;
    auto branch = operands(body[2].args);
    uint64_t miss, written, unused;
    if (branch.size() != 2 || branch[0] != "x0" || !number(branch[1], miss, 16) ||
        miss != image.imageBase + body[4].site || !pageAddress(body[0], body[1], slot) || slot % 8)
        return false;
    auto materializes = [&](size_t index, const string &reg, uint64_t &address) {
        return body[index].args.starts_with(reg + ", ") && body[index + 1].op == "add" &&
               body[index + 1].args.starts_with(reg + ", ") &&
               pageAddress(body[index], body[index + 1], address);
    };
    auto base = operands(body[call + 2].args);
    if (base.empty() || !base[0].starts_with("x") || gpr(base[0]) <= 1 || gpr(base[0]) >= 29 ||
        body[call + 3].args != "x0, [" + base[0] + "]" || !materializes(call + 1, base[0], written) ||
        slot != written)
        return false;
    if (call == 10)
        return materializes(6, "x0", unused) && materializes(8, "x1", unused);
    return body[6].op == "mov" && body[6].args == "w0, #0xff" && body[7].op == "bl" &&
           image.functions.count(body[7].target) && body[8].op == "mov" && body[8].args == "x1, x0" &&
           materializes(9, "x0", unused);
}

// Register widths and fixed field offsets are evidence, not source-level
// type names. Record only inputs whose original value is still live.
bool fieldAddress(const std::vector<string> &a, size_t n, string &base, uint64_t &offset) {
    if (a.size() <= n || !a[n].starts_with("[x") || !a.back().ends_with("]"))
        return false;
    base = a[n].substr(1);
    offset = 0;
    if (a.size() == n + 1)
        base.pop_back();
    else if (a.size() != n + 2 || !unsignedImmediate(a.back().substr(0, a.back().size() - 1), offset) ||
             offset > 65535)
        return false;
    return gpr(base) < 31;
}
// AArch64 register-offset addressing extends before scaling. Keep the
// addition unsigned so a negative signed index wraps at the address width.
struct RegisterOffset {
    string base, index, extension;
    unsigned shift = 0;
    bool parse(const std::vector<string> &a) {
        if ((a.size() != 3 && a.size() != 4) || !a[1].starts_with("[x") || !a.back().ends_with("]"))
            return false;
        base = a[1].substr(1);
        index = a[2];
        if (a.size() == 3)
            index.pop_back();
        if (gpr(base) >= 31 || gpr(index) >= 31)
            return false;
        if (a.size() == 3)
            return index.starts_with("x");
        auto mod = a[3].substr(0, a[3].size() - 1);
        auto pos = mod.find(' ');
        extension = mod.substr(0, pos);
        if (index.starts_with("w") ? extension != "uxtw" && extension != "sxtw"
                                   : extension != "lsl" && extension != "sxtx")
            return false;
        if (pos == string::npos)
            return extension != "lsl";
        uint64_t n;
        if (!unsignedImmediate(mod.substr(pos + 1), n) || n > 4)
            return false;
        shift = unsigned(n);
        return true;
    }
    string displacement(const string &value) const {
        string x =
            extension == "sxtw" ? "(uint64_t)(int64_t)(int32_t)(" + value + ")" : "(uint64_t)(" + value + ")";
        return shift ? "(" + x + " << " + std::to_string(shift) + ")" : x;
    }
};
// Keep only pointer origins on which all incoming paths agree. Collect
// accesses after convergence so an early visit cannot leave a stale field.
struct TypeFacts {
    struct NamedField {
        string type, name;
        uint32_t span, metadata;
    };
    std::map<std::pair<unsigned, unsigned>, NamedField> named;
    Notes annotations;
    struct Contract {
        uint32_t descriptor;
        unsigned slot;
    };
    std::map<uint32_t, Contract> contracts;
    std::map<uint32_t, std::map<unsigned, NamedField>> fields;
    std::map<unsigned, string> sources;
    string swiftArguments = "[]";
    bool bind(const Image &im, const Body &body, const std::map<unsigned, string> &arguments) {
        if (im.format != "Mach-O" || im.intel || im.arm32)
            return arguments.empty();
        SwiftWitnesses entries;
        SwiftReflection swift{im};
        auto fixed = structLayouts(swift, &entries);
        std::set<uint32_t> relevant;
        auto consider = [&](uint32_t fn) {
            auto it = entries.find(fn);
            if (it == entries.end() || it->second.size() != 1)
                return;
            auto [desc, slot] = *it->second.begin();
            if (!slot || !fixed.count(desc))
                return;
            contracts[fn] = {desc, slot};
            relevant.insert(desc);
        };
        consider(body.front().site);
        for (const auto &i : body)
            if (i.target)
                consider(i.target);
        if (arguments.empty() && relevant.empty())
            return true;
        std::map<unsigned, string> requested = arguments;
        for (auto &[reg, name] : requested) {
            if (name.starts_with("@")) {
                uint64_t r;
                if (!number(name.substr(1), r, 16) || r > UINT32_MAX)
                    return false;
                name = "@" + hex(r);
            }
        }
        std::map<unsigned, std::vector<uint32_t>> matches;
        swift.types([&](const SwiftDescriptor &t) {
            for (auto &[reg, name] : requested) {
                if (name == t.qualified || name == "@" + hex(t.rva)) {
                    matches[reg].push_back(t.rva);
                    relevant.insert(t.rva);
                }
            }
            if (!relevant.count(t.rva) || !fixed.count(t.rva))
                return;
            auto &layout = fixed.at(t.rva);
            swift.fields(t, [&](unsigned ordinal, const string &field, unsigned) {
                auto start = layout.offsets.at(ordinal);
                auto end = ordinal + 1 < layout.offsets.size() ? layout.offsets[ordinal + 1] : layout.size;
                fields[t.rva][start] = {t.qualified, field, end - start, layout.metadata};
            });
        });
        for (auto &[reg, name] : requested) {
            if (matches[reg].size() != 1 || !fields.count(matches[reg].front()))
                return false;
            sources[reg] = "--swift-type";
            for (auto &[off, f] : fields.at(matches[reg].front()))
                named[{reg, off}] = f;
        }
        return true;
    }
    const NamedField *lookup(unsigned arg, unsigned off, unsigned width) const {
        auto it = named.find({arg, off});
        return it != named.end() && width <= it->second.span ? &it->second : nullptr;
    }
    struct Field {
        bool load = false, store = false;
    };
    using Layout = std::map<std::pair<unsigned, unsigned>, Field>;
    std::map<unsigned, Layout> layouts;
    string hints, json = "[]", indexed = "[";
    static string argument(unsigned reg) {
        return reg == 8    ? "resultX8"
               : reg == 22 ? "swiftContext"
               : reg == 20 ? "incomingX20"
                           : "a" + std::to_string(reg);
    }
    std::map<string, string> pointers;
    string definitions, aliases, signature;
    void analyze(const Image &im, const Body &body, const Signature *sig) {
        if (im.arm32 || im.intel || body.empty() || body.size() > 8192) {
            indexed = "[]";
            return;
        }
        using Origin = std::pair<unsigned, int64_t>;
        using State = std::map<unsigned, Origin>;
        std::map<size_t, State> inputs;
        std::vector<size_t> work{0};
        for (unsigned j = 0; j < 8; ++j)
            inputs[0][j] = {j, 0};
        if (swiftFrame(body))
            inputs[0][22] = {22, 0};
        if (sig && sig->indirectResult)
            inputs[0][8] = {8, 0};
        if (sig && sig->incomingX20)
            inputs[0][20] = {20, 0};
        auto edge = [&](size_t k, const State &state) {
            if (k >= body.size())
                return;
            auto [it, first] = inputs.emplace(k, state);
            if (first || std::erase_if(it->second, [&](const auto &v) {
                    auto src = state.find(v.first);
                    return src == state.end() || src->second != v.second;
                }))
                work.push_back(k);
        };
        while (!work.empty()) {
            size_t k = work.back();
            work.pop_back();
            State state = inputs.at(k);
            const auto &i = body[k];
            auto &op = i.op;
            if (i.returns() || i.tail || op == "br" || op == "brk")
                continue;
            auto a = operands(i.args);
            if (op == "b" || op.starts_with("b.") || op == "cbz" || op == "cbnz" || op == "tbz" ||
                op == "tbnz") {
                uint64_t va, first = im.imageBase + body.front().site;
                if (!a.empty() && number(a.back(), va, 16) && va >= first && (va - first) % 4 == 0)
                    edge((va - first) / 4, state);
                if (op == "b")
                    continue;
            } else if (op == "bl" || op.starts_with("blr")) {
                for (unsigned j = 0; j <= 18; ++j)
                    state.erase(j);
            } else if (!a.empty() && op != "cmp" && op != "ccmp" && op != "tst" && op != "cmn") {
                unsigned dst = gpr(a[0]);
                uint64_t imm = 0;
                if (a[0].starts_with("x") &&
                    ((op == "mov" && a.size() == 2) || ((op == "add" || op == "sub") && a.size() == 3 &&
                                                        unsignedImmediate(a[2], imm) && imm <= 65535)) &&
                    a[1].starts_with("x") && state.count(gpr(a[1]))) {
                    auto [base, off] = state.at(gpr(a[1]));
                    state[dst] = {base, off + (op == "sub" ? -int64_t(imm) : int64_t(imm))};
                } else if (!op.starts_with("st")) {
                    state.erase(dst);
                    if (op == "ldp" && a.size() > 1)
                        state.erase(gpr(a[1]));
                }
                if ((op.starts_with("ld") || op.starts_with("st")) && !a.back().ends_with("]"))
                    for (auto &operand : a)
                        if (operand.starts_with("[x")) {
                            auto reg = operand.substr(1);
                            if (reg.ends_with("]"))
                                reg.pop_back();
                            state.erase(gpr(reg));
                        }
            }
            edge(k + 1, state);
        }
        // Infer only from exact argument origins after all predecessor states
        // have converged. A subobject pointer cannot identify its parent.
        std::map<unsigned, std::map<uint32_t, string>> candidates;
        auto observe = [&](uint32_t fn, uint32_t site, const State &state, bool direct) {
            if (!contracts.count(fn))
                return;
            auto [desc, slot] = contracts.at(fn);
            if (!fields.count(desc))
                return;
            unsigned arity = slot >= 2 && slot <= 5 ? 2 : 1;
            string source = string(direct ? "Swift witness " : "Swift witness call ") + witnessRoles[slot] +
                            " at " + hex(im.imageBase + site);
            annotations[site].push_back({fields.at(desc).begin()->second.type + "." + witnessRoles[slot],
                                         "Swift value witness table"});
            for (unsigned reg = 0; reg < arity; ++reg) {
                auto it = state.find(reg);
                if (it == state.end() || it->second.second || it->second.first >= 8)
                    continue;
                candidates[it->second.first].try_emplace(desc, source);
            }
        };
        observe(body.front().site, body.front().site, inputs.at(0), true);
        for (const auto &[k, state] : inputs) {
            auto &i = body[k];
            if (i.target && (i.op == "bl" || i.tail))
                observe(i.target, i.site, state, false);
        }
        for (auto &[reg, choices] : candidates) {
            if (choices.size() != 1 || sources.count(reg))
                continue;
            auto &[desc, source] = *choices.begin();
            sources[reg] = source;
            for (auto &[off, f] : fields.at(desc))
                named[{reg, off}] = f;
        }
        swiftArguments = "[";
        for (auto &[reg, source] : sources) {
            const auto &f = named.lower_bound({reg, 0})->second;
            layouts.try_emplace(reg);
            hints += "// " + argument(reg) + " points to " + identifier(f.type) + " (" + source + ")\n";
            if (swiftArguments.size() > 1)
                swiftArguments += ",";
            swiftArguments += "{\"base\":" + quote(argument(reg)) + ",\"swift_type\":" + quote(f.type) +
                              ",\"metadata_rva\":" + quote(hex(f.metadata)) + ",\"source\":" + quote(source) +
                              "}";
        }
        swiftArguments += "]";
        for (auto &[k, state] : inputs) {
            auto &i = body[k];
            auto &op = i.op;
            bool store = op == "str" || op == "strb" || op == "strh" || op == "stur" || op == "sturb" ||
                         op == "sturh" || op == "stp" || op == "stlr";
            if (!store && op != "ldr" && op != "ldrb" && op != "ldrh" && op != "ldur" && op != "ldurb" &&
                op != "ldurh" && op != "ldp" && op != "ldar")
                continue;
            auto a = operands(i.args);
            unsigned n = (op == "ldp" || op == "stp") ? 2 : 1;
            string base;
            uint64_t imm;
            RegisterOffset dynamic;
            bool indexedAddress = n == 1 && dynamic.parse(a);
            imm = 0;
            if (indexedAddress)
                base = dynamic.base;
            if ((!indexedAddress && !fieldAddress(a, n, base, imm)) || !state.count(gpr(base)))
                continue;
            auto [arg, offset] = state.at(gpr(base));
            offset += int64_t(imm);
            if (offset < 0 || offset > 65535)
                continue;
            unsigned bytes = op.ends_with("b")       ? 1
                             : op.ends_with("h")     ? 2
                             : a[0].starts_with("q") ? 16
                             : a[0].starts_with("x") ? 8
                             : a[0].starts_with("w") ? 4
                                                     : 0;
            if (!bytes)
                continue;
            if (indexedAddress) {
                layouts.try_emplace(arg);
                if (indexed.size() > 1)
                    indexed += ",";
                indexed +=
                    "{\"site\":" + quote(hex(im.imageBase + i.site)) + ",\"base\":" + quote(argument(arg)) +
                    ",\"displacement\":" + std::to_string(offset) + ",\"index\":" + quote(dynamic.index) +
                    ",\"extension\":" + quote(dynamic.extension) +
                    ",\"scale\":" + std::to_string(1u << dynamic.shift) +
                    ",\"bytes\":" + std::to_string(bytes) + ",\"access\":" + quote(store ? "write" : "read") +
                    "}";
                continue;
            }
            for (unsigned j = 0; j < n; ++j) {
                auto start = unsigned(offset) + j * bytes;
                if (auto f = lookup(arg, start, bytes))
                    annotations[i.site].push_back(
                        {f->type + "." + f->name, sources.at(arg) + " " + argument(arg) + ", metadata " +
                                                      hex(im.imageBase + f->metadata)});
                auto &field = layouts[arg][{start, bytes}];
                (store ? field.store : field.load) = true;
            }
        }
        json = "[";
        for (auto &[reg, layout] : layouts) {
            string arg = argument(reg);
            string tag = "struct rm_" + hex(body.front().site).substr(2) + "_" + arg;
            if (sources.count(reg))
                tag += "_" + identifier(named.lower_bound({reg, 0})->second.type);
            string members;
            unsigned end = 0;
            for (auto it = layout.begin(); it != layout.end();) {
                unsigned start = it->first.first;
                if (start > end)
                    members +=
                        "    uint8_t pad_" + std::to_string(end) + "[" + std::to_string(start - end) + "];\n";
                auto first = it;
                end = start;
                do {
                    auto [off, width] = it->first;
                    end = std::max(end, off + width);
                    ++it;
                } while (it != layout.end() && it->first.first < end);
                bool overlap = std::next(first) != it;
                string member = "field_" + hex(start).substr(2);
                for (auto f = first; f != it; ++f) {
                    auto [off, width] = f->first;
                    auto &use = f->second;
                    string type = width == 16 ? "uint8_t[16]" : "uint" + std::to_string(width * 8) + "_t";
                    auto namedField = lookup(reg, off, width);
                    if (namedField && !overlap)
                        member += "_" + identifier(namedField->name);
                    string access = use.store ? (use.load ? "read_write" : "write") : "read";
                    hints += "// Inferred x" + std::to_string(reg) + " + " + hex(off) + ": " + type + " (" +
                             access + ")\n";
                    if (namedField)
                        hints += "// " + sources.at(reg) + " " + arg + " + " + hex(off) + " = " +
                                 identifier(namedField->type) + "." + identifier(namedField->name) + "\n";
                    if (json.size() > 1)
                        json += ",";
                    json += "{\"base\":" + quote(arg) + ",\"offset\":" + std::to_string(off) +
                            ",\"bytes\":" + std::to_string(width) + ",\"type\":" + quote(type) +
                            (namedField ? ",\"swift_type\":" + quote(namedField->type) +
                                              ",\"swift_field\":" + quote(namedField->name) +
                                              ",\"metadata_rva\":" + quote(hex(namedField->metadata))
                                        : "") +
                            ",\"access\":" + quote(access) + ",\"overlap\":" + (overlap ? "true" : "false") +
                            "}";
                    if (!overlap && width != 16)
                        members += "    " + type + " " + member + ";\n";
                }
                if (overlap || end - start == 16)
                    members += "    uint8_t " + member + "[" + std::to_string(end - start) + "];\n";
            }
            if (!sig || (reg < 8 && (reg >= sig->params.size() || sig->params[reg] != 64)) ||
                (reg == 22 && !sig->context))
                continue;
            if (layout.empty() && sources.count(reg)) {
                // Forwarding an argument establishes no local member accesses.
                definitions += tag + ";\n";
                pointers[arg] = tag + " *";
            } else if (layout.empty())
                pointers[arg] = "uint8_t *";
            else {
                definitions += "#pragma pack(push, 1)\n" + tag + " {\n" + members + "};\n#pragma pack(pop)\n";
                pointers[arg] = tag + " *";
            }
            aliases += "    uint64_t " + arg + " = (uintptr_t)ptr_" + arg + ";\n";
        }
        indexed += "]";
        json += "]";
    }
};

string functionHeader(const Image &image, const Body &body, const Signature &sig, TypeFacts *types) {
    string name = nameOf(image, body.front().site);
    if (!types)
        return sig.declaration(name) + "\n{\n";
    types->analyze(image, body, &sig);
    types->signature = sig.declaration(name, types->pointers);
    return types->definitions + types->signature + "\n{\n" + types->aliases;
}

// GUI line maps are sparse. Preserve exact statement origins and leave
// declarations and ambiguous lines unmapped.
using SourceLines = std::map<string, std::set<uint32_t>>;
string trimmedLine(const string &text) {
    auto pos = text.find_first_not_of(" \t");
    return pos == string::npos ? "" : text.substr(pos);
}
struct RecordLines {
    SourceLines *map;
    const string &text;
    size_t start;
    uint32_t site;
    ~RecordLines() {
        if (!map)
            return;
        for (size_t pos = start; pos < text.size();) {
            size_t end = text.find('\n', pos);
            string line = trimmedLine(text.substr(pos, end - pos));
            if (!line.empty() && line != "}" && !line.starts_with("} else"))
                (*map)[line].insert(site);
            if (end == string::npos)
                break;
            pos = end + 1;
        }
    }
};

// Swift enum value witnesses follow eight function pointers, size, stride,
// and the flags/extra-inhabitant word. Confirm the enum metadata points
// back to this table before assigning a type to an otherwise bare RET.
bool enumProjection(const Image &im, uint32_t r) {
    if (im.format != "Mach-O" || im.arm32 || im.intel || !im.functions.count(r))
        return false;
    for (auto &s : im.sections) {
        if (s.name != "__const" || s.segment == "__TEXT" || !s.file.bytes)
            continue;
        auto word = [&](size_t offset) {
            uint64_t v;
            memcpy(&v, im.d.data() + s.file.offset + offset, 8);
            return v;
        };
        // Plain linked VAs and unauthenticated DYLD_CHAINED_PTR_64_OFFSET
        // rebases. A bind is not a local function reference.
        auto local = [&](uint64_t v) { return localPointer(im, v); };
        for (size_t p = 0; p + 17 * 8 <= s.file.bytes; p += 8) {
            if (local(word(p + 12 * 8)) != r || word(p + 16 * 8) != 0x201 ||
                local(word(p + 15 * 8)) != s.rva + p || !(word(p + 10 * 8) & 0x200000))
                continue;
            uint64_t size = word(p + 64), stride = word(p + 72), mask = word(p + 80) & 255;
            if (!stride || size > stride || (mask & (mask + 1)) || (stride & mask) || stride - size > mask)
                continue;
            bool valid = true;
            for (unsigned j : {0, 1, 2, 3, 4, 5, 6, 7, 11, 13}) {
                auto target = local(word(p + 8 * j));
                if (target > UINT32_MAX || !im.functions.count(uint32_t(target)) ||
                    !im.region(uint32_t(target)).bytes)
                    valid = false;
            }
            if (valid)
                return true;
        }
    }
    return false;
}

// Look for a function address passed as the closure argument of a known
// Observation call. Check the decoded basic block, including x2 clobbers.
bool mutationBody(const Decoder &dec, uint32_t r) {
    const auto &im = dec.pe;
    if (im.format != "Mach-O" || im.arm32 || im.intel)
        return false;
    std::set<uint32_t> calls;
    for (auto &[site, name] : im.stubs)
        if (swiftCall(name) == SwiftCall::Mutation)
            calls.insert(site);
    if (calls.empty())
        return false;
    for (auto &[start, region] : im.code) {
        for (size_t pos = 0; pos + 4 <= region.bytes; pos += 4) {
            uint32_t op;
            memcpy(&op, im.d.data() + region.offset + pos, 4);
            // Filter BL encodings before decoding the argument setup.
            if ((op & 0xfc000000u) != 0x94000000u)
                continue;
            uint32_t site = start + pos;
            uint32_t displacement = (op & 0x03ffffffu) << 2;
            if (displacement & 0x08000000u)
                displacement |= 0xf0000000u;
            if (!calls.count(site + displacement))
                continue;
            auto owner = im.functions.upper_bound(site);
            if (owner == im.functions.begin())
                continue;
            uint32_t begin = std::max(std::prev(owner)->first, site - std::min(site, 64u));
            Body code;
            if (!dec.decode(begin, site - begin + 4, [&](const Instruction &i) { code.push_back(i); }) ||
                code.empty() || code.back().site != site)
                continue;
            for (size_t k = code.size() - 1; k > 0;) {
                auto &i = code[--k];
                uint64_t addr;
                if (i.args.starts_with("x2, ") &&
                    ((i.op == "adr" && number(i.args.substr(4), addr, 16)) ||
                     (k && i.op == "add" && pageAddress(code[k - 1], i, addr))) &&
                    addr == im.imageBase + r)
                    return true;
                if (i.op != "add" && i.op != "mov" && i.op != "adrp" && i.op != "ldr" && i.op != "adr" &&
                    i.op != "nop")
                    break;
                if (i.args.starts_with("x2, ") || i.args.starts_with("w2, "))
                    break;
            }
        }
    }
    return false;
}

// Recover the inputs of a synchronous Swift observer independently of
// its implementation. Only use this for effect calls. The caller must
// supply self, and the ordinary caller-saved registers die at the call.
bool observerInputs(const Image &im, const Body &code, Signature &out) {
    if (im.format != "Mach-O" || im.arm32 || code.empty() || swiftFrame(code))
        return false;
    bool observation = false;
    for (auto &i : code) {
        auto stub = im.stubs.find(i.target);
        if (stub == im.stubs.end())
            continue;
        auto kind = swiftCall(stub->second);
        observation |= kind == SwiftCall::Observation || kind == SwiftCall::Mutation;
    }
    if (!observation)
        return false;
    // Walk every path to its first ABI boundary. Require explicit uses
    // of self and at most one data argument before those calls.
    struct State {
        size_t pc;
        uint32_t defined;
        bool self;
        auto operator<=>(const State &) const = default;
    };
    std::vector<State> work{{0, 0, false}};
    std::set<State> seen;
    unsigned width = 0;
    bool reached = false;
    while (!work.empty()) {
        auto st = work.back();
        work.pop_back();
        if (st.pc >= code.size() || seen.size() > 128)
            return false;
        if (!seen.insert(st).second)
            continue;
        auto &i = code[st.pc];
        auto a = operands(i.args);
        if (i.op == "bl") {
            if (!st.self || !(st.defined & 1) || !i.target ||
                (!im.stubs.count(i.target) && !im.functions.count(i.target)))
                return false;
            reached = true;
            continue;
        }
        if (i.op.starts_with("b.")) {
            uint64_t va, base = im.imageBase + code.front().site;
            if (!number(i.args, va, 16) || va <= im.imageBase + i.site || (va - base) % 4)
                return false;
            work.push_back({size_t((va - base) / 4), st.defined, st.self});
        } else if ((i.op == "stp" || i.op == "str") && i.args.find("[sp") != string::npos) {
            if (a.empty() || gpr(a[0]) < 19 || (i.op == "stp" && (a.size() < 3 || gpr(a[1]) < 19)))
                return false;
        } else if (i.op == "mov" || i.op == "add" || i.op == "sub" || i.op == "adrp" || i.op == "adr" ||
                   i.op == "and" || i.op == "ldrb" || i.op == "ldr" || i.op == "cmp") {
            if (a.size() < 2)
                return false;
            for (size_t n = i.op == "cmp" ? 0 : 1; n < a.size(); ++n) {
                auto reg = a[n];
                if (reg.starts_with("["))
                    reg.erase(0, 1);
                if (reg.ends_with("]"))
                    reg.pop_back();
                unsigned k = gpr(reg);
                if (k == 31) {
                    if ((i.op == "adrp" && reg.starts_with("0x")) || reg == "sp" || reg == "xzr" ||
                        reg == "wzr" || reg.starts_with("#") || reg == "uxtb" || reg == "uxth")
                        continue;
                    return false;
                }
                if (st.defined & (1u << k))
                    continue;
                if (k == 20 && reg == "x20")
                    st.self = true;
                else if (k == 0)
                    width = std::max(width, reg == "w0" ? 32u : 64u);
                else
                    return false;
            }
            if (i.op != "cmp")
                st.defined |= 1u << gpr(a[0]);
        } else
            return false;
        ++st.pc;
        work.push_back(st);
    }
    if (!reached)
        return false;
    out.incomingX20 = true;
    if (width)
        out.params = {width};
    return true;
}

// Swift error-register preservation sometimes uses a saved GPR instead
// of a stack slot. Do not interpret a pure save/restore as a data input.
std::pair<size_t, size_t> errorSave(const Body &body) {
    for (size_t pc = 0; pc < body.size(); ++pc) {
        auto a = operands(body[pc].args);
        if (body[pc].op != "mov" || a.size() != 2 || a[1] != "x21" || gpr(a[0]) < 19 || gpr(a[0]) > 28 ||
            a[0] == "x21")
            continue;
        for (size_t j = pc + 1; j < body.size(); ++j) {
            const auto &i = body[j];
            if (i.op == "mov" && i.args == "x21, " + a[0])
                return {pc, j};
            if (i.op.starts_with("b.") || i.op == "b" || i.op.starts_with("cb") || i.op.starts_with("tb") ||
                i.returns() || i.args.find(a[0]) != string::npos ||
                i.args.find("w" + a[0].substr(1)) != string::npos || i.args.find("x21") != string::npos ||
                i.args.find("w21") != string::npos)
                break;
        }
    }
    return {body.size(), body.size()};
}

// A bounded scan can call helpers on each iteration. Recognize only a
// straight-line body with exits and one loop-carried counter. All other
// registers read before a definition must survive the back edge.
struct CountedLoop {
    size_t header;
    unsigned counter;
    string variable;
};
std::map<size_t, CountedLoop> countedLoops(const Image &im, const Body &body) {
    std::map<size_t, CountedLoop> loops;
    for (size_t k = 3; k < body.size(); ++k) {
        uint64_t va;
        if (body[k].op != "b.ne" || body[k - 1].op != "cmp" || body[k - 2].op != "add" ||
            !number(body[k].args, va, 16) || va < im.imageBase + body.front().site ||
            va >= im.imageBase + body[k - 2].site || va % 4)
            continue;
        size_t first = (va - im.imageBase - body.front().site) / 4;
        auto step = operands(body[k - 2].args), cmp = operands(body[k - 1].args);
        if (first >= k || k - first > 128 || step.size() != 3 || step[0] != step[1] || step[2] != "#1" ||
            !step[0].starts_with("x") || gpr(step[0]) < 19 || gpr(step[0]) > 28 || cmp.size() != 2 ||
            (cmp[0] != step[0] && cmp[1] != step[0]))
            continue;
        unsigned counter = gpr(step[0]);
        uint32_t live = 0, written = 0;
        bool valid = true, flags = false;
        for (size_t j = first; j < k; ++j) {
            auto &i = body[j];
            auto a = operands(i.args);
            if (i.op.starts_with("b.")) {
                uint64_t dest;
                if (!flags || !number(i.args, dest, 16) || dest <= im.imageBase + body[k].site) {
                    valid = false;
                    break;
                }
                continue;
            }
            if (i.op == "bl") {
                auto stub = im.stubs.find(i.target);
                if (stub == im.stubs.end()) {
                    valid = false;
                    break;
                }
                auto &s = stub->second;
                unsigned inputs = 0;
                if (swiftCall(s) == SwiftCall::Observation)
                    inputs = 7u | (1u << 20);
                else if (s == "_swift_release" || s == "_swift_getKeyPath")
                    inputs = 1;
                else if (swiftCall(s) != SwiftCall::Cancelled) {
                    valid = false;
                    break;
                }
                live |= inputs & ~written;
                written |= (1u << 19) - 1;
                flags = false;
                continue;
            }
            if (a.size() < 2 || (i.op != "add" && i.op != "mov" && i.op != "cmp" && i.op != "ldr" &&
                                 i.op != "ldrb" && i.op != "ldrh")) {
                valid = false;
                break;
            }
            for (size_t n = i.op == "cmp" ? 0 : 1; n < a.size(); ++n) {
                auto v = a[n];
                if (v.starts_with("["))
                    v.erase(0, 1);
                if (v.ends_with("]"))
                    v.pop_back();
                if (gpr(v) < 31)
                    live |= (1u << gpr(v)) & ~written;
            }
            if (i.op == "cmp")
                flags = true;
            else {
                auto dst = gpr(a[0]);
                if (dst > 28 || (dst == counter && j != k - 2)) {
                    valid = false;
                    break;
                }
                written |= 1u << dst;
            }
        }
        if (valid && (live & written) == (1u << counter))
            loops.emplace(k, CountedLoop{first, counter, {}});
    }
    return loops;
}

// Objective-C selector stubs load the selector into x1, then tail-call
// objc_msgSend through the import table. Check both references before
// attaching any ABI model to the call.
const string *slotImport(const Image &im, uint64_t va) {
    if (va < im.imageBase || va - im.imageBase > UINT32_MAX)
        return nullptr;
    auto it = im.importSlots.find(uint32_t(va - im.imageBase));
    return it == im.importSlots.end() ? nullptr : &it->second;
}
string selectorStub(const Decoder &dec, uint32_t r) {
    const auto &im = dec.pe;
    if (im.format != "Mach-O" || im.arm32 || im.intel)
        return {};
    auto section = sectionAt(im, r);
    if (!section || section->name != "__objc_stubs" || section->size - (r - section->rva) < 20)
        return {};
    Body code;
    if (!dec.decode(r, 20, [&](const Instruction &i) { code.push_back(i); }) || code.size() != 5)
        return {};
    uint64_t sel, slot;
    if (!code[0].args.starts_with("x1, ") || code[1].op != "ldr" || !code[1].args.starts_with("x1, ") ||
        !pageAddress(code[0], code[1], sel) || sel < im.imageBase || sel - im.imageBase > UINT32_MAX ||
        sel % 8 || !code[2].args.starts_with("x16, ") || code[3].op != "ldr" ||
        !code[3].args.starts_with("x16, ") || !pageAddress(code[2], code[3], slot) || code[4].op != "br" ||
        code[4].args != "x16")
        return {};
    auto dispatch = slotImport(im, slot);
    if (!dispatch || *dispatch != "_objc_msgSend")
        return {};
    uint32_t ref = uint32_t(sel - im.imageBase);
    auto refs = sectionAt(im, ref);
    if (!refs || refs->name != "__objc_selrefs" || refs->file.bytes < 8 ||
        ref - refs->rva > refs->file.bytes - 8)
        return {};
    uint64_t ptr;
    memcpy(&ptr, im.d.data() + refs->file.offset + (ref - refs->rva), 8);
    ptr = localPointer(im, ptr);
    if (ptr > UINT32_MAX)
        return {};
    uint32_t name = uint32_t(ptr);
    auto names = sectionAt(im, name);
    if (!names || names->name != "__objc_methname" || name - names->rva >= names->file.bytes)
        return {};
    auto start = reinterpret_cast<const char *>(im.d.data() + names->file.offset + (name - names->rva));
    size_t limit = std::min<size_t>(names->file.bytes - (name - names->rva), 512);
    auto end = static_cast<const char *>(memchr(start, 0, limit));
    return end ? string(start, end) : string{};
}

struct Lifter {
    TypeFacts *types = nullptr;
    SourceLines *sources = nullptr;
    const Decoder &dec;
    std::map<uint32_t, Signature> signatures;
    std::map<uint32_t, string> selectors;
    std::set<uint32_t> active;
    string reason;
    uint32_t failed = 0;
    std::vector<std::pair<uint32_t, uint32_t>> failureCalls;
    bool unknown = false;
    bool allowObservers = false;
    std::set<uint32_t> observers, setters;
    std::map<uint32_t, uint32_t> inferredCalls;
    size_t budget = 32768;
    explicit Lifter(const Decoder &d) : dec(d) {}
    bool lift(uint32_t r, const Body &body, string &output, bool expand = false, bool suppliedX20 = false) {
        failed = r;
        if (active.size() >= 16 || !active.insert(r).second || body.size() > budget) {
            reason = "recursive or oversized call chain";
            return false;
        }
        budget -= body.size();
        bool arm32 = dec.pe.arm32;
        Signature sig;
        if (body.size() == 1 && body.front().op == "ret" && body.front().args.empty() &&
            enumProjection(dec.pe, r)) {
            sig.projection = true;
            sig.params = {64, 64};
            signatures[r] = sig;
            active.erase(r);
            output = "// Swift enum value witness: destructiveProjectEnumData\n" +
                     functionHeader(dec.pe, body, sig, active.empty() ? types : nullptr) + "    return;\n}\n";
            return true;
        }
        std::map<unsigned, Value> regs;
        std::map<int64_t, Value> slots;
        int64_t fpDepth = -1;
        bool dynamicFrame = false;
        bool tagged = false, writesMemory = false;
        const bool async = !arm32 && swiftFrame(body);
        // Synchronous Swift uses x20 for an implicit input. Stripped leaf
        // functions can also establish this through a caller's explicit
        // assignment. Keep the register name since the source type is unknown.
        const bool closure = !async && std::any_of(body.begin(), body.end(), [](const auto &i) {
            return i.args.find("[x20") != string::npos;
        }) && !suppliedX20 && std::none_of(body.begin(), body.end(), [&](const auto &i) {
            return dec.pe.stubs.count(i.target);
        }) && mutationBody(dec, r);
        const bool canReadX20 =
            !arm32 && !async && dec.pe.format == "Mach-O" &&
            (closure || suppliedX20 || nameOf(dec.pe, r).starts_with("_$s") ||
             std::any_of(body.begin(), body.end(), [&](const Instruction &i) {
                 auto stub = dec.pe.stubs.find(i.target);
                 return stub != dec.pe.stubs.end() &&
                        (stub->second.starts_with("_swift_") || stub->second.starts_with("_$s"));
             }));
        auto preserved = closure ? errorSave(body) : std::pair{body.size(), body.size()};
        uint64_t frame = 0, maxFrame = 0;
        const bool addressTaken = !arm32 && std::any_of(body.begin(), body.end(), [](const Instruction &i) {
            if (i.op == "sub" && i.args.starts_with("x") && i.args.find(", x29, #") != string::npos)
                return true;
            return (i.op == "add" || i.op == "mov") && i.args.starts_with("x") &&
                   !i.args.starts_with("x29,") &&
                   (i.args.ends_with(", sp") || i.args.find(", sp, ") != string::npos);
        });
        auto local = [](int64_t off) {
            return "(rm_stack + sizeof rm_stack - " + std::to_string(-off) + ")";
        };
        string statements, prototypes;
        uint64_t witnessSlot = 0;
        // A second lazy witness form calls a local metadata function with
        // two inputs. Lift that function normally and verify its cache store.
        size_t directWitness = body.size();
        if (!arm32 && dec.pe.format == "Mach-O") {
            for (size_t j = 1; j + 10 < body.size(); ++j) {
                auto is = [&](int n, const string &op, const string &args) {
                    return body[j + n].op == op && body[j + n].args == args;
                };
                const auto &call = body[j + 8];
                auto guard = operands(body[j + 1].args);
                uint64_t dest;
                if (is(-1, "mov", "x19, x0") && is(0, "ldr", "x0, [x0]") && body[j + 1].op == "cbnz" &&
                    guard.size() == 2 && guard[0] == "x0" && number(guard[1], dest, 16) &&
                    dest == dec.pe.imageBase + body[j + 10].site && is(2, "mov", "x20, x3") &&
                    is(3, "mov", "x0, x1") && is(4, "mov", "x1, x2") && body[j + 5].op == "bl" &&
                    is(6, "mov", "x1, x0") && is(7, "mov", "x0, x20") && call.op == "bl" &&
                    dec.pe.stubs.count(call.target) &&
                    dec.pe.stubs.at(call.target) == "_swift_getWitnessTable" && is(9, "stlr", "x0, [x19]")) {
                    directWitness = j;
                    prototypes += "#include <stdatomic.h>\nextern uint64_t rm_swift_lookupWitness(uint64_t, "
                                  "uint64_t);\n";
                    break;
                }
            }
        }
        bool fixedCache = !arm32 && staticWitnessCache(dec.pe, body, witnessSlot);
        if (fixedCache)
            prototypes = "#include <stdatomic.h>\n"
                         "extern uint64_t rm_swift_lookupWitness(uint64_t descriptor, uint64_t metadata);\n";
        std::set<uint32_t> declared;
        // A cached metadata response is returned as (pointer, state) in
        // x0/x1. Require both the fast path and a known metadata accessor.
        size_t cacheLoad = body.size();
        uint64_t metadataSlot = 0;
        bool metadataCall = false, updateClass = false;
        if (!arm32 && dec.pe.format == "Mach-O") {
            for (size_t j = 0; j < body.size(); ++j) {
                const auto &i = body[j];
                if (i.op == "bl" && dec.pe.stubs.count(i.target)) {
                    auto &stub = dec.pe.stubs.at(i.target);
                    updateClass |= stub == "_swift_updateClassMetadata2";
                    metadataCall |= stub == "_swift_getSingletonMetadata" || stub == "_$sSqMa";
                }
                if (j && j + 2 < body.size() && i.op == "ldr" && i.args.starts_with("x0, ") &&
                    body[j + 1].op == "cbz" && body[j + 1].args.starts_with("x0, ") &&
                    body[j + 2].op == "mov" && body[j + 2].args == "x1, #0" &&
                    pageAddress(body[j - 1], i, metadataSlot) && metadataSlot % 8 == 0)
                    cacheLoad = j;
            }
        }
        sig.metadata = updateClass || (metadataCall && cacheLoad < body.size());
        // A Swift aggregate can be returned in x0..x3. Require all
        // four explicit moves from saved registers immediately before
        // the sole return epilogue.
        size_t resultStart = body.size();
        if (canReadX20 && std::count_if(body.begin(), body.end(),
                                        [](const auto &i) { return i.returns() || i.tail; }) == 1) {
            auto it = std::find_if(body.begin(), body.end(), [](const auto &i) { return i.returns(); });
            if (it != body.end()) {
                size_t j = it - body.begin();
                while (j && ((body[j - 1].op == "ldp" && body[j - 1].args.find("[sp") != string::npos) ||
                             (body[j - 1].op == "add" && body[j - 1].args.starts_with("sp, sp, "))))
                    --j;
                if (j >= 4) {
                    bool tuple = true;
                    for (unsigned n = 0; n < 4; n++) {
                        auto &ins = body[j - 4 + n];
                        auto a = operands(ins.args);
                        tuple &= ins.op == "mov" && a.size() == 2 && a[0] == "x" + std::to_string(n) &&
                                 gpr(a[1]) >= 19 && gpr(a[1]) <= 28;
                    }
                    if (tuple) {
                        sig.fourWords = true;
                        resultStart = j - 4;
                    }
                }
            }
        }
        bool observed = std::any_of(body.begin(), body.end(), [&](const Instruction &i) {
            auto it = dec.pe.stubs.find(i.target);
            return it != dec.pe.stubs.end() && swiftCall(it->second) == SwiftCall::Observation;
        });
        auto endsInRelease = [&](const Body &code) {
            auto last = std::find_if(code.rbegin(), code.rend(), [](const auto &op) {
                return op.op != "ret" && op.op != "ldp" &&
                       !(op.op == "add" && op.args.starts_with("sp, sp, "));
            });
            return last != code.rend() && last->op == "bl" &&
                   nameOf(dec.pe, last->target) == "_swift_release" &&
                   std::any_of(code.begin(), code.end(), [&](const auto &op) {
                       return dec.pe.stubs.count(op.target) &&
                              swiftCall(dec.pe.stubs.at(op.target)) == SwiftCall::Mutation;
                   });
        };
        const bool mutationSetter = endsInRelease(body);
        const bool hasWordReturn = expand && std::any_of(body.begin(), body.end(), [](const Instruction &j) {
                                       return j.op == "mov" && j.args.starts_with("w0, #");
                                   });
        std::set<string> consumedResults;
        bool usesWords = sig.fourWords;
        bool usesMetadata = sig.metadata;
        if (sig.metadata)
            prototypes += "#include <stdatomic.h>\n";
        bool called = false, done = false, valid = true;
        unsigned temp = 0;
        auto regno = [&](const string &s) -> unsigned {
            if (s.size() < 2 || (arm32 ? s[0] != 'r' : (s[0] != 'w' && s[0] != 'x')))
                return 99;
            uint64_t k;
            if (!number(s.substr(1), k, 10) || k > (arm32 ? 12 : 28))
                return 99;
            return unsigned(k);
        };
        // AAPCS64 reserves x8 for the indirect result location. Only
        // recognize a saved pointer that actually receives a store.
        if (!arm32 && dec.pe.format == "Mach-O") {
            for (size_t j = 0; j < body.size(); ++j) {
                const auto &i = body[j];
                if (i.target || i.op.starts_with("b") || i.returns())
                    break;
                if (i.args.find("x8") == string::npos && i.args.find("w8") == string::npos)
                    continue;
                auto a = operands(i.args);
                if (i.op == "mov" && a.size() == 2 && a[1] == "x8" && gpr(a[0]) >= 19 && gpr(a[0]) <= 28) {
                    for (size_t n = j + 1; n < body.size(); ++n) {
                        auto &use = body[n];
                        auto args = operands(use.args);
                        if (use.op.starts_with("st") && (use.args.ends_with("[" + a[0] + "]") ||
                                                         use.args.find("[" + a[0] + ", ") != string::npos)) {
                            sig.indirectResult = true;
                            break;
                        }
                        if (!args.empty() &&
                            (gpr(args[0]) == gpr(a[0]) ||
                             (use.op == "ldp" && args.size() > 1 && gpr(args[1]) == gpr(a[0]))))
                            break;
                    }
                }
                break;
            }
        }
        auto read = [&](const string &s, unsigned bits) -> string {
            if (s == "wzr" || s == "xzr")
                return bits == 64 ? "0ULL" : "0u";
            if (s.starts_with("#")) {
                if (!arm32 && s.starts_with("#-")) {
                    uint64_t magnitude;
                    if (unsignedImmediate("#" + s.substr(2), magnitude))
                        return hex(bits == 64 ? 0 - magnitude : uint32_t(0 - magnitude)) +
                               (bits == 64 ? "ULL" : "u");
                }
                string lit = s.substr(1);
                uint64_t n;
                if (number(lit, n, lit.starts_with("0x") ? 16 : 10))
                    return lit + (bits == 64 ? "ULL" : "u");
            }
            unsigned k = regno(s);
            if (k == 99) {
                valid = false;
                return "";
            }
            if (regs.count(k))
                return castTo(regs.at(k), bits);
            // An explicit write (including LDP of a closure and its context)
            // overrides the incoming Swift error register.
            if (async && k == 20) {
                sig.errorInput = true;
                return bits == 64 ? "swiftError" : "(uint32_t)swiftError";
            }
            if (canReadX20 && k == 20) {
                sig.incomingX20 = true;
                return bits == 64 ? "incomingX20" : "(uint32_t)incomingX20";
            }
            if (async && k == 22) {
                sig.context = true;
                return bits == 64 ? "swiftContext" : "(uint32_t)swiftContext";
            }
            if (!arm32 && k == 8 && bits == 64 && !called && dec.pe.format == "Mach-O" && sig.indirectResult)
                return "resultX8";
            if (called || k >= (arm32 ? 4u : 8u)) {
                valid = false;
                return "";
            }
            if (sig.params.size() <= k)
                sig.params.resize(k + 1, 32);
            sig.params[k] = std::max(sig.params[k], bits);
            // Keep earlier narrow reads narrow if a later read widens the signature.
            string arg = "a" + std::to_string(k);
            return !arm32 && bits == 32 ? "(uint32_t)" + arg : arg;
        };
        bool pendingResult = false;
        auto write = [&](unsigned k, unsigned bits, const string &expr, bool materialize = false) {
            if (k == 0)
                pendingResult = false;
            if (k == 99 || !valid || expr.empty()) {
                valid = false;
                return;
            }
            if (materialize || expr.size() > 100) {
                string var = "v" + std::to_string(temp++);
                statements += "    " + typeName(bits) + " " + var + " = " + expr + ";\n";
                regs[k] = {var, bits};
            } else
                regs[k] = {expr, bits};
        };
        auto metadataResult = [&](const string &call) {
            usesMetadata = true;
            string var = "response" + std::to_string(temp++);
            statements += "    struct rm_metadata " + var + " = " + call + ";\n";
            write(0, 64, var + ".value");
            write(1, 64, var + ".state");
        };
        auto returnValue = [&]() {
            if (sig.fourWords)
                return "(struct rm_words4){" + regs.at(0).expr + ", " + regs.at(1).expr + ", " +
                       regs.at(2).expr + ", " + regs.at(3).expr + "}";
            if (!sig.metadata)
                return regs.at(0).expr;
            return "(struct rm_metadata){" + regs.at(0).expr + ", " + regs.at(1).expr + "}";
        };
        static const std::map<string, string> ops = {{"add", "+"},  {"sub", "-"},  {"mul", "*"},
                                                     {"and", "&"},  {"orr", "|"},  {"eor", "^"},
                                                     {"lsl", "<<"}, {"lsr", ">>"}, {"asr", ">>"}};
        static const std::map<string, string> conditions = {
            {"gt", ">"},  {"lt", "<"}, {"ge", ">="}, {"le", "<="}, {"eq", "=="},
            {"ne", "!="}, {"hi", ">"}, {"lo", "<"},  {"hs", ">="}, {"ls", "<="}};
        string lhs, rhs, it;
        unsigned cmpBits = 0;
        auto comparison = [&](const string &cc) -> string {
            if (!cmpBits || !conditions.count(cc) || (cmpBits == 1 && cc != "eq" && cc != "ne"))
                return {};
            string cast = (cc == "gt" || cc == "lt" || cc == "ge" || cc == "le")
                              ? (cmpBits == 64 ? "(int64_t)" : "(int32_t)")
                              : "";
            return "(" + cast + "(" + lhs + ") " + conditions.at(cc) + " " + cast + "(" + rhs + "))";
        };
        bool voidEffect = false;
        uint32_t join = 0;
        // A forward B at the end of the first arm skips the second
        // expression. At the common target select between their values.
        Value fallthrough;
        bool secondArm = false;
        string predicate;
        size_t before = 0;
        std::map<unsigned, Value> previous;
        struct Dispatch {
            string child, header, capture, descriptor, displacement, extended, entry;
            string resume, context;
            std::set<uint32_t> resumeSites;
        } path;
        // Swift async calls can have side effects in just one branch. Follow
        // the fallthrough to its return, then resume at the saved branch
        // target. Shared tails are emitted once per path with local values.
        struct Alternative {
            size_t pc, start;
            decltype(regs) registers;
            decltype(slots) spills;
            Dispatch dispatch;
            uint64_t depth;
            int64_t fp;
            bool tagged, called, writes, effect, pendingResult, dynamicFrame;
            unsigned flags;
            string left, right;
            std::set<size_t> visited;
            string caseLabel = {};
        };
        std::vector<Alternative> pending;
        auto tables = expand ? halfwordTables(dec.pe, body) : std::map<uint32_t, JumpTable>{};
        std::set<string> metadataValues;
        std::map<string, string> witnessTables;
        std::map<string, std::pair<string, int64_t>> witnessMethods;
        std::set<size_t> visited;
        auto loops = expand && !async ? countedLoops(dec.pe, body) : std::map<size_t, CountedLoop>{};
        unsigned splits = 0, resultBits = 0;
        bool anyVoidCall = false, bareReturn = false;
        bool callbackDeclared = false, callbackArgDeclared = false;
        std::set<string> declaredHelpers;
        bool emittedReturn = false, closureDeclared = false, resumeDeclared = false;
        const auto resumeRefs = async && expand ? analyzeSwift(dec.pe, body).refs : std::vector<ResumeRef>{};
        auto indentArm = [&]() {
            string arm;
            for (size_t pos = before; pos < statements.size();) {
                size_t next = statements.find('\n', pos);
                next = next == string::npos ? statements.size() : next + 1;
                arm += "    " + statements.substr(pos, next - pos);
                pos = next;
            }
            statements.resize(before);
            statements += arm;
        };
        for (size_t pc = 0;; ++pc) {
            if (expand && done) {
                if (dynamicFrame)
                    return false;
                // On the store-only path through an observer setter a
                // consumed predicate can remain in x0 after its last use.
                if (mutationSetter && writesMemory && regs.count(0) && consumedResults.count(regs.at(0).expr))
                    regs.erase(0);
                // A skipped tail call can leave the incoming return register
                // untouched. Only forward it when another path established its width.
                if (!regs.count(0) && emittedReturn && resultBits && !called && !voidEffect && !writesMemory)
                    write(0, resultBits, read(resultBits == 64 ? "x0" : "w0", resultBits));
                unsigned bits = regs.count(0) ? regs.at(0).bits : 0;
                // A conditional cleanup may have a bare return on the
                // path which skips the void call. Require evidence from
                // another path before accepting that return as void.
                anyVoidCall |= voidEffect;
                bareReturn |= !bits && !writesMemory && !voidEffect;
                if (frame || tagged || (emittedReturn && bits != resultBits)) {
                    reason = "inconsistent branch returns or unbalanced frame";
                    return false;
                }
                emittedReturn = true;
                resultBits = bits;
                if (sig.metadata && (bits != 64 || !regs.count(1)))
                    return false;
                statements += bits ? "    return " + returnValue() + ";\n" : "    return;\n";
                while (!pending.empty() && pending.back().caseLabel == "}") {
                    before = pending.back().start;
                    pending.pop_back();
                    indentArm();
                    statements += "    }\n    }\n";
                }
                if (pending.empty())
                    break;
                auto next = std::move(pending.back());
                pending.pop_back();
                if (next.caseLabel.empty()) {
                    before = next.start;
                    indentArm();
                    statements += "    }\n";
                } else {
                    statements += "    }\n" + next.caseLabel + " {\n";
                }
                pc = next.pc;
                visited = std::move(next.visited);
                regs = std::move(next.registers);
                slots = std::move(next.spills);
                path = std::move(next.dispatch);
                frame = next.depth;
                fpDepth = next.fp;
                tagged = next.tagged;
                called = next.called;
                writesMemory = next.writes;
                voidEffect = next.effect;
                pendingResult = next.pendingResult;
                dynamicFrame = next.dynamicFrame;
                cmpBits = next.flags;
                lhs = std::move(next.left);
                rhs = std::move(next.right);
                done = false;
            }
            if (pc >= body.size())
                break;
            const auto &i = body[pc];
            RecordLines record{active.size()==1?sources:nullptr,statements,statements.size(),i.site};
            failed = i.site;
            if (expand && (!budget || statements.size() > 1024 * 1024)) {
                reason = "ARM64 branch expansion limit";
                return false;
            }
            if (expand && !visited.insert(pc).second) {
                reason = "loop in ARM64 branch expansion";
                return false;
            }
            if (expand)
                --budget;
            for (auto &[end, loop] : loops) {
                if (pc != loop.header || !regs.count(loop.counter) || regs.at(loop.counter).bits != 64)
                    continue;
                loop.variable = "index" + std::to_string(temp++);
                statements += "    uint64_t " + loop.variable + " = " + regs.at(loop.counter).expr +
                              ";\n    repeat_" + loop.variable + ": ;\n";
                regs[loop.counter] = {loop.variable, 64};
                cmpBits = 0;
            }
            for (const auto &ref : resumeRefs)
                if (ref.site == i.site)
                    path.resumeSites.insert(i.site);
            // Materialize the verified jump table as cases before the
            // indexed load. Each destination sees the actual loaded offset
            // and branch register, including when cases share a target.
            if (expand && !tables.empty() && i.op == "ldrh" && pc >= 5 && pc + 2 < body.size() &&
                tables.count(body[pc + 2].site)) {
                for (size_t j = pc - 5; j < pc; ++j)
                    if (!visited.count(j))
                        return false;
                auto &table = tables.at(body[pc + 2].site);
                auto a = operands(i.args), anchor = operands(body[pc - 1].args);
                uint64_t base;
                if (!number(anchor[1], base, 16))
                    return false;
                string selector = read(a[2], 64);
                unsigned loaded = regno(a[0]), dispatch = regno(body[pc + 2].args);
                if (!valid || loaded >= 29 || dispatch >= 29)
                    return false;
                std::map<uint32_t, string> cases;
                for (size_t j = 0; j < table.targets.size(); ++j)
                    cases[table.targets[j]] += "    case " + std::to_string(j) + ":";
                if (cases.size() + pending.size() > 128 || (splits += cases.size()) > 512)
                    return false;
                statements += "    switch (" + selector + ") {\n";
                Alternative end{};
                end.caseLabel = "}";
                end.start = statements.size();
                pending.push_back(std::move(end));
                for (auto it = cases.rbegin(); it != cases.rend(); ++it) {
                    auto [dest, label] = *it;
                    if (it == cases.rbegin())
                        label += " default:";
                    size_t next = (dest - r) / 4;
                    if (next <= pc + 2 || next >= body.size())
                        return false;
                    regs[loaded] = {std::to_string((dec.pe.imageBase + dest - base) / 4) + "u", 32};
                    regs[dispatch] = {hex(dec.pe.imageBase + dest) + "ULL", 64, dec.pe.imageBase + dest};
                    if (dest == cases.begin()->first) {
                        statements += label + " {\n";
                        pc = next - 1;
                    } else
                        pending.push_back({next, 0, regs, slots, path, frame, fpDepth, tagged, called,
                                           writesMemory, voidEffect, pendingResult, dynamicFrame, cmpBits,
                                           lhs, rhs, visited, label});
                }
                continue;
            }
            // A tagged async frame can return by loading its continuation
            // from the second word of the current context. Preserve the
            // actual loaded value and require the same context at transfer.
            if (async && expand && i.op == "br" && i.args == "x0" && !frame && !tagged &&
                !path.resume.empty() && regs.count(0) && regs.at(0).expr == path.resume &&
                read("x22", 64) == path.context) {
                if (!resumeDeclared)
                    prototypes += "extern void rm_swift_resume(uint64_t entry, uint64_t context);\n";
                resumeDeclared = true;
                statements += "    rm_swift_resume(" + path.resume + ", " + path.context + ");\n";
                regs.erase(0);
                done = voidEffect = true;
                continue;
            }
            if (async && expand && i.op == "br" && !frame && !tagged && !done && !join &&
                regno(i.args) < 29 && i.args.starts_with("x") && !path.header.empty() && regs.count(22) &&
                regs.at(22).expr == path.header && regs.count(20) && regs.at(20).expr == path.capture &&
                regs.count(regno(i.args)) && regs.at(regno(i.args)).expr == path.entry) {
                if (!closureDeclared)
                    prototypes += "extern void rm_swift_invokeClosure(uint64_t entry, uint64_t context, "
                                  "uint64_t capture);\n";
                statements += "    rm_swift_invokeClosure(" + read(i.args, 64) + ", " + read("x22", 64) +
                              ", " + read("x20", 64) + ");\n";
                closureDeclared = true;
                regs.erase(0);
                done = voidEffect = true;
                continue;
            }
            if (join && i.site == join) {
                reason = "unsupported conditional merge";
                if (before != statements.size() || !regs.count(0))
                    return false;
                auto result = regs.at(0);
                regs = previous;
                if (secondArm) {
                    if (done || result.bits != fallthrough.bits)
                        return false;
                    write(0, result.bits,
                          "(" + predicate + " ? " + result.expr + " : " + fallthrough.expr + ")");
                    secondArm = false;
                } else if (done) {
                    statements += "    if (!" + predicate + ") return " + result.expr + ";\n";
                    done = false;
                } else {
                    string prior = read(result.bits == 64 ? "x0" : "w0", result.bits);
                    if (!valid)
                        return false;
                    write(0, result.bits, "(" + predicate + " ? " + prior + " : " + result.expr + ")");
                }
                join = 0;
                cmpBits = 0;
            }
            reason = "unsupported instruction: " + i.op + " " + i.args;
            if (done) {
                if (i.op == "nop" || i.op == "brk" || i.op == "udf")
                    continue;
                return false;
            }
            if (async && &i == &body.front()) {
                tagged = true;
                continue;
            }
            if (async && i.op == "and" && i.args == "x29, x29, #0xefffffffffffffff" && tagged &&
                fpDepth < 0) {
                tagged = false;
                continue;
            }
            if (pc == preserved.first || pc == preserved.second) {
                if (regs.count(21))
                    return false;
                continue;
            }
            if (i.returns()) {
                if (sig.fourWords)
                    for (unsigned n = 0; n < 4; ++n)
                        if (!regs.count(n) || (expand && !visited.count(resultStart + n)))
                            return false;
                if (pendingResult && !closure && !(observed && emittedReturn && !resultBits && anyVoidCall))
                    return false;
                if (frame || tagged)
                    return false;
                if (i.args.starts_with("{r0,"))
                    return false;
                done = true;
                continue;
            }
            auto op = i.op;
            if (op.ends_with(".w"))
                op.resize(op.size() - 2);
            if (op == "nop" || (arm32 && (op == "push" || (op == "pop" && i.args == "{r11, lr}") ||
                                          (op == "mov" && i.args == "r11, sp") ||
                                          (op == "add" && i.args.starts_with("r11, sp, #")))))
                continue;
            if (fixedCache && pc == 1) {
                statements += "    _Atomic(uint64_t) *slot = (_Atomic(uint64_t) *)(uintptr_t)" +
                              hex(witnessSlot) + "ULL;\n";
                write(0, 64, "atomic_load_explicit(slot, memory_order_relaxed)", true);
                continue;
            }
            if (directWitness < body.size() && pc == directWitness) {
                auto cache = read("x0", 64);
                if (!valid || !regs.count(19) || regs.at(19).expr != cache)
                    return false;
                write(0, 64,
                      "atomic_load_explicit((_Atomic(uint64_t) *)(uintptr_t)" + cache +
                          ", memory_order_relaxed)",
                      true);
                continue;
            }
            if (pc == directWitness + 8) {
                string descriptor = read("x0", 64), metadata = read("x1", 64), slot = read("x19", 64);
                if (!valid)
                    return false;
                for (unsigned j = 0; j < 19; ++j)
                    regs.erase(j);
                called = writesMemory = true;
                cmpBits = 0;
                write(0, 64, "rm_swift_lookupWitness(" + descriptor + ", " + metadata + ")", true);
                statements += "    atomic_store_explicit((_Atomic(uint64_t) *)(uintptr_t)" + slot + ", " +
                              read("x0", 64) + ", memory_order_release);\n";
                ++pc;
                continue;
            }
            if (sig.metadata && pc == cacheLoad) {
                write(0, 64,
                      "atomic_load_explicit((_Atomic(uint64_t) *)(uintptr_t)" + hex(metadataSlot) +
                          "ULL, memory_order_relaxed)",
                      true);
                continue;
            }
            if (sig.metadata && cacheLoad < body.size() && op == "stlr") {
                auto args = operands(i.args);
                string base;
                uint64_t off;
                if (!fieldAddress(args, 1, base, off) || off || args[0] != "x0" || !regs.count(gpr(base)) ||
                    regs.at(gpr(base)).address != metadataSlot || !regs.count(0))
                    return false;
                statements += "    atomic_store_explicit((_Atomic(uint64_t) *)(uintptr_t)" +
                              hex(metadataSlot) + "ULL, " + read("x0", 64) + ", memory_order_release);\n";
                writesMemory = true;
                continue;
            }
            if (fixedCache && pc == body.size() - 6) {
                auto descriptor = read("x0", 64), metadata = read("x1", 64);
                if (!valid)
                    return false;
                for (unsigned k = 0; k < 19; ++k)
                    regs.erase(k);
                called = true;
                cmpBits = 0;
                write(0, 64, "rm_swift_lookupWitness(" + descriptor + ", " + metadata + ")", true);
                continue;
            }
            if (fixedCache && pc == body.size() - 3) {
                statements += "    atomic_store_explicit(slot, " + read("x0", 64) + ", memory_order_release);\n";
                writesMemory = true;
                continue;
            }
            if (!arm32 && !async && !join && op == "ldr" && i.args == "x0, [x0]" &&
                witnessCache(dec.pe, body, pc)) {
                string cache = read("x0", 64), accessor = read("x1", 64), descriptor = read("x2", 64);
                auto saved = regs.find(gpr(operands(body[pc - 1].args)[0]));
                if (!valid || saved == regs.end() || saved->second.expr != cache)
                    return false;
                // This models the observed non-generic lookup. No runtime
                // argument vector or secondary metadata result is consumed.
                if (declared.insert(body[pc + 7].target).second)
                    prototypes +=
                        "#include <stdatomic.h>\n"
                        "extern uint64_t rm_swift_requestMetadata(uint64_t accessor, uint64_t request);\n"
                        "extern uint64_t rm_swift_lookupWitness(uint64_t descriptor, uint64_t metadata);\n";
                string slot = "slot" + std::to_string(temp++), result = "v" + std::to_string(temp++);
                statements += "    _Atomic(uint64_t) *" + slot + " = (_Atomic(uint64_t) *)(uintptr_t)(" +
                              cache + ");\n    uint64_t " + result + " = atomic_load_explicit(" + slot +
                              ", memory_order_relaxed);\n    if (!" + result +
                              ") {\n"
                              "        uint64_t metadata = rm_swift_requestMetadata(" +
                              accessor + ", 255ULL);\n        " + result + " = rm_swift_lookupWitness(" +
                              descriptor + ", metadata);\n        atomic_store_explicit(" + slot + ", " +
                              result + ", memory_order_release);\n    }\n";
                // Caller-saved values do not survive both paths. The saved
                // descriptor is also defined on just one of the two paths.
                for (unsigned k = 0; k < 19; ++k)
                    regs.erase(k);
                regs.erase(gpr(operands(body[pc + 2].args)[0]));
                called = true;
                writesMemory = true;
                cmpBits = 0;
                write(0, 64, result);
                pc += 8;
                continue;
            }
            uint32_t target = i.target;
            if (!arm32 && !join && op == "blr") {
                auto reg = regs.find(regno(i.args));
                if (reg != regs.end() && reg->second.address && reg->second.address >= dec.pe.imageBase) {
                    uint64_t offset = reg->second.address - dec.pe.imageBase;
                    if (offset <= UINT32_MAX && dec.pe.functions.count(uint32_t(offset)))
                        target = uint32_t(offset);
                }
            }
            // Only infer a value-witness call after following the metadata
            // backpointer and checking the metadata argument at invocation.
            if (!join && op == "blr" && regs.count(regno(i.args)) &&
                witnessMethods.count(regs.at(regno(i.args)).expr)) {
                string entry = regs.at(regno(i.args)).expr;
                auto [metadata, off] = witnessMethods.at(entry);
                bool copy = off == 16;
                if (!regs.count(copy ? 2 : 1) || regs.at(copy ? 2 : 1).expr != metadata)
                    return false;
                string helper = copy ? "rm_swift_initializeWithCopy" : "rm_swift_destroyValue";
                if (declaredHelpers.insert(helper).second)
                    prototypes += string("extern ") + (copy ? "uint64_t " : "void ") + helper +
                                  "(uint64_t entry, uint64_t value, " + (copy ? "uint64_t source, " : "") +
                                  "uint64_t metadata);\n";
                string call = helper + "(" + entry + ", " + read("x0", 64);
                if (copy)
                    call += ", " + read("x1", 64);
                call += ", " + metadata + ")";
                if (!valid)
                    return false;
                for (unsigned j = 0; j < 19; ++j)
                    regs.erase(j);
                called = true;
                cmpBits = 0;
                if (copy)
                    write(0, 64, call, true);
                else {
                    statements += "    " + call + ";\n";
                    voidEffect = true;
                }
                continue;
            }
            // Darwin emits a stack helper followed by a variable-size
            // allocation. Match the imported pointer and the complete SP
            // update. Never infer this convention from BLR alone.
            if (!arm32 && !join && op == "adrp" && pc && pc + 5 < body.size() && dec.pe.format == "Mach-O" &&
                fpDepth >= 0 && body[pc - 1].op == "mov" && body[pc - 1].args == "x9, x8" &&
                i.args.starts_with("x16, ") && body[pc + 1].op == "ldr" &&
                body[pc + 1].args.starts_with("x16, ") && body[pc + 2].op == "blr" &&
                body[pc + 2].args == "x16" && body[pc + 3].op == "mov" &&
                (body[pc + 3].args == "x9, sp" || body[pc + 3].args == "x8, sp")) {
                uint64_t slot;
                auto helper = pageAddress(i, body[pc + 1], slot) ? slotImport(dec.pe, slot) : nullptr;
                if (!helper || *helper != "___chkstk_darwin" || (expand && !visited.count(pc - 1))) {
                    failed = body[pc + 2].site;
                    reason = "unresolved stack helper: blr x16";
                    return false;
                }
                auto spCopy = operands(body[pc + 3].args)[0];
                size_t sub = pc + 4;
                regs.erase(16);
                if (body[sub].op == "add" && sub + 3 < body.size()) {
                    auto add = operands(body[sub].args), mask = operands(body[sub + 1].args);
                    if (spCopy != "x9" || add.size() != 3 || add[1] != "x8" || add[2] != "#0xf" ||
                        body[sub + 1].op != "and" || mask.size() != 3 || mask[1] != add[0] ||
                        mask[2] != "#0xfffffffffffffff0" || !add[0].starts_with("x") ||
                        !mask[0].starts_with("x") || regno(add[0]) >= 29 || regno(mask[0]) >= 29 ||
                        add[0] == spCopy || mask[0] == spCopy)
                        return false;
                    write(regno(add[0]), 64, "(" + read("x8", 64) + " + 15ULL)");
                    if (!valid)
                        return false;
                    write(regno(mask[0]), 64, "(" + read(mask[1], 64) + " & ~15ULL)");
                    sub += 2;
                }
                auto alloc = operands(body[sub].args);
                if (body[sub].op != "sub" || alloc.size() != 3 || alloc[1] != spCopy || alloc[2] == spCopy ||
                    !alloc[0].starts_with("x") || regno(alloc[0]) >= 29 || !regs.count(regno(alloc[2])))
                    return false;
                size_t update = sub + 1;
                string spill;
                if (body[update].op == "str") {
                    auto store = operands(body[update].args);
                    string base;
                    uint64_t off;
                    if (!fieldAddress(store, 1, base, off) || store[0] != alloc[0] || base == alloc[0] ||
                        base == spCopy || !regs.count(regno(base)))
                        return false;
                    spill = read(base, 64) + " + " + std::to_string(off);
                    ++update;
                }
                if (update >= body.size() || body[update].op != "mov" ||
                    body[update].args != "sp, " + alloc[0])
                    return false;
                string size = read(alloc[2], 64);
                if (!valid)
                    return false;
                regs.erase(regno(spCopy));
                string bytes = "bytes" + std::to_string(temp++), buffer = "scratch" + std::to_string(temp++);
                statements += "    uint64_t " + bytes + " = " + size + ";\n    _Alignas(16) uint8_t " +
                              buffer + "[" + bytes + " ? " + bytes + " : 1];\n";
                write(regno(alloc[0]), 64, "(uint64_t)(uintptr_t)" + buffer);
                cmpBits = 0;
                dynamicFrame = true;
                if (!spill.empty()) {
                    string ptr = "ptr" + std::to_string(temp++);
                    statements += "    uint64_t " + ptr + " = (uintptr_t)" + buffer +
                                  ";\n    __builtin_memcpy((void *)(uintptr_t)(" + spill + "), &" + ptr +
                                  ", 8);\n";
                    writesMemory = true;
                }
                pc = update;
                continue;
            }
            // A guarded Swift function/context pair, retained immediately before
            // invocation. Never give arbitrary BLR instructions this signature.
            bool callbackArg = pc && body[pc - 1].op == "mov" &&
                               (body[pc - 1].args == "w0, #1" || body[pc - 1].args == "w0, #0");
            size_t callSetup = pc - size_t(callbackArg);
            if ((async || observed) && expand && op == "blr" && !target && callSetup >= 5 &&
                pc + 2 < body.size() && i.args == "x19" && body[callSetup - 5].op == "ldr" &&
                body[callSetup - 4].op == "cbz" && body[callSetup - 4].args.starts_with("x19, ") &&
                body[callSetup - 3].op == "ldr" && body[callSetup - 2].op == "mov" &&
                body[callSetup - 2].args == "x0, x20" && body[callSetup - 1].op == "bl" &&
                nameOf(dec.pe, body[callSetup - 1].target) == "_swift_retain" && body[pc + 1].op == "mov" &&
                body[pc + 1].args == "x0, x19" && body[pc + 2].op == "mov" &&
                body[pc + 2].args == "x1, x20") {
                auto pair = operands(body[callSetup - 5].args);
                if (pair.size() != 2 || pair[0] != "x19" || !pair[1].starts_with("[x") ||
                    pair[1] == "[x19]" ||
                    body[callSetup - 3].args != "x20, " + pair[1].substr(0, pair[1].size() - 1) + ", #8]" ||
                    !regs.count(19) || !regs.count(20))
                    return false;
                for (size_t j = callSetup - 5; j < pc; ++j)
                    if (!visited.count(j))
                        return false;
                if (callbackArg) {
                    if (!callbackArgDeclared)
                        prototypes += "extern void rm_swift_callbackFlag(uint64_t entry, uint64_t capture, "
                                      "uint32_t flag);\n";
                    callbackArgDeclared = true;
                    statements += "    rm_swift_callbackFlag(" + read("x19", 64) + ", " + read("x20", 64) +
                                  ", " + read("w0", 32) + ");\n";
                } else {
                    if (!callbackDeclared)
                        prototypes += "extern void rm_swift_callback(uint64_t entry, uint64_t capture);\n";
                    callbackDeclared = true;
                    statements +=
                        "    rm_swift_callback(" + read("x19", 64) + ", " + read("x20", 64) + ");\n";
                }
                for (unsigned j = 0; j < 19; ++j)
                    regs.erase(j);
                voidEffect = called = true;
                cmpBits = 0;
                continue;
            }
            if (target) {
                pendingResult = false;
                if (!arm32 && !join && !i.tail && dec.pe.format == "Mach-O" && !dec.pe.stubs.count(target)) {
                    if (!selectors.count(target))
                        selectors[target] = selectorStub(dec, target);
                    const auto &sel = selectors.at(target);
                    if (sel == "setBool:forKey:" || sel == "setObject:forKey:" ||
                        sel == "removeObjectForKey:") {
                        const bool boolean = sel == "setBool:forKey:", remove = sel == "removeObjectForKey:";
                        string helper = "rm_objc_" + identifier(sel);
                        if (declaredHelpers.insert(helper).second)
                            prototypes += "extern void " + helper + "(uint64_t receiver, " +
                                          (remove    ? ""
                                           : boolean ? "uint8_t flag, "
                                                     : "uint64_t object, ") +
                                          "uint64_t key);\n";
                        string call = helper + "(" + read("x0", 64);
                        if (!remove)
                            call += ", " + (boolean ? read("w2", 32) : read("x2", 64));
                        call += ", " + read(remove ? "x2" : "x3", 64) + ");";
                        if (!valid)
                            return false;
                        statements += "    " + call + "\n";
                        for (unsigned j = 0; j < 19; ++j)
                            regs.erase(j);
                        called = voidEffect = true;
                        cmpBits = 0;
                        continue;
                    }
                }
                if (dec.pe.stubs.count(target)) {
                    string stub = nameOf(dec.pe, target);
                    if (!arm32 && !join && !i.tail &&
                        (stub == "_$s10Foundation11JSONEncoderCACycfc" ||
                         stub == "_$s10Foundation11JSONEncoderC6encodeyAA4DataVxKSERzlFTj")) {
                        const bool encode = stub.ends_with("FTj");
                        if (!regs.count(20) || (encode && (!regs.count(21) || regs.at(21).expr != "0ULL")))
                            return false;
                        string call = string(encode ? "rm_swift_encodeJSON(" : "rm_swift_initJSONEncoder(") +
                                      read("x20", 64);
                        if (encode)
                            for (unsigned j = 0; j < 3; ++j)
                                call += ", " + read("x" + std::to_string(j), 64);
                        if (!valid)
                            return false;
                        if (declared.insert(target).second)
                            prototypes +=
                                encode
                                    ? "struct rm_encoded_data { uint64_t first, second, error; };\n"
                                      "extern struct rm_encoded_data rm_swift_encodeJSON(uint64_t encoder, "
                                      "uint64_t value, uint64_t metadata, uint64_t conformance);\n"
                                    : "extern uint64_t rm_swift_initJSONEncoder(uint64_t object);\n";
                        for (unsigned j = 0; j < 19; ++j)
                            regs.erase(j);
                        if (encode) {
                            string var = "encoded" + std::to_string(temp++);
                            statements += "    struct rm_encoded_data " + var + " = " + call + ");\n";
                            write(0, 64, var + ".first");
                            write(1, 64, var + ".second");
                            write(21, 64, var + ".error");
                        } else
                            write(0, 64, call + ")", true);
                        called = true;
                        cmpBits = 0;
                        continue;
                    }
                    if (!arm32 && !join && !i.tail &&
                        (stub == "_$s10Foundation6LocaleV7currentACvgZ" ||
                         stub == "_$sSS10FoundationE17LocalizationValueV13stringLiteralACSS_tcfC" ||
                         stub == "_$"
                                 "sSS10FoundationE9localized5table6bundle6locale7commentS2SAAE17LocalizationV"
                                 "alueV_SSSgSo8NSBundleCSgAA6LocaleVs12StaticStringVSgtcfC")) {
                        bool locale = stub == "_$s10Foundation6LocaleV7currentACvgZ";
                        bool text = stub.starts_with("_$sSS10FoundationE9localized");
                        string helper = locale ? "rm_swift_currentLocale"
                                        : text ? "rm_swift_localizedText"
                                               : "rm_swift_localizationLiteral";
                        if (!text && (!regs.count(8) || regs.at(8).bits != 64))
                            return false;
                        string call = helper + "(";
                        if (text) {
                            for (unsigned n = 0; n < 8; ++n)
                                call += (n ? ", " : "") + read("x" + std::to_string(n), 64);
                        } else {
                            call += read("x8", 64);
                            if (!locale) {
                                call += ", " + read("x0", 64);
                                call += ", " + read("x1", 64);
                            }
                        }
                        if (!valid)
                            return false;
                        if (declared.insert(target).second) {
                            if (text)
                                prototypes += "struct rm_localized_text { uint64_t first, second; };\nextern "
                                              "struct rm_localized_text " +
                                              helper +
                                              "(uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, uint64_t, "
                                              "uint64_t, uint64_t);\n";
                            else
                                prototypes += "extern void " + helper + "(uint64_t result" +
                                              (locale ? "" : ", uint64_t first, uint64_t second") + ");\n";
                        }
                        for (unsigned n = 0; n < 19; ++n)
                            regs.erase(n);
                        called = true;
                        cmpBits = 0;
                        if (text) {
                            string result = "text" + std::to_string(temp++);
                            statements += "    struct rm_localized_text " + result + " = " + call + ");\n";
                            write(0, 64, result + ".first");
                            write(1, 64, result + ".second");
                        } else {
                            statements += "    " + call + ");\n";
                            voidEffect = true;
                        }
                        continue;
                    }
                    if (!arm32 && !join && !i.tail && stub == "_swift_once" && regs.count(1) &&
                        regs.at(1).address >= dec.pe.imageBase &&
                        regs.at(1).address - dec.pe.imageBase <= UINT32_MAX &&
                        dec.pe.functions.count(uint32_t(regs.at(1).address - dec.pe.imageBase))) {
                        if (declared.insert(target).second)
                            prototypes +=
                                "extern void rm_swift_once(uint64_t token, uint64_t initializer);\n";
                        auto token = read("x0", 64), init = read("x1", 64);
                        if (!valid)
                            return false;
                        statements += "    rm_swift_once(" + token + ", " + init + ");\n";
                        for (unsigned j = 0; j < 19; ++j)
                            regs.erase(j);
                        called = voidEffect = true;
                        cmpBits = 0;
                        continue;
                    }
                    auto runtime = swiftCall(stub);
                    if (!arm32 && !join && !i.tail && runtime != SwiftCall::Other) {
                        // The helper contracts expose Swift-specific registers as
                        // ordinary C values. The throwing operation produces an
                        // optional error in x21, not a Boolean in w0.
                        string decl, call;
                        unsigned dst = 0, width = 64;
                        switch (runtime) {
                        case SwiftCall::StringCompare:
                            width = 32;
                            decl = "extern uint32_t rm_swift_stringCompare(uint64_t lhs0, uint64_t lhs1, "
                                   "uint64_t rhs0, uint64_t rhs1, uint32_t expecting);";
                            call = "rm_swift_stringCompare(";
                            for (unsigned k = 0; k < 4; ++k)
                                call += read("x" + std::to_string(k), 64) + ", ";
                            call += read("w4", 32) + ")";
                            break;
                        case SwiftCall::Mutation:
                            // Model the error result in x21 and reject a consumed x0.
                            if (!regs.count(20) || !regs.count(5))
                                return false;
                            dst = 21;
                            decl =
                                "extern uint64_t rm_swift_withMutation(uint64_t registrar, uint64_t subject, "
                                "uint64_t keyPath, uint64_t body, uint64_t capture, uint64_t metadata, "
                                "uint64_t witness);";
                            call = "rm_swift_withMutation(" + read("x20", 64);
                            for (unsigned j = 0; j < 6; ++j)
                                call += ", " + read("x" + std::to_string(j), 64);
                            call += ")";
                            break;
                        case SwiftCall::Observation:
                        case SwiftCall::ErrorValue: {
                            bool observation = runtime == SwiftCall::Observation;
                            if (observation && !regs.count(20))
                                return false;
                            width = 0;
                            decl = observation ? "extern void rm_swift_observationAccess(uint64_t registrar, "
                                                 "uint64_t subject, uint64_t keyPath, uint64_t witness);"
                                               : "extern void rm_swift_getErrorValue(uint64_t error, "
                                                 "uint64_t scratch, uint64_t result);";
                            call = observation ? "rm_swift_observationAccess(" + read("x20", 64) + ", "
                                               : "rm_swift_getErrorValue(";
                            for (unsigned k = 0; k < 3; ++k)
                                call += (k ? ", " : "") + read("x" + std::to_string(k), 64);
                            call += ")";
                            break;
                        }
                        case SwiftCall::Check:
                            decl = "extern uint64_t rm_swift_checkCancellation(void);";
                            call = "rm_swift_checkCancellation()";
                            dst = 21;
                            break;
                        case SwiftCall::Cancelled:
                            decl = "extern uint32_t rm_swift_isCancelled(void);";
                            call = "rm_swift_isCancelled()";
                            width = 32;
                            break;
                        case SwiftCall::Metadata:
                            decl = "extern uint64_t rm_swift_mainActorMetadata(uint64_t request);";
                            call = "rm_swift_mainActorMetadata(" + read("x0", 64) + ")";
                            break;
                        case SwiftCall::Shared:
                            decl = "extern uint64_t rm_swift_mainActorShared(uint64_t metadata);";
                            call = "rm_swift_mainActorShared(" + read("x20", 64) + ")";
                            break;
                        case SwiftCall::Description: {
                            if (!regs.count(20))
                                return false;
                            decl = "struct rm_swift_string { uint64_t first, second; };\n"
                                   "extern struct rm_swift_string rm_swift_localizedDescription("
                                   "uint64_t value, uint64_t metadata, uint64_t witness);";
                            auto value = read("x20", 64), meta = read("x0", 64), witness = read("x1", 64);
                            call =
                                "rm_swift_localizedDescription(" + value + ", " + meta + ", " + witness + ")";
                            break;
                        }
                        case SwiftCall::Executor: {
                            decl = "struct rm_executor { uint64_t identity, witness; };\n"
                                   "extern struct rm_executor rm_swift_unownedExecutor(uint64_t actor, "
                                   "uint64_t metadata, uint64_t conformance);";
                            auto actor = read("x20", 64), meta = read("x0", 64), conformance = read("x1", 64);
                            call =
                                "rm_swift_unownedExecutor(" + actor + ", " + meta + ", " + conformance + ")";
                            break;
                        }
                        default:
                            return false;
                        }
                        if (!valid)
                            return false;
                        if (declared.insert(target).second)
                            prototypes += decl + "\n";
                        for (unsigned k = 0; k < 19; k++)
                            regs.erase(k);
                        called = true;
                        cmpBits = 0;
                        if (!width) {
                            statements += "    " + call + ";\n";
                            voidEffect = true;
                        } else if (runtime == SwiftCall::Description) {
                            string var = "description" + std::to_string(temp++);
                            statements += "    struct rm_swift_string " + var + " = " + call + ";\n";
                            write(0, 64, var + ".first");
                            write(1, 64, var + ".second");
                        } else if (runtime == SwiftCall::Executor) {
                            string var = "executor" + std::to_string(temp++);
                            statements += "    struct rm_executor " + var + " = " + call + ";\n";
                            write(0, 64, var + ".identity");
                            write(1, 64, var + ".witness");
                        } else
                            write(dst, width, call, true);
                        continue;
                    }
                    if (async && !join && stub == "_swift_task_switch" && i.tail && !frame && !tagged) {
                        // The model exposes x22 explicitly instead of pretending
                        // Swift's special context register is a standard C arg.
                        string context = read("x22", 64), resume = read("x0", 64);
                        string executor = read("x1", 64), witness = read("x2", 64);
                        if (!valid)
                            return false;
                        if (declared.insert(target).second)
                            prototypes +=
                                "// Swift ABI model: x22, x0, x1, x2\n"
                                "extern void rm_swift_task_switch(uint64_t context, uint64_t resume, "
                                "uint64_t executor, uint64_t witness);\n";
                        statements += "    rm_swift_task_switch(" + context + ", " + resume + ", " +
                                      executor + ", " + witness + ");\n";
                        regs.erase(0);
                        done = true;
                        voidEffect = true;
                        continue;
                    }
                    static const std::map<string, std::pair<string, unsigned>> metadata = {
                        {"_$s10Foundation11JSONEncoderCMa", {"rm_swift_jsonEncoderMetadata", 1}},
                        {"_$s10Foundation4DateVMa", {"rm_swift_dateMetadata", 1}},
                        {"_swift_getSingletonMetadata", {"rm_swift_getSingletonMetadata", 2}},
                        {"_$s10Foundation6LocaleVMa", {"rm_swift_localeMetadata", 1}},
                        {"_$sSS10FoundationE17LocalizationValueVMa",
                         {"rm_swift_localizationValueMetadata", 1}},
                        {"_$s10Foundation4UUIDVMa", {"rm_swift_uuidMetadata", 1}},
                        {"_$sSqMa", {"rm_swift_optionalMetadata", 2}},
                        {"_$s11Observation0A9RegistrarVMa", {"rm_swift_registrarMetadata", 1}},
                        {"_swift_updateClassMetadata2", {"rm_swift_updateClassMetadata2", 5}},
                    };
                    if (!arm32 && !join && metadata.count(stub)) {
                        auto [helper, arity] = metadata.at(stub);
                        string call = helper + "(", decl = "extern struct rm_metadata " + helper + "(";
                        for (unsigned j = 0; j < arity; ++j) {
                            call += (j ? ", " : "") + read("x" + std::to_string(j), 64);
                            decl += j ? ", uint64_t" : "uint64_t";
                        }
                        if (!valid)
                            return false;
                        if (declared.insert(target).second)
                            prototypes += decl + ");\n";
                        for (unsigned j = 0; j < 19; ++j)
                            regs.erase(j);
                        called = true;
                        cmpBits = 0;
                        metadataResult(call + ")");
                        if (stub == "_$sSS10FoundationE17LocalizationValueVMa" ||
                            stub == "_$s10Foundation6LocaleVMa")
                            metadataValues.insert(regs.at(0).expr);
                        done = i.tail;
                        if (i.tail || (pc + 1 < body.size() && body[pc + 1].returns())) {
                            if (emittedReturn && !sig.metadata)
                                return false;
                            sig.metadata = true;
                        }
                        continue;
                    }
                    // Integer ABI models for Swift metadata and casting helpers.
                    static const std::map<string, unsigned> arities = {
                        {"_swift_getTypeByMangledNameInContextInMetadataState2", 5},
                        {"_swift_getTypeByMangledNameInContext2", 4},
                        {"_swift_getTypeByMangledNameInContext", 4},
                        {"_swift_allocObject", 3},
                        {"_swift_dynamicCast", 5},
                        {"_swift_getKeyPath", 2},
                    };
                    const bool stringBridge = stub == "_$sSS10FoundationE19_bridgeToObjectiveCSo8NSStringCyF";
                    const bool valueBridge = stub == "_$ss27_bridgeAnythingToObjectiveCyyXlxlF";
                    if (!arm32 && !join && (arities.count(stub) || stringBridge || valueBridge)) {
                        unsigned width = stub == "_swift_dynamicCast" ? 32 : 64;
                        // A static key path pattern may omit the argument buffer.
                        bool fixed = stub == "_swift_getKeyPath" &&
                                     (called || sig.indirectResult || observed || mutationSetter) &&
                                     regs.count(0) && regs.at(0).address && !regs.count(1);
                        string helper = stringBridge  ? "rm_swift_bridgeString"
                                        : valueBridge ? "rm_swift_bridgeValue"
                                        : fixed       ? "rm_swift_staticKeyPath"
                                                      : "rm" + stub;
                        string call = helper + "(", decl = "extern " + typeName(width) + " " + helper + "(";
                        for (unsigned k = 0; k < (fixed                         ? 1u
                                                  : stringBridge || valueBridge ? 2u
                                                                                : arities.at(stub));
                             ++k) {
                            call += (k ? ", " : "") + read("x" + std::to_string(k), 64);
                            decl += k ? ", uint64_t" : "uint64_t";
                        }
                        if (!valid)
                            return false;
                        if (declaredHelpers.insert(helper).second)
                            prototypes += decl + ");\n";
                        for (unsigned k = 0; k < 19; ++k)
                            regs.erase(k);
                        called = true;
                        cmpBits = 0;
                        write(0, width, call + ")", true);
                        done = i.tail;
                        continue;
                    }
                    if (!arm32 && !join &&
                        (stub == "_objc_release" || stub == "_swift_unknownObjectRelease" ||
                         stub == "_swift_task_dealloc" || stub == "_swift_release" ||
                         stub == "_swift_bridgeObjectRelease" || stub == "_swift_errorRelease" ||
                         stub == "_swift_errorRetain" || stub == "_swift_task_alloc" ||
                         stub == "_swift_retain" || stub == "_swift_bridgeObjectRetain")) {
                        bool returns = stub == "_swift_task_alloc" || stub == "_swift_retain" ||
                                       stub == "_swift_bridgeObjectRetain";
                        string arg = read("x0", 64);
                        if (!valid)
                            return false;
                        string helper = "rm" + stub;
                        if (declared.insert(target).second)
                            prototypes += string("extern ") + (returns ? "uint64_t " : "void ") + helper +
                                          "(uint64_t);\n";
                        string call = helper + "(" + arg + ")";
                        for (unsigned k = 0; k < 19; k++)
                            regs.erase(k);
                        called = true;
                        cmpBits = 0;
                        if (returns) {
                            write(0, 64, call, true);
                            if (async && stub == "_swift_task_alloc") {
                                path.child = regs.at(0).expr;
                                path.header.clear();
                            }
                        } else {
                            statements += "    " + call + ";\n";
                            voidEffect = true;
                        }
                        done = i.tail;
                        continue;
                    }
                    reason = "unresolved call signature for " + nameOf(dec.pe, target);
                    return false;
                }
                if (join)
                    return false;
                if (!signatures.count(target)) {
                    Body callee;
                    auto fn = dec.pe.functions.find(target);
                    string unused;
                    if (!dec.decode(target, fn == dec.pe.functions.end() ? 0 : fn->second.size,
                                    [&](const Instruction &j) { callee.push_back(j); })) {
                        reason = "incomplete callee " + nameOf(dec.pe, target);
                        return false;
                    }
                    failureCalls.emplace_back(i.site, target);
                    bool supplied = regs.count(20) ? regs.at(20).bits == 64 : canReadX20;
                    Signature contract;
                    if (allowObservers && (!i.tail || mutationSetter) && supplied &&
                        (regs.count(20) || (i.tail && sig.incomingX20)) && !active.count(target) &&
                        observerInputs(dec.pe, callee, contract)) {
                        // One unresolved observer must not replace a sibling
                        // whose body can be lifted. Isolate failed attempts.
                        Lifter nested(dec);
                        nested.active = active;
                        nested.budget = budget;
                        nested.allowObservers = true;
                        if (nested.lift(target, callee, unused, expand, supplied)) {
                            signatures[target] = nested.signatures.at(target);
                            inferredCalls.insert(nested.inferredCalls.begin(), nested.inferredCalls.end());
                        } else {
                            signatures[target] = contract;
                            observers.insert(target);
                            if (endsInRelease(callee))
                                setters.insert(target);
                        }
                        budget = nested.budget;
                    } else if (!lift(target, callee, unused, expand, supplied))
                        return false;
                    failureCalls.pop_back();
                }
                auto &other = signatures.at(target);
                if ((!other.result && (arm32 || dec.pe.format != "Mach-O")) || other.context ||
                    other.errorInput) {
                    failed = i.site;
                    reason = "unsupported callee signature for " + nameOf(dec.pe, target);
                    return false;
                }
                failed = i.site;
                reason = "unresolved call arguments for " + nameOf(dec.pe, target);
                string name = nameOf(dec.pe, target);
                if (observers.count(target)) {
                    if (i.tail ? (!mutationSetter || (!regs.count(20) && !sig.incomingX20)) : !regs.count(20))
                        return false;
                    pendingResult = !setters.count(target);
                    inferredCalls[i.site] = target;
                    name = "rm_effect_" + identifier(name);
                }
                if (declared.insert(target).second) {
                    if (observers.count(target))
                        prototypes +=
                            "// Inferred Swift observer inputs. External call model, result unused.\nextern ";
                    prototypes += other.declaration(name) + ";\n";
                }
                string call = identifier(name) + "(";
                for (unsigned k = 0; k < other.params.size(); k++) {
                    unsigned bits = other.params[k];
                    if (k)
                        call += ", ";
                    if (other.projection)
                        call += k ? "(const void *)(uintptr_t)" : "(void *)(uintptr_t)";
                    call += read(string(arm32 ? "r" : bits == 64 ? "x" : "w") + std::to_string(k), bits);
                }
                if (other.incomingX20) {
                    // An unassigned x20 in a tagged frame denotes the async
                    // error input. Do not silently reinterpret it as self.
                    if ((!regs.count(20) && !canReadX20) || (regs.count(20) && regs.at(20).bits != 64)) {
                        reason = "missing 64-bit x20 argument for " + name;
                        return false;
                    }
                    if (!other.params.empty())
                        call += ", ";
                    call += read("x20", 64);
                }
                if (other.indirectResult) {
                    if (regs.count(8) && regs.at(8).bits != 64)
                        return false;
                    if (!regs.count(8) && !called && i.tail)
                        sig.indirectResult = true;
                    if (!other.params.empty() || other.incomingX20)
                        call += ", ";
                    call += read("x8", 64);
                }
                if (!valid)
                    return false;
                for (unsigned k = 0; k < (arm32 ? 4u : 19u); k++)
                    regs.erase(k);
                if (arm32)
                    regs.erase(12);
                called = true;
                cmpBits = 0;
                if (other.fourWords) {
                    if (i.tail)
                        return false;
                    usesWords = true;
                    string var = "words" + std::to_string(temp++);
                    statements += "    struct rm_words4 " + var + " = " + call + ");\n";
                    for (unsigned j = 0; j < 4; ++j)
                        write(j, 64, var + ".x" + std::to_string(j));
                } else if (other.metadata) {
                    metadataResult(call + ")");
                    if (i.tail || (pc + 1 < body.size() && body[pc + 1].returns())) {
                        if (emittedReturn && !sig.metadata)
                            return false;
                        sig.metadata = true;
                    }
                } else if (other.result) {
                    write(0, other.result, call + ")", true);
                    if (mutationSetter && pc + 1 < body.size() && body[pc + 1].op == "and") {
                        auto mask = operands(body[pc + 1].args);
                        if (mask.size() == 3 && mask[1] == "w0" && mask[0] != "w0" && mask[2] == "#0xff")
                            consumedResults.insert(regs.at(0).expr);
                    }
                } else {
                    statements += "    " + call + ");\n";
                    voidEffect = true;
                }
                done = i.tail;
                continue;
            }
            // Accept only explicit, unambiguous operand forms. Unknown shifts,
            // addressing modes, predication and flag uses force an ASM fallback.
            auto a = operands(i.args);
            if (op == "it" && a.size() == 1 && conditions.count(a[0])) {
                it = a[0];
                continue;
            }
            // A single forward conditional can either skip a pure expression
            // or terminate one arm early. Never execute a skipped side effect.
            bool testBit = op == "tbz" || op == "tbnz";
            if (!arm32 && (op == "cbz" || op == "cbnz" || testBit || op.starts_with("b."))) {
                if (join || a.empty())
                    return false;
                uint64_t va;
                if (!number(a.back(), va, 16) || va < dec.pe.imageBase + r ||
                    (!expand && va <= dec.pe.imageBase + i.site) || va > dec.pe.imageBase + body.back().site)
                    return false;
                join = uint32_t(va - dec.pe.imageBase);
                if (op == "cbz" || op == "cbnz" || testBit) {
                    if (a.size() != (testBit ? 3 : 2) || regno(a[0]) == 99)
                        return false;
                    unsigned bits = a[0][0] == 'x' ? 64 : 32;
                    string test = read(a[0], bits);
                    if (!valid)
                        return false;
                    if (!expand && !regs.count(regno(a[0])))
                        regs[regno(a[0])] = {test, bits};
                    if (testBit) {
                        uint64_t bit;
                        if (!unsignedImmediate(a[1], bit) || bit >= bits)
                            return false;
                        test = "(" + test + " & " + hex(uint64_t(1) << bit) + "ULL)";
                    }
                    predicate = "(" + test + (op == "cbz" || op == "tbz" ? " == 0)" : " != 0)");
                } else {
                    if (cmpBits == 2) {
                        predicate = op == "b.hs" ? lhs : "(!" + lhs + ")";
                        cmpBits = 0;
                    } else
                        predicate = comparison(op.substr(2));
                    if (predicate.empty())
                        return false;
                }
                if (expand) {
                    if (++splits > 512 || std::count_if(pending.begin(), pending.end(), [](const auto &arm) {
                                              return arm.caseLabel.empty();
                                          }) >= 32) {
                        reason = "ARM64 branch expansion limit";
                        return false;
                    }
                    size_t target = (join - r) / 4;
                    if (target >= body.size() || body[target].site != join)
                        return false;
                    if (body[target].op == "brk") {
                        statements += "    if (" + predicate + ") __builtin_trap();\n";
                        join = 0;
                        continue;
                    }
                    if (loops.count(pc) && visited.count(target)) {
                        auto &loop = loops.at(pc);
                        if (loop.variable.empty() || !regs.count(loop.counter))
                            return false;
                        statements += "    if (" + predicate + ") { " + loop.variable + " = " +
                                      regs.at(loop.counter).expr + "; goto repeat_" + loop.variable + "; }\n";
                        join = 0;
                        continue;
                    }
                    statements += "    if (!" + predicate + ") {\n";
                    pending.push_back({target, statements.size(), regs, slots, path, frame, fpDepth, tagged,
                                       called, writesMemory, voidEffect, pendingResult, dynamicFrame, cmpBits,
                                       lhs, rhs, visited});
                    join = 0;
                    continue;
                }
                previous = regs;
                before = statements.size();
                continue;
            }
            if (expand && op == "b") {
                uint64_t va;
                if (!number(i.args, va, 16) || va < dec.pe.imageBase + r ||
                    va > dec.pe.imageBase + body.back().site)
                    return false;
                size_t target = (va - dec.pe.imageBase - r) / 4;
                if (!target || target >= body.size() || dec.pe.imageBase + body[target].site != va)
                    return false;
                pc = target - 1;
                continue;
            }
            if (join && !secondArm && op == "b" && i.site + 4 == join && !done && regs.count(0) &&
                before == statements.size()) {
                uint64_t va;
                if (!number(i.args, va, 16) || va <= dec.pe.imageBase + join ||
                    va > dec.pe.imageBase + body.back().site)
                    return false;
                fallthrough = regs.at(0);
                regs = previous;
                join = uint32_t(va - dec.pe.imageBase);
                secondArm = true;
                cmpBits = 0;
                continue;
            }
            if (join &&
                (a.empty() || (a[0] != "x0" && a[0] != "w0") || op.starts_with("st") || op.starts_with("ld")))
                return false;
            // Model SP relative to the caller's SP so nested allocations do
            // not move older spills. Only previously saved opaque registers
            // can be restored without reading an inferred argument.
            if (dynamicFrame && op == "sub" && a.size() == 3 && a[0] == "sp" && a[1] == "x29") {
                uint64_t n;
                if (fpDepth < 0 || uint64_t(fpDepth) > frame || !unsignedImmediate(a[2], n) ||
                    n > frame - uint64_t(fpDepth))
                    return false;
                frame = uint64_t(fpDepth) + n;
                slots.erase(slots.begin(), slots.lower_bound(-int64_t(frame)));
                dynamicFrame = false;
                continue;
            }
            if (dynamicFrame && (i.args.find("[sp") != string::npos || i.args.starts_with("sp, ") ||
                                 i.args.find(", sp") != string::npos))
                return false;
            auto allocate = [&](uint64_t n) {
                if (!n || n > 0x1000000 - frame)
                    return false;
                frame += n;
                maxFrame = std::max(maxFrame, frame);
                if (addressTaken && maxFrame > 65536)
                    return false;
                return true;
            };
            auto release = [&](uint64_t n) {
                if (!n || n > frame)
                    return false;
                slots.erase(slots.begin(), slots.lower_bound(-int64_t(frame - n)));
                frame -= n;
                return true;
            };
            if ((op == "add" || op == "sub") && (a.size() == 3 || (arm32 && a.size() == 2)) && a[0] == "sp" &&
                (a.size() == 2 || a[1] == "sp")) {
                uint64_t n;
                if (!unsignedImmediate(a.back(), n) || !(op == "sub" ? allocate(n) : release(n)))
                    return false;
                continue;
            }
            if (!arm32 && ((op == "mov" && i.args == "x29, sp") ||
                           (op == "add" && a.size() == 3 && a[0] == "x29" && a[1] == "sp"))) {
                uint64_t offset = 0;
                if (a.size() == 3 && (!unsignedImmediate(a[2], offset) || offset > frame))
                    return false;
                fpDepth = frame - offset;
                continue;
            }
            bool fpLocal = op == "sub" && a.size() == 3 && a[1] == "x29";
            if (addressTaken &&
                (fpLocal ||
                 (((op == "add" && a.size() == 3) || (op == "mov" && a.size() == 2)) && a[1] == "sp")) &&
                a[0].starts_with("x") && regno(a[0]) < 29) {
                uint64_t offset = 0;
                if ((a.size() == 3 && !unsignedImmediate(a[2], offset)) || offset >= frame ||
                    (fpLocal && (fpDepth < 0 || uint64_t(fpDepth) > frame - offset)))
                    return false;
                const auto where = fpLocal ? -fpDepth - int64_t(offset) : int64_t(offset) - int64_t(frame);
                auto nearby = slots.upper_bound(where);
                if (nearby != slots.begin()) {
                    const auto &[pos, value] = *std::prev(nearby);
                    if (where < pos + value.bits / 8 && value.expr.starts_with("@"))
                        return false;
                }
                write(regno(a[0]), 64, "(uint64_t)(uintptr_t)" + local(where));
                continue;
            }
            // An adjacent Q-register copy captures all 16 bytes before writing,
            // including when the source and destination overlap.
            if (!arm32 && !join && (op == "ldr" || op == "ldur") && !a.empty() && a[0].starts_with("q") &&
                pc + 1 < body.size() && (body[pc + 1].op == "str" || body[pc + 1].op == "stur")) {
                auto dest = operands(body[pc + 1].args);
                string from, to;
                uint64_t x, y;
                if (!fieldAddress(a, 1, from, x) || !fieldAddress(dest, 1, to, y) || dest[0] != a[0])
                    return false;
                string src = "(" + read(from, 64) + " + " + std::to_string(x) + "ULL)";
                string dst = "(" + read(to, 64) + " + " + std::to_string(y) + "ULL)";
                if (!valid)
                    return false;
                statements += "    memmove((void *)(uintptr_t)" + dst + ", (const void *)(uintptr_t)" + src +
                              ", 16);\n";
                writesMemory = true;
                ++pc;
                continue;
            }
            bool pair = op == "stp" || op == "ldp";
            bool load = op == "ldurb" || op == "ldurh" || op == "ldp" || op == "ldr" || op == "ldur" ||
                        op == "ldrb" || op == "ldrh";
            bool store = op == "sturb" || op == "sturh" || op == "stp" || op == "str" || op == "stur" ||
                         op == "strb" || op == "strh";
            if (load || store) {
                size_t nreg = pair ? 2 : 1;
                if (a.size() <= nreg)
                    return false;
                RegisterOffset dynamic;
                string displacement;
                if (!arm32 && !pair && dynamic.parse(a)) {
                    displacement =
                        dynamic.displacement(read(dynamic.index, dynamic.index.starts_with("w") ? 32 : 64));
                    if (!valid || dynamic.base == "x29")
                        return false;
                    a = {a[0], "[" + dynamic.base + "]"};
                }
                string mem = a[nreg];
                if (!mem.starts_with("["))
                    return false;
                bool index = !mem.ends_with("]");
                string base = mem.substr(1, mem.size() - (index ? 1 : 2));
                string disp = index && a.size() > nreg + 1 ? a[nreg + 1] : "#0";
                bool pre = disp.ends_with("]!");
                if (index && !disp.ends_with("]") && !pre)
                    return false;
                if (index)
                    disp.resize(disp.size() - (pre ? 2 : 1));
                bool neg = disp.starts_with("#-");
                if (neg)
                    disp.erase(1, 1);
                uint64_t offset = 0, post = 0;
                if (!unsignedImmediate(disp, offset) || offset > 0x1000000)
                    return false;
                if (a.size() != nreg + 1 + index &&
                    (index || a.size() != nreg + 2 || !unsignedImmediate(a.back(), post)))
                    return false;
                if (pre && (base != "sp" || !neg || !allocate(offset)))
                    return false;
                int64_t delta = pre ? 0 : neg ? -int64_t(offset) : int64_t(offset);
                bool stack = base == "sp" || (!arm32 && base == "x29");
                if (post && base != "sp")
                    return false;
                string addr;
                if (!stack) {
                    if (arm32 || !base.starts_with("x") || regno(base) == 99 ||
                        (pair && load && a[0] == base))
                        return false;
                    addr = read(base, 64);
                    if (!displacement.empty())
                        addr = "(" + addr + " + " + displacement + ")";
                    if (!valid)
                        return false;
                }
                const auto imported = !stack && load && !pair && regs.count(regno(base)) &&
                                              regs.at(regno(base)).address && displacement.empty() &&
                                              delta >= 0 &&
                                              regs.at(regno(base)).address <= UINT64_MAX - uint64_t(delta)
                                          ? slotImport(dec.pe, regs.at(regno(base)).address + uint64_t(delta))
                                          : nullptr;
                if (expand && op == "stp" && a[0] == "x22" && a[1].starts_with("x") && !path.child.empty() &&
                    addr == path.child && !delta && !post && !pre) {
                    if (std::any_of(resumeRefs.begin(), resumeRefs.end(), [&](const ResumeRef &ref) {
                            return ref.use == i.site && ref.kind == "context_store" &&
                                   path.resumeSites.count(ref.site);
                        }))
                        path.header = addr;
                }
                for (size_t j = 0; j < nreg; j++) {
                    unsigned bits = a[j].starts_with("x") ? 64 : 32;
                    unsigned width = op.ends_with("b") ? 8 : op.ends_with("h") ? 16 : bits;
                    unsigned k = regno(a[j]);
                    if (!arm32 && (a[j] == "x29" || a[j] == "x30"))
                        k = a[j] == "x29" ? 29 : 30;
                    bool zeroStore = !arm32 && store && (a[j] == "xzr" || a[j] == "wzr");
                    if (k == 99 && !zeroStore)
                        return false;
                    int64_t off = delta + int64_t(j * width / 8);
                    if (stack) {
                        if (base == "x29" && fpDepth < 0)
                            return false;
                        off -= base == "sp" ? int64_t(frame) : fpDepth;
                        if (off < -int64_t(frame) || off + width / 8 > 0 || (arm32 && width != bits))
                            return false;
                        if (store) {
                            auto itSlot = slots.lower_bound(off - 7);
                            while (itSlot != slots.end() && itSlot->first < off + width / 8) {
                                if (itSlot->first + itSlot->second.bits / 8 > off)
                                    itSlot = slots.erase(itSlot);
                                else
                                    ++itSlot;
                            }
                            if (width < bits)
                                slots[off] = {"(uint32_t)(uint" + std::to_string(width) + "_t)(" +
                                                  read(a[j], bits) + ")",
                                              width};
                            else if (!arm32 && !zeroStore && k >= 19 && !regs.count(k) &&
                                     !(addressTaken && k == 20 && sig.incomingX20))
                                slots[off] = {"@" + a[j], bits};
                            else
                                slots[off] = {read(a[j], bits), bits};
                            if (addressTaken && !slots[off].expr.starts_with("@")) {
                                string var = "v" + std::to_string(temp++);
                                statements += "    uint" + std::to_string(width) + "_t " + var + " = " +
                                              slots[off].expr + ";\n    memcpy(" + local(off) + ", &" + var +
                                              ", sizeof " + var + ");\n";
                            }
                        } else {
                            auto slot = slots.find(off);
                            if (slot == slots.end() || slot->second.bits != width)
                                return false;
                            auto &saved = slot->second.expr;
                            if (saved.starts_with("@")) {
                                if (saved != "@" + a[j])
                                    return false;
                                regs.erase(k);
                                if (k == 29)
                                    fpDepth = -1;
                            } else if (k < 29 && addressTaken) {
                                string var = "v" + std::to_string(temp++);
                                statements += "    uint" + std::to_string(width) + "_t " + var +
                                              ";\n    memcpy(&" + var + ", " + local(off) + ", sizeof " +
                                              var + ");\n";
                                write(k, bits, "(" + typeName(bits) + ")" + var);
                            } else if (k < 29)
                                write(k, bits, saved);
                            else
                                return false;
                        }
                    } else {
                        if (k >= 29 && !zeroStore)
                            return false;
                        string t = "uint" + std::to_string(width) + "_t";
                        string pointer =
                            "(const void *)(uintptr_t)(" + addr + " + (" + std::to_string(off) + "))";
                        string var = "v" + std::to_string(temp++);
                        if (load) {
                            statements += "    " + t + " " + var + ";\n    memcpy(&" + var + ", " + pointer +
                                          ", sizeof " + var + ");\n";
                            write(k, bits, "(" + typeName(bits) + ")" + var);
                            if (valid && bits == 64 && width == 64) {
                                const auto &value = regs.at(k).expr;
                                if (imported && *imported == "_$s10Foundation4DataVN")
                                    metadataValues.insert(value);
                                if (off == -8 && metadataValues.count(addr))
                                    witnessTables[value] = addr;
                                if ((off == 8 || off == 16) && witnessTables.count(addr))
                                    witnessMethods[value] = {witnessTables.at(addr), off};
                            }
                        } else {
                            statements +=
                                "    " + t + " " + var + " = (" + t + ")(" + read(a[j], bits) + ");\n";
                            statements += "    memcpy((void *)(uintptr_t)(" + addr + " + (" +
                                          std::to_string(off) + ")), &" + var + ", sizeof " + var + ");\n";
                            writesMemory = true;
                        }
                    }
                }
                if (async && expand && tagged && op == "ldr" && a[0] == "x0" && base == "x22" && delta == 8 &&
                    !post && valid) {
                    path.resume = regs.at(0).expr;
                    path.context = addr;
                }
                if (async && !stack && op == "ldp" && valid) {
                    if (a[0].starts_with("x") && a[1] == "x20") {
                        path.capture = regs.at(20).expr;
                        path.descriptor = regs.at(regno(a[0])).expr;
                        path.displacement.clear();
                        path.extended.clear();
                        path.entry.clear();
                    } else if (a[0].starts_with("w") && !delta && addr == path.descriptor) {
                        path.displacement = regs.at(regno(a[0])).expr;
                    }
                }
                if (!valid || (post && !release(post)))
                    return false;
                continue;
            }
            if (a.size() < 2 || (regno(a[0]) == 99 && op != "sbcs"))
                return false;
            unsigned bits = a[0][0] == 'x' ? 64 : 32, k = regno(a[0]);
            if (!arm32 && (op == "adrp" || op == "adr") && a.size() == 2) {
                uint64_t addr;
                if (!number(a[1], addr, 16))
                    return false;
                write(k, 64, hex(addr) + "ULL");
                regs.at(k).address = addr;
            } else if (!arm32 && op == "sxtw" && a.size() == 2 && bits == 64 && a[1].starts_with("w")) {
                auto source = read(a[1], 32);
                write(k, 64, "(uint64_t)(int64_t)(int32_t)(" + source + ")");
                if (valid && source == path.displacement)
                    path.extended = regs.at(k).expr;
            } else if (expand && op == "ccmp" && a.size() == 4 && pc + 1 < body.size() &&
                       (body[pc + 1].op == "b.eq" || body[pc + 1].op == "b.ne" || body[pc + 1].op == "cset" ||
                        body[pc + 1].op == "csetm")) {
                // Only Z is consumed. Either compare the operands or take Z
                // from the immediate NZCV value when the condition is false.
                string guard = comparison(a[3]);
                uint64_t nzcv;
                if (guard.empty() || !unsignedImmediate(a[2], nzcv) || nzcv > 15)
                    return false;
                auto x = read(a[0], bits), y = read(a[1], bits);
                lhs = "(" + guard + " ? (" + x + " == " + y + ") : " + ((nzcv & 4) ? "1" : "0") + ")";
                rhs = "1";
                cmpBits = 1;
            } else if (!arm32 && op == "sbcs" && a.size() == 3 && a[0] == "xzr" && a[2] == "xzr" &&
                       cmpBits == 64 && pc && body[pc - 1].op == "cmp" && pc + 1 < body.size() &&
                       (body[pc + 1].op == "b.hs" || body[pc + 1].op == "b.lo")) {
                // High word minus zero and the low-word borrow. Only carry
                // is valid, so consume it at the immediately following branch.
                lhs = "(" + read(a[1], 64) + " != 0 || " + comparison("hs") + ")";
                rhs = "1";
                cmpBits = 2;
            } else if (!arm32 && op == "cmn" && a.size() == 2) {
                auto x = read(a[0], bits), y = read(a[1], bits);
                lhs = "(" + typeName(bits) + ")(" + x + " + " + y + ")";
                rhs = "0";
                cmpBits = 1;
            } else if (!arm32 && op == "tst" && a.size() == 2) {
                // Model only the zero flag for the bitwise test.
                auto x = read(a[0], bits), mask = read(a[1], bits);
                lhs = "(" + x + " & " + mask + ")";
                rhs = "0";
                cmpBits = 1;
            } else if (!arm32 && op == "cmp" && a.size() == 3 && a[1].starts_with("w") &&
                       (a[2] == "uxtb" || a[2] == "uxth")) {
                lhs = read(a[0], bits);
                rhs = "(" + typeName(bits) + ")" + (a[2] == "uxtb" ? "(uint8_t)" : "(uint16_t)") + "(" +
                      read(a[1], 32) + ")";
                cmpBits = bits;
            } else if (op == "cmp" && a.size() == 2) {
                lhs = read(a[0], bits);
                rhs = read(a[1], bits);
                cmpBits = bits;
            } else if (!arm32 && (op == "cset" || op == "csetm") && a.size() == 2) {
                auto cond = comparison(a[1]);
                if (cond.empty())
                    return false;
                string one = op == "cset" ? "1u" : bits == 64 ? "UINT64_MAX" : "UINT32_MAX";
                write(k, bits, "(" + cond + " ? " + one + " : 0u)");
            } else if (((op == "csel" || op == "csinc" || op == "csinv") && a.size() == 4) ||
                       (!it.empty() && op == "mov" + it && a.size() == 2)) {
                string cc = it.empty() ? a[3] : it;
                string cond = comparison(cc);
                if (cond.empty())
                    return false;
                string yes = read(a[1], bits), no = read(it.empty() ? a[2] : a[0], bits);
                if (op == "csinc")
                    no = "(" + no + " + 1u)";
                if (op == "csinv")
                    no = "(~" + no + ")";
                write(k, bits, "(" + cond + " ? " + yes + " : " + no + ")");
                it.clear();
            } else {
                if (!it.empty())
                    return false;
                if (op.ends_with("s") && (ops.count(op.substr(0, op.size() - 1)) || op == "movs")) {
                    op.pop_back();
                    cmpBits = 0;
                }
                if (!arm32 && op == "bfxil" && a.size() == 4) {
                    uint64_t low, n;
                    if (!unsignedImmediate(a[2], low) || !unsignedImmediate(a[3], n) || !n || low >= bits ||
                        n > bits - low)
                        return false;
                    string mask = hex(UINT64_MAX >> (64 - n)) + (bits == 64 ? "ULL" : "u");
                    auto old = read(a[0], bits), src = read(a[1], bits);
                    write(k, bits,
                          "((" + old + " & ~" + mask + ") | ((" + src + " >> " + std::to_string(low) +
                              ") & " + mask + "))");
                } else if (!arm32 && op == "movk" && (a.size() == 2 || a.size() == 3)) {
                    uint64_t part, shift = 0;
                    if (!unsignedImmediate(a[1], part) || part > 65535 ||
                        (a.size() == 3 &&
                         (!a[2].starts_with("lsl #") || !unsignedImmediate(a[2].substr(4), shift) ||
                          shift >= bits || shift % 16)))
                        return false;
                    string suffix = bits == 64 ? "ULL" : "u";
                    write(k, bits,
                          "((" + read(a[0], bits) + " & ~" + hex(uint64_t(65535) << shift) + suffix + ") | " +
                              hex(part << shift) + suffix + ")");
                } else if ((op == "mov" || op == "movw" || op == "neg" || op == "mvn") && a.size() == 2) {
                    // Copying a zero-extended W register into x0 does
                    // not widen a byte/word result on sibling return paths.
                    if (expand && op == "mov" && a[0] == "x0" && bits == 64 && regs.count(regno(a[1])) &&
                        regs.at(regno(a[1])).bits == 32 && !sig.fourWords && !sig.metadata && hasWordReturn)
                        bits = 32;
                    string x = read(a[1], bits);
                    uint64_t address = 0;
                    if (op == "mov" && bits == 64 && regs.count(regno(a[1])))
                        address = regs.at(regno(a[1])).address;
                    write(k, bits, op == "neg" ? "(-" + x + ")" : op == "mvn" ? "(~" + x + ")" : x);
                    if (valid)
                        regs.at(k).address = address;
                } else if (ops.count(op)) {
                    if (a.size() == 2 && arm32)
                        a.insert(a.begin() + 1, string(a[0]));
                    if (a.size() != 3 && a.size() != 4)
                        return false;
                    string x = read(a[1], bits);
                    bool extend = bits == 64 && a.size() == 4 && (op == "add" || op == "sub") &&
                                  a[2].starts_with("w") && (a[3] == "sxtw" || a[3] == "uxtw");
                    string y = read(a[2], extend ? 32 : bits);
                    if (extend)
                        y = (a[3] == "sxtw" ? "(uint64_t)(int64_t)(int32_t)(" : "(uint64_t)(") + y + ")";
                    else if (a.size() == 4) {
                        uint64_t amount;
                        if (!a[3].starts_with("lsl #") || !unsignedImmediate(a[3].substr(4), amount) ||
                            amount >= bits)
                            return false;
                        y = "(" + y + " << " + read(a[3].substr(4), bits) + ")";
                    }
                    if (!arm32 && (op == "lsl" || op == "lsr" || op == "asr") && regno(a[2]) != 99) {
                        y = "(" + y + " & " + std::to_string(bits - 1) + "u)";
                    } else if (op == "lsl" || op == "lsr" || op == "asr") {
                        uint64_t amount;
                        if (!unsignedImmediate(a[2], amount) || amount >= bits)
                            return false;
                    }
                    if (op == "asr")
                        x = string(bits == 64 ? "(int64_t)" : "(int32_t)") + "(" + x + ")";
                    string expr = "(" + x + " " + ops.at(op) + " " + y + ")";
                    if (op == "asr")
                        expr = "(" + typeName(bits) + ")" + expr;
                    uint64_t address = 0, offset;
                    if (op == "add" && bits == 64 && a.size() == 3 && regs.count(regno(a[1])) &&
                        unsignedImmediate(a[2], offset)) {
                        auto base = regs.at(regno(a[1])).address;
                        if (base && offset <= UINT64_MAX - base)
                            address = base + offset;
                    }
                    write(k, bits, expr);
                    if (valid)
                        regs.at(k).address = address;
                    if (valid && op == "add" && bits == 64 && a.size() == 3 && !path.extended.empty() &&
                        ((x == path.extended && y == path.descriptor) ||
                         (y == path.extended && x == path.descriptor)))
                        path.entry = regs.at(k).expr;
                } else
                    return false;
            }
            if (!valid)
                return false;
        }
        if (!done || !it.empty() || frame || dynamicFrame || tagged || join || !pending.empty()) {
            reason = "no supported return";
            return false;
        }
        if (!regs.count(0) && !anyVoidCall && (bareReturn || (!writesMemory && !voidEffect))) {
            unknown = active.size() == 1;
            reason = "no return value established; signature unknown";
            return false;
        }
        sig.result = regs.count(0) ? regs.at(0).bits : 0;
        if (sig.metadata && (sig.result != 64 || !regs.count(1)))
            return false;
        if (usesWords)
            prototypes = "#ifndef RM_WORDS4_DEFINED\n#define RM_WORDS4_DEFINED\nstruct rm_words4 { uint64_t "
                         "x0, x1, x2, x3; };\n#endif\n" +
                         prototypes;
        if (usesMetadata)
            prototypes = "#ifndef RM_SWIFT_METADATA_DEFINED\n#define RM_SWIFT_METADATA_DEFINED\n"
                         "struct rm_metadata { uint64_t value, state; };\n#endif\n" +
                         prototypes;
        if(sources && active.size()==1 && sig.result && !expand)
            (*sources)["return " + returnValue() + ";"].insert(failed);
        if (addressTaken && maxFrame)
            statements = "    _Alignas(16) uint8_t rm_stack[" +
                         std::to_string((maxFrame + 15) & ~uint64_t(15)) + "] = {0};\n" + statements;
        signatures[r] = sig;
        active.erase(r);
        output = "#include <stdint.h>\n#include <string.h>\n" + prototypes +
                 functionHeader(dec.pe, body, sig, active.empty() ? types : nullptr) + statements +
                 (sig.result && !expand ? "    return " + returnValue() + ";\n" : "") + "}\n";
        return true;
    }
};
// For integer leaf functions with multiple branches, keep C labels at
// branch destinations. A worklist intersects definite register writes at
// joins, including back edges. A missing definition can be an ABI argument
// only in x0..x7. Unknown flags, external transfers and calls reject the lift.
struct IntegerFlow {
    struct State {
        uint32_t defined = 0;
        unsigned flags = 0;
        bool merge(State other) {
            State before = *this;
            defined &= other.defined;
            if (flags != other.flags)
                flags = 0;
            return defined != before.defined || flags != before.flags;
        }
    };
    const Image &image;
    const Body &code;
    struct Line {
        State in;
        bool reached = false, label = false;
        string text;
    };
    std::vector<Line> lines;
    std::vector<size_t> work;
    Signature sig;
    uint32_t used = 0;
    unsigned widths[31] = {};
    bool valid = true, hasStore = false, flagsUsed = false, setsFlags = false, subsUsed = false,
         hasBranch = false;
    explicit IntegerFlow(const Image &i, const Body &b) : image(i), code(b), lines(b.size()) {}
    void edge(size_t k, State s, bool label = false) {
        if (k >= code.size()) {
            valid = false;
            return;
        }
        auto &line = lines[k];
        line.label |= label;
        if (!line.reached) {
            line.reached = true;
            line.in = s;
            work.push_back(k);
        } else if (line.in.merge(s))
            work.push_back(k);
    }
    static string label(uint32_t site) { return "block_" + hex(site).substr(2); }
    static string var(unsigned k) { return "v" + std::to_string(k); }
    static unsigned bits(const string &s) { return s.starts_with("w") ? 32 : 64; }
    string read(const string &s, State state, unsigned width) {
        if (s == "wzr" || s == "xzr")
            return width == 32 ? "0u" : "0ULL";
        if (s.starts_with("#")) {
            bool neg = s.starts_with("#-");
            uint64_t value;
            if (!unsignedImmediate(neg ? "#" + s.substr(2) : s, value)) {
                valid = false;
                return {};
            }
            return string(neg ? "-" : "") + std::to_string(value) + (width == 32 ? "u" : "ULL");
        }
        unsigned k = gpr(s);
        if (k >= 31) {
            valid = false;
            return {};
        }
        if (!(state.defined & (1u << k))) {
            if (k >= 8) {
                valid = false;
                return {};
            }
            if (sig.params.size() <= k)
                sig.params.resize(k + 1, 32);
            sig.params[k] = std::max(sig.params[k], width);
        }
        used |= 1u << k;
        return width == 32 ? "(uint32_t)" + var(k) : var(k);
    }
    string compare(string cc, State state) {
        static const std::map<string, string> rel = {{"eq", "=="}, {"ne", "!="}, {"lo", "<"}, {"hs", ">="},
                                                     {"ls", "<="}, {"hi", ">"},  {"lt", "<"}, {"le", "<="},
                                                     {"gt", ">"},  {"ge", ">="}};
        if (!state.flags || !rel.count(cc)) {
            valid = false;
            return {};
        }
        flagsUsed = true;
        bool sign = cc == "lt" || cc == "le" || cc == "gt" || cc == "ge";
        string cast = sign ? (state.flags == 32 ? "(int32_t)" : "(int64_t)") : "";
        return cast + "left " + rel.at(cc) + " " + cast + "right";
    }
    bool translate(size_t idx) {
        auto &line = lines[idx];
        State st = line.in;
        auto &i = code[idx];
        auto &op = i.op;
        auto a = operands(i.args);
        string &text = line.text;
        text.clear();
        if (i.returns())
            return true;
        if (i.target || a.empty())
            return false;
        auto set = [&](const string &dst, string expr) {
            unsigned k = gpr(dst), w = bits(dst);
            if (k >= 31) {
                valid = false;
                return;
            }
            used |= 1u << k;
            st.defined |= 1u << k;
            widths[k] |= w;
            text += var(k) + " = (" + typeName(w) + ")(" + expr + ");";
        };
        unsigned w = bits(a[0]);
        auto readW = [&](const string &s) { return read(s, st, w); };
        if (op == "b" || op.starts_with("b.") || op == "cbz" || op == "cbnz" || op == "tbz" || op == "tbnz") {
            uint64_t addr, first = image.imageBase + code.front().site;
            if (!number(a.back(), addr, 16) || addr < first || (addr - first) % 4 ||
                (addr - first) / 4 >= code.size())
                return false;
            size_t dest = (addr - first) / 4;
            string cond;
            if (op.starts_with("b."))
                cond = compare(op.substr(2), st);
            else if (op == "cbz" || op == "cbnz")
                cond = readW(a[0]) + (op == "cbz" ? " == 0" : " != 0");
            else if (op == "tbz" || op == "tbnz") {
                uint64_t bit;
                if (a.size() != 3 || !unsignedImmediate(a[1], bit) || bit >= w)
                    return false;
                cond = "(" + readW(a[0]) + " & " + hex(uint64_t(1) << bit) + "ULL)" +
                       (op == "tbz" ? " == 0" : " != 0");
            }
            if (!valid)
                return false;
            if (!cond.empty())
                text = "if (" + cond + ") ";
            text += "goto " + label(code[dest].site) + ";";
            edge(dest, st, true);
            hasBranch = true;
            if (op == "b")
                return valid;
        } else if ((op == "cmp" && a.size() == 2) || (op == "subs" && a.size() == 3)) {
            unsigned n = op == "cmp" ? 0 : 1;
            string l = readW(a[n]), r = readW(a[n + 1]);
            text = "left = " + l + "; right = " + r + ";";
            if (n)
                text += "\n    ";
            setsFlags = true;
            subsUsed |= n != 0;
            st.flags = w;
            if (n)
                set(a[0], "left - right");
        } else if ((op == "csel" || op == "csinc" || op == "csinv") && a.size() == 4) {
            string yes = readW(a[1]), no = readW(a[2]);
            if (op == "csinc")
                no = "(" + no + " + 1u)";
            if (op == "csinv")
                no = "~" + no;
            set(a[0], "(" + compare(a[3], st) + ") ? " + yes + " : " + no);
        } else if ((op == "mov" || op == "neg" || op == "mvn") && a.size() == 2) {
            string v = readW(a[1]);
            set(a[0], op == "neg" ? "-(" + v + ")" : op == "mvn" ? "~(" + v + ")" : v);
        } else if (op == "ldurb" || op == "sturb" || op == "ldrb" || op == "ldrh" || op == "ldurh" ||
                   op == "ldr" || op == "ldur" || op == "strb" || op == "strh" || op == "sturh" ||
                   op == "str" || op == "stur" || op == "stp") {
            bool store = op.starts_with("st");
            unsigned count = op == "stp" ? 2 : 1;
            if (a.size() <= count || !a[count].starts_with("[x") || !a.back().ends_with("]"))
                return false;
            RegisterOffset dynamic;
            string extra;
            if (count == 1 && dynamic.parse(a)) {
                extra = dynamic.displacement(read(dynamic.index, st, bits(dynamic.index)));
                a = {a[0], "[" + dynamic.base + "]"};
            }
            a.back().pop_back();
            string address = read(a[count].substr(1), st, 64);
            if (!extra.empty())
                address = "(" + address + " + " + extra + ")";
            uint64_t off = 0;
            if (a.size() != count + 1 && (a.size() != count + 2 || !unsignedImmediate(a.back(), off)))
                return false;
            unsigned width = op.ends_with("b") ? 8 : op.ends_with("h") ? 16 : w;
            string type = "uint" + std::to_string(width) + "_t";
            text = "{ ";
            if (!store && gpr(a[0]) == 31)
                return false;
            for (unsigned j = 0; j < count; ++j) {
                string ptr =
                    "(void *)(uintptr_t)(" + address + " + " + std::to_string(off + j * width / 8) + "ULL)";
                string tmp = "word" + std::to_string(j);
                text += type + " " + tmp;
                if (store) {
                    text += " = (" + type + ")(" + readW(a[j]) + "); memcpy(" + ptr + ", &" + tmp +
                            ", sizeof " + tmp + "); ";
                    hasStore = true;
                } else {
                    text += "; memcpy(&" + tmp + ", " + ptr + ", sizeof " + tmp + "); ";
                    set(a[j], tmp);
                }
            }
            text += " }";
        } else {
            static const std::map<string, string> binary = {{"add", "+"},  {"sub", "-"}, {"mul", "*"},
                                                            {"orr", "|"},  {"and", "&"}, {"eor", "^"},
                                                            {"lsl", "<<"}, {"lsr", ">>"}};
            if (!binary.count(op) || (a.size() != 3 && a.size() != 4))
                return false;
            string l = readW(a[1]), r = readW(a[2]);
            if (a.size() == 4) {
                uint64_t amount;
                if (!a[3].starts_with("lsl #") || !unsignedImmediate(a[3].substr(4), amount) || amount >= w)
                    return false;
                r = "(" + r + " << " + std::to_string(amount) + ")";
            }
            if (op == "lsl" || op == "lsr")
                r = "(" + r + " & " + std::to_string(w - 1) + "u)";
            set(a[0], l + " " + binary.at(op) + " " + r);
        }
        if (!valid)
            return false;
        edge(idx + 1, st);
        return valid;
    }
    bool lift(string &out, TypeFacts *types) {
        if (code.empty() || code.size() > 2048 || image.intel || image.arm32)
            return false;
        edge(0, {});
        for (size_t i = 0; i < work.size(); i++)
            if (!translate(work[i]))
                return false;
        if (!hasBranch || widths[0] == (32 | 64) || (!widths[0] && !hasStore))
            return false;
        sig.result = widths[0];
        bool returned = false;
        string text;
        for (size_t k = 0; k < lines.size(); k++) {
            auto &line = lines[k];
            if (!line.reached)
                continue;
            if (line.label)
                text += label(code[k].site) + ":\n";
            if (code[k].returns()) {
                if (sig.result && !(line.in.defined & 1))
                    return false;
                returned = true;
                line.text = sig.result ? "return (" + typeName(sig.result) + ")v0;" : "return;";
            }
            text += "    " + line.text + "\n";
        }
        if (!returned || (setsFlags && !flagsUsed && !subsUsed))
            return false;
        string decl;
        for (unsigned k = 0; k < 31; k++)
            if (used & (1u << k)) {
                decl += "    uint64_t " + var(k);
                if (k < sig.params.size())
                    decl += " = a" + std::to_string(k);
                decl += ";\n";
            }
        if (setsFlags)
            decl += "    uint64_t left, right;\n";
        out = "#include <stdint.h>\n#include <string.h>\n" + functionHeader(image, code, sig, types) + decl +
              text + "}\n";
        return true;
    }
};

void emitLineMap(const Image &image, const Body &body, const string &text, const SourceLines &sources) {
    std::vector<string> lines;
    std::map<uint32_t, std::vector<size_t>> reverse;
    std::map<size_t, uint32_t> forward;
    std::istringstream input(text);
    for (string line; std::getline(input, line);) {
        lines.push_back(line);
        auto it = sources.find(trimmedLine(line));
        if (it != sources.end() && it->second.size() == 1) {
            auto site = *it->second.begin();
            reverse[site].push_back(lines.size());
            forward[lines.size()] = site;
        }
    }
    auto va = [&](uint32_t r) { return quote(hex(image.imageBase + r)); };
    printf("{\"t\":\"fn\",\"va\":%s,\"rva\":%s,\"ranges\":[[%s,%s]],\"stats\":{\"code_lines\":%zu,\"mapped_"
           "lines\":%zu,\"insns\":%zu,\"insns_mapped\":%zu}}\n",
           va(body.front().site).c_str(), quote(hex(body.front().site)).c_str(),
           va(body.front().site).c_str(),
           quote(hex(image.imageBase + body.back().site + body.back().length)).c_str(), lines.size(),
           forward.size(), body.size(), reverse.size());
    for (size_t n = 1; n <= lines.size(); n++) {
        printf("{\"t\":\"line\",\"n\":%zu,\"text\":%s", n, quote(lines[n - 1]).c_str());
        if (forward.count(n)) {
            auto address = va(forward.at(n));
            printf(",\"kind\":\"m\",\"primary\":%s,\"insns\":[%s]", address.c_str(), address.c_str());
        }
        puts("}");
    }
    printf("{\"t\":\"rev\",\"map\":[");
    bool comma = false;
    for (auto &[site, ns] : reverse) {
        printf("%s{\"va\":%s,\"l\":[", comma ? "," : "", va(site).c_str());
        for (size_t k = 0; k < ns.size(); ++k)
            printf("%s%zu", k ? "," : "", ns[k]);
        printf("]}");
        comma = true;
    }
    puts("]}");
}

int showFunction(const Decoder &decoder, uint32_t r, uint32_t size, const Options &opt) {
    const auto &image = decoder.pe;
    Body body;
    bool complete = decoder.decode(r, size, [&](const Instruction &i) { body.push_back(i); });
    if (body.empty())
        return error("expected a decodable aligned address in executable code");
    const char *arch = image.intel ? "x86_64" : image.thumb(r) ? "Thumb" : image.arm32 ? "ARM" : "ARM64";
    Lifter lifter(decoder);
    TypeFacts types;
    if (opt.types && !types.bind(image, body, opt.swiftArguments))
        return error(
            "--swift-type requires a unique Swift struct with a known fixed layout and named fields");
    if (opt.types)
        lifter.types = &types;
    SourceLines sources;
    if (opt.lineMap) lifter.sources=&sources;
    string output, reason;
    int rc = 0;
    const char *status = "assembly";
    if (!complete) {
        rc = 2;
        status = "decode_error";
        reason = "incomplete instruction stream";
    } else if (!opt.assembly) {
        auto reconstruct = [&]() {
            if (lifter.lift(r, body, output))
                return true;
            if (lifter.unknown || image.arm32 || body.size() > 2048 ||
                (!swiftFrame(body) && std::none_of(body.begin(), body.end(), [](const Instruction &i) {
                    return i.tail || i.op == "br" || i.op == "ccmp" || i.op == "tst" || i.op == "bl" ||
                           i.op == "blr";
                })))
                return false;
            Lifter branches(decoder);
            sources.clear();
            branches.sources = lifter.sources;
            branches.types = lifter.types;
            if (branches.lift(r, body, output, true))
                return true;
            if (image.format == "Mach-O" && !branches.failureCalls.empty()) {
                Lifter interfaces(decoder);
                interfaces.allowObservers = true;
                interfaces.types = lifter.types;
                sources.clear();
                interfaces.sources = lifter.sources;
                if (interfaces.lift(r, body, output, true) && !interfaces.inferredCalls.empty()) {
                    lifter.inferredCalls = std::move(interfaces.inferredCalls);
                    return true;
                }
            }
            lifter.reason = branches.reason;
            lifter.failed = branches.failed;
            lifter.failureCalls = std::move(branches.failureCalls);
            return false;
        };
        auto integerFlow = [&]() {
            if (image.arm32 || body.size() > 2048)
                return false;
            IntegerFlow flow(image, body);
            if (!flow.lift(output, lifter.types))
                return false;
            if (opt.lineMap) {
                sources.clear();
                for (size_t k = 0; k < body.size(); ++k)
                    if (flow.lines[k].reached)
                        sources[trimmedLine(flow.lines[k].text)].insert(body[k].site);
            }
            return true;
        };
        if (!image.intel && (reconstruct() || integerFlow()))
            status = "reconstructed_c";
        else {
            rc = lifter.unknown ? 4 : 3;
            status = lifter.unknown ? "unknown_signature" : "assembly_fallback";
            reason = image.intel ? "Mach-O x86_64 supports assembly only" : lifter.reason;
        }
    }
    auto va = [&](uint32_t site) { return hex(image.imageBase + site); };
    JumpTable table;
    auto after = image.functions.upper_bound(r);
    if (after != image.functions.end() && jumpTable(decoder, after->first, table) && table.function != r)
        table = {};
    const bool swift = !image.intel && !image.arm32 && swiftFrame(body);
    SwiftInfo info = swift ? analyzeSwift(image, body) : SwiftInfo{};
    Notes notes;
    std::map<uint32_t, std::vector<uint32_t>> accessSites;
    accessSites[r].push_back(r);
    for (const auto &ins : body)
        if (ins.target)
            accessSites[ins.target].push_back(ins.site);
    SwiftReflection{image}.types([&](const SwiftDescriptor &t) {
        if (t.accessor && accessSites.count(t.accessor))
            for (auto site : accessSites.at(t.accessor))
                notes[site].push_back(
                    {t.kind + " " + t.qualified + " metadata", "Swift type descriptor " + va(t.rva)});
    });
    for (const auto &ins : body)
        if (ins.op == "bl" && ins.target) {
            auto selector = selectorStub(decoder, ins.target);
            if (!selector.empty())
                notes[ins.site].push_back({selector, "Objective-C selector stub"});
        }
    if (!opt.annotationPath.empty()) {
        string err;
        if (!addAnnotations(image, body, opt.annotationPath, notes, err))
            return error(err);
    }
    auto cancellations = cancellationSites(image, body);
    for (const auto &site : cancellations) {
        string label =
            site.throws ? "Task.checkCancellation() throws, error in x21" : "Task.isCancelled, Boolean in w0";
        if (!site.condition.empty())
            label += "; " + site.condition + " -> " + hex(site.target);
        notes[site.site].push_back({label, "Swift import and ARM64 ABI"});
    }
    if (!table.targets.empty())
        notes[table.dispatch].push_back(
            {"jump table " + va(after->first) + " (" + std::to_string(table.targets.size()) + " entries)",
             "ARM64 indexed dispatch"});
    auto switches = halfwordTables(image, body);
    for (const auto &[site, t] : switches)
        notes[site].push_back({"halfword jump table (" + std::to_string(t.targets.size()) + " entries)",
                               "ARM64 indexed dispatch"});
    if (!table.targets.empty())
        switches.emplace(table.dispatch, std::move(table));
    for (auto &field : info.fields) {
        string label = field.base + "+" + hex(field.offset) + " (" + std::to_string(field.width) + " B " +
                       (field.store ? "write" : "read") + ")";
        if (!field.role.empty())
            label += " " + field.role;
        notes[field.site].push_back({label, "Swift x22 data flow"});
    }
    for (auto &ref : info.refs)
        notes[ref.site].push_back({"resume " + va(ref.dest), ref.kind + " at " + va(ref.use)});
    if (rc && !lifter.failureCalls.empty()) {
        auto [site, callee] = lifter.failureCalls.front();
        notes[site].push_back({"C reconstruction stopped in " + nameOf(image, callee), "callee analysis"});
    }
    string failed = rc && lifter.failed ? va(lifter.failed) : "";
    if (opt.types && output.empty())
        types.analyze(image, body, nullptr);
    for (auto &[site, labels] : types.annotations)
        notes[site].insert(notes[site].end(), labels.begin(), labels.end());
    if (!output.empty())
        output = types.hints + output;
    if (!opt.around.empty()) {
        uint64_t addr;
        if (!number(opt.around, addr, 16))
            return error("expected an address for --around");
        if (addr >= image.imageBase)
            addr -= image.imageBase;
        auto it = std::find_if(body.begin(), body.end(),
                               [&](auto &i) { return addr >= i.site && addr - i.site < i.length; });
        if (it == body.end())
            return error("address outside function");
        size_t index = it - body.begin();
        body.resize(std::min<size_t>(body.size(), index + opt.context + 1));
        if (index > opt.context)
            body.erase(body.begin(), body.begin() + index - opt.context);
    }
    if (opt.lineMap && !output.empty()) {
        emitLineMap(image, body, output, sources);
        return rc;
    }
    auto instructionBytes = [&](const Instruction &i) {
        auto region = image.region(i.site);
        string bytes;
        for (unsigned j = 0; j < i.length && j < region.bytes; ++j) {
            char tmp[4];
            snprintf(tmp, sizeof tmp, "%02X", image.d[region.offset + j]);
            if (j)
                bytes += " ";
            bytes += tmp;
        }
        return bytes;
    };
    if (opt.raw && opt.json) {
        printf("{\"t\":\"fn\",\"module\":%s,\"va\":%s,\"rva\":%s}\n", quote(opt.module).c_str(),
               quote(va(r)).c_str(), quote(hex(r)).c_str());
        for (auto &i : body) {
            auto bytes = instructionBytes(i);
            printf("{\"t\":\"insn\",\"va\":%s,\"rva\":%s,\"off\":%u,\"mnem\":%s,\"ops\":%s,\"text\":%s,"
                   "\"bytes\":%s",
                   quote(va(i.site)).c_str(), quote(hex(i.site)).c_str(), i.site - r, quote(i.op).c_str(),
                   quote(i.args).c_str(), quote(i.op + " " + i.args).c_str(), quote(bytes).c_str());
            if (i.target)
                printf(",\"target\":%s", quote(va(i.target)).c_str());
            puts("}");
        }
        return rc;
    }
    if (opt.json) {
        printf("{\"format\":\"%s\",\"arch\":\"%s\",\"name\":\"%s\",\"va\":\"%s\",\"rva\":\"%s\",\"size\":%u,"
               "\"status\":\"%s\",\"reason\":\"%s\",\"failing_va\":%s,\"swift_frame\":%s,\"continuation_"
               "candidates\":[",
               image.format.c_str(), arch, rmjson::Esc(nameOf(image, r)).c_str(), va(r).c_str(),
               hex(r).c_str(), size, status, rmjson::Esc(reason).c_str(),
               failed.empty() ? "null" : ("\"" + failed + "\"").c_str(), swift ? "true" : "false");
        auto emitRefs = [&](const std::vector<ResumeRef> &refs) {
            for (const auto &ref : refs)
                printf(
                    "%s{\"site\":\"%s\",\"target\":\"%s\",\"kind\":\"%s\",\"use\":%s,\"condition\":\"%s\"}",
                    &ref == &refs.front() ? "" : ",", va(ref.site).c_str(), va(ref.dest).c_str(),
                    ref.kind.c_str(), ref.use ? ("\"" + va(ref.use) + "\"").c_str() : "null",
                    ref.condition.c_str());
        };
        emitRefs(info.refs);
        printf("],\"failure_calls\":[");
        if (rc) {
            bool comma = false;
            for (auto [site, callee] : lifter.failureCalls) {
                printf("%s{\"site\":\"%s\",\"callee\":\"%s\"}", comma ? "," : "", va(site).c_str(),
                       va(callee).c_str());
                comma = true;
            }
        }
        printf("],\"inferred_calls\":[");
        bool firstCall = true;
        for (auto [site, callee] : lifter.inferredCalls) {
            printf("%s{\"site\":\"%s\",\"callee\":\"%s\",\"kind\":\"swift_observer_effect\"}",
                   firstCall ? "" : ",", va(site).c_str(), va(callee).c_str());
            firstCall = false;
        }
        printf("],\"other_code_references\":[");
        emitRefs(info.other);
        printf("],\"context_accesses\":[");
        for (auto &f : info.fields)
            printf("%s{\"site\":\"%s\",\"base\":\"%s\",\"offset\":\"%s\",\"bytes\":%u,\"access\":\"%s\","
                   "\"register\":\"%s\",\"role\":\"%s\"}",
                   &f == &info.fields.front() ? "" : ",", va(f.site).c_str(), f.base.c_str(),
                   hex(f.offset).c_str(), f.width, f.store ? "write" : "read", rmjson::Esc(f.reg).c_str(),
                   f.role.c_str());
        printf("],\"cancellation_sites\":[");
        for (const auto &site : cancellations) {
            printf("%s{\"site\":\"%s\",\"operation\":\"%s\",\"result\":\"%s\"",
                   &site == &cancellations.front() ? "" : ",", va(site.site).c_str(),
                   site.throws ? "checkCancellation" : "isCancelled", site.throws ? "error_x21" : "bool_w0");
            if (!site.condition.empty())
                printf(",\"branch_if\":\"%s\",\"destination\":\"%s\"", site.condition.c_str(),
                       hex(site.target).c_str());
            printf("}");
        }
        if (opt.types)
            printf("],\"swift_arguments\":%s,\"inferred_fields\":%s,\"field_types\":%s,\"indexed_accesses\":%"
                   "s,\"signature\":%s,"
                   "\"c\":%s,\"instructions\":[",
                   types.swiftArguments.c_str(), quote(types.hints).c_str(), types.json.c_str(),
                   types.indexed.c_str(), output.empty() ? "null" : quote(types.signature).c_str(),
                   output.empty() ? "null" : quote(output).c_str());
        else
            printf("],\"c\":%s,\"instructions\":[",
                   output.empty() ? "null" : ("\"" + rmjson::Esc(output) + "\"").c_str());
        for (const auto &i : body) {
            printf("%s{\"va\":\"%s\",\"mnemonic\":\"%s\",\"operands\":\"%s\"", &i == &body.front() ? "" : ",",
                   va(i.site).c_str(), rmjson::Esc(i.op).c_str(), rmjson::Esc(i.args).c_str());
            if (notes.count(i.site)) {
                printf(",\"annotations\":[");
                bool comma = false;
                for (auto &note : notes.at(i.site)) {
                    printf("%s{\"label\":\"%s\",\"source\":\"%s\"}", comma ? "," : "",
                           rmjson::Esc(note.label).c_str(), rmjson::Esc(note.source).c_str());
                    comma = true;
                }
                printf("]");
            }
            if (auto sw = switches.find(i.site); sw != switches.end()) {
                const auto &table = sw->second;
                printf(",\"switch_targets\":[");
                for (size_t k = 0; k < table.targets.size(); ++k)
                    printf("%s\"%s\"", k ? "," : "", va(table.targets[k]).c_str());
                printf("]");
            }
            if (i.target)
                printf(",\"target\":%s", quotedName(image, i.target).c_str());
            printf("}");
        }
        puts("]}");
    } else {
        printf("// %s %s RVA %s%s\n", image.format.c_str(), arch, hex(r).c_str(), size ? "" : " (preview)");
        if (!output.empty()) {
            puts("// ARM C reconstruction, inferred signature");
            fputs(output.c_str(), stdout);
        } else {
            if (rc)
                printf("// %s%s: %s. Showing assembly.\n", status,
                       failed.empty() ? "" : (" at " + failed).c_str(), reason.c_str());
            if (!types.hints.empty())
                fputs(types.hints.c_str(), stdout);
            if (swift)
                puts("// Swift async frame (tagged x29)");
            for (auto &ref : info.refs)
                printf("// Swift continuation %s via %s at %s %s\n", va(ref.dest).c_str(), ref.kind.c_str(),
                       va(ref.use).c_str(), ref.condition.c_str());
            for (auto &ref : info.other)
                printf("// Code reference %s at %s (%s)\n", va(ref.dest).c_str(), va(ref.site).c_str(),
                       ref.kind.c_str());
            for (auto &i : body) {
                string note = i.target ? " ; " + nameOf(image, i.target) : "";
                if (notes.count(i.site))
                    for (auto &annotation : notes.at(i.site))
                        note += " ; " + rmjson::Esc(annotation.label) + " [" +
                                rmjson::Esc(annotation.source) + "]";
                if (opt.raw)
                    printf("  +0x%04X  %-15s  %-9s %s%s\n", i.site - r, instructionBytes(i).c_str(),
                           i.op.c_str(), i.args.c_str(), note.c_str());
                else
                    printf("  %llx:  %-9s %s%s\n", (unsigned long long)(image.imageBase + i.site),
                           i.op.c_str(), i.args.c_str(), note.c_str());
            }
        }
    }
    return rc;
}
} // namespace

// Negative means the ordinary dispatcher owns this invocation.
int Dispatch(const string &verb, int argc, char **argv) {
    const string cmd = verb == "secs" || verb == "sect" ? "sections" : verb;
    bool tableCommand = cmd == "sections" || cmd == "imports" || cmd == "exports" || cmd == "strings" ||
                        cmd == "triage" || cmd == "peinfo" || cmd == "sql" || cmd == "index" ||
                        cmd == "reindex";
    bool address = cmd == "explain" || cmd == "readstatic";
    bool list = cmd == "funcs";
    bool graph =
        cmd == "xref" || cmd == "callers" || cmd == "callees" || cmd == "calltree" || cmd == "callpath";
    if (!tableCommand && !address && !graph && !list && cmd != "func" && cmd != "decomp" &&
        cmd != "decompile" && cmd != "dec" && cmd != "entry")
        return -1;
    string path = argv[2], target;
    auto plus = path.rfind('+');
    if (!tableCommand && !list && plus != string::npos && !std::ifstream(path, std::ios::binary)) {
        target = path.substr(plus + 1);
        path.resize(plus);
    }
    string module = path;
    for (int i = 3; i + 1 < argc; ++i)
        if (string(argv[i]) == "--dll")
            path = argv[++i];
    namespace fs = std::filesystem;
    std::error_code ec;
    if (!fs::exists(path, ec) && fs::path(path).filename() == path) {
        auto registered = ProfilePath(path);
        if (!registered.empty())
            path = registered;
    }
    fs::path bundle(path);
    if (bundle.filename().empty())
        bundle = bundle.parent_path();
    if (bundle.extension() == ".app" && fs::is_directory(bundle, ec)) {
        auto dir = bundle / "Contents" / "MacOS";
        auto binary = dir / bundle.stem();
        if (!fs::is_regular_file(binary, ec)) {
            binary.clear();
            for (fs::directory_iterator it(dir, ec), end; !ec && it != end; it.increment(ec)) {
                if (!it->is_regular_file(ec))
                    continue;
                char magic[4];
                if (!std::ifstream(it->path(), std::ios::binary).read(magic, 4) || !macho::Recognized(magic))
                    continue;
                if (!binary.empty())
                    return error("multiple Mach-O files, specify the executable inside Contents/MacOS");
                binary = it->path();
            }
            if (binary.empty())
                return error("no executable found in Contents/MacOS");
        }
        path = binary.string();
    }
    // Probe only the machine field before claiming a command. All other
    // formats continue through the existing CLI dispatcher.
    std::ifstream f(path, std::ios::binary);
    char sig[4];
    if (!f.read(sig, 4))
        return -1;
    Image pe;
    string err;
    uint16_t machine;
    bool mach = macho::Recognized(sig);
    if (mach || !memcmp(sig,
                        "\x7f"
                        "ELF",
                        4)) {
        if (!mach && (!f.seekg(18).read((char *)&machine, 2) ||
                      (machine != 40 && machine != 183 && machine != 0x2800 && machine != 0xb700)))
            return -1;
        f.seekg(0, std::ios::end);
        auto length = f.tellg();
        if (length <= 0)
            return error("cannot determine image size");
        pe.d.resize(size_t(length));
        if (!f.seekg(0).read((char *)pe.d.data(), length))
            return error("cannot read image");
        if (!(mach ? macho::LoadImage(pe, err) : elfv::LoadArmImage(pe, err)))
            return error(err);
    } else {
        if (tableCommand || address) return -1; // Existing PE tools already own these verbs.
        uint32_t nt;
        if (memcmp(sig, "MZ", 2) || !f.seekg(60).read((char *)&nt, 4) || !f.seekg(nt).read(sig, 4) ||
            memcmp(sig, "PE\0\0", 4) || !f.read((char *)&machine, 2) ||
            (machine != 0xaa64 && machine != 0x1c4))
            return -1;
        WindowsImage win;
        if (!pefile::Load(path, win, err))
            return error(err);
        if (win.machine != machine || win.pe32plus == win.thumb() || win.secs.empty() ||
            win.u16(nt + 20) < (win.pe32plus ? 112 : 96) || win.secs.size() != win.u16(nt + 6))
            return error("invalid ARM PE header");
        win.discover();
        pe.arm32 = pe.defaultThumb = win.thumb();
        pe.entry = win.normalize(win.u32(nt + 40));
        pe.imageBase = win.imageBase;
        for (const auto &s : win.secs) {
            auto region = win.region(s.va, true);
            if (region.bytes)
                pe.code[s.va] = region;
        }
        pe.functions = std::move(win.functions);
        pe.d = std::move(win.d);
    }
    if (tableCommand) {
        for (auto &[r, fn] : pe.functions)
            if (fn.name.empty())
                fn.name = "sub_" + hex(pe.imageBase + r).substr(2);
        return imageTable(pe, path, module, cmd, argc, argv);
    }
    uint64_t length = 0;
    Options opt;
    opt.module = module;
    auto &json = opt.json;
    auto &cap = opt.cap;
    if (cmd == "calltree")
        cap = 200;
    if (cmd == "callpath")
        opt.depth = 12;
    string goal;
    for (int i = 3; i < argc; i++) {
        string a = argv[i];
        if (a == "--dll" && i + 1 < argc) {
            ++i;
            continue;
        }
        if (!list && !graph && !address && cmd != "entry") {
            if (a == "--swift-type") {
                if (++i >= argc)
                    return error("expected --swift-type a0=Module.Type");
                string spec = argv[i];
                if (spec.size() < 4 || spec[0] != 'a' || spec[1] < '0' || spec[1] > '7' || spec[2] != '=' ||
                    !opt.swiftArguments.emplace(unsigned(spec[1] - '0'), spec.substr(3)).second)
                    return error("expected one --swift-type a0=Module.Type per argument (a0 to a7)");
                opt.types = true;
                continue;
            }
            if (a == "--types") {
                opt.types = true;
                continue;
            }
            if (a == "--linemap") {
                opt.lineMap = true;
                continue;
            }
            if (a == "--devirt=local")
                continue; // GUI default, local targets already resolved.
            if (a == "--around" && i + 1 < argc) {
                opt.around = argv[++i];
                continue;
            }
            if (a == "--ctx") {
                if (++i >= argc || !number(argv[i], opt.context, 10) || opt.context > 100000)
                    return error("invalid context");
                continue;
            }
            if (a == "--raw")
                opt.raw = true;
        }
        if (!list && !graph && cmd != "entry" && a == "--annotations") {
            if (++i >= argc)
                return error("expected annotation file path");
            opt.annotationPath = argv[i];
            continue;
        }
        if (graph && a == "--direct") {
            opt.direct = true;
            continue;
        }
        if ((cmd == "calltree" && a == "--depth") || (cmd == "callpath" && a == "--max-depth")) {
            if (++i >= argc || !number(argv[i], opt.depth, 10) || opt.depth > 256)
                return error("expected depth between 0 and 256");
        } else if ((cmd == "callpath" || cmd == "calltree") && (a == "--up" || a == "--in"))
            opt.up = true;
        else if (cmd == "calltree" && (a == "--down" || a == "--out"))
            opt.up = false;
        else if (cmd != "entry" && a == "--json")
            json = true;
        else if ((list || graph) && a == "--all")
            cap = 0;
        else if ((list || graph || cmd=="explain") && (a == "--max" || a == "--limit")) {
            if (++i >= argc || !number(argv[i], cap, 10))
                return error("expected a numeric limit");
        } else if (!list && !graph && (a == "--asm" || a == "--disasm" || a == "--raw"))
            opt.assembly = true;
        else if (cmd == "readstatic" && !target.empty() && !length) {
            if (!number(a, length, a.starts_with("0x") ? 16 : 10))
                return error("expected byte count");
        } else if (cmd == "callpath" && !target.empty() && goal.empty() && !a.empty() && a[0] != '-')
            goal = a;
        else if (a.empty() || a[0] == '-' || (!list && !target.empty()))
            return error("unsupported analysis argument: " + a);
        else
            target += (target.empty() ? "" : " ") + a;
    }

    for (auto &[r, fn] : pe.functions)
        if (fn.name.empty())
            fn.name = "sub_" + hex(pe.imageBase + r).substr(2);
    if (list) {
        Decoder classifier(pe);
        size_t matched = 0, shown = 0;
        if (json)
            printf("{\"module\":\"%s\",\"format\":\"%s\",\"arch\":\"%s\",\"functions\":[",
                   rmjson::Esc(module).c_str(), pe.format.c_str(),
                   pe.intel   ? "x86_64"
                   : pe.arm32 ? "ARM"
                              : "ARM64");
        string pattern = lower(target);
        std::map<uint32_t, string> metadata;
        SwiftReflection{pe}.types([&](const SwiftDescriptor &t) {
            if (!t.accessor)
                return;
            auto &names = metadata[t.accessor];
            if (!names.empty())
                names += ", ";
            names += t.qualified;
        });
        for (auto &[r, fn] : pe.functions) {
            if (lower(fn.name).find(pattern) == string::npos &&
                (!metadata.count(r) || lower(metadata.at(r)).find(pattern) == string::npos))
                continue;
            ++matched;
            if (cap && shown >= cap)
                continue;
            JumpTable table;
            bool data = jumpTable(classifier, r, table);
            string extra;
            if (metadata.count(r))
                extra = json ? ",\"swift_metadata\":" + quote(metadata.at(r))
                             : "  Swift metadata " + metadata.at(r);
            if (json)
                printf("%s{\"rva\":\"%s\",\"va\":\"%s\",\"size\":%u,\"name\":\"%s\"%s%s}", shown ? "," : "",
                       hex(r).c_str(), hex(pe.imageBase + r).c_str(), fn.size, rmjson::Esc(fn.name).c_str(),
                       data ? ",\"kind\":\"jump_table\"" : "", extra.c_str());
            else
                printf("  %s  %-40s %s+%s  %s%s\n", hex(pe.imageBase + r).c_str(), fn.name.c_str(),
                       path.c_str(), hex(r).c_str(),
                       data      ? "jump table"
                       : fn.size ? (std::to_string(fn.size) + " b").c_str()
                                 : "unknown size",
                       extra.c_str());
            ++shown;
        }
        if (json)
            printf("],\"matched\":%zu,\"shown\":%zu}\n", matched, shown);
        else
            printf("// %zu of %zu matches\n", shown, matched);
        return 0;
    }
    if (!opt.around.empty() && !opt.assembly)
        return error("--around requires --asm or --raw");
    if (opt.lineMap && (opt.json || opt.assembly))
        return error("--linemap requires C output without --json");
    if (target.empty())
        target = "entry";
    auto resolve = [&](const string &target, uint32_t &r) {
        uint64_t value = 0;
        if (target.starts_with("swift:") && pe.format == "Mach-O") {
            std::set<uint32_t> matches;
            SwiftReflection{pe}.types([&](const SwiftDescriptor &t) {
                if (t.accessor && t.qualified == target.substr(6))
                    matches.insert(t.accessor);
            });
            if (matches.size() != 1)
                return false;
            value = *matches.begin();
        } else if (target == "entry")
            value = pe.entry;
        else {
            auto named = std::find_if(pe.functions.begin(), pe.functions.end(),
                                      [&](const auto &kv) { return kv.second.name == target; });
            if (pe.aliases.count(target))
                value = pe.aliases.at(target);
            else if (named != pe.functions.end())
                value = named->first;
            else if (!number(target.starts_with("sub_") ? target.substr(4) : target, value, 16))
                return false;
            else if (value >= pe.imageBase)
                value -= pe.imageBase;
        }
        if (!value && target == "entry")
            return false;
        if (value > UINT32_MAX)
            return false;
        r = address ? uint32_t(value) : pe.normalize((uint32_t)value);
        if (pe.arm32 && (value & 1))
            pe.thumbModes[r] = true;
        return true;
    };
    uint32_t r = 0, end = 0;
    if (!resolve(target, r))
        return error("unknown function or address: " + target);
    if (address)
        return describeAddress(pe, cmd, r, length, json, opt.cap);
    Decoder decoder(pe);
    if (!decoder.ins)
        return error("decoder unavailable in this Capstone build");
    JumpTable table;
    if (jumpTable(decoder, owner(pe, r), table)) {
        if (cmd == "entry" || graph)
            r = table.function;
        else
            return showTable(pe, owner(pe, r), table, opt.json, opt.assembly);
    }
    if (graph) {
        if (cmd == "callpath" && (goal.empty() || !resolve(goal, end)))
            return error("expected destination function");
        if (cmd == "callpath" && jumpTable(decoder, owner(pe, end), table))
            end = table.function;
        return showGraph(decoder, cmd, owner(pe, r), opt, owner(pe, end));
    }
    auto it = pe.functions.upper_bound(r);
    if (it != pe.functions.begin()) {
        --it;
        if (it->first == r || r - it->first < it->second.size) {
            if (!json && !opt.lineMap)
                printf("// Function : %s\n// Entry    : %s (RVA %s)\n", it->second.name.c_str(),
                       hex(pe.imageBase + it->first).c_str(), hex(it->first).c_str());
            if (cmd == "entry")
                return 0;
            return showFunction(decoder, it->first, it->second.size, opt);
        }
    }
    if (cmd == "entry")
        return error("no known function contains this address");
    return showFunction(decoder, r, 0, opt);
}
} // namespace armpe
