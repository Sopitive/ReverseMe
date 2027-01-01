// dc/LineMapJson.cpp -- `func --linemap` output: one JSON object per line of the printed C, the instruction -> line index,
// and the coverage figures. See docs/release/GUI.md ("Linked selection") for the format and its accuracy limits.
#include "dc/Bridge.h"
#include "dc/Dc.h"
#include "rm_json.h"
#include "capstone/capstone.h"
#include <algorithm>
#include <cstdio>
#include <map>
#include <set>
#include <sstream>

namespace dcbridge {

namespace {
struct Insn { uint64_t va = 0; uint32_t len = 0; bool flow = false; };   // flow: call / jmp / jcc / ret (a mapping never reaches across it)

std::string Hex(uint64_t v) { char b[32]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

std::vector<Insn> Decode(const dc::Image& im, const std::vector<std::pair<uint64_t, uint64_t>>& ranges) {
    std::vector<Insn> out;
    csh cs;
    if (cs_open(CS_ARCH_X86, CS_MODE_64, &cs) != CS_ERR_OK) return out;
    cs_option(cs, CS_OPT_DETAIL, CS_OPT_ON);
    for (auto& r : ranges) {
        for (uint64_t va = r.first; va < r.second;) {
            uint32_t rv = im.vaToRva(va);
            cs_insn* ci = nullptr;
            size_t n = im.valid(rv, 1) ? cs_disasm(cs, im.ptr(rv), std::min<size_t>(16, im.img.size() - rv), va, 1, &ci) : 0;
            if (n != 1) break;
            Insn x; x.va = va; x.len = ci->size;
            for (int g = 0; g < ci->detail->groups_count; ++g) {
                uint8_t gr = ci->detail->groups[g];
                if (gr == CS_GRP_JUMP || gr == CS_GRP_CALL || gr == CS_GRP_RET) x.flow = true;
            }
            out.push_back(x);
            va += ci->size; cs_free(ci, n);
        }
    }
    std::sort(out.begin(), out.end(), [](const Insn& a, const Insn& b) { return a.va < b.va; });
    return out;
}

bool IsCodeLine(const std::string& t) {
    size_t a = t.find_first_not_of(" \t");
    if (a == std::string::npos) return false;
    std::string s = t.substr(a);
    if (s == "{" || s == "}" || s == "};" || s == "do" || s == "else" || s.rfind("//", 0) == 0 || s.rfind("/*", 0) == 0) return false;
    if (s.rfind("LABEL_", 0) == 0 && s.back() == ':') return false;
    return true;
}
} // namespace

std::string LineMapJsonl(const std::string& pePath, const std::string& module, uint32_t rva, const std::string& text, int offset, const dc::LineMap& lm) {
    std::string err;
    dc::Decompiler* d = dc::ForPath(pePath, err);
    std::vector<std::string> lines;
    { std::istringstream is(text); std::string l; while (std::getline(is, l)) lines.push_back(l); }
    std::vector<Insn> ins = d ? Decode(d->image(), lm.ranges) : std::vector<Insn>();
    std::set<uint64_t> real;                                  // instructions some line names
    for (size_t i = 1; i < lm.lines.size(); ++i) for (uint64_t a : lm.lines[i].insns) real.insert(a);   // line 1 (the signature) stands for the entry, not a mapping
    // reverse index: instruction -> lines (the line whose primary it is first)
    std::map<uint64_t, std::vector<int>> rev; std::map<uint64_t, int> prim;
    for (size_t i = 1; i < lm.lines.size() && i < lines.size(); ++i) {
        int n = (int)i + 1;
        for (uint64_t a : lm.lines[i].insns) { rev[a].push_back(n); if (lm.lines[i].primary == a && !prim.count(a)) prim[a] = n; }
    }
    for (auto& [a, v] : rev) if (!prim.count(a)) prim[a] = v[0];
    // the unmapped rest: attach to the next mapped instruction of the same straight-line run (a setup that was folded away or
    // dead), else the previous one, else the signature (the prologue) -- kind 'n' ("near"), never claimed as exact
    std::map<uint64_t, int> nearLine;
    int firstMapped = -1, lastMapped = -1;
    for (size_t i = 0; i < ins.size(); ++i) if (real.count(ins[i].va)) { if (firstMapped < 0) firstMapped = (int)i; lastMapped = (int)i; }
    for (size_t i = 0; i < ins.size(); ++i) {
        if (real.count(ins[i].va)) continue;
        int line = 1;
        if (firstMapped >= 0 && (int)i > firstMapped) {
            int hit = -1;
            for (size_t j = i; j < ins.size() && j < i + 8; ++j) {
                if (real.count(ins[j].va)) { hit = (int)j; break; }
                if (ins[j].flow) break;
            }
            if (hit < 0) for (int j = (int)i - 1; j >= 0 && j >= (int)i - 8; --j) if (real.count(ins[j].va)) { hit = j; break; }
            if (hit >= 0) line = prim[ins[hit].va];
            else if ((int)i > lastMapped) line = (int)lm.lines.size();   // the tail after the last mapped instruction: the closing brace
        }
        nearLine[ins[i].va] = line;
    }
    size_t codeLines = 0, mappedLines = 0, exactLines = 0;
    const bool ir = offset >= 0 && (size_t)offset < lines.size() && lines[offset].rfind("// fn 0x", 0) == 0;
    bool body = false;
    for (size_t i = 0; i < lines.size(); ++i) {
        if (ir) {
            if (lines[i].rfind("    ", 0) != 0) continue;
        } else {
            if (lines[i] == "{") body = true;
            if (!body || i == 0 || !IsCodeLine(lines[i])) continue;
        }
        // Ignore the alignment suffix on local declarations when checking for calls.
        if (!ir && i < lm.lines.size() && !lm.lines[i].kind && lines[i].back() == ';' &&
            lines[i].find('=') == std::string::npos &&
            lines[i].find('(') >= lines[i].find(" __attribute__((aligned(")) continue;
        ++codeLines;
        if (i < lm.lines.size() && !lm.lines[i].insns.empty()) { ++mappedLines; if (lm.lines[i].kind == 'e') ++exactLines; }
    }
    std::string o;
    { std::string h = "{\"t\":\"fn\",\"module\":\"" + rmjson::Esc(module) + "\",\"rva\":\"" + Hex(rva) + "\",\"va\":\"" + Hex(lm.entry) + "\",\"lines\":" + std::to_string(lines.size()) +
          ",\"offset\":" + std::to_string(offset) + ",\"ranges\":[";
      for (size_t i = 0; i < lm.ranges.size(); ++i) h += std::string(i ? "," : "") + "[\"" + Hex(lm.ranges[i].first) + "\",\"" + Hex(lm.ranges[i].second) + "\"]";
      h += "],\"stats\":{\"code_lines\":" + std::to_string(codeLines) + ",\"mapped_lines\":" + std::to_string(mappedLines) + ",\"exact_lines\":" + std::to_string(exactLines) +
           ",\"insns\":" + std::to_string(ins.size()) + ",\"insns_mapped\":" + std::to_string(real.size()) + ",\"insns_near\":" + std::to_string(nearLine.size()) + "}}\n";
      o += h; }
    for (size_t i = 0; i < lines.size(); ++i) {
        const dc::LineMapLine* L = i < lm.lines.size() ? &lm.lines[i] : nullptr;
        char k = L && L->kind ? L->kind : '-';
        o += "{\"t\":\"line\",\"n\":" + std::to_string(i + 1) + ",\"text\":\"" + rmjson::Esc(lines[i]) + "\",\"kind\":\"" + std::string(1, k) + "\"";
        if (L && !L->insns.empty()) {
            o += ",\"primary\":\"" + Hex(L->primary) + "\",\"insns\":[";
            for (size_t j = 0; j < L->insns.size(); ++j) o += std::string(j ? "," : "") + "\"" + Hex(L->insns[j]) + "\"";
            o += "]";
            if (!L->spans.empty()) {   // [first column, end column, instruction]: the part of the line each instruction computes
                o += ",\"sp\":[";
                for (size_t j = 0; j < L->spans.size(); ++j) o += std::string(j ? "," : "") + "[" + std::to_string(L->spans[j].c0) + "," + std::to_string(L->spans[j].c1) + ",\"" + Hex(L->spans[j].ip) + "\"]";
                o += "]";
            }
        }
        o += "}\n";
    }
    // one record, so a long function stays within one page of lines for the MCP tool
    std::string r = "{\"t\":\"rev\",\"map\":[";
    bool firstR = true;
    for (auto& [a, v] : rev) {
        r += std::string(firstR ? "" : ",") + "{\"va\":\"" + Hex(a) + "\",\"p\":" + std::to_string(prim[a]) + ",\"l\":[";
        firstR = false;
        for (size_t j = 0; j < v.size(); ++j) r += std::string(j ? "," : "") + std::to_string(v[j]);
        r += "],\"k\":\"" + std::string(v.size() == 1 && lm.lines[v[0] - 1].kind == 'e' ? "e" : "m") + "\"}";
    }
    for (auto& [a, l] : nearLine) { r += std::string(firstR ? "" : ",") + "{\"va\":\"" + Hex(a) + "\",\"p\":" + std::to_string(l) + ",\"l\":[" + std::to_string(l) + "],\"k\":\"n\"}"; firstR = false; }
    o += r + "]}\n";
    // the printed variables and where each one's value is, instruction by instruction (dc/VarLoc.h)
    static const char* kReg[16] = { "rax", "rcx", "rdx", "rbx", "rsp", "rbp", "rsi", "rdi", "r8", "r9", "r10", "r11", "r12", "r13", "r14", "r15" };
    if (!lm.vars.empty()) {
        std::string v = "{\"t\":\"vars\",\"vars\":[";
        for (size_t i = 0; i < lm.vars.size(); ++i) {
            const dc::LineVar& x = lm.vars[i];
            v += std::string(i ? "," : "") + "{\"name\":\"" + rmjson::Esc(x.name) + "\",\"type\":\"" + rmjson::Esc(x.type) + "\",\"size\":" + std::to_string(x.size) +
                 (x.fl ? ",\"float\":true" : "") + (x.param ? ",\"param\":true" : "") + (x.mem ? ",\"mem\":true" : "") + ",\"at\":[";
            for (size_t j = 0; j < x.at.size(); ++j) {
                const dc::VarAt& a = x.at[j];
                char p[40];
                if (a.kind == 'r') snprintf(p, sizeof p, "%s", kReg[a.n & 15]);
                else if (a.kind == 'x') snprintf(p, sizeof p, "xmm%d", (int)a.n);
                else snprintf(p, sizeof p, "[rsp+%llX]", (unsigned long long)a.n);
                v += std::string(j ? "," : "") + "[\"" + Hex(a.lo) + "\",\"" + Hex(a.hi) + "\",\"" + p + "\"" + (a.low ? "," + std::to_string(a.low) : "") + "]";
            }
            v += "]}";
        }
        o += v + "]}\n";
    }
    return o;
}

} // namespace dcbridge
