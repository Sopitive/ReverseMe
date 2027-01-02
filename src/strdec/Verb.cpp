// strdec/Verb.cpp -- `strings <module> --hidden`: options, text and JSON output.
#include "strdec/Verb.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <iostream>

namespace strdec {
namespace {

std::string Esc(const std::string& s, bool json) {
    std::string o; char b[8];
    for (unsigned char c : s) {
        if (c == '"' || c == '\\') { if (json || c == '"') o += '\\'; o += (char)c; }
        else if (c == '\n') o += "\\n"; else if (c == '\r') o += "\\r"; else if (c == '\t') o += "\\t";
        else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o += (char)c;
    }
    return o;
}
std::string Lower(std::string s) { for (auto& c : s) if (c >= 'A' && c <= 'Z') c = (char)(c | 32); return s; }
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }

} // namespace

int RunHidden(int argc, char** argv, const Host& host) {
    Options o; std::string dll, kind; std::vector<std::string> pos; bool json = false, all = false, plain = false, ascii = false, wide = false; long maxRows = 0;
    auto bad = [&](const std::string& m) { std::cerr << "[ERROR] strings --hidden: " << m << "\n"; return host.usage(); };
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i]; bool more = i + 1 < argc; char* e = nullptr;
        if (a == "--hidden") continue;
        else if (a == "--json") json = true; else if (a == "--all") all = true; else if (a == "--plain") plain = true; else if (a == "--no-emulator") o.noEmu = true;
        else if (a == "--ascii" || a == "--ascii-only") ascii = true; else if (a == "--utf16" || a == "--unicode" || a == "--wide" || a == "--utf16-only") wide = true;
        else if (a == "--dll" && more) dll = argv[++i];
        else if (a == "--kind" && more) { kind = argv[++i]; if (kind != "stack" && kind != "loop" && kind != "decoder") return bad("--kind is stack, loop or decoder"); }
        else if (a == "--min" && more) { long n = strtol(argv[++i], &e, 10); if (*e || n < 4 || n > 4096) return bad("--min is 4 or more (shorter runs are almost always chance)"); o.minLen = (size_t)n; }
        else if ((a == "--max" || a == "--limit") && more) { maxRows = strtol(argv[++i], &e, 10); if (*e || maxRows < 0) return bad("--max needs a number"); }
        else if (a == "--time" && more) { o.seconds = strtod(argv[++i], &e); if (*e || !(o.seconds > 0 && o.seconds <= 86400)) return bad("--time needs a number of seconds"); }
        else if (a == "--jobs" && more) { o.jobs = (int)strtol(argv[++i], &e, 10); if (*e || o.jobs < 1 || o.jobs > 64) return bad("--jobs is 1 to 64"); }
        else if (a.size() > 1 && a[0] == '-') return bad("unknown or incomplete option " + a + " (--section and --code do not apply: hidden text is in no section)");
        else pos.push_back(a);
    }
    if (pos.empty()) return host.usage();
    std::string path, module, pattern; if (!host.resolve(pos[0], dll, path, module)) return 2;
    for (size_t i = 1; i < pos.size(); ++i) pattern += (i > 1 ? " " : "") + pos[i];
    std::vector<std::string> pats; { std::string l = Lower(pattern), x; for (char c : l + "|") if (c == '|') { if (!x.empty()) pats.push_back(x); x.clear(); } else x += c; }

    o.unicorn = host.unicorn;
    std::vector<Hidden> v; Stats s; uint64_t base = 0; std::string err;
    if (!FindHidden(path, o, v, s, base, err)) { std::cerr << "[ERROR] strings --hidden: " << err << "\n"; return 2; }
    size_t low = 0, plainN = 0; std::vector<const Hidden*> show;
    for (auto& h : v) {
        if ((ascii || wide) && !(h.wide ? wide : ascii)) continue;
        if (!kind.empty() && kind != KindName(h.kind)) continue;
        if (!pats.empty()) { std::string l = Lower(h.text); bool ok = false; for (auto& p : pats) ok |= l.find(p) != std::string::npos; if (!ok) continue; }
        if (h.plain && !plain) { ++plainN; continue; }
        if (h.conf < 2 && !all) { ++low; continue; }
        show.push_back(&h);
    }
    const size_t total = show.size(); if (maxRows && show.size() > (size_t)maxRows) show.resize((size_t)maxRows);
    auto fnName = [&](uint32_t r) { std::string n = host.name ? host.name(r) : ""; return n.empty() ? "sub_" + Hex(base + r).substr(2) : n; };
    std::string why = s.emulator ? "" : o.noEmu ? "--no-emulator was given" : host.whyNoUnicorn ? host.whyNoUnicorn() : "libunicorn was not found";

    if (json) {
        std::string j = "{\"module\":\"" + Esc(module, true) + "\",\"hidden\":true,\"pattern\":\"" + Esc(pattern, true) + "\",\"min\":" + std::to_string(o.minLen) + ",\"count\":" + std::to_string(total) + ",\"capped\":" + (show.size() < total ? "true" : "false") + ",\"strings\":[";
        for (size_t i = 0; i < show.size(); ++i) { auto& h = *show[i];
            j += std::string(i ? "," : "") + "{\"kind\":\"" + KindName(h.kind) + "\",\"encoding\":\"" + (h.wide ? "utf16" : "ascii") + "\",\"confidence\":\"" + ConfidenceName(h.conf) + "\",\"rva\":\"" + Hex(h.at) + "\",\"va\":\"" + Hex(base + h.at) + "\",\"function\":\"" + Esc(fnName(h.fn), true) + "\",\"function_rva\":\"" + Hex(h.fn) + "\"";
            if (h.kind == Hidden::Decoder) j += ",\"decoder\":\"" + Esc(fnName(h.decoder), true) + "\",\"decoder_rva\":\"" + Hex(h.decoder) + "\"";
            j += ",\"place\":\"" + h.place + "\",\"plain\":" + (h.plain ? "true" : "false") + ",\"part_of_plain\":" + (h.inner ? "true" : "false") + ",\"text\":\"" + Esc(h.text, true) + "\"}"; }
        auto n = [&](const char* k, size_t x) { j += std::string(",\"") + k + "\":" + std::to_string(x); };
        j += "],\"emulator\":"; j += s.emulator ? "true" : "false"; j += ",\"emulator_note\":\"" + Esc(why, true) + "\"";
        n("left_out_low_confidence", low); n("left_out_plain", plainN); n("functions", s.functions); n("stack_searched", s.scanned); n("stack_skipped_no_constants", s.noConstants); n("stack_skipped_too_big", s.tooBig);
        n("loop_functions", s.withLoop); n("loop_run", s.loopRun); n("loop_skipped_too_big", s.loopTooBig); n("loop_skipped_time", s.loopTime);
        n("decoder_candidates", s.decoders); n("decoders", s.decodersGood); n("decoder_no_text", s.decodersNoText); n("decoder_skipped_time", s.decoderTime);
        n("call_sites", s.sites); n("call_sites_run", s.sitesRun); n("call_sites_unknown_arguments", s.sitesNoArgs); n("call_sites_over_limit", s.sitesCapped);
        n("dropped_copied_from_plain_text", s.copied); n("dropped_depends_on_unknown_input", s.unstable); n("runs_stopped_at_limit", s.budget); n("runs_stopped_unknown_instruction", s.badInsn);
        j += std::string(",\"truncated\":") + (s.truncated ? "true" : "false") + "}\n"; fwrite(j.data(), 1, j.size(), stdout); return 0;
    }
    printf("// strings %s --hidden%s%s%s : %zu text(s) not stored plainly (min %zu, %.1f s)\n", module.c_str(), pattern.empty() ? "" : " ~ \"", pattern.c_str(), pattern.empty() ? "" : "\"", total, o.minLen, s.seconds);
    for (auto* p : show) { auto& h = *p; std::string in = fnName(h.fn);
        printf("  %-7s %-5s %-6s 0x%llX in %s", KindName(h.kind), h.wide ? "utf16" : "ascii", ConfidenceName(h.conf), (unsigned long long)(base + h.at), in.c_str());
        if (h.kind == Hidden::Decoder) printf(" -> %s", fnName(h.decoder).c_str());
        printf("  \"%s\"%s\n", Esc(h.text, false).c_str(), h.plain ? "  (also stored plainly)" : h.inner ? "  (also inside a longer plain string)" : ""); }
    if (show.size() < total) printf("//   (capped at --max %ld; %zu in all)\n", maxRows, total);
    if (low || plainN) printf("// left out: %zu low-confidence (--all shows them), %zu also stored plainly (--plain shows them)\n", low, plainN);
    printf("// stack: %zu of %zu functions searched; skipped %zu that store no text-like constants, %zu too big\n", s.scanned, s.functions, s.noConstants, s.tooBig);
    if (!s.emulator) printf("// loop, decoder: NOT searched, %s. %zu function(s) have a loop that changes and stores data.\n", why.c_str(), s.withLoop);
    else {
        printf("// loop: %zu function(s) have a loop that changes and stores data; %zu run, skipped %zu too big, %zu out of time\n", s.withLoop, s.loopRun, s.loopTooBig, s.loopTime);
        printf("// decoder: %zu candidate(s), %zu produced text, %zu given up after at most 12 call sites without text, %zu out of time; %zu of %zu call sites run, %zu had unknown arguments, %zu over the limit (5000 for one decoder, 4096 in one caller)\n",
               s.decoders, s.decodersGood, s.decodersNoText, s.decoderTime, s.sitesRun, s.sites, s.sitesNoArgs, s.sitesCapped);
        if (s.copied || s.unstable || s.budget || s.badInsn) printf("// dropped %zu result(s) copied or formatted from plain text, %zu that depend on values the file does not give; %zu run(s) reached the instruction limit, %zu an instruction the emulator does not know (AVX)\n", s.copied, s.unstable, s.budget, s.badInsn);
        if (s.loopTime || s.decoderTime) printf("// out of time: raise --time (now %.0f s) for the rest\n", o.seconds);
    }
    if (s.truncated) printf("// stopped at 200000 texts\n");
    return 0;
}

} // namespace strdec
