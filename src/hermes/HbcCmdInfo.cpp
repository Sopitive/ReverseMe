// hermes/HbcCmdInfo.cpp -- `hermes <bundle> info`.
#include "hermes/HbcRunInt.h"
#include <cstdio>
namespace hbc {

static std::string Hex20(const uint8_t* p) { char b[48]; std::string o; for (int i = 0; i < 20; ++i) { snprintf(b, sizeof b, "%02x", p[i]); o += b; } return o; }

int CmdInfo(Session& s) {
    const Bundle& b = s.b; const Index& ix = s.Ix(); const Header& h = b.h;
    uint32_t idents = 0, utf16 = 0, handlers = 0, dbg = 0, over = 0, strict = 0; uint64_t codeBytes = 0;
    for (auto& e : b.strs) { idents += e.ident; utf16 += e.utf16; }
    for (auto& f : b.funcs) { handlers += f.hasHandler(); dbg += f.hasDebug(); over += f.overflowed; strict += f.strict(); codeBytes += f.size; }
    uint32_t minId = ~0u, maxId = 0; for (auto& m : ix.mods) { minId = std::min(minId, m.id); maxId = std::max(maxId, m.id); }
    std::string opts; if (h.options & 1) opts += "staticBuiltins "; if (h.options & 2) opts += "cjsModulesStaticallyResolved "; if (h.options & 4) opts += "hasAsync ";
    if (!opts.empty()) opts.pop_back();
    if (s.json) {
        wa::W w; w.obj(); w.kv("path", b.path).kv("size", (long long)b.size).kv("version", h.version).kv("parse_seconds", wa::Fmt("%.3f", b.parseSeconds));
        w.kv("source_hash", Hex20(h.sourceHash)).kv("functions", h.functionCount).kv("global_function", h.globalCodeIndex).kv("instructions", (long long)ix.insnCount).kv("code_bytes", (long long)codeBytes);
        w.kv("strings", h.stringCount).kv("identifiers", idents).kv("overflow_strings", h.overflowStringCount).kv("utf16_strings", utf16).kv("string_storage_bytes", h.stringStorageSize);
        w.kv("regexps", h.regExpCount).kv("bigints", h.bigIntCount).kv("array_buffer_bytes", h.arrayBufferSize).kv("object_key_buffer_bytes", h.objKeyBufferSize).kv("object_value_buffer_bytes", h.objValueBufferSize);
        w.kv("segment_id", h.segmentID).kv("cjs_module_table", h.cjsModuleCount).kv("function_sources", h.functionSourceCount).kv("options", opts);
        w.kv("metro_modules", (long long)ix.mods.size()).kv("debug_info_present", b.dbg.present).kv("functions_with_debug_info", dbg).kv("functions_with_handlers", handlers).kv("overflowed_headers", over);
        w.end(); printf("%s\n", w.s.c_str()); return 0;
    }
    printf("Hermes bytecode: %s\n", b.path.c_str());
    printf("  file size          %llu bytes (parsed in %.2f s)\n", (unsigned long long)b.size, b.parseSeconds);
    printf("  bytecode version   %u (supported)\n", h.version);
    printf("  source hash        %s\n", Hex20(h.sourceHash).c_str());
    printf("  functions          %u (global code = fn%u '%s'); %llu instructions, %llu code bytes; %u strict, %u with handlers, %u large headers\n", h.functionCount, h.globalCodeIndex, b.FuncName(h.globalCodeIndex).c_str(), (unsigned long long)ix.insnCount, (unsigned long long)codeBytes, strict, handlers, over);
    printf("  strings            %u (%u identifiers, %u other; %u overflow entries; %u UTF-16); storage %u bytes\n", h.stringCount, idents, h.stringCount - idents, h.overflowStringCount, utf16, h.stringStorageSize);
    printf("  literals           array buffer %u B, object keys %u B, object values %u B; %u regexps; %u bigints\n", h.arrayBufferSize, h.objKeyBufferSize, h.objValueBufferSize, h.regExpCount, h.bigIntCount);
    printf("  CommonJS table     %u entries%s\n", h.cjsModuleCount, h.cjsModuleCount ? "" : "  (none: a Metro bundle, modules are __d(factory, id, deps) calls in the global function)");
    printf("  Metro modules      %zu  (ids %u..%u)\n", ix.mods.size(), ix.mods.empty() ? 0 : minId, maxId);
    printf("  segment / lazy     segment id %u; %u function sources preserved%s\n", h.segmentID, h.functionSourceCount, h.segmentID ? " (this is a SEGMENT: module ids are relative to the main bundle)" : "");
    printf("  debug info         %s (%u functions flagged with debug offsets)\n", b.dbg.present ? "present" : "stripped (no names/lines/source maps)", dbg);
    printf("  options            %s\n", opts.empty() ? "(none)" : opts.c_str());
    return 0;
}

} // namespace hbc
