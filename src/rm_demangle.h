/* rm_demangle.h — portable replacement for dbghelp's UnDecorateSymbolName.
 *
 * Deliverable F3 (demangle). On Windows/MSVC the tool demangled MSVC-decorated
 * names (RTTI type descriptors found in a PE's .rdata, e.g. ".?AVfoo@@" and the
 * "?...@@" template/function names) through dbghelp!UnDecorateSymbolName. That
 * API does not exist on Linux, so every UnDecorateSymbolName call site becomes
 * a call to rm_undecorate() declared here.
 *
 * WHY passthrough by default:
 *   * Demangling is COSMETIC — it only prettifies a name that is already
 *     correct; nothing downstream depends on the decoded form.
 *   * The one real MSVC demangler available on this box, llvm::microsoftDemangle
 *     (llvm/Demangle/Demangle.h), is NOT trivially linkable: there is no
 *     standalone libLLVMDemangle here, only the monolithic libLLVM-*.so. The
 *     Linux build links libcapstone.a and nothing else, so pulling in all of
 *     LLVM just to prettify a type string is not worth it.
 *   * Consequently the default build returns the raw decorated name unchanged.
 *     A raw "?$basic_ostream@..." in the output is ugly but never wrong.
 *
 * Opt-in real demangling: define RM_USE_LLVM_DEMANGLE (and link the LLVM
 * demangle symbols, e.g. -lLLVM) and rm_undecorate() will route through
 * llvm::microsoftDemangle(), falling back to passthrough on any failure. This
 * keeps the default build dependency-free while leaving the good path one macro
 * away for whoever owns the build (F4).
 *
 * This header is inline/header-only so any translation unit can include it with
 * no extra build entry (matches the rm_config.h / sha256.h convention already
 * in the tree). Note: UnDecorateSymbolName's UNDNAME_* flag argument (if any
 * call site passed one) has no analogue here and is simply dropped — callers
 * that used UNDNAME_NAME_ONLY etc. get the full decoded/passed-through name.
 */
#ifndef RM_DEMANGLE_H
#define RM_DEMANGLE_H

#include <string>
#include "rust_demangle.h"

#ifdef RM_USE_LLVM_DEMANGLE
#include <cstdlib>
#include <string_view>
#include <llvm/Demangle/Demangle.h>
#endif

/* Replacement for dbghelp UnDecorateSymbolName.
 * Input:  a (possibly MSVC-decorated) symbol name, or nullptr.
 * Output: the undecorated name when RM_USE_LLVM_DEMANGLE is set and demangling
 *         succeeds; otherwise the input string verbatim ("" for nullptr). */
inline std::string rm_undecorate(const char* mangled) {
    if (!mangled) return std::string();

    /* Rust symbols (legacy `_ZN...E` / v0 `_R...`) use their own scheme, not MSVC's. */
    { std::string rust; if (rustdemangle::rustDemangle(mangled, rust)) return rust; }

#ifdef RM_USE_LLVM_DEMANGLE
    /* llvm::microsoftDemangle wants a name that starts with '?'. RTTI type
     * descriptors in the binary look like ".?AV...": strip a single leading '.'
     * so those decode too, mirroring what the MSVC-side callers did. */
    std::string_view sv(mangled);
    if (!sv.empty() && sv.front() == '.') sv.remove_prefix(1);
    if (!sv.empty() && sv.front() == '?') {
        int status = 0;
        char* out = llvm::microsoftDemangle(sv, /*n_read=*/nullptr, &status,
                                            llvm::MSDF_None);
        if (out) {
            std::string r(out);
            std::free(out);
            if (status == 0 && !r.empty()) return r;
        }
    }
#endif

    return std::string(mangled);
}

inline std::string rm_undecorate(const std::string& mangled) {
    return rm_undecorate(mangled.c_str());
}

#endif /* RM_DEMANGLE_H */
