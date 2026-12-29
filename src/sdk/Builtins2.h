#pragma once
// sdk/Builtins2.h -- more shipped profiles: the compiler runtime (CRT / STL) and further third-party
// libraries seen in game engines. Generic marker text of public libraries only (banners, error
// messages, API prefixes, source-tree names); no addresses and nothing taken from any binary.
#include "Profile.h"

namespace sdk {

inline Profile MkProf(const char* name, const char* desc, const char* kind = "sdk", bool scattered = false) {
    Profile p; p.name = name; p.desc = desc; p.builtin = true; p.kind = kind; p.scattered = scattered; return p;
}

inline void AddRuntimeProfiles(std::vector<Profile>& v) {
    { Profile p = MkProf("msvc-crt", "Microsoft C runtime (libcmt / ucrt / vcruntime statically linked)", "crt");
      Add(p.str, R"(^R60[0-9][0-9]\s*-|^R6002|floating point support not loaded|Microsoft Visual C\+\+ Runtime Library)", 0.9);
      Add(p.str, R"(<program name unknown>|abnormal program termination|^Assertion failed: |_set_invalid_parameter_handler|^runtime error )", 0.8);
      Add(p.str, R"(^(__acrt_|__scrt_|_CrtDbg|_VCrtDbg|__vcrt_)\w+|api-ms-win-(crt|core)-[a-z-]+-l[0-9]-[0-9]-[0-9]|mscoree\.dll|CorExitProcess)", 0.85);
      Add(p.str, R"(^(TLOSS|SING|DOMAIN) error$|^_matherr|\bsetlocale\b|^(C|POSIX)$|[Ss]unday|January)", 0.4);
      Add(p.str, R"(^(AM|PM)$|^1#(QNAN|INF|IND|SNAN)$|^-nan\(ind\)$|^infinity$|^nan$)", 0.25);
      p.sigs = { "msvc14.16-msvcrt", "msvc14.29-msvcrt", "msvc14.16-libvcruntime", "msvc14.29-libvcruntime" };
      Add(p.fname, R"(^(_?_?(acrt|scrt|vcrt)_|_?(malloc|free|realloc|calloc|memcpy|memset|strlen|strcmp|printf|sprintf|fopen|fclose|qsort)(_base|_nolock|_internal)?$))", 0.8);
      Add(p.fname, R"(^(__security_(check|init)_cookie|__report_(gsfailure|securityfailure|rangecheckfailure)|__raise_securityfailure|__delayLoadHelper2|Dload\w+|_Init_thread_\w+|__isa_available_init|__chkstk|_guard_(dispatch|check)_icall|_guard_\w+|__vdecl_\w+|__sse2_\w+|__libm_\w+|__common_\w+|capture_(current|previous)_context|operator_(new|delete)|_callnewh|__std_type_info_\w+|_initterm\w*|_onexit|atexit|_crt_atexit|_cexit|dllmain_\w+|_DllMainCRTStartup|entry|__intrinsic_setjmp|__static_scalar_\w+)$)", 0.85);
      v.push_back(p); }
    { Profile p = MkProf("msvc-eh", "C++ / SEH exception-handling runtime (frame handlers, GS handler checks, array unwind helpers)", "crt-eh", true);
      Add(p.fname, R"(^(__CxxFrameHandler[0-9]*|__C_specific_handler\w*|__GSHandlerCheck\w*|_CxxThrowException|__ArrayUnwind|__ehvec_\w+|`eh_vector_\w+_iterator'|eh_vector_\w+_iterator|_local_unwind\w*|__DestructExceptionObject|__AdjustPointer|__BuildCatchObject\w*|__FrameUnwindFilter|__CxxExceptionFilter|__CxxCallCatchBlock|__CxxRegisterExceptionObject|__CxxUnregisterExceptionObject|_CallSettingFrame\w*|_FindAndUnlinkFrame|_CreateFrameInfo|_IsExceptionObjectToBeDestroyed|__current_exception\w*|__uncaught_exception\w*|_is_exception_typeof|__except_handler\w*|_NLG_\w+|__NLG_\w+)$)", 0.9);
      p.fprint = "eh"; p.seedsOnly = true; v.push_back(p); }
    { Profile p = MkProf("import-thunks", "Import / delay-load stubs (jmp [iat], DelayLoad_*): linker-made, not C runtime and not game code", "thunk", true);
      Add(p.fname, R"(^DelayLoad_\w+$)", 0.9); p.fprint = "thunks"; p.seedsOnly = true; v.push_back(p); }
    { Profile p = MkProf("msvc-stl", "Microsoft C++ standard library (std::, iostreams, exceptions)", "stl", true);
      Add(p.str, R"(^(invalid string position|string too long|vector too long|map/set too long|list too long|deque too long|invalid hash bucket count|unordered_map/set too long|invalid vector subscript)$)", 0.95);
      Add(p.str, R"(^(bad allocation|bad array new length|bad cast|bad function call|bad locale name|ios_base::failbit set|ios_base::badbit set|ios_base::eofbit set|iostream stream error|invalid map/set<T> iterator|map/set iterators incompatible|vector iterators incompatible|string iterator not dereferenceable)$)", 0.9);
      Add(p.str, R"(\bstd::(basic_string|vector|map|set|list|deque|unordered_map|shared_ptr|function|thread|mutex)\b)", 0.7);
      Add(p.str, R"(^(Unknown exception|unknown error|_Mtx_\w+|_Thrd_\w+|_Cnd_\w+)$|std::_Xout_of_range|std::_Xlen)", 0.7);
      Add(p.fname, R"(^std::|^\?\?.*@std@@|^_Xlength_error$|^_Xout_of_range$|^_Xbad_alloc$)", 0.9);
      p.sigs = { "msvc14.16-msvcprt", "msvc14.29-msvcprt" }; v.push_back(p); }
}

inline void AddMoreProfiles(std::vector<Profile>& v);

} // namespace sdk
#include "Builtins3.h"
