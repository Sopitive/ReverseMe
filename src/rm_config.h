#ifndef RM_CONFIG_H
#define RM_CONFIG_H

/*
 * rm_config.h — build-time feature flags for the Linux port of ReverseMe.
 *
 * Owned by the build-system deliverable (F4). The source porters (F1/F2/F3)
 * use these macros to #ifdef-guard code paths that are Windows-only or out of
 * the Linux target scope. A guarded-out verb must still compile and, when
 * invoked, print "not supported in this build" and continue.
 *
 * Only defined when building for Linux (RM_LINUX comes from the compiler
 * command line in build.sh). On the original Windows/MSVC build none of these
 * are set, so all the dropped features stay enabled there.
 */

/* The Windows release build (clang-cl, RM_TARGET=windows in build.sh) compiles
 * the same portable sources as Linux, so it takes the same flags -- except the
 * live verbs: their only backend is the Linux ptrace agent (LiveLinux.cpp), and
 * the Windows injector/pipe backend was RESTORED (see src/win/LiveWin.cpp +
 * win/ReverseMeDll): on Windows the live verbs inject reverseme_agent.dll and
 * drive it over a named pipe, exposing the same verbs with the same output as
 * the Linux ptrace backend. RM_LIVE_WIN gates that path. */
#if defined(RM_LINUX) || defined(_WIN32)

#if defined(_WIN32) && !defined(RM_LIVE_LINUX)
#define RM_LIVE_LINUX 0
#endif

/* Windows live backend: DLL injection + named pipe (src/win/LiveWin.cpp talks
 * to win/ReverseMeDll). Enabled on Windows; set RM_LIVE_WIN=0 to drop it (the
 * verbs then print "not available in this build"). */
#if defined(_WIN32)
#ifndef RM_LIVE_WIN
#define RM_LIVE_WIN 1
#endif
#else
#define RM_LIVE_WIN 0
#endif

/* Minidump / crash verb. The dbghelp/DbgEng implementation is Windows-only, so
 * RM_NO_MINIDUMP stays set on Linux; the crash/analyze/dumpread verbs are served
 * there by the portable MDMP parser in src/MiniDump.h instead. */
#ifndef RM_NO_MINIDUMP
#define RM_NO_MINIDUMP 1
#endif

/* Live-process features: the ORIGINAL Windows implementation (ReadProcessMemory,
 * DLL injection, winsock pipe client, Injector/Session/PipeClient) has no Linux
 * target and stays DROPPED. */
#ifndef RM_NO_LIVE
#define RM_NO_LIVE 1
#endif

/* The Linux-native live implementation (src/LiveLinux.{h,cpp}): attach via
 * /proc + process_vm_readv, breakpoints/hooks/calls via a persistent ptrace
 * agent. This REPLACES the Windows live path on Linux, so it is ENABLED here.
 * (Set RM_LIVE_LINUX=0 on the compiler line to drop it too.) */
#ifndef RM_LIVE_LINUX
#define RM_LIVE_LINUX 1
#endif

/* Unified live gate: any live backend present (Linux ptrace OR Windows DLL). The
 * shared CLI dispatch (src/Cli.cpp) and the live:: API (LiveLinux.h) key off it;
 * the Linux-only persistent agent (__rmagent) still keys off RM_LIVE_LINUX. */
#define RM_LIVE (RM_LIVE_LINUX || RM_LIVE_WIN)

/* Unreal Engine reflection verbs (UnrealReflect.h / ueclasses / etc). RESTORED:
 * pure static PE analysis, so it builds on Linux. Define RM_NO_UNREAL=1 to drop. */
#ifndef RM_NO_UNREAL
#define RM_NO_UNREAL 0
#endif

/* Any GUI. DROPPED. */
#ifndef RM_NO_GUI
#define RM_NO_GUI 1
#endif

#endif /* RM_LINUX || _WIN32 */

#endif /* RM_CONFIG_H */
