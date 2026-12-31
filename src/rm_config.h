#ifndef RM_CONFIG_H
#define RM_CONFIG_H

/*
 * rm_config.h — build-time feature flags. They #ifdef-guard code that one system does
 * not have; a verb left out this way still compiles and prints that it is not available.
 */

/* The Windows build (clang-cl, RM_TARGET=windows in build.sh) compiles the same portable
 * sources and takes the same flags, except for the live verbs: Linux uses a ptrace agent
 * (LiveLinux.cpp), Windows injects reverseme_agent.dll and drives it over a named pipe
 * (win/LiveWin.cpp + win/ReverseMeDll). */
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

/* The Linux-native live implementation (src/LiveLinux.{h,cpp}): attach via
 * /proc + process_vm_readv, breakpoints/hooks/calls via a persistent ptrace
 * agent. (Set RM_LIVE_LINUX=0 on the compiler line to drop it too.) */
#ifndef RM_LIVE_LINUX
#define RM_LIVE_LINUX 1
#endif

/* Unified live gate: any live backend present (Linux ptrace OR Windows DLL). The
 * shared CLI dispatch (src/Cli.cpp) and the live:: API (LiveLinux.h) key off it;
 * the Linux-only persistent agent (__rmagent) still keys off RM_LIVE_LINUX. */
#define RM_LIVE (RM_LIVE_LINUX || RM_LIVE_WIN)

/* Unreal Engine reflection verbs (UnrealReflect.h / ueclasses / etc): static PE
 * analysis. Define RM_NO_UNREAL=1 to drop. */
#ifndef RM_NO_UNREAL
#define RM_NO_UNREAL 0
#endif

#endif /* RM_LINUX || _WIN32 */

#endif /* RM_CONFIG_H */
