// dc/ImportProtos.cpp — prototypes of the Windows / UCRT / C++ runtime functions a PE binary commonly
// imports, as a compact text table (return width, parameter count and class, noreturn, variadic).
//
// One line per function:   name[!]: R PPP[.]
//   R and P are one letter each:  v void  i int  u unsigned int  l __int64  z unsigned __int64 (size_t, SIZE_T,
//   uintptr_t)  h short  k unsigned short (WORD, ATOM, wchar_t)  c char  b unsigned char (BOOLEAN)
//   p pointer / HANDLE  s const char *  w const wchar_t *  f float  d double.   '!' after the name: never returns;
//   '.' last: variadic after the named parameters.
// The widths follow the Windows x64 data model (long and DWORD are 4 bytes, LRESULT/WPARAM/LPARAM/HANDLE 8).
// Used for imports by name (Calls.cpp: call arity, argument classes, return width; EmitExpr.cpp: pointer
// arguments print without an integer cast; EmitWrite.cpp: the declaration's return type).
#include "dc/Passes.h"
#include "dc/SysvProtos.h"
#include <unordered_map>
#include <cstring>
#include <cctype>
#include <mutex>

namespace dc {

namespace {
const char* kProtoText = R"PROTOS(
# ---- C library: memory and strings
memcpy: p ppz
memmove: p ppz
memset: p piz
memcmp: i ppz
memchr: p piz
strlen: z s
strnlen: z sz
strcmp: i ss
strncmp: i ssz
_stricmp: i ss
_strnicmp: i ssz
strcoll: i ss
strcpy: p ss
strncpy: p ssz
strcat: p ss
strncat: p ssz
strchr: p si
strrchr: p si
strstr: p ss
strpbrk: p ss
strspn: z ss
strcspn: z ss
strtok: p ss
strerror: p i
_strdup: p s
_strlwr: p s
_strupr: p s
strcpy_s: i pzs
strcat_s: i pzs
strncpy_s: i pzsz
strncat_s: i pzsz
memcpy_s: i pzpz
memmove_s: i pzpz
wcslen: z w
wcsnlen: z wz
wcscmp: i ww
wcsncmp: i wwz
_wcsicmp: i ww
_wcsnicmp: i wwz
wcscpy: p ww
wcsncpy: p wwz
wcscat: p ww
wcschr: p wk
wcsrchr: p wk
wcsstr: p ww
wcscpy_s: i pzw
wcscat_s: i pzw
wcsncpy_s: i pzwz
_wcsdup: p w
_wcslwr: p w
_wcsupr: p w
wcstombs: z psz
mbstowcs: z pwz
wcstol: i wpi
wcstoul: u wpi
wcstod: d wp
_wtoi: i w
_wtol: i w
_wtoi64: l w
# ---- C library: conversion, ctype, math, misc
atoi: i s
atol: i s
atoll: l s
atof: d s
_atoi64: l s
strtol: i spi
strtoul: u spi
strtoll: l spi
strtoull: z spi
_strtoi64: l spi
_strtoui64: z spi
strtod: d sp
strtof: f sp
_itoa: p ipi
_ltoa: p ipi
_ultoa: p upi
_i64toa: p lpi
_ui64toa: p zpi
_itow: p ipi
isalnum: i i
isalpha: i i
iscntrl: i i
isdigit: i i
isgraph: i i
islower: i i
isprint: i i
ispunct: i i
isspace: i i
isupper: i i
isxdigit: i i
tolower: i i
toupper: i i
isascii: i i
iswalpha: i k
iswdigit: i k
iswspace: i k
iswupper: i k
iswlower: i k
iswalnum: i k
iswctype: i kk
towlower: k k
towupper: k k
abs: i i
labs: i i
llabs: l l
_abs64: l l
rand: i
srand: v u
qsort: v pzzp
bsearch: p ppzzp
_isnan: i d
_finite: i d
_dclass: h d
_fdclass: h f
lround: i d
lroundf: i f
llround: l d
llroundf: l f
lrint: i d
lrintf: i f
llrint: l d
llrintf: l f
getenv: p s
_putenv: i s
system: i s
atexit: i p
exit!: v i
_exit!: v i
_Exit!: v i
quick_exit!: v i
abort!: v
_errno: p
__doserrno: p
_set_errno: i i
_get_errno: i p
setlocale: p is
localeconv: p
_time64: l p
clock: i
_localtime64: p p
_gmtime64: p p
_mktime64: l p
_difftime64: d ll
strftime: z pzsp
_localtime64_s: i pp
_gmtime64_s: i pp
_beginthreadex: z puppup
_endthreadex: v u
malloc: p z
calloc: p zz
realloc: p pz
free: v p
_msize: z p
_recalloc: p pzz
_aligned_malloc: p zz
_aligned_free: v p
_aligned_realloc: p pzz
_callnewh: i z
# ---- C library: stdio
__acrt_iob_func: p u
fopen: p ss
_wfopen: p ww
fopen_s: i pss
freopen: p ssp
fclose: i p
fflush: i p
fread: z pzzp
fwrite: z pzzp
fgets: p sip
fputs: i sp
fputc: i ip
putc: i ip
fgetc: i p
getc: i p
ungetc: i ip
puts: i s
putchar: i i
getchar: i
fseek: i pii
_fseeki64: i pli
ftell: i p
_ftelli64: l p
feof: i p
ferror: i p
clearerr: v p
rewind: v p
setvbuf: i ppiz
remove: i s
rename: i ss
tmpfile: p
tmpnam: p p
_fileno: i p
_close: i i
_open: i si.
_wopen: i wi.
_read: i ipu
_write: i ipu
_lseek: i iii
_lseeki64: l ili
_unlink: i s
_access: i si
_getcwd: p pi
_mkdir: i s
_isatty: i i
_setmode: i ii
_popen: p ss
_pclose: i p
printf: i s.
fprintf: i ps.
sprintf: i ss.
snprintf: i szs.
_snprintf: i szs.
sprintf_s: i szs.
sscanf: i ss.
fscanf: i ps.
scanf: i s.
__stdio_common_vfprintf: i zpspp
__stdio_common_vsprintf: i zpzspp
__stdio_common_vsnprintf_s: i zpzzspp
__stdio_common_vsprintf_s: i zpzspp
__stdio_common_vfwprintf: i zpwpp
__stdio_common_vswprintf: i zpzwpp
__stdio_common_vsscanf: i zpzspp
__stdio_common_vfscanf: i zpspp
__stdio_common_vswscanf: i zpzwpp
# ---- C runtime start-up and support
_initterm: v pp
_initterm_e: i pp
_crt_atexit: i p
_register_onexit_function: i pp
_execute_onexit_table: i p
_configure_narrow_argv: i i
_set_new_mode: i i
__p___argc: p
__p___argv: p
_get_initial_narrow_environment: p
_invalid_parameter_noinfo: v
_invalid_parameter_noinfo_noreturn!: v
_invalid_parameter: v wwwuz
_wassert!: v wwu
_assert!: v ssu
_purecall: v
__std_terminate!: v
terminate!: v
_amsg_exit!: v i
__report_rangecheckfailure!: v
__fastfail!: v u
longjmp!: v pi
_CxxThrowException!: v pp
__std_exception_copy: v pp
__std_exception_destroy: v p
__current_exception: p
__current_exception_context: p
__C_specific_handler: i pppp
__CxxFrameHandler3: i pppp
__CxxFrameHandler4: i pppp
# ---- C++ runtime (msvcp140 / vcruntime140, decorated names)
??2@YAPEAX_K@Z: p z
??3@YAXPEAX@Z: v p
??3@YAXPEAX_K@Z: v pz
??_U@YAPEAX_K@Z: p z
??_V@YAXPEAX@Z: v p
??_V@YAXPEAX_K@Z: v pz
?_Xbad_alloc@std@@YAXXZ!: v
?_Xlength_error@std@@YAXPEBD@Z!: v s
?_Xout_of_range@std@@YAXPEBD@Z!: v s
?_Xinvalid_argument@std@@YAXPEBD@Z!: v s
?_Xruntime_error@std@@YAXPEBD@Z!: v s
?_Xbad_function_call@std@@YAXXZ!: v
?_Throw_C_error@std@@YAXH@Z!: v i
?uncaught_exception@std@@YA_NXZ: b
?uncaught_exceptions@std@@YAHXZ: i
_Query_perf_counter: l
_Query_perf_frequency: l
_Mtx_init: i pi
_Mtx_lock: i p
_Mtx_unlock: i p
_Mtx_destroy: v p
# ---- kernel32
CloseHandle: i p
GetLastError: u
SetLastError: v u
GetTickCount: u
GetTickCount64: z
QueryPerformanceCounter: i p
QueryPerformanceFrequency: i p
GetCurrentThreadId: u
GetCurrentProcessId: u
GetCurrentThread: p
GetCurrentProcess: p
Sleep: v u
SleepEx: u ui
SwitchToThread: i
WaitForSingleObject: u pu
WaitForSingleObjectEx: u pui
WaitForMultipleObjects: u upiu
CreateEventA: p piis
CreateEventW: p piiw
SetEvent: i p
ResetEvent: i p
CreateMutexA: p pis
CreateMutexW: p piw
ReleaseMutex: i p
CreateSemaphoreA: p piis
CreateSemaphoreW: p piiw
ReleaseSemaphore: i pip
CreateThread: p pzppup
ExitThread!: v u
ExitProcess!: v u
TerminateProcess: i pu
TerminateThread: i pu
SetThreadPriority: i pi
GetThreadPriority: i p
ResumeThread: u p
SuspendThread: u p
GetExitCodeThread: i pp
CreateFileA: p suupuup
CreateFileW: p wuupuup
ReadFile: i ppupp
WriteFile: i ppupp
SetFilePointer: u pipu
SetFilePointerEx: i plpu
GetFileSize: u pp
GetFileSizeEx: i pp
GetFileAttributesA: u s
GetFileAttributesW: u w
DeleteFileA: i s
DeleteFileW: i w
FlushFileBuffers: i p
GetFileType: u p
FindFirstFileA: p sp
FindFirstFileW: p wp
FindNextFileA: i pp
FindNextFileW: i pp
FindClose: i p
GetModuleFileNameA: u psu
GetModuleFileNameW: u pwu
GetModuleHandleA: p s
GetModuleHandleW: p w
GetModuleHandleExW: i upp
GetProcAddress: p ps
LoadLibraryA: p s
LoadLibraryW: p w
LoadLibraryExA: p spu
LoadLibraryExW: p wpu
FreeLibrary: i p
VirtualAlloc: p pzuu
VirtualFree: i pzu
VirtualProtect: i pzup
VirtualQuery: z ppz
HeapAlloc: p puz
HeapFree: i pup
HeapReAlloc: p pupz
HeapSize: z pup
HeapCreate: p uzz
HeapDestroy: i p
GetProcessHeap: p
LocalAlloc: p uz
LocalFree: p p
GlobalAlloc: p uz
GlobalFree: p p
GlobalLock: p p
GlobalUnlock: i p
InitializeCriticalSection: v p
InitializeCriticalSectionAndSpinCount: i pu
InitializeCriticalSectionEx: i puu
EnterCriticalSection: v p
LeaveCriticalSection: v p
TryEnterCriticalSection: i p
DeleteCriticalSection: v p
InitializeSRWLock: v p
AcquireSRWLockExclusive: v p
ReleaseSRWLockExclusive: v p
AcquireSRWLockShared: v p
ReleaseSRWLockShared: v p
TryAcquireSRWLockExclusive: b p
InterlockedIncrement: i p
InterlockedDecrement: i p
InterlockedExchange: i pi
InterlockedCompareExchange: i pii
InterlockedExchangeAdd: i pi
TlsAlloc: u
TlsFree: i u
TlsGetValue: p u
TlsSetValue: i up
FlsAlloc: u p
FlsFree: i u
FlsGetValue: p u
FlsSetValue: i up
OutputDebugStringA: v s
OutputDebugStringW: v w
IsDebuggerPresent: i
DebugBreak: v
IsProcessorFeaturePresent: i u
GetSystemTimeAsFileTime: v p
GetSystemTimePreciseAsFileTime: v p
GetLocalTime: v p
GetSystemTime: v p
GetSystemInfo: v p
GetNativeSystemInfo: v p
GlobalMemoryStatusEx: i p
RaiseException: v uuup
MultiByteToWideChar: i uusiwi
WideCharToMultiByte: i uuwisisp
lstrlenA: i s
lstrlenW: i w
GetEnvironmentVariableA: u ssu
GetEnvironmentVariableW: u wwu
SetEnvironmentVariableA: i ss
GetEnvironmentStringsW: p
FreeEnvironmentStringsW: i p
GetCommandLineA: p
GetCommandLineW: p
GetStdHandle: p u
SetStdHandle: i up
GetConsoleMode: i pp
WriteConsoleA: i psupp
WriteConsoleW: i pwupp
GetCurrentDirectoryA: u us
GetFullPathNameA: u susp
GetTempPathA: u us
GetSystemDirectoryA: u su
FormatMessageA: u upuusup
CreateProcessA: i ssppiupspp
CreateProcessW: i wwppiupwpp
DisableThreadLibraryCalls: i p
SetUnhandledExceptionFilter: p p
UnhandledExceptionFilter: u p
AddVectoredExceptionHandler: p up
RtlCaptureContext: v p
GetACP: u
GetOEMCP: u
IsValidCodePage: i u
WaitOnAddress: i ppzu
WakeByAddressSingle: v p
WakeByAddressAll: v p
# ---- user32
MessageBoxA: i pssu
MessageBoxW: i pwwu
GetMessageA: i ppuu
GetMessageW: i ppuu
PeekMessageA: i ppuuu
PeekMessageW: i ppuuu
TranslateMessage: i p
DispatchMessageA: l p
DispatchMessageW: l p
PostQuitMessage: v i
PostMessageA: i puzl
PostMessageW: i puzl
SendMessageA: l puzl
SendMessageW: l puzl
DefWindowProcA: l puzl
DefWindowProcW: l puzl
RegisterClassA: k p
RegisterClassW: k p
RegisterClassExA: k p
RegisterClassExW: k p
CreateWindowExA: p ussuiiiipppp
CreateWindowExW: p uwwuiiiipppp
ShowWindow: i pi
UpdateWindow: i p
DestroyWindow: i p
GetClientRect: i pp
GetWindowRect: i pp
SetWindowPos: i ppiiiiu
LoadCursorA: p ps
LoadCursorW: p pw
LoadIconA: p ps
GetDC: p p
ReleaseDC: i pp
SetCursorPos: i ii
GetCursorPos: i p
ClipCursor: i p
ShowCursor: i i
GetKeyState: h i
GetAsyncKeyState: h i
SetWindowTextA: i ps
SetWindowTextW: i pw
GetSystemMetrics: i i
GetForegroundWindow: p
SetForegroundWindow: i p
GetActiveWindow: p
GetFocus: p
SetFocus: p p
IsWindow: i p
GetDesktopWindow: p
# ---- ntdll
NtClose: i p
NtQuerySystemInformation: i upup
NtQueryInformationProcess: i pupup
NtDelayExecution: i ip
NtFreeVirtualMemory: i pppu
RtlGetVersion: i p
RtlInitUnicodeString: v pw
RtlAllocateHeap: p puz
RtlFreeHeap: b pup
RtlNtStatusToDosError: u i
RtlRaiseException: v p
# ---- Winsock (by name and by ordinal: WS2_32.dll_OrdN)
accept: z zpp
bind: i zpi
closesocket: i z
connect: i zpi
getpeername: i zpp
getsockname: i zpp
getsockopt: i ziipp
htonl: u u
htons: k k
ioctlsocket: i zip
inet_addr: u s
inet_ntoa: p u
listen: i zi
ntohl: u u
ntohs: k k
recv: i zpii
recvfrom: i zpiipp
select: i ipppp
send: i zsii
sendto: i zsiipi
setsockopt: i ziisi
shutdown: i zi
socket: z iii
gethostbyname: p s
gethostname: i pi
WSAGetLastError: i
WSASetLastError: v i
WSAStartup: i kp
WSACleanup: i
__WSAFDIsSet: i zp
ws2_32.dll_Ord1: z zpp
ws2_32.dll_Ord2: i zpi
ws2_32.dll_Ord3: i z
ws2_32.dll_Ord4: i zpi
ws2_32.dll_Ord5: i zpp
ws2_32.dll_Ord6: i zpp
ws2_32.dll_Ord7: i ziipp
ws2_32.dll_Ord8: u u
ws2_32.dll_Ord9: k k
ws2_32.dll_Ord10: i zip
ws2_32.dll_Ord11: u s
ws2_32.dll_Ord12: p u
ws2_32.dll_Ord13: i zi
ws2_32.dll_Ord14: u u
ws2_32.dll_Ord15: k k
ws2_32.dll_Ord16: i zpii
ws2_32.dll_Ord17: i zpiipp
ws2_32.dll_Ord18: i ipppp
ws2_32.dll_Ord19: i zsii
ws2_32.dll_Ord20: i zsiipi
ws2_32.dll_Ord21: i ziisi
ws2_32.dll_Ord22: i zi
ws2_32.dll_Ord23: z iii
ws2_32.dll_Ord52: p s
ws2_32.dll_Ord57: i pi
ws2_32.dll_Ord111: i
ws2_32.dll_Ord112: v i
ws2_32.dll_Ord115: i kp
ws2_32.dll_Ord116: i
ws2_32.dll_Ord151: i zp
# ---- statically linked CRT internals the signature sets name (sigs): the prototypes callers print
_onexit: p p
_initialize_onexit_table: i p
_initialize_narrow_environment: i
_seh_filter_dll: i up
__std_type_info_destroy_list: v p
BCryptGenRandom: i ppuu
__report_gsfailure!: v z
__report_securityfailure!: v u
__raise_securityfailure!: v p
__scrt_fastfail!: v u
_Init_thread_header: v p
_Init_thread_footer: v p
_Init_thread_abort: v p
__scrt_acquire_startup_lock: b
__scrt_release_startup_lock: v b
__scrt_initialize_crt: b i
__scrt_uninitialize_crt: b bb
# ---- more of the C runtime and kernel32 / ole32 / user32 the two Halo binaries import
_mbscmp: i ss
_mbsicmp: i ss
_mbsinc: p s
_mbsstr: p ss
_mbschr: p su
_ismbcspace: i u
strtok_s: p ssp
wcspbrk: p ww
wcsspn: z ww
_wtof: d w
_i64toa_s: i lpzi
_clearfp: u
_controlfp_s: i puu
_control87: u uu
ldexp: d di
frexp: d dp
_fdtest: h p
_ctime64: p p
_open_osfhandle: i li
_dup2: i ii
_dup: i i
_fdopen: p is
_stat64i32: i sp
__stdio_common_vsnwprintf_s: i zpzzwpp
__stdio_common_vswprintf_s: i zpzwpp
CoTaskMemFree: v p
CoTaskMemAlloc: p z
CoCreateInstance: i ppupp
CoInitializeEx: i pu
CoUninitialize: v
CoCreateGuid: i p
SystemTimeToFileTime: i pp
FileTimeToSystemTime: i pp
CompareFileTime: i pp
DecodePointer: p p
EncodePointer: p p
DeleteFiber: v p
SwitchToFiber: v p
InterlockedPushEntrySList: p pp
InterlockedPopEntrySList: p p
InterlockedFlushSList: p p
InitializeSListHead: v p
UnregisterClassA: i sp
GetTempFileNameA: u ssup
SetFileInformationByHandle: i pipu
GetFileInformationByHandle: i pp
SetFileAttributesW: i wu
SetFileAttributesA: i su
IsBadReadPtr: i pz
IsBadWritePtr: i pz
CreateIoCompletionPort: p pppu
CreateDirectoryA: i sp
CreateDirectoryW: i wp
CopyFileA: i ssi
CopyFileW: i wwi
RemoveDirectoryA: i s
RemoveDirectoryW: i w
MoveFileExA: i ssu
MoveFileExW: i wwu
SetDllDirectoryA: i s
SetDllDirectoryW: i w
SetPriorityClass: i pu
LCMapStringEx: i wuwipippz
GetLocaleInfoEx: i wupi
GetCurrentDirectoryW: u uw
SetCurrentDirectoryA: i s
SetCurrentDirectoryW: i w
RtlVirtualUnwind: p uzzppppp
RtlLookupFunctionEntry: p zpp
RegCloseKey: i p
RegOpenKeyExA: i puusp
RegQueryValueExA: i psppp
RegQueryValueExW: i pwppp
BCryptHashData: i ppuu
BCryptOpenAlgorithmProvider: i pwwu
BCryptCloseAlgorithmProvider: i pu
timeGetTime: u
timeBeginPeriod: u u
timeEndPeriod: u u
waveOutGetNumDevs: u
waveInPrepareHeader: u ppu
waveInUnprepareHeader: u ppu
waveInAddBuffer: u ppu
OpenClipboard: i p
CloseClipboard: i
ScreenToClient: i pp
ClientToScreen: i pp
_Mtx_destroy_in_situ: v p
?_Execute_once@std@@YAHAEAUonce_flag@1@P6AHPEAX1PEAPEAX@Z1@Z: i ppp
?sputc@?$basic_streambuf@DU?$char_traits@D@std@@@std@@QEAAHD@Z: i pc
?setstate@?$basic_ios@DU?$char_traits@D@std@@@std@@QEAAXH_N@Z: v pib
?flush@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV12@XZ: p p
?_Osfx@?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAXXZ: v p
??1?$basic_iostream@DU?$char_traits@D@std@@@std@@UEAA@XZ: v p
??6?$basic_ostream@DU?$char_traits@D@std@@@std@@QEAAAEAV01@P6AAEAV01@AEAV01@@Z@Z: p pp
# ---- kernel mode (ntoskrnl / fltmgr / wdfldr imports of .sys drivers; the `driver` verb, docs/DRIVER.md). NTSTATUS = i
KeBugCheckEx!: v uzzzz
KeBugCheck!: v u
ExRaiseStatus!: v i
ExRaiseAccessViolation!: v
ExRaiseDatatypeMisalignment!: v
RtlRaiseStatus!: v i
RtlAssert!: v ppus
KeGetCurrentIrql: b
KeRaiseIrqlToDpcLevel: b
KfRaiseIrql: b b
KeLowerIrql: v b
KeAcquireSpinLockRaiseToDpc: b p
KeReleaseSpinLock: v pb
KeAcquireSpinLockAtDpcLevel: v p
KeReleaseSpinLockFromDpcLevel: v p
KeInitializeSpinLock: v p
KeInitializeEvent: v pii
KeSetEvent: i pib
KeClearEvent: v p
KeResetEvent: i p
KeWaitForSingleObject: i piibp
KeWaitForMultipleObjects: i upiibppp
KeDelayExecutionThread: i bbp
KeStallExecutionProcessor: v u
KeInitializeDpc: v ppp
KeInsertQueueDpc: b ppp
KeInitializeTimer: v p
KeSetTimer: b plp
KeCancelTimer: b p
KeInitializeMutex: v pu
KeReleaseMutex: i pb
KeInitializeSemaphore: v pii
KeReleaseSemaphore: i pibb
KeQuerySystemTime: v p
KeQueryPerformanceCounter: l p
KeEnterCriticalRegion: v
KeLeaveCriticalRegion: v
KeGetCurrentProcessorNumberEx: u p
KeQueryActiveProcessorCountEx: u h
ExAllocatePoolWithTag: p izu
ExAllocatePool2: p lzu
ExAllocatePool3: p lzupu
ExFreePoolWithTag: v pu
ExFreePool: v p
ExInitializeResourceLite: i p
ExAcquireResourceExclusiveLite: b pb
ExAcquireResourceSharedLite: b pb
ExReleaseResourceLite: v p
ExDeleteResourceLite: i p
ExAcquireFastMutex: v p
ExReleaseFastMutex: v p
ExGetPreviousMode: c
ExInitializeNPagedLookasideList: v ppppuzzu
ExQueueWorkItem: v pi
ExSystemTimeToLocalTime: v pp
RtlInitAnsiString: v ps
RtlCopyUnicodeString: v pp
RtlCompareUnicodeString: i ppb
RtlEqualUnicodeString: b ppb
RtlFreeUnicodeString: v p
RtlUnicodeStringToAnsiString: i ppb
RtlAnsiStringToUnicodeString: i ppb
RtlAppendUnicodeStringToString: i pp
RtlAppendUnicodeToString: i pw
RtlUpcaseUnicodeString: i ppb
RtlIntegerToUnicodeString: i upp
RtlUnicodeStringToInteger: i pup
RtlCreateSecurityDescriptor: i pu
RtlSetDaclSecurityDescriptor: i pbpb
RtlRandomEx: u p
RtlCopyMemoryNonTemporal: v ppz
RtlCompareMemory: z ppz
DbgPrint: i s.
DbgPrintEx: i uus.
DbgBreakPoint: v
IoCreateDevice: i pupuubp
IoCreateDeviceSecure: i pupuubppp
IoCreateSymbolicLink: i pp
IoDeleteSymbolicLink: i p
IoDeleteDevice: v p
IoAttachDeviceToDeviceStack: p pp
IoDetachDevice: v p
IoGetAttachedDeviceReference: p p
IofCallDriver: i pp
IofCompleteRequest: v pc
IoAllocateIrp: p cb
IoFreeIrp: v p
IoAllocateMdl: p pubbp
IoFreeMdl: v p
IoBuildDeviceIoControlRequest: p upppuubpp
IoBuildSynchronousFsdRequest: p upppplpp
IoGetDeviceObjectPointer: i puppp
IoRegisterDeviceInterface: i pppp
IoSetDeviceInterfaceState: i pb
IoInvalidateDeviceRelations: v pi
IoRegisterShutdownNotification: i p
IoCreateNotificationEvent: p pp
IoGetCurrentProcess: p
IoQueueWorkItem: v pppip
IoAllocateWorkItem: p p
IoFreeWorkItem: v p
IoStartNextPacket: v pb
IoRegisterPlugPlayNotification: i uupppp
ObReferenceObjectByHandle: i pupcpp
ObReferenceObjectByPointer: i pupc
ObfReferenceObject: l p
ObfDereferenceObject: l p
ObRegisterCallbacks: i pp
ObUnRegisterCallbacks: v p
ObQueryNameString: i pppp
ZwClose: i p
ZwCreateFile: i pupppuuuupu
ZwOpenFile: i pupppuu
ZwReadFile: i ppppppplpp
ZwWriteFile: i ppppppplpp
ZwQueryInformationFile: i ppupu
ZwSetInformationFile: i ppupu
ZwCreateKey: i pupupup
ZwOpenKey: i pup
ZwQueryValueKey: i ppupup
ZwSetValueKey: i ppuupu
ZwDeleteKey: i p
ZwFlushKey: i p
ZwDeviceIoControlFile: i pppppupupu
ZwQuerySystemInformation: i upup
ZwCreateEvent: i pupib
PsCreateSystemThread: i puppppp
PsTerminateSystemThread: i i
PsGetCurrentProcessId: p
PsGetCurrentThreadId: p
PsLookupProcessByProcessId: i pp
PsSetCreateProcessNotifyRoutine: i pb
PsSetCreateProcessNotifyRoutineEx: i pb
PsSetCreateThreadNotifyRoutine: i p
PsSetLoadImageNotifyRoutine: i p
CmRegisterCallback: i ppp
CmRegisterCallbackEx: i pppppp
CmUnRegisterCallback: i l
MmGetSystemRoutineAddress: p p
MmMapIoSpace: p lzi
MmMapIoSpaceEx: p lzu
MmUnmapIoSpace: v pz
MmIsAddressValid: b p
MmGetPhysicalAddress: l p
MmProbeAndLockPages: v pci
MmUnlockPages: v p
MmBuildMdlForNonPagedPool: v p
MmMapLockedPagesSpecifyCache: p pcibu
MmAllocateContiguousMemory: p zl
MmFreeContiguousMemory: v p
SeSinglePrivilegeCheck: b lc
EtwRegister: i pppp
EtwUnregister: i l
EtwWrite: i lppup
EtwWriteTransfer: i lpppup
EtwEventEnabled: b lp
FltRegisterFilter: i ppp
FltUnregisterFilter: v p
FltStartFiltering: i p
FltGetFileNameInformation: i pup
FltReleaseFileNameInformation: v p
FltParseFileNameInformation: i p
FltCreateCommunicationPort: i ppppppp i
FltCloseCommunicationPort: v p
FltSendMessage: i pppppp
FltAllocateContext: i pizup
FltGetInstanceContext: i ppp
FltSetInstanceContext: i puppp
FltReleaseContext: v p
FltFreeSecurityDescriptor: v p
FltBuildDefaultSecurityDescriptor: i pu
FltCompletePendedPreOperation: v ppip
WdfVersionBind: i pppp
WdfVersionUnbind: i ppp
WdfVersionBindClass: i ppp
WdfVersionUnbindClass: i ppp
WdfLdrQueryInterface: i p
# DirectX / DXGI / D3DCompiler (Windows SDK); delay-loaded by reach_tag_test.exe. D3D11CreateDevice as a guessed 4-argument call
# lost its six stack arguments (&device among them): the rebuilt renderer read a NULL device at startup.
D3D11CreateDevice: i pupupuuppp
D3D11CreateDeviceAndSwapChain: i pupupuuppppp
CreateDXGIFactory: i pp
CreateDXGIFactory1: i pp
CreateDXGIFactory2: i upp
D3DCompile: i pzsppssuupp
D3DReflect: i pzpp
D3DSetBlobPart: i pzuupzp
D3DGetInputSignatureBlob: i pzp
DirectInput8Create: i puppp
# BCrypt (bcrypt.h)
BCryptCloseAlgorithmProvider: i pu
BCryptImportKeyPair: i ppwppuu
BCryptDestroyKey: i p
BCryptSignHash: i pppupupu
BCryptVerifySignature: i pppupuu
BCryptDestroyHash: i p
BCryptFinishHash: i ppuu
BCryptHashData: i ppuu
BCryptCreateHash: i pppupuu
# more than four arguments (stack arguments a guessed call can drop)
acmStreamOpen: u pppppzzu
acmFormatSuggest: u pppuu
acmStreamSize: u pupu
BitBlt: i piiiipiiu
CreateFileMappingA: p ppuuus
DeviceIoControl: i pupupupp
FindFirstFileExW: p wipipu
FormatMessageW: u upuupup
getnameinfo: i pipupui
GetDIBits: i ppuuppu
GetQueuedCompletionStatus: i ppppu
GetThreadTimes: i ppppp
MapViewOfFile: p puuuz
RegEnumKeyExA: i pupppppp
RegOpenKeyExW: i pwuup
RegQueryInfoKeyA: i pppppppppppp
ReadDirectoryChangesW: i ppuiuppp
ReadFileEx: i ppupp
ReadFileScatter: i ppupp
waveInOpen: u pupzzu
waveOutOpen: u pupzzu
WSAIoctl: i pupupuppp
GetVolumeInformationA: i spupppu
PathRelativePathToA: i psusu
_makepath_s: i pzssss
mbstowcs_s: i ppzsz
CreateFiberEx: p zzupp
__stdio_common_vfprintf_s: i zpspp
__stdio_common_vfwprintf_s: i zpwpp
_vcomp_for_static_simple_init: v uuibpp
)PROTOS";

struct Table {
    std::unordered_map<std::string, ImportProto> m;
    explicit Table(const char* p) {
        while (*p) {
            const char* e = strchr(p, '\n'); if (!e) e = p + strlen(p);
            std::string line(p, e);
            p = *e ? e + 1 : e;
            if (line.empty() || line[0] == '#') continue;
            size_t c = line.find(": ");
            if (c == std::string::npos) continue;
            ImportProto ip;
            std::string name = line.substr(0, c);
            if (!name.empty() && name.back() == '!') { ip.noreturn = true; name.pop_back(); }
            ip.ret = line[c + 2];
            for (size_t i = c + 4; i < line.size(); ++i) {
                if (line[i] == '.') ip.variadic = true;
                else if (line[i] != ' ') ip.params.push_back(line[i]);
            }
            m[name] = ip;
        }
    }
};
} // namespace

static bool linuxNames = false;
void UseLinuxProtos() { linuxNames = true; }
const ImportProto* LookupImportProto(const std::string& name) {
    static const Table t(kProtoText);
    std::string n = name.compare(0, 6, "__imp_") == 0 ? name.substr(6) : name;
    size_t o = n.find(".dll_Ord");   // an import by ordinal: the DLL name is not case-sensitive
    if (o != std::string::npos) for (size_t i = 0; i < o; ++i) n[i] = (char)tolower((unsigned char)n[i]);
    auto it = t.m.find(n);
    if (it != t.m.end()) return &it->second;
    if (linuxNames) { static const Table l(kLinuxProtoText); auto j = l.m.find(n); return j == l.m.end() ? nullptr : &j->second; }
    if (n.empty() || n[0] != '?') return nullptr;
    static std::mutex mu; static std::unordered_map<std::string, std::pair<bool, ImportProto>> cxx;   // node-stable
    std::lock_guard<std::mutex> lk(mu);
    auto j = cxx.find(n);
    if (j == cxx.end()) { ImportProto ip; bool ok = MangledProto(n, ip); j = cxx.emplace(n, std::make_pair(ok, ip)).first; }
    return j->second.first ? &j->second.second : nullptr;
}

int ImportLetterSize(char c) {
    switch (c) {
    case 'c': case 'b': return 1;
    case 'h': case 'k': return 2;
    case 'i': case 'u': case 'f': return 4;
    case 'v': return 0;
    default: return 8;
    }
}

Summary ImportProtoSummary(const ImportProto& ip) {
    Summary s; s.known = true; s.clobbers = 0xFFFFFFFFu;
    s.retSize = (uint8_t)ImportLetterSize(ip.ret); s.retFloat = ip.ret == 'f' || ip.ret == 'd';
    s.retPtr = ip.ret == 'p' || ip.ret == 's' || ip.ret == 'w';
    s.noReturn = ip.noreturn; s.variadic = ip.variadic;
    int slot = 0;
    for (char c : ip.params) {
        ParamInfo p; p.slot = slot++; p.size = (uint8_t)ImportLetterSize(c);
        p.isFloat = c == 'f' || c == 'd';
        p.ty = p.isFloat ? Ty::Float : (c == 'p' || c == 's' || c == 'w') ? Ty::Ptr : c == 'i' || c == 'h' || c == 'c' ? Ty::SInt : Ty::UInt;
        s.params.push_back(p);
    }
    return s;
}

// The C return type of an import whose result is narrower than the register (empty: keep `__int64`).
std::string ImportRetCType(const std::string& name) {
    const ImportProto* ip = LookupImportProto(name);
    if (!ip) {   // the libm table (frexp, sqrt, ...) returns its float in xmm0: a declaration returning __int64 reads rax instead
        const Summary* is = ImportSummary(name);
        return is && is->retFloat ? (is->retSize == 4 ? "float" : "double") : "";
    }
    switch (ip->ret) {
    case 'i': return "int";
    case 'u': return "unsigned int";
    case 'h': return "short";
    case 'k': return "unsigned short";
    case 'c': return "char";
    case 'b': return "unsigned char";
    case 'f': return "float";
    case 'd': return "double";
    default: return "";
    }
}

std::string ImportFloatParams(const std::string& name) {
    const ImportProto* ip = LookupImportProto(name);
    if (!ip || ip->variadic || ip->params.find_first_of("fd") == std::string::npos) return "";
    std::string s = "(";
    int n = 0;
    for (char c : ip->params) {
        if (n++) s += ", ";
        s += c == 'f' ? "float a" : c == 'd' ? "double a" : c == 'p' || c == 's' || c == 'w' ? "void *a" : "__int64 a";
        s += std::to_string(n);
    }
    return s + ")";
}

} // namespace dc

namespace dcbridge {
std::string ImportFloatParams(const std::string& name) { return dc::ImportFloatParams(name); }
std::string ImportRetCType(const std::string& name) { return dc::ImportRetCType(name); }
}
