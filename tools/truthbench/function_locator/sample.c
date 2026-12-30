// Opaque exports keep names from revealing the lookup answers.
#include <windows.h>
#define FN __declspec(dllexport) __declspec(noinline)
FN int task01(HANDLE h, const EXCEPTION_RECORD *r) {
    DWORD n;
    const char *s = r->ExceptionCode == EXCEPTION_ACCESS_VIOLATION
        ? "Unhandled exception: access violation\r\n" : "Unhandled exception: unknown\r\n";
    return WriteFile(h, s, lstrlenA(s), &n, 0);
}
FN unsigned task02(const unsigned *p, unsigned count) {
    if (count < 32 || p[0] != 0x20534444 || p[1] != 124) return 0;
    return p[3] * p[4];
}
FN unsigned task03(const unsigned *p, unsigned count) {
    if (count < 7 || p[0] != 0x5367674f) return 0;
    return p[5];
}
FN int task04(HANDLE h, const char *s) {
    DWORD n;
    return WriteFile(h,s,lstrlenA(s),&n,0);
}
FN int task05(HANDLE h) {
    DWORD n;
    return WriteFile(h,"DDS preview saved",17,&n,0);
}
FN int task06(const char *s) {
    return CompareStringA(LOCALE_INVARIANT,NORM_IGNORECASE,s,-1,"settings.ini",-1);
}
FN unsigned task07(unsigned x) { return x * 31 + 7; }
