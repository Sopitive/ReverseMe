/* tools/emit/loadhost.c — a tiny Windows host that loads a DLL and looks at its exports, nothing more.
 *
 *   loadhost.exe <dll path> [--unload] [--call name[:args]] [--ord N[:args]] [--dump file] [export ...]
 *
 * LoadLibraryA runs DllMain(DLL_PROCESS_ATTACH) and the static initialisers; a failure prints GetLastError
 * (126 = a dependency or an import is missing, 193 = bad image, 998 = DllMain crashed ...). Each export name
 * (default: every name in the export table) is resolved with GetProcAddress and printed with its offset from
 * the image base; none is called. --unload frees the library (DLL_PROCESS_DETACH). --call name[:N] calls that export
 * as int f(...) with up to four arguments N,N,.. (default 0; `@` is a table of 64 ints) and prints the result and what became
 * of the table (for a test module; never for a game DLL); --ord N[:M] does
 * the same for an export by ordinal. --dump file writes the writable sections as loaded (after DllMain attach): records of
 * u32 rva, u32 size, bytes (tools/emit/initcmp.py compares two dumps). Exit 0 = loaded and every export resolved inside the image.
 * Build: x86_64-w64-mingw32-gcc -O1 -o loadhost.exe loadhost.c   Run: wine loadhost.exe C:\path\x.dll
 */
#include <windows.h>
#include <stdio.h>
#include <string.h>
#include <stdlib.h>

/* A first-chance exception while DllMain runs is handled by the loader (the load then fails with 998): print where it
 * happened, in image offsets, before that. */
static char g_name[MAX_PATH];
static LONG WINAPI Veh(EXCEPTION_POINTERS* ep) {
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (code == 0xE06D7363 || code == 0x406D1388 || (code & 0xF0000000) == 0x40000000 || code == 0x80000003) return EXCEPTION_CONTINUE_SEARCH;
    const char* nm = strrchr(g_name, '\\');
    HMODULE m = GetModuleHandleA(nm ? nm + 1 : g_name);
    char* b = (char*)m;
    CONTEXT* c = ep->ContextRecord;
    DWORD64 rip = c->Rip;
    printf("EXCEPTION %08lx at rip=%p (%s) addr=%p info=%llx,%llx\n", (unsigned long)code, (void*)rip,
           b && (char*)rip >= b && (char*)rip < b + 0x10000000 ? "image" : "outside the image", ep->ExceptionRecord->ExceptionAddress,
           ep->ExceptionRecord->NumberParameters > 0 ? (unsigned long long)ep->ExceptionRecord->ExceptionInformation[0] : 0ull,
           ep->ExceptionRecord->NumberParameters > 1 ? (unsigned long long)ep->ExceptionRecord->ExceptionInformation[1] : 0ull);
    printf("  image base %p; rip off 0x%llx\n", (void*)b, b ? (unsigned long long)(rip - (DWORD64)b) : 0ull);
    printf("  rax=%llx rbx=%llx rcx=%llx rdx=%llx rsi=%llx rdi=%llx r8=%llx r9=%llx r15=%llx rsp=%llx\n",
           (unsigned long long)c->Rax, (unsigned long long)c->Rbx, (unsigned long long)c->Rcx, (unsigned long long)c->Rdx, (unsigned long long)c->Rsi,
           (unsigned long long)c->Rdi, (unsigned long long)c->R8, (unsigned long long)c->R9, (unsigned long long)c->R15, (unsigned long long)c->Rsp);
    DWORD64* sp = (DWORD64*)c->Rsp;
    for (int i = 0; i < 48 && !IsBadReadPtr(sp + i, 8); ++i) {
        DWORD64 v = sp[i];
        if (b && v >= (DWORD64)b && v < (DWORD64)b + 0x10000000) printf("  [rsp+0x%x] image+0x%llx\n", i * 8, (unsigned long long)(v - (DWORD64)b));
    }
    fflush(stdout);
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char** argv) {
    if (argc < 2) { fprintf(stderr, "usage: loadhost <dll> [--unload] [export ...]\n"); return 2; }
    int unload = 0, names = 0, ncalls = 0;
    const char* dumpPath = 0;
    const char* want[64];
    const char* calls[16]; int callord[16];
    for (int i = 2; i < argc && names < 64; ++i) {
        if (!strcmp(argv[i], "--unload")) unload = 1;
        else if (!strcmp(argv[i], "--dump") && i + 1 < argc) dumpPath = argv[++i];
        else if ((!strcmp(argv[i], "--call") || !strcmp(argv[i], "--ord")) && i + 1 < argc && ncalls < 16) { callord[ncalls] = argv[i][2] == 'o'; calls[ncalls++] = argv[++i]; }
        else want[names++] = argv[i];
    }
    strncpy(g_name, argv[1], sizeof g_name - 1);
    AddVectoredExceptionHandler(1, Veh);
    HMODULE h = LoadLibraryA(argv[1]);
    if (!h) { printf("LOAD FAILED %s: GetLastError=%lu\n", argv[1], GetLastError()); fflush(stdout); return 1; }
    char* base = (char*)h;
    IMAGE_DOS_HEADER* dos = (IMAGE_DOS_HEADER*)base;
    IMAGE_NT_HEADERS64* nt = (IMAGE_NT_HEADERS64*)(base + dos->e_lfanew);
    DWORD size = nt->OptionalHeader.SizeOfImage;
    printf("loaded %s at %p, SizeOfImage 0x%lx, entry rva 0x%lx\n", argv[1], (void*)h, (unsigned long)size, (unsigned long)nt->OptionalHeader.AddressOfEntryPoint);
    int bad = 0;
    IMAGE_DATA_DIRECTORY ed = nt->OptionalHeader.DataDirectory[IMAGE_DIRECTORY_ENTRY_EXPORT];
    if (!names && ed.VirtualAddress) {
        IMAGE_EXPORT_DIRECTORY* ex = (IMAGE_EXPORT_DIRECTORY*)(base + ed.VirtualAddress);
        DWORD* nm = (DWORD*)(base + ex->AddressOfNames);
        for (DWORD i = 0; i < ex->NumberOfNames && names < 64; ++i) want[names++] = base + nm[i];
    }
    for (int i = 0; i < names; ++i) {
        FARPROC p = GetProcAddress(h, want[i]);
        int inside = p && (char*)p >= base && (char*)p < base + size;
        printf("export %-24s -> %p  (+0x%llx)%s\n", want[i], (void*)p, p ? (unsigned long long)((char*)p - base) : 0ull, inside ? "" : "  OUTSIDE");
        if (!inside) bad = 1;
    }
    if (dumpPath) {
        FILE* f = fopen(dumpPath, "wb");
        IMAGE_SECTION_HEADER* sh = IMAGE_FIRST_SECTION(nt);
        for (int i = 0; f && i < nt->FileHeader.NumberOfSections; ++i) {
            if (!(sh[i].Characteristics & IMAGE_SCN_MEM_WRITE)) continue;
            DWORD rva = sh[i].VirtualAddress, n = sh[i].Misc.VirtualSize;
            fwrite(&rva, 4, 1, f); fwrite(&n, 4, 1, f); fwrite(base + rva, 1, n, f);
        }
        if (f) fclose(f);
    }
    for (int i = 0; i < ncalls; ++i) {
        char buf[128]; strncpy(buf, calls[i], sizeof buf - 1); buf[sizeof buf - 1] = 0;
        char* colon = strchr(buf, ':'); const char* args = "0"; INT_PTR a[4] = { 0 };
        static int table[64]; unsigned sum = 0;
        for (int k = 0; k < 64; ++k) table[k] = (k * 2654435 ^ k << 7) % 2003 - 700;
        if (colon) { *colon = 0; args = colon + 1; }
        const char* s = args;
        for (int k = 0; k < 4 && s; ++k) { a[k] = *s == '@' ? (INT_PTR)table : atoi(s); s = strchr(s, ','); if (s) ++s; }
        FARPROC p = GetProcAddress(h, callord[i] ? (LPCSTR)(ULONG_PTR)atoi(buf) : buf);
        if (!p) { printf("call %s: no such export\n", buf); bad = 1; continue; }
        int v = ((int (*)(INT_PTR, INT_PTR, INT_PTR, INT_PTR))p)(a[0], a[1], a[2], a[3]);
        for (int k = 0; k < 64; ++k) sum = sum * 31 + (unsigned)table[k];
        printf("call %s(%s) = %d (0x%x)", buf, args, v, (unsigned)v);
        if (strchr(args, '@')) printf(" table %08x", sum);
        printf("\n");
    }
    if (unload) { BOOL ok = FreeLibrary(h); printf("FreeLibrary: %s\n", ok ? "ok" : "failed"); if (!ok) bad = 1; }
    printf(bad ? "RESULT: exports bad\n" : "RESULT: ok\n");
    fflush(stdout);
    return bad;
}
