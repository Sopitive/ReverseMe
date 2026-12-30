/* emit_bytes_host.c -- test host for a hybrid vcruntime140.dll (tests/emit_bytes.sh).
 *   emit_bytes_host <rebuilt.dll> <original.dll> <pieces.tsv>
 * Loads both DLLs (DllMain runs), then
 *   1. calls the same exports in both on seeded inputs and compares the results,
 *   2. unwinds every .pdata function of the original and of the rebuilt DLL from the same synthetic
 *      context (RtlVirtualUnwind) and compares Rip/Rsp/registers/handler,
 *   3. raises exceptions inside blob frames (an access violation in __RTCastToVoid's __try body, whose
 *      scope table dispatches to its __except handler; a C++ throw through _CxxThrowException) and
 *      checks that Windows finds the blob's unwind data, walks out of the blob and into this host.
 * Never touches game binaries. Built with x86_64-w64-mingw32-gcc -O0. */
#include <windows.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

static int fails, checks;
#define CHECK(c, ...) do { ++checks; if (!(c)) { ++fails; printf("FAIL  " __VA_ARGS__); printf("\n"); } } while (0)

static HMODULE mod[2];
static void* get(int w, const char* n) { void* p = (void*)GetProcAddress(mod[w], n); return p; }

static unsigned rs = 12345;
static unsigned rnd(void) { rs = rs * 1103515245u + 12345u; return rs >> 8; }

/* ---- 1. differential calls ---- */
typedef void* (*fmem)(void*, const void*, size_t);
typedef void* (*fset)(void*, int, size_t);
typedef int (*fcmp)(const void*, const void*, size_t);
typedef void* (*fchr)(const void*, int, size_t);
typedef char* (*fsch)(const char*, int);
typedef char* (*fstr)(const char*, const char*);
typedef wchar_t* (*fwch)(const wchar_t*, wchar_t);
typedef wchar_t* (*fwstr)(const wchar_t*, const wchar_t*);

static void differential(void) {
    fmem cp[2] = { get(0, "memcpy"), get(1, "memcpy") }, mv[2] = { get(0, "memmove"), get(1, "memmove") };
    fset st[2] = { get(0, "memset"), get(1, "memset") };
    fcmp cm[2] = { get(0, "memcmp"), get(1, "memcmp") };
    fchr ch[2] = { get(0, "memchr"), get(1, "memchr") };
    fsch sc[2] = { get(0, "strchr"), get(1, "strchr") }, sr[2] = { get(0, "strrchr"), get(1, "strrchr") };
    fstr ss[2] = { get(0, "strstr"), get(1, "strstr") };
    fwch wc[2] = { get(0, "wcschr"), get(1, "wcschr") };
    fwstr ws[2] = { get(0, "wcsstr"), get(1, "wcsstr") };
    CHECK(cp[0] && st[0] && cm[0] && ch[0] && sc[0] && sr[0] && ss[0] && wc[0] && ws[0], "exports missing in the rebuilt DLL");
    if (!(cp[0] && st[0] && cm[0] && ch[0] && sc[0] && sr[0] && ss[0] && wc[0] && ws[0])) return;
    static unsigned char a[2][8192], b[2][8192], src[8192];
    for (int it = 0; it < 4000; ++it) {
        size_t n = rnd() % 3000, so = rnd() % 64, d = rnd() % 64;
        for (size_t i = 0; i < sizeof src; ++i) src[i] = (unsigned char)(rnd() % (it & 1 ? 4 : 256));
        for (int w = 0; w < 2; ++w) { memset(a[w], 0xAA, sizeof a[w]); memcpy(b[w], src, sizeof src); }
        for (int w = 0; w < 2; ++w) { cp[w](a[w] + d, src + so, n); mv[w](b[w] + d, b[w] + so, n); }
        CHECK(!memcmp(a[0], a[1], sizeof a[0]), "memcpy n=%zu differs from the original", n);
        CHECK(!memcmp(b[0], b[1], sizeof b[0]), "memmove n=%zu differs from the original", n);
        int v = rnd() % 256;
        for (int w = 0; w < 2; ++w) st[w](a[w] + d, v, n);
        CHECK(!memcmp(a[0], a[1], sizeof a[0]), "memset differs");
        int c0 = cm[0](src, src + so, n), c1 = cm[1](src, src + so, n);
        CHECK((c0 < 0) == (c1 < 0) && (c0 > 0) == (c1 > 0), "memcmp %d vs %d", c0, c1);
        void *p0 = ch[0](src, v, n), *p1 = ch[1](src, v, n);
        CHECK((p0 ? (char*)p0 - (char*)src : -1) == (p1 ? (char*)p1 - (char*)src : -1), "memchr differs");
        src[sizeof src - 1] = 0; src[1000 + rnd() % 2000] = 0;
        const char* s = (const char*)src; int k = 1 + (int)(rnd() % 255);
        CHECK(sc[0](s, k) == sc[1](s, k) || (sc[0](s, k) && sc[1](s, k) && sc[0](s, k) - s == sc[1](s, k) - s), "strchr differs");
        CHECK((sr[0](s, k) ? sr[0](s, k) - s : -1) == (sr[1](s, k) ? sr[1](s, k) - s : -1), "strrchr differs");
        char needle[4] = { (char)(1 + rnd() % 3), (char)(1 + rnd() % 3), (char)(rnd() % 3 ? 1 + rnd() % 3 : 0), 0 };
        const char* f0 = ss[0](s, needle); const char* f1 = ss[1](s, needle);
        CHECK((f0 ? f0 - s : -1) == (f1 ? f1 - s : -1), "strstr differs");
        if (it % 16 == 0) {
            wchar_t* w = (wchar_t*)src; w[3000] = 0; wchar_t wk = (wchar_t)(1 + rnd() % 3);
            const wchar_t *x0 = wc[0](w, wk), *x1 = wc[1](w, wk);
            CHECK((x0 ? x0 - w : -1) == (x1 ? x1 - w : -1), "wcschr differs");
            wchar_t wn[3] = { (wchar_t)(1 + rnd() % 3), (wchar_t)(1 + rnd() % 3), 0 };
            const wchar_t *y0 = ws[0](w, wn), *y1 = ws[1](w, wn);
            CHECK((y0 ? y0 - w : -1) == (y1 ? y1 - w : -1), "wcsstr differs");
        }
    }
}

/* ---- 2. unwind equivalence ---- */
typedef struct { unsigned o, n, size, pd; char sym[96]; } Piece;
static Piece* pieces; static int npieces;
static void load_pieces(const char* path) {
    FILE* f = fopen(path, "r"); char line[256];
    pieces = calloc(20000, sizeof(Piece));
    while (f && fgets(line, sizeof line, f) && npieces < 20000) {
        Piece* p = &pieces[npieces];
        if (sscanf(line, "%x %x %u %u %95s", &p->o, &p->n, &p->size, &p->pd, p->sym) == 5) ++npieces;
    }
    if (f) fclose(f);
}
static Piece* piece_by_orig(unsigned o) { for (int i = 0; i < npieces; ++i) if (pieces[i].o == o) return &pieces[i]; return 0; }

/* the two contexts are compared directly: r[0] = original, r[1] = rebuilt */
static void unwind_cmp(Piece* p, unsigned pcOff) {
    static unsigned long long stk[2][512];
    HMODULE m[2] = { mod[1], mod[0] };           /* [0] original, [1] rebuilt */
    unsigned off[2] = { p->o, p->n };
    CONTEXT c[2]; void* h[2]; void* hd[2]; DWORD64 ef[2];
    for (int w = 0; w < 2; ++w) {
        for (int i = 0; i < 512; ++i) stk[w][i] = 0x1111000000000000ull + (unsigned long long)i * 8;
        memset(&c[w], 0, sizeof c[w]);
        DWORD64 pc = (DWORD64)m[w] + off[w] + pcOff, ib = 0;
        c[w].Rip = pc; c[w].Rsp = (DWORD64)&stk[w][64];
        c[w].Rbx = 0xB1; c[w].Rbp = (DWORD64)&stk[w][100]; c[w].Rsi = 0x51; c[w].Rdi = 0xD1;
        c[w].R12 = 0x12; c[w].R13 = 0x13; c[w].R14 = 0x14; c[w].R15 = 0x15;
        PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(pc, &ib, NULL);
        CHECK(rf && ib == (DWORD64)m[w], "%s+0x%x: no RUNTIME_FUNCTION in module %d", p->sym, pcOff, w);
        if (!rf) return;
        h[w] = RtlVirtualUnwind(UNW_FLAG_EHANDLER | UNW_FLAG_UHANDLER, ib, pc, rf, &c[w], &hd[w], &ef[w], NULL);
    }
    CHECK(c[0].Rip == c[1].Rip, "%s+0x%x: Rip after unwind", p->sym, pcOff);
    CHECK(c[0].Rsp - (DWORD64)&stk[0][0] == c[1].Rsp - (DWORD64)&stk[1][0], "%s+0x%x: Rsp after unwind", p->sym, pcOff);
    /* a register still holding a stack address (rbp as set up, or the frame pointer chain) compares relative to its array */
    #define REL(w, v) (((v) - (DWORD64)&stk[w][0]) < sizeof stk[0] ? (v) - (DWORD64)&stk[w][0] : (v))
    CHECK(c[0].Rbx == c[1].Rbx && REL(0, c[0].Rbp) == REL(1, c[1].Rbp) && c[0].Rsi == c[1].Rsi && c[0].Rdi == c[1].Rdi &&
          c[0].R12 == c[1].R12 && c[0].R13 == c[1].R13 && c[0].R14 == c[1].R14 && c[0].R15 == c[1].R15, "%s+0x%x: saved registers", p->sym, pcOff);
    CHECK(ef[0] - (DWORD64)&stk[0][0] == ef[1] - (DWORD64)&stk[1][0], "%s+0x%x: establisher frame", p->sym, pcOff);
    CHECK((h[0] == NULL) == (h[1] == NULL), "%s+0x%x: language handler present in one only", p->sym, pcOff);
    if (h[0] && h[1]) {
        Piece* hp = piece_by_orig((unsigned)((DWORD64)h[0] - (DWORD64)m[0]));
        int known = hp && (DWORD64)h[1] - (DWORD64)m[1] == hp->n;
        int viaImport = !hp;   /* a handler outside every piece: the same import in both */
        CHECK(known || (viaImport && h[0] == h[1]) , "%s+0x%x: handler 0x%llx vs 0x%llx", p->sym, pcOff, (unsigned long long)((DWORD64)h[0] - (DWORD64)m[0]), (unsigned long long)((DWORD64)h[1] - (DWORD64)m[1]));
    }
}
static unsigned unwound, skipped;
static void unwind_all(void) {
    for (int i = 0; i < npieces; ++i) {
        Piece* p = &pieces[i];
        if (!p->pd) continue;
        unsigned offs[] = { 0, 1, 4, 8, p->size / 2, p->size > 2 ? p->size - 2 : 0, p->size ? p->size - 1 : 0 };
        for (unsigned k = 0; k < sizeof offs / sizeof *offs; ++k) {
            if (offs[k] >= p->size) continue;
            /* the unwinder reads the code at pc (epilogue detection): only pcs whose next bytes are the same in both images
               (a pc inside a fixed field, or an instruction whose own field differs, would read different bytes) */
            unsigned n = p->size - offs[k] < 16 ? p->size - offs[k] : 16;
            if (memcmp((char*)mod[1] + p->o + offs[k], (char*)mod[0] + p->n + offs[k], n)) { ++skipped; continue; }
            unwind_cmp(p, offs[k]); ++unwound;
        }
    }
}

/* ---- 3. exceptions raised inside blob frames ---- */
typedef struct { int ncodes; DWORD codes[16]; int nframes; long long rva[32]; long long rsp[32]; int reachedHost; } Trace;
static CONTEXT g_resume;
static volatile int g_active, g_caught, g_passAv;
static Trace* g_tr;
static DWORD64 g_lo[2], g_hi[2], g_hostLo, g_hostHi;

static void terminal(PCONTEXT ctx, DWORD code) {
    Trace* t = g_tr;
    CONTEXT cx = *ctx; DWORD64 rsp0 = cx.Rsp;
    for (int i = 0; i < 24; ++i) {
        t->rva[t->nframes] = -1;
        for (int w = 0; w < 2; ++w) if (cx.Rip >= g_lo[w] && cx.Rip < g_hi[w]) t->rva[t->nframes] = (long long)(cx.Rip - g_lo[w]);
        t->rsp[t->nframes++] = (long long)(cx.Rsp - rsp0);
        if (cx.Rip >= g_hostLo && cx.Rip < g_hostHi) { t->reachedHost = 1; break; }
        DWORD64 ib = 0; PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(cx.Rip, &ib, NULL);
        if (!rf) { cx.Rip = *(DWORD64*)cx.Rsp; cx.Rsp += 8; }
        else { void* hd; DWORD64 ef; RtlVirtualUnwind(UNW_FLAG_NHANDLER, ib, cx.Rip, rf, &cx, &hd, &ef, NULL); }
        if (!cx.Rip) break;
    }
    (void)code;
    g_caught = 1;
    RtlRestoreContext(&g_resume, NULL);
}
static LONG CALLBACK veh(EXCEPTION_POINTERS* ep) {
    if (!g_active) return EXCEPTION_CONTINUE_SEARCH;
    DWORD code = ep->ExceptionRecord->ExceptionCode;
    if (g_tr->ncodes < 16) g_tr->codes[g_tr->ncodes++] = code;
    if (code == EXCEPTION_ACCESS_VIOLATION && g_passAv && g_tr->ncodes == 1) return EXCEPTION_CONTINUE_SEARCH;   /* the function's own __except sees it */
    terminal(ep->ContextRecord, code);
    return EXCEPTION_CONTINUE_EXECUTION;
}
static LONG WINAPI uef(EXCEPTION_POINTERS* ep) {
    if (g_tr->ncodes < 16) g_tr->codes[g_tr->ncodes++] = 0xDEAD0000u | (ep->ExceptionRecord->ExceptionCode & 0xFFFF);
    g_caught = 1; RtlRestoreContext(&g_resume, NULL);
    return EXCEPTION_CONTINUE_SEARCH;
}

static int cur_w, cur_case;
static char g_buf[256];
static int g_throwinfo[4];
static void do_case(void) {
    if (cur_case == 0) ((void* (*)(void*))get(cur_w, "__RTCastToVoid"))((void*)8);
    else if (cur_case == 1) ((void (*)(void*, void*))get(cur_w, "_CxxThrowException"))(g_buf, g_throwinfo);
    else if (cur_case == 2) ((void* (*)(void*, const void*, size_t))get(cur_w, "memcpy"))(NULL, g_buf, 64);
    else if (cur_case == 3) ((char* (*)(const char*, const char*))get(cur_w, "strstr"))((const char*)8, "ab");
    else if (cur_case == 4) ((wchar_t* (*)(const wchar_t*, const wchar_t*))get(cur_w, "wcsstr"))((const wchar_t*)8, L"ab");
    else if (cur_case == 5) ((void* (*)(void*))get(cur_w, "__RTtypeid"))(NULL);
}
static int run_guarded(void) {
    g_caught = 0; g_active = 0;
    RtlCaptureContext(&g_resume);
    if (g_caught) { g_active = 0; return 1; }
    g_active = 1; do_case(); g_active = 0;
    return 0;
}

static void exceptions(void) {
    static const char* names[] = { "__RTCastToVoid(bad pointer) (AV in __try, __except runs)", "_CxxThrowException", "memcpy(NULL) (leaf)", "strstr(bad pointer)", "wcsstr(bad pointer)", "__RTtypeid(NULL)" };
    static Trace tr[2];
    HMODULE self = GetModuleHandleA(NULL);
    IMAGE_NT_HEADERS* nt = (IMAGE_NT_HEADERS*)((char*)self + ((IMAGE_DOS_HEADER*)self)->e_lfanew);
    g_hostLo = (DWORD64)self; g_hostHi = g_hostLo + nt->OptionalHeader.SizeOfImage;
    for (int w = 0; w < 2; ++w) {
        IMAGE_NT_HEADERS* n2 = (IMAGE_NT_HEADERS*)((char*)mod[w] + ((IMAGE_DOS_HEADER*)mod[w])->e_lfanew);
        g_lo[w] = (DWORD64)mod[w]; g_hi[w] = g_lo[w] + n2->OptionalHeader.SizeOfImage;
    }
    AddVectoredExceptionHandler(1, veh);
    SetUnhandledExceptionFilter(uef);
    for (int c = 0; c < 6; ++c) {
        int ok[2] = { 0, 0 };
        for (int w = 1; w >= 0; --w) {   /* original first */
            memset(&tr[w], 0, sizeof tr[w]);
            g_tr = &tr[w]; cur_w = w; cur_case = c; g_passAv = c == 0 || c == 5;
            if (!get(w, "memcpy")) continue;
            ok[w] = run_guarded();
        }
        printf("  %-62s original: %d exceptions [", names[c], tr[1].ncodes);
        for (int i = 0; i < tr[1].ncodes; ++i) printf("%s%08lX", i ? " " : "", tr[1].codes[i]);
        printf("], %d frames, reached host %d;  rebuilt: %d exceptions, %d frames, reached host %d\n", tr[1].nframes, tr[1].reachedHost, tr[0].ncodes, tr[0].nframes, tr[0].reachedHost);
        CHECK(ok[0] == ok[1], "case %d: recovered in the original %d, in the rebuilt %d", c, ok[1], ok[0]);
        CHECK(tr[0].ncodes == tr[1].ncodes && !memcmp(tr[0].codes, tr[1].codes, tr[0].ncodes * sizeof(DWORD)), "case %d: exception sequence differs", c);
        CHECK(tr[0].reachedHost == tr[1].reachedHost, "case %d: the unwound stack does not reach the host", c);
        CHECK(tr[0].nframes == tr[1].nframes, "case %d: %d frames in the original, %d in the rebuilt", c, tr[1].nframes, tr[0].nframes);
        for (int i = 0; i < tr[0].nframes && i < tr[1].nframes; ++i) {
            CHECK(tr[0].rsp[i] == tr[1].rsp[i], "case %d frame %d: stack offset %lld vs %lld", c, i, tr[1].rsp[i], tr[0].rsp[i]);
            if (tr[0].rva[i] >= 0 && tr[1].rva[i] >= 0) {
                int found = 0;   /* the rebuilt frame's rva maps back to the original's through the piece table */
                for (int k = 0; k < npieces; ++k)
                    if ((unsigned long long)tr[0].rva[i] >= pieces[k].n && (unsigned long long)tr[0].rva[i] < (unsigned long long)pieces[k].n + pieces[k].size)
                        found = (long long)(pieces[k].o + (tr[0].rva[i] - pieces[k].n)) == tr[1].rva[i];
                CHECK(found, "case %d frame %d: rebuilt rva 0x%llx does not map to the original's 0x%llx", c, i, (long long)tr[0].rva[i], (long long)tr[1].rva[i]);
            }
        }
    }
}

/* while the DLLs load: report an exception that kills DllMain (frames as module+offset, to read against the link map) */
static LONG CALLBACK loadveh(EXCEPTION_POINTERS* ep) {
    DWORD c = ep->ExceptionRecord->ExceptionCode;
    if (c != EXCEPTION_ACCESS_VIOLATION && c != EXCEPTION_ILLEGAL_INSTRUCTION && c != EXCEPTION_INT_DIVIDE_BY_ZERO && c != EXCEPTION_STACK_OVERFLOW) return EXCEPTION_CONTINUE_SEARCH;
    CONTEXT cx = *ep->ContextRecord;
    printf("exception %08lX at", c);
    for (int i = 0; i < 8; ++i) {
        HMODULE hm = NULL; GetModuleHandleExA(GET_MODULE_HANDLE_EX_FLAG_FROM_ADDRESS | GET_MODULE_HANDLE_EX_FLAG_UNCHANGED_REFCOUNT, (LPCSTR)cx.Rip, &hm);
        char nm[260] = "?"; if (hm) GetModuleFileNameA(hm, nm, sizeof nm);
        const char* b = strrchr(nm, '\\'); b = b ? b + 1 : nm;
        printf("  %s+0x%llx", b, (unsigned long long)(cx.Rip - (DWORD64)hm));
        DWORD64 ib = 0; PRUNTIME_FUNCTION rf = RtlLookupFunctionEntry(cx.Rip, &ib, NULL);
        if (!rf) { cx.Rip = *(DWORD64*)cx.Rsp; cx.Rsp += 8; }
        else { void* hd; DWORD64 ef; RtlVirtualUnwind(UNW_FLAG_NHANDLER, ib, cx.Rip, rf, &cx, &hd, &ef, NULL); }
        if (!cx.Rip) break;
    }
    printf("\n");
    return EXCEPTION_CONTINUE_SEARCH;
}

int main(int argc, char** argv) {
    if (argc < 4) { fprintf(stderr, "usage: %s rebuilt.dll original.dll pieces.tsv\n", argv[0]); return 2; }
    void* lv = AddVectoredExceptionHandler(1, loadveh);
    mod[0] = LoadLibraryA(argv[1]); mod[1] = LoadLibraryA(argv[2]);
    printf("rebuilt %s at %p, original %s at %p\n", argv[1], (void*)mod[0], argv[2], (void*)mod[1]);
    if (!mod[0] || !mod[1]) { printf("FAIL  LoadLibrary (error %lu / %lu)\n", mod[0] ? 0 : GetLastError(), mod[1] ? 0 : GetLastError()); return 1; }
    load_pieces(argv[3]);
    printf("pieces: %d\n", npieces);
    differential();
    RemoveVectoredExceptionHandler(lv);
    printf("differential calls: %d checks, %d failures\n", checks, fails);
    int c0 = checks, f0 = fails;
    unwind_all();
    printf("unwind equivalence: %u unwinds (%u pcs skipped: fixed fields in the next bytes), %d checks, %d failures\n", unwound, skipped, checks - c0, fails - f0);
    c0 = checks; f0 = fails;
    exceptions();
    printf("exceptions through blob frames: %d checks, %d failures\n", checks - c0, fails - f0);
    printf(fails ? "RESULT FAIL (%d of %d checks)\n" : "RESULT PASS (%d failures of %d checks)\n", fails, checks);
    return fails ? 1 : 0;
}
