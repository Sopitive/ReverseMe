/* A program with a value behind pointers, for the pointer scan and the structure view (tests/live_data.sh).
     g_world -> world.players[1] (+0x18) -> player.stats (+0x48) -> stats.hp (+0x2C)
   Everything but g_world is allocated between blocks of random size, so its address is another one in every run, and
   g_noise points near the stats by accident: paths that are right in this run only.
   chain [MB]: that many megabytes of linked blocks more. Prints the addresses, then counts on. */
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <time.h>
#ifdef _WIN32
#include <windows.h>
#include <process.h>
#define getpid _getpid
static void nap(void) { Sleep(1); }
#else
#include <unistd.h>
static void nap(void) { usleep(1000); }
#endif

struct stats { uint64_t id; char name[16]; float speed; float pos[3]; uint8_t kind; uint8_t pad[3]; int32_t hp; uint32_t ticks; uint32_t gap_us; };
struct player { uint64_t serial; struct player *next, *prev; uint8_t a[0x30]; struct stats *stats; int16_t team, slot; uint8_t b[0x1C]; };
struct world { const char *title; uint32_t count, flags; struct player *players[4]; void *user; };
struct block { struct block *next, *other; uint64_t v[30]; };
struct world *g_world;
struct stats *g_noise[8];
_Static_assert(sizeof(struct stats) == 0x38 && sizeof(struct player) == 0x70, "the test knows these sizes");

static uint64_t g_rng;
static uint32_t rnd(uint32_t n) { g_rng = g_rng * 6364136223846793005ull + 1442695040888963407ull; return (uint32_t)((g_rng >> 33) % n); }
static void *some(size_t n) {   /* n bytes, behind a random number of blocks that stay allocated */
    for (uint32_t i = rnd(40); i > 0; --i) { char *p = malloc(16 + rnd(900)); memset(p, 0, 16); }
    return calloc(1, n);
}
__attribute__((noinline)) uint32_t world_count(void) { return g_world->count; }   /* what the decompiler is asked to print */
static double now(void) { struct timespec t; timespec_get(&t, TIME_UTC); return (double)t.tv_sec + 1e-9 * (double)t.tv_nsec; }

int main(int argc, char **argv) {
    uint32_t mb = argc > 1 ? (uint32_t)atoi(argv[1]) : 0;
    g_rng = (uint64_t)time(NULL) * 2654435761u ^ ((uint64_t)getpid() << 20) ^ (uint64_t)clock();
    struct block *last = NULL, **all = mb ? malloc(sizeof *all * mb * 4096ull) : NULL;
    for (size_t i = 0; i < mb * 4096ull; ++i) {
        struct block *b = malloc(sizeof *b); all[i] = b; b->next = last; b->other = all[rnd((uint32_t)i + 1)]; last = b;
        for (int k = 0; k < 30; ++k) b->v[k] = i * 31 + (uint64_t)k;
    }
    struct world *w = some(sizeof *w); w->title = "the chain world"; w->count = 4; w->flags = 0xA5;
    for (int i = 0; i < 4; ++i) {
        struct player *p = some(sizeof *p); p->serial = 1000 + (uint64_t)i; p->team = (int16_t)(i - 2); p->slot = (int16_t)i;
        p->stats = some(sizeof *p->stats); p->stats->id = (uint64_t)i; p->stats->hp = 1337 + i; p->stats->speed = 2.5f + (float)i; p->stats->pos[1] = -0.5f;
        snprintf(p->stats->name, sizeof p->stats->name, "player%d", i); p->stats->kind = 2;
        w->players[i] = p; if (i) { p->prev = w->players[i - 1]; w->players[i - 1]->next = p; }
    }
    g_world = w;
    struct stats *s = w->players[1]->stats;
    for (int i = 0; i < 8; ++i) g_noise[i] = (struct stats *)((char *)s - 8 * (1 + rnd(16)));
    printf("world %p\nplayer %p\nstats %p\nhp %p\n", (void *)w, (void *)w->players[1], (void *)s, (void *)&s->hp); fflush(stdout);
    for (double t = now(), u;; t = u) {   /* gap_us: the longest time between two rounds (0 written from outside starts over) */
        nap(); u = now(); s->ticks += world_count() != 0;
        if ((u - t) * 1e6 > s->gap_us) s->gap_us = (uint32_t)((u - t) * 1e6);
    }
}
