/* truthbench driver: exercises every library so the program is a real one (Apache-2.0, Sopitive / ReverseMe). */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "lua/lua.h"
#include "lua/lauxlib.h"
#include "lua/lualib.h"
#include "zlib/zlib.h"
#include "cjson/cJSON.h"
#include "algo/tb.h"

static double square(double x) { return x * x; }

static void visit_print(tb_node *n, void *ctx)
{
    int *count = (int *)ctx;
    printf("  node %d %s %.2f\n", n->key, n->name, n->weight);
    (*count)++;
}

static int run_lua(const char *code)
{
    lua_State *L = luaL_newstate();
    if (!L) return -1;
    luaL_openlibs(L);
    int rc = luaL_dostring(L, code);
    if (rc != LUA_OK)
        fprintf(stderr, "lua: %s\n", lua_tostring(L, -1));
    lua_close(L);
    return rc;
}

static int run_zlib(void)
{
    unsigned char src[512], comp[1024], back[512];
    for (int i = 0; i < 512; i++) src[i] = (unsigned char)("truthbench"[i % 10] + i / 64);
    uLongf cl = sizeof comp, bl = sizeof back;
    if (compress2(comp, &cl, src, sizeof src, 9) != Z_OK) return -1;
    if (uncompress(back, &bl, comp, cl) != Z_OK) return -2;
    printf("zlib %lu -> %lu crc %08lx\n", (unsigned long)sizeof src, (unsigned long)cl,
           crc32(0, back, (uInt)bl));
    return memcmp(src, back, sizeof src) != 0;
}

static int run_json(void)
{
    cJSON *root = cJSON_Parse("{\"name\":\"tb\",\"vals\":[1,2,3.5],\"ok\":true}");
    if (!root) return -1;
    cJSON *vals = cJSON_GetObjectItemCaseSensitive(root, "vals");
    double s = 0;
    cJSON *it;
    cJSON_ArrayForEach(it, vals) s += it->valuedouble;
    cJSON_AddNumberToObject(root, "sum", s);
    char *out = cJSON_PrintUnformatted(root);
    printf("json %s\n", out ? out : "(null)");
    free(out);
    cJSON_Delete(root);
    return 0;
}

static int run_algos(int seed)
{
    int a[32], tmp[32];
    for (int i = 0; i < 32; i++) a[i] = (i * 7919 + seed) % 101;
    tb_quick_sort(a, 0, 31);
    printf("sorted %d idx %ld\n", tb_is_sorted(a, 32, tb_cmp_int), tb_binary_search(a, 32, a[5]));
    tb_merge_sort(a, tmp, 32);
    tb_heap_sort(a, 32);
    tb_qsort_generic(a, 32, sizeof(int), tb_cmp_int_desc);
    tb_list l;
    tb_list_init(&l);
    for (int i = 0; i < 5; i++) tb_list_push(&l, i, i * 1.25, "item");
    int visited = 0;
    tb_list_foreach(&l, visit_print, &visited);
    tb_list_reverse(&l);
    tb_list_remove(&l, 2);
    printf("weight %.2f\n", tb_list_total_weight(&l));
    tb_list_free(&l);
    tb_hash h;
    tb_hash_init(&h, 4);
    tb_hash_put(&h, "alpha", 1);
    tb_hash_put(&h, "beta", 2);
    int v = 0;
    tb_hash_get(&h, "beta", &v);
    tb_hash_del(&h, "alpha");
    tb_hash_free(&h);
    uint8_t mark[100];
    char buf[64], roman[32];
    tb_format(buf, sizeof buf, "%d-%s", tb_sieve(mark, 99), tb_weekday_name(seed % 7));
    tb_int_to_roman(1987 + seed, roman);
    int err;
    double e = tb_eval_expr("(1 + 2) * pi / 3", &err);
    static const uint8_t prog[] = { 1, 5, 0, 0, 0, 1, 7, 0, 0, 0, 5, 13, 0 };
    int64_t stack[8];
    tb_stats st;
    double vals[4] = { 1.0, 2.0, 4.0, 8.0 };
    tb_stats_compute(&st, vals, 4);
    tb_vec3 x = { 1, 2, 3 }, y = { 4, 5, 6 }, z;
    tb_vec3_cross(&z, &x, &y);
    printf("%s %s %.3f %d %d %.3f %.3f %d %d\n", buf, roman, e, tb_vm_run(prog, sizeof prog, stack, 8), v,
           st.var, tb_simpson(square, 0, 3, 10) + tb_vec3_normalize(&z), tb_sum_ints(3, 1, 2, 3),
           tb_levenshtein("kitten", "sitting"));
    return tb_cxx_run(seed);
}

int main(int argc, char **argv)
{
    int seed = argc > 1 ? atoi(argv[1]) : 7;
    int rc = run_lua("local t = {} for i = 1, 10 do t[i] = i * i end "
                     "print(string.format('lua %d %s', #t, table.concat(t, ',')))");
    rc |= run_zlib();
    rc |= run_json();
    rc |= run_algos(seed) < -1000;
    return rc;
}
