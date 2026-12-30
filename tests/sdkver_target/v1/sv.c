/* tests/sdkver.sh fixture (tier 1, "confirmed"): a function references a zlib-shaped ZLIB_VERSION
   banner string ("inflate X.Y.Z Copyright 1995-..."), the exact shape sdk/Version.h's zlib pattern
   looks for. The same literal also matches the real zlib Profile's own `str` marker (sdk/Builtins.h,
   weight 0.98), so this function is seeded as a zlib member by the ordinary profile scan -- no custom
   profile needed to exercise `sdk members <this> zlib --version`. */
const char *sv_banner(void) { return "inflate 1.2.11 Copyright 1995-2017 Jean-loup Gailly and Mark Adler "; }
int sv_use(const char *p) { return p ? (int)p[0] : 0; }
int sv_check(int x) { return sv_use(sv_banner()) + x; }
