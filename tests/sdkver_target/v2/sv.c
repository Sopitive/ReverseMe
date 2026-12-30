/* tests/sdkver.sh fixture (tier 1 fallthrough, expect "unknown"): a function references a DIFFERENT
   zlib marker string (sdk/Builtins.h's inflate-error-table marker, weight 0.55: still enough to seed
   this as a zlib member) that is NOT shaped like a version banner, so sdk/Version.h's zlib tier-1
   pattern must not fire. The function bodies are small and distinct from real zlib object code, so
   tier 2 (byte match against the cached real zlib reference builds) should also find nothing -- the
   detector must report "unknown" rather than guess. */
const char *sv_err(void) { return "incorrect header check"; }
int sv_use2(const char *p) { return p ? (int)p[0] : 0; }
int sv_check2(int x) { return sv_use2(sv_err()) + x; }
