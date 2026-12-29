// winapp/TokTime.cpp -- UTC rendering, ISO-8601 parsing and relative times for token claims.
#include "winapp/TokDec.h"
#include <cstdlib>
using rmjson::Value;

namespace wa {

static long long DaysFromCivil(long long y, unsigned m, unsigned d) {
    y -= m <= 2; long long era = (y >= 0 ? y : y - 399) / 400; unsigned yoe = (unsigned)(y - era * 400);
    unsigned doy = (153 * (m + (m > 2 ? -3 : 9)) + 2) / 5 + d - 1; unsigned doe = yoe * 365 + yoe / 4 - yoe / 100 + doy;
    return era * 146097 + (long long)doe - 719468;
}

bool IsoToEpoch(const std::string& s, long long& out) {
    int Y, M, D, h = 0, mi = 0, se = 0;
    if (s.size() < 10 || sscanf(s.c_str(), "%d-%d-%d", &Y, &M, &D) != 3) return false;
    if (s.size() >= 19 && (s[10] == 'T' || s[10] == ' ')) sscanf(s.c_str() + 11, "%d:%d:%d", &h, &mi, &se);
    out = DaysFromCivil(Y, (unsigned)M, (unsigned)D) * 86400 + h * 3600 + mi * 60 + se;
    size_t p = s.find_last_of("+-"); if (p != std::string::npos && p > 12) { int oh = 0, om = 0; if (sscanf(s.c_str() + p + 1, "%d:%d", &oh, &om) >= 1) out -= (s[p] == '+' ? 1 : -1) * (oh * 3600 + om * 60); }
    return true;
}

std::string UtcStr(long long e) { return FileTimeStr((uint64_t)(e + 11644473600LL) * 10000000ULL) + "Z"; }

std::string Duration(long long s) {
    if (s < 0) s = -s;
    if (s >= 86400) return Fmt("%lldd%lldh", s / 86400, s % 86400 / 3600);
    if (s >= 3600) return Fmt("%lldh%lldm", s / 3600, s % 3600 / 60);
    if (s >= 60) return Fmt("%lldm", s / 60);
    return Fmt("%llds", s);
}

std::string Relative(long long t, long long now) { return t > now ? "valid for " + Duration(t - now) : "expired " + Duration(now - t) + " ago"; }

void AddTimes(Value& out, const char* field, long long e, const TokOpts& o) {
    out.o[field] = Value(UtcStr(e));
    if (!strcmp(field, "expires") || !strcmp(field, "not_after")) { out.o["state"] = Value(Relative(e, o.now)); out.o["expired"] = Value(e <= o.now); }
}

} // namespace wa
