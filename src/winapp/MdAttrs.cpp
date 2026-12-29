// winapp/MdAttrs.cpp -- custom attribute lookup and blob decoding (ECMA-335 II.23.3).
#include "winapp/MdSchema.h"

namespace wa {

void Metadata::buildCa() const {
    if (caBuilt_) return; caBuilt_ = true;
    for (uint32_t i = 1; i <= rows(T_CustomAttribute); ++i) caByParent_[cell(T_CustomAttribute, i, 0)].push_back(i);
    methodOwner_.assign(rows(T_MethodDef) + 2, 0);
    for (uint32_t td = 1; td <= rows(T_TypeDef); ++td) {
        uint32_t a = cell(T_TypeDef, td, 5), b = td < rows(T_TypeDef) ? cell(T_TypeDef, td + 1, 5) : rows(T_MethodDef) + 1;
        for (uint32_t m = a; m < b && m < methodOwner_.size(); ++m) methodOwner_[m] = td;
    }
}

std::string Metadata::ctorOwner(uint32_t coded, MethodSig& sig) const {
    int tb; uint32_t row; decode(10, coded, tb, row);
    if (tb == T_MethodDef) { sig = methodSig(blob(cell(T_MethodDef, row, 4))); return row < methodOwner_.size() ? typeName(T_TypeDef, methodOwner_[row]) : ""; }
    if (tb == T_MemberRef) { sig = methodSig(blob(cell(T_MemberRef, row, 2))); int pt; uint32_t pr; decode(5, cell(T_MemberRef, row, 0), pt, pr); return typeName(pt, pr); }
    return "";
}

static std::string SerStr(const uint8_t*& p, const uint8_t* e, bool& ok) {
    if (p >= e) { ok = false; return ""; } if (*p == 0xFF) { ++p; return "null"; }
    uint32_t n; if (!(*p & 0x80)) n = *p++; else if (!(*p & 0x40) && p + 2 <= e) { n = ((p[0] & 0x3F) << 8) | p[1]; p += 2; } else { ok = false; return ""; }
    if (p + n > e) { ok = false; return ""; } std::string s((const char*)p, n); p += n; return s;
}

static std::string Num(const uint8_t*& p, const uint8_t* e, int size, bool& ok, bool sgn = false) {
    if (p + size > e) { ok = false; return ""; } uint64_t v = 0; for (int i = 0; i < size; ++i) v |= (uint64_t)p[i] << (8 * i); p += size;
    if (sgn && size < 8 && (v >> (size * 8 - 1))) return std::to_string((long long)v - (1LL << (size * 8)));
    return std::to_string((unsigned long long)v);
}

static std::string Value(const std::string& ty, const uint8_t*& p, const uint8_t* e, bool& ok) {
    if (ty == "Boolean") return Num(p, e, 1, ok) == "0" ? "false" : "true";
    if (ty == "Int8") return Num(p, e, 1, ok, true); if (ty == "UInt8") return Num(p, e, 1, ok);
    if (ty == "Int16") return Num(p, e, 2, ok, true); if (ty == "UInt16" || ty == "Char16") return Num(p, e, 2, ok);
    if (ty == "Int32") return Num(p, e, 4, ok, true); if (ty == "UInt32") return Num(p, e, 4, ok);
    if (ty == "Int64") return Num(p, e, 8, ok, true); if (ty == "UInt64") return Num(p, e, 8, ok);
    if (ty == "Single") { Num(p, e, 4, ok); return "<float>"; } if (ty == "Double") { Num(p, e, 8, ok); return "<double>"; }
    if (ty == "String") { std::string s = SerStr(p, e, ok); return s == "null" ? s : "\"" + s + "\""; }
    if (ty == "System.Type" || ty == "Type") return SerStr(p, e, ok);
    if (ty == "Object") { if (p >= e) { ok = false; return ""; } uint8_t k = *p++; static const char* nm[] = { "", "", "Boolean", "Char16", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64", "Single", "Double", "String" };
                          return Value(k < 15 ? nm[k] : "?", p, e, ok); }
    if (ty.size() > 2 && ty.compare(ty.size() - 2, 2, "[]") == 0) { std::string el = ty.substr(0, ty.size() - 2); uint32_t n = (uint32_t)std::stoull(Num(p, e, 4, ok)); std::string s = "[";
                          for (uint32_t i = 0; ok && i < n && i < 64; ++i) s += (i ? "," : "") + Value(el, p, e, ok); return s + "]"; }
    return Num(p, e, 4, ok);                                         // enum: 4-byte underlying value (all WinRT attribute enums are 32-bit)
}

std::vector<Metadata::Attr> Metadata::attrs(int tb, uint32_t row) const {
    std::vector<Attr> out; buildCa(); int tag = -1;
    for (int i = 0; i < MdCodedCount(2); ++i) if (MdCodedTable(2, i) == tb) tag = i;
    if (tag < 0) return out;
    auto it = caByParent_.find((row << MdCodedBits(2)) | (uint32_t)tag); if (it == caByParent_.end()) return out;
    for (uint32_t r : it->second) {
        Attr a; MethodSig sig; a.type = ctorOwner(cell(T_CustomAttribute, r, 1), sig);
        auto b = blob(cell(T_CustomAttribute, r, 2)); const uint8_t* p = b.data(); const uint8_t* e = p + b.size(); bool ok = b.size() >= 2 && p[0] == 1 && p[1] == 0;
        if (ok) { p += 2; for (auto& pt : sig.params) { a.args.push_back(Value(pt, p, e, ok)); if (!ok) break; } }
        if (ok && p + 2 <= e) { uint32_t nn = R16(p); p += 2;
            for (uint32_t i = 0; ok && i < nn && p + 2 <= e; ++i) { uint8_t kind = *p++; uint8_t ft = *p++; std::string ty;
                if (ft == 0x55) { ty = SerStr(p, e, ok); } else if (ft == 0x50) ty = "Type"; else if (ft == 0x51) ty = "Object"; else if (ft == 0x0e) ty = "String";
                else { static const char* nm[] = { "", "", "Boolean", "Char16", "Int8", "UInt8", "Int16", "UInt16", "Int32", "UInt32", "Int64", "UInt64", "Single", "Double" }; ty = ft < 14 ? nm[ft] : "?"; }
                std::string name = SerStr(p, e, ok); if (!ok) break; (void)kind;
                a.named.push_back({ name, Value(ty == "?" ? "Int32" : ty, p, e, ok) }); } }
        a.partial = !ok; out.push_back(std::move(a));
    }
    return out;
}

} // namespace wa
