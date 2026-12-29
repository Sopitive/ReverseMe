#pragma once
// cls/VerbIo.h -- `class export` / `class import`: the rm-classes-v1 JSON (also the `classes` section of an rm-import-v1 file).
#include "cls/VerbInfer.h"
#include "rm_json.h"
#include <fstream>

namespace clsv {

inline std::string ExportDoc(Tgt& t, const Db& db, const std::string& only, bool withAuto) {
    std::ostringstream o; o << "{\"format\":\"rm-classes-v1\",\"tool\":\"reverseme\",\"module\":\"" << annot::Esc(t.module) << "\",\"input_sha256\":\"" << t.sha << "\",\"image_base\":\"" << Hex(t.base)
        << "\",\"parts\":[\"classes\"],\"classes\":[";
    bool first = true;
    for (auto& kv : db.classes) {
        const ClassRec& c = kv.second; if (!only.empty() && c.name != only) continue; auto ms = db.of(c.name);
        std::vector<const Member*> keep = ms; (void)withAuto;
        o << (first ? "" : ",") << "\n{\"name\":\"" << annot::Esc(c.name) << "\",\"kind\":\"" << c.kind << "\",\"bases\":["; first = false;
        for (size_t i = 0; i < c.bases.size(); ++i) o << (i ? "," : "") << "\"" << annot::Esc(c.bases[i]) << "\"";
        o << "],\"vtables\":["; for (size_t i = 0; i < c.vtables.size(); ++i) o << (i ? "," : "") << "\"" << Hex(c.vtables[i]) << "\"";
        o << "],\"size\":" << c.size << ",\"note\":\"" << annot::Esc(c.note) << "\",\"source\":\"" << (c.user ? "user" : annot::Esc(c.src)) << "\",\"confidence\":\"" << c.conf << "\",\"methods\":[";
        for (size_t i = 0; i < keep.size(); ++i) { const Member& m = *keep[i]; auto e = t.P->find(m.fn);
            o << (i ? "," : "") << "{\"rva\":\"" << Hex(m.fn) << "\",\"role\":\"" << RoleName(m.role) << "\",\"slot\":" << m.slot << ",\"vtable\":\"" << (m.vt ? Hex(m.vt) : "") << "\",\"confidence\":\"" << m.conf << "\",\"source\":\""
              << (m.user ? "user" : annot::Esc(m.src)) << "\",\"name\":\"" << annot::Esc(e ? e->name : "") << "\"}"; }
        o << "]}";
    }
    o << "\n]}\n"; return o.str();
}

inline uint64_t JNum(const rmjson::Value& v, uint64_t d = 0) {
    if (v.isNum()) return v.n < 0 ? 0 : (uint64_t)v.n; if (v.isStr() && !v.s.empty()) return strtoull(v.s.c_str(), nullptr, 0); return d;
}
inline std::string JStr(const rmjson::Value& v) { return v.isStr() ? v.s : std::string(); }
inline const rmjson::Value& Pick(const rmjson::Value& o, std::initializer_list<const char*> keys) { for (auto k : keys) if (!o[k].isNull()) return o[k]; return rmjson::Value::Null(); }

}  // namespace clsv
