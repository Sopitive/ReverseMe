#pragma once
// UnrealUsmap.h -- `uesdk --usmap <file>`: the mapping file FModel, CUE4Parse, UAssetAPI and UAssetGUI need to read cooked assets with
// unversioned properties. Included INTO UnrealReflect.h's namespace uerefl, after the SDK printer.
// Layout (format version 4, uncompressed): names; enums with their values; structs and classes together, each with its parent and its
// properties in declaration order. The place in that order is what an asset stores, so a list that is not complete is worse than none:
// whatever could not be read is counted and said.
struct UsmapWriter {
    std::string out; std::vector<std::string> names; std::unordered_map<std::string, uint32_t> at;
    std::map<std::string, std::string> shortName; uint32_t unknown = 0, unnamed = 0;
    std::set<std::string> missing;        // parents and types that are referred to and not described
    template <class T> void put(T v) { out.append((const char*)&v, sizeof v); }
    void name(const std::string& n) { if (n.empty()) { put<uint32_t>(0xFFFFFFFFu); return; } auto i = at.emplace(n, (uint32_t)names.size()); if (i.second) names.push_back(n); put<uint32_t>(i.first->second); }
    // the engine's own name: without the C++ prefix (AActor -> Actor)
    std::string plain(const std::string& n) const { auto i = shortName.find(n); if (i != shortName.end()) return i->second; return n.size() > 1 && isupper((unsigned char)n[1]) && strchr("UAI", n[0]) ? n.substr(1) : n; }
    void type(const std::vector<Prop>& ps, size_t i) {
        const Prop& d = ps[i]; const std::vector<size_t> in = InnersOf(ps, i);
        auto inner = [&](size_t k) { if (k < in.size()) type(ps, in[k]); else { put<uint8_t>(0xFF); ++unknown; } };
        switch (d.kind) {
        case PK_Byte: if (d.typeName.empty()) { put<uint8_t>(0); break; } put<uint8_t>(26); put<uint8_t>(0); name(d.typeName); break;   // TEnumAsByte
        case PK_Bool: put<uint8_t>(1); break;
        case PK_Int: case PK_UnsizedInt: put<uint8_t>(2); break;
        case PK_Float: put<uint8_t>(3); break;
        case PK_Object: case PK_Class: put<uint8_t>(4); break;
        case PK_Name: put<uint8_t>(5); break;
        case PK_Delegate: put<uint8_t>(6); break;
        case PK_Double: case PK_LWCReal: put<uint8_t>(7); break;
        case PK_Array: put<uint8_t>(8); inner(0); break;
        case PK_Struct: put<uint8_t>(9); name(d.typeName); if (d.typeName.empty()) ++unnamed; break;
        case PK_Str: put<uint8_t>(10); break;
        case PK_Text: put<uint8_t>(11); break;
        case PK_Interface: put<uint8_t>(12); break;
        case PK_InlineMulticastDelegate: case PK_SparseMulticastDelegate: put<uint8_t>(13); break;
        case PK_WeakObject: put<uint8_t>(14); break;
        case PK_LazyObject: put<uint8_t>(15); break;
        case PK_SoftObject: case PK_SoftClass: put<uint8_t>(17); break;
        case PK_UInt64: put<uint8_t>(18); break;
        case PK_UInt32: case PK_UnsizedUInt: put<uint8_t>(19); break;
        case PK_UInt16: put<uint8_t>(20); break;
        case PK_Int64: put<uint8_t>(21); break;
        case PK_Int16: put<uint8_t>(22); break;
        case PK_Int8: put<uint8_t>(23); break;
        case PK_Map: put<uint8_t>(24); inner(0); inner(1); break;
        case PK_Set: put<uint8_t>(25); inner(0); break;
        case PK_Enum: put<uint8_t>(26); inner(0); name(d.typeName); if (d.typeName.empty()) ++unnamed; break;
        case PK_FieldPath: put<uint8_t>(27); break;
        case PK_Optional: put<uint8_t>(28); inner(0); break;
        default: put<uint8_t>(0xFF); ++unknown;
        }
    }
    void record(const std::string& n, const std::string& super, const std::vector<Prop>& ps) {
        std::vector<size_t> own; uint32_t slots = 0;
        for (size_t i = 0; i < ps.size(); ++i) if (ps[i].innerOf < 0) { own.push_back(i); slots += std::max<uint16_t>(1, ps[i].arrayDim); }
        name(n); name(super); put<uint16_t>((uint16_t)slots); put<uint16_t>((uint16_t)own.size());
        uint32_t k = 0; for (size_t i : own) { const uint16_t dim = std::max<uint16_t>(1, ps[i].arrayDim); put<uint16_t>((uint16_t)k); put<uint8_t>((uint8_t)std::min<uint16_t>(dim, 255)); name(ps[i].name); type(ps, i); k += dim; }
    }
};
static int WriteUsmap(const Ctx& c, const std::string& path) {
    UsmapWriter w; std::set<std::string> have, all;
    for (auto& k : c.classes) if (!k.name.empty() && !k.nameFromLiteral.empty()) w.shortName[k.name] = k.nameFromLiteral;
    std::vector<const UEnumRec*> es; for (auto& e : c.enums) if (!e.name.empty() && have.insert(e.name).second) es.push_back(&e);
    w.put<uint32_t>((uint32_t)es.size());
    for (auto* e : es) {
        w.name(e->name); w.put<uint16_t>((uint16_t)std::min<size_t>(e->values.size(), 0xFFFF)); size_t n = 0;
        for (auto& v : e->values) { if (n++ == 0xFFFF) break; const size_t p = v.first.rfind("::"); w.put<int64_t>(v.second); w.name(p == std::string::npos ? v.first : v.first.substr(p + 2)); }
    }
    const size_t countAt = w.out.size(); w.put<uint32_t>(0); uint32_t n = 0; have.clear();
    auto add = [&](const std::string& nm, const std::string& super, const std::vector<Prop>& ps) { if (nm.empty() || !have.insert(nm).second) return; w.record(nm, super, ps); ++n; if (!super.empty()) all.insert(super); };
    for (auto& s : c.structs) add(s.name, s.super, s.props);
    for (auto& k : c.classes) add(w.plain(k.name), k.super.empty() ? "" : w.plain(k.super), k.props);
    // parents the engine registers by hand (UObject, UField, ...): they have no reflected properties, and a reader follows the chain to them
    for (auto& s : all) if (!have.count(s)) w.missing.insert(s);
    for (auto& s : w.missing) { w.record(s, s == "Object" ? "" : "Object", {}); ++n; }
    if (!w.missing.empty() && !have.count("Object") && !w.missing.count("Object")) { w.record("Object", "", {}); ++n; }
    memcpy(&w.out[countAt], &n, 4);
    std::string head, body; auto u32 = [](std::string& s, uint32_t v) { s.append((const char*)&v, 4); };
    u32(body, (uint32_t)w.names.size()); for (auto& s : w.names) { const uint16_t z = (uint16_t)std::min<size_t>(s.size(), 0xFFFF); body.append((const char*)&z, 2); body.append(s, 0, z); }
    body += w.out;
    head.append("\xC4\x30\x04", 3); u32(head, 0); head.push_back(0); u32(head, (uint32_t)body.size()); u32(head, (uint32_t)body.size());   // version 4, no package versions, not compressed
    std::ofstream f(path, std::ios::binary | std::ios::trunc); f << head << body; f.close();
    if (!f) { std::cerr << "[ERROR] uesdk: cannot write " << path << "\n"; return 2; }
    printf("%s: %zu enums, %u structs and classes, %zu names (.usmap version 4, %s layout)\n", path.c_str(), es.size(), n, w.names.size(), GenLabel(c.gen));
    if (w.unknown || w.unnamed) printf("[warning] %u property type(s) not recognised, %u type name(s) not found: assets using those properties will not load correctly\n", w.unknown, w.unnamed);
    if (!w.missing.empty()) { std::string l; size_t k = 0; for (auto& s : w.missing) { if (k++ == 8) { l += ", ..."; break; } l += (l.empty() ? "" : ", ") + s; } printf("note: %zu parent(s) without reflected properties added as empty: %s\n", w.missing.size(), l.c_str()); }
    printf("note: native types only; Blueprint types live in the game's assets and carry their own description\n");
    return 0;
}
