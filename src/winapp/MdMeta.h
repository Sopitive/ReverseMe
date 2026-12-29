#pragma once
// winapp/MdMeta.h -- ECMA-335 metadata reader (tables, heaps, coded indexes, signatures, custom attributes)
// for .winmd files and .NET assemblies. Read-only; the whole file is kept in memory.
#include "winapp/Wa.h"
#include <map>

namespace wa {

enum MdTbl { T_Module = 0, T_TypeRef = 1, T_TypeDef = 2, T_FieldPtr = 3, T_Field = 4, T_MethodPtr = 5, T_MethodDef = 6, T_ParamPtr = 7, T_Param = 8, T_InterfaceImpl = 9,
             T_MemberRef = 10, T_Constant = 11, T_CustomAttribute = 12, T_FieldMarshal = 13, T_DeclSecurity = 14, T_ClassLayout = 15, T_FieldLayout = 16, T_StandAloneSig = 17,
             T_EventMap = 18, T_EventPtr = 19, T_Event = 20, T_PropertyMap = 21, T_PropertyPtr = 22, T_Property = 23, T_MethodSemantics = 24, T_MethodImpl = 25, T_ModuleRef = 26,
             T_TypeSpec = 27, T_ImplMap = 28, T_FieldRVA = 29, T_EncLog = 30, T_EncMap = 31, T_Assembly = 32, T_AssemblyProcessor = 33, T_AssemblyOS = 34, T_AssemblyRef = 35,
             T_AssemblyRefProcessor = 36, T_AssemblyRefOS = 37, T_File = 38, T_ExportedType = 39, T_ManifestResource = 40, T_NestedClass = 41, T_GenericParam = 42,
             T_MethodSpec = 43, T_GenericParamConstraint = 44, T_Count = 45 };

struct MdTable { uint32_t rows = 0, rowSize = 0; size_t off = 0; std::vector<uint8_t> width, coff; };   // per-column byte width and offset in the row

class Metadata {
public:
    bool load(const std::string& path, std::string& err);
    std::string runtimeVersion, path;
    MdTable t[T_Count];
    uint32_t rows(int tb) const { return t[tb].rows; }
    uint32_t cell(int tb, uint32_t row, int col) const;           // row is 1-based
    std::string str(uint32_t idx) const;                          // #Strings
    std::vector<uint8_t> blob(uint32_t idx) const;                // #Blob payload
    std::string guid(uint32_t idx) const;                         // #GUID (1-based index)
    // coded index -> (table, row); table = -1 for a null/unknown reference
    void decode(int coded, uint32_t v, int& tb, uint32_t& row) const;
    // names
    uint32_t enclosingOf(uint32_t typeDefRow) const;                           // NestedClass: the enclosing TypeDef row, 0 for a top-level type
    std::string typeName(int tb, uint32_t row, bool withNs = true) const;       // TypeDef/TypeRef/TypeSpec/ExportedType as written in metadata (generic arity `1 kept)
    std::string typeDisplay(int tb, uint32_t row) const;                        // IVector<T>-style with generic arguments for TypeSpec
    // signatures
    std::string typeSig(const uint8_t*& p, const uint8_t* end, const std::vector<std::string>* gen = nullptr) const;
    struct MethodSig { std::string ret; std::vector<std::string> params; bool hasThis = false; uint32_t genericCount = 0; bool ok = false; };
    MethodSig methodSig(const std::vector<uint8_t>& blob, const std::vector<std::string>* gen = nullptr) const;
    std::string fieldSig(const std::vector<uint8_t>& blob, const std::vector<std::string>* gen = nullptr) const;
    // custom attributes of (table,row): attribute type name and decoded constructor arguments
    struct Attr { std::string type; std::vector<std::string> args; std::vector<std::pair<std::string, std::string>> named; bool partial = false; };
    std::vector<Attr> attrs(int ownerTable, uint32_t ownerRow) const;
    const std::vector<uint8_t>& data() const { return d_; }
private:
    std::vector<uint8_t> d_; size_t strOff_ = 0, strLen_ = 0, blobOff_ = 0, blobLen_ = 0, guidOff_ = 0, guidLen_ = 0;
    bool wideStr_ = false, wideGuid_ = false, wideBlob_ = false;
    void layout(const uint8_t* tbl, uint8_t heapSizes, uint64_t valid, const std::vector<uint32_t>& counts);
    mutable std::vector<uint32_t> enclosing_; mutable bool nestBuilt_ = false;
    mutable bool caBuilt_ = false; mutable std::map<uint32_t, std::vector<uint32_t>> caByParent_; mutable std::vector<uint32_t> methodOwner_;
    void buildCa() const;
    std::string ctorOwner(uint32_t codedType, MethodSig& sig) const;
};

} // namespace wa
