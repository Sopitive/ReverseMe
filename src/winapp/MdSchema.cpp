// winapp/MdSchema.cpp -- the ECMA-335 table schema and coded-index tables.
#include "winapp/MdSchema.h"

namespace wa {

// DSL per table: 1/2/4 fixed bytes, S #Strings, G #GUID, B #Blob, Tnn simple index into table nn, Cnn coded index nn.
static const char* const kSchema[T_Count] = {
    "2SGGG", "C11SS", "4SSC00T04T06", "T04", "2SB", "T06", "422SBT08", "T08", "22S", "T02C00", "C05SB", "2" "C01B", "C02C10B", "C03B", "2C04B", "24T02", "4T04", "B",
    "T02T20", "T20", "2SC00", "T02T23", "T23", "2SB", "2T06C06", "T02C07C07", "S", "B", "2C08ST26", "4T04", "44", "4", "422224BSS", "4", "444", "22224BSSB", "4T35", "444T35",
    "4SB", "44SSC09", "44SC09", "T02T02", "22C12S", "C07B", "T42C00",
};
// codes: 0 TypeDefOrRef 1 HasConstant 2 HasCustomAttribute 3 HasFieldMarshal 4 HasDeclSecurity 5 MemberRefParent 6 HasSemantics 7 MethodDefOrRef
//        8 MemberForwarded 9 Implementation 10 CustomAttributeType 11 ResolutionScope 12 TypeOrMethodDef
static const int8_t kCoded[13][22] = {
    { T_TypeDef, T_TypeRef, T_TypeSpec }, { T_Field, T_Param, T_Property },
    { T_MethodDef, T_Field, T_TypeRef, T_TypeDef, T_Param, T_InterfaceImpl, T_MemberRef, T_Module, T_DeclSecurity, T_Property, T_Event, T_StandAloneSig, T_ModuleRef, T_TypeSpec,
      T_Assembly, T_AssemblyRef, T_File, T_ExportedType, T_ManifestResource, T_GenericParam, T_GenericParamConstraint, T_MethodSpec },
    { T_Field, T_Param }, { T_TypeDef, T_MethodDef, T_Assembly }, { T_TypeDef, T_TypeRef, T_ModuleRef, T_MethodDef, T_TypeSpec }, { T_Event, T_Property },
    { T_MethodDef, T_MemberRef }, { T_Field, T_MethodDef }, { T_File, T_AssemblyRef, T_ExportedType }, { -1, -1, T_MethodDef, T_MemberRef, -1 },
    { T_Module, T_ModuleRef, T_AssemblyRef, T_TypeRef }, { T_TypeDef, T_MethodDef },
};
static const uint8_t kBits[13] = { 2, 2, 5, 1, 2, 3, 1, 1, 1, 2, 3, 2, 1 };
static const uint8_t kCount[13] = { 3, 3, 22, 2, 3, 5, 2, 2, 2, 3, 5, 4, 2 };

const char* MdSchemaOf(int table) { return kSchema[table]; }
int MdCodedBits(int c) { return kBits[c]; }
int MdCodedTable(int c, uint32_t tag) { return tag < kCount[c] ? kCoded[c][tag] : -1; }
int MdCodedCount(int c) { return kCount[c]; }
const int8_t* MdCodedTables(int c) { return kCoded[c]; }

} // namespace wa
