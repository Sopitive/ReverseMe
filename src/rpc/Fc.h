#pragma once
// rpc/Fc.h -- NDR format characters (the documented FC_* codes of rpcndr.h / ndrtypes) used by the decoders.
#include <cstdint>

namespace rpcx {

enum : uint8_t {
    FC_BYTE = 1, FC_CHAR, FC_SMALL, FC_USMALL, FC_WCHAR, FC_SHORT, FC_USHORT, FC_LONG, FC_ULONG, FC_FLOAT, FC_HYPER, FC_DOUBLE,
    FC_ENUM16, FC_ENUM32, FC_IGNORE, FC_ERROR_STATUS_T,
    FC_RP = 0x11, FC_UP, FC_OP, FC_FP,
    FC_STRUCT = 0x15, FC_PSTRUCT, FC_CSTRUCT, FC_CPSTRUCT, FC_CVSTRUCT, FC_BOGUS_STRUCT,
    FC_CARRAY = 0x1b, FC_CVARRAY, FC_SMFARRAY, FC_LGFARRAY, FC_SMVARRAY, FC_LGVARRAY, FC_BOGUS_ARRAY,
    FC_C_CSTRING = 0x22, FC_C_BSTRING, FC_C_SSTRING, FC_C_WSTRING, FC_CSTRING, FC_BSTRING, FC_SSTRING, FC_WSTRING,
    FC_ENCAPSULATED_UNION = 0x2a, FC_NON_ENCAPSULATED_UNION, FC_BYTE_COUNT_POINTER, FC_TRANSMIT_AS, FC_REPRESENT_AS, FC_IP,
    FC_BIND_CONTEXT = 0x30, FC_BIND_GENERIC, FC_BIND_PRIMITIVE, FC_AUTO_HANDLE, FC_CALLBACK_HANDLE,
    FC_POINTER = 0x36, FC_ALIGNM2, FC_ALIGNM4, FC_ALIGNM8, FC_SYSTEM_HANDLE = 0x3c, FC_STRUCTPAD1 = 0x3d, FC_STRUCTPAD7 = 0x43,
    FC_STRING_SIZED = 0x44, FC_NO_REPEAT = 0x46, FC_FIXED_REPEAT, FC_VARIABLE_REPEAT, FC_FIXED_OFFSET, FC_VARIABLE_OFFSET, FC_PP,
    FC_EMBEDDED_COMPLEX = 0x4c, FC_DEREFERENCE = 0x54, FC_DIV_2, FC_MULT_2, FC_ADD_1, FC_SUB_1, FC_CALLBACK, FC_CONSTANT_IID,
    FC_END = 0x5b, FC_PAD = 0x5c,
    FC_HARD_STRUCT = 0xb1, FC_TRANSMIT_AS_PTR, FC_REPRESENT_AS_PTR, FC_USER_MARSHAL, FC_PIPE, FC_BLKHOLE, FC_RANGE, FC_INT3264, FC_UINT3264
};

inline bool IsBaseFc(uint8_t c) { return (c >= FC_BYTE && c <= FC_ERROR_STATUS_T) || c == FC_INT3264 || c == FC_UINT3264; }

inline const char* BaseName(uint8_t c) {
    switch (c) {
        case FC_BYTE: return "byte"; case FC_CHAR: return "char"; case FC_SMALL: return "small"; case FC_USMALL: return "unsigned small";
        case FC_WCHAR: return "wchar_t"; case FC_SHORT: return "short"; case FC_USHORT: return "unsigned short"; case FC_LONG: return "long";
        case FC_ULONG: return "unsigned long"; case FC_FLOAT: return "float"; case FC_HYPER: return "hyper"; case FC_DOUBLE: return "double";
        case FC_ENUM16: return "enum16"; case FC_ENUM32: return "enum"; case FC_IGNORE: return "/*ignored*/ void*"; case FC_ERROR_STATUS_T: return "error_status_t";
        case FC_INT3264: return "__int3264"; case FC_UINT3264: return "unsigned __int3264"; default: return nullptr;
    }
}

inline unsigned BaseSize(uint8_t c) {
    switch (c) {
        case FC_BYTE: case FC_CHAR: case FC_SMALL: case FC_USMALL: return 1;
        case FC_WCHAR: case FC_SHORT: case FC_USHORT: case FC_ENUM16: return 2;
        case FC_LONG: case FC_ULONG: case FC_FLOAT: case FC_ENUM32: case FC_ERROR_STATUS_T: return 4;
        case FC_HYPER: case FC_DOUBLE: case FC_INT3264: case FC_UINT3264: return 8;
        default: return 0;
    }
}

} // namespace rpcx
