#pragma once
// winapp/MdSchema.h -- ECMA-335 table layout data for Metadata (MdMeta.cpp).
#include "winapp/MdMeta.h"

namespace wa {
const char* MdSchemaOf(int table);               // column DSL: 1/2/4 fixed bytes, S G B heaps, Tnn simple index, Cnn coded index
int MdCodedBits(int coded);
int MdCodedTable(int coded, uint32_t tag);       // -1 when the tag names no table
int MdCodedCount(int coded);
const int8_t* MdCodedTables(int coded);
}
