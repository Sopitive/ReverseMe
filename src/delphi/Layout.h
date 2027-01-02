#pragma once
// delphi/Layout.h -- where each compiler generation keeps what in a class record. Offsets are in pointers from the record's start;
// Delphi's class pointer points past this header, to the first virtual method, Free Pascal's to the start.
#include "Delphi.h"

namespace delphi {

struct Layout {
    const char* family; int header;                                // header: pointers before the first virtual method
    int self, intf, init, ti, field, meth, dyn, name, size, parent, first;    // -1: not there; first: the first of the methods every class has
    const char* const* std; int nstd; bool direct, fpc; int P;     // direct: refers to classes and types by their address, not through a cell; P: 0 = 32 and 64 bits
};
extern const Layout kLayouts[]; extern const int kNLayouts;

} // namespace delphi
