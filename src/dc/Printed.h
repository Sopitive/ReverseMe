#pragma once
// dc/Printed.h -- what the C printer just printed: the structured tree, and for every line of the body the node and statements it came
// from. For analyses that must answer in printed lines (src/slice). Handed to DecompileOptions::printed; valid only during that call.
#include "dc/Struct.h"
#include <string>
#include <vector>

namespace dc {

class Decompiler;
struct PrintedLine {
    const Node* node = nullptr;    // the innermost node that printed the line (null: none, a closing comment)
    const Node* kase = nullptr;    // node is a Switch: the Case whose label / implied `break;` this is
    std::vector<int> st;           // node is a Block: its statements on this line (empty: the block's label)
};
struct PrintedVar { std::string name; int web = -1; int64_t lo = 0, hi = 0; bool param = false; };   // web -1: the frame bytes [lo, hi)
struct PrintedFn {
    Decompiler& d;
    const Function& fn;
    const Node& root;
    const std::vector<char>& gotoT;
    const std::string& text;
    size_t head = 0;                       // lines before the body (signature, declarations, comments)
    const std::vector<PrintedLine>& body;  // one per body line
    std::vector<PrintedVar> vars;
};

} // namespace dc
