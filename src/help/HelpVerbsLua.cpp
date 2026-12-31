// HelpVerbsLua.cpp -- help entry (category: winapp): lua.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsLua(std::vector<VerbDoc>& v) {
    v.push_back({"lua", "", "winapp",
        "disassemble compiled Lua (5.1 - 5.5) and LuaJIT bytecode: functions, constants, opcodes with resolved globals / upvalues / jumps",
        "reverseme lua <file.luac> [--func LABEL] [--strings]\n",
        "<file.luac>   a dumped Lua chunk (what `luac` or `luajit -b` writes, or string.dump produces)\n"
        "--func LABEL  disassemble only one function: main, main.0, main.1, main.0.2, ... (the CLOSURE labels)\n"
        "--strings     list the string constants across every function instead of disassembling\n",
        "(no flags)    disassemble every function\n",
        "Game scripting is very often Lua, shipped pre-compiled. This parses the dumped chunk, walks the function-\n"
        "prototype tree, and disassembles each function's bytecode -- opcodes, operands, and a trailing comment that\n"
        "resolves constants, globals, upvalues, table keys and the destination of every jump. Lua 5.1, 5.2, 5.3, 5.4\n"
        "and 5.5 are read (32- and 64-bit, either byte order, float or double numbers), and LuaJIT 2.0 / 2.1's own\n"
        "bytecode (\\x1bLJ). The listing is the one of that version's `luac -l` (LuaJIT: `luajit -bl`), so it can be\n"
        "checked against it, except that a nested function shows as a readable label (main.0) instead of a pointer.\n"
        "A modified Lua (changed opcode numbers or header) is refused or shows unknown opcodes. Read-only, offline;\n"
        "nothing is executed. Exit codes: 0 ok, 1 usage, 2 unreadable / unsupported / malformed chunk.\n",
        "A per-function header (`main <source:first,last> (N instructions)` then the params / slots / upvalues /\n"
        "locals / constants / functions counts), then one line per instruction: `PC [line] OPCODE A B C ; comment`.\n"
        "--strings: one quoted string per line and a total. --func: just that function's listing.\n",
        "reverseme lua addon.luac\n"
        "    the whole chunk: every function and its instructions\n"
        "reverseme lua addon.luac --strings\n"
        "    just the string constants (URLs, keys, field names) -- a fast first look\n"
        "reverseme lua addon.luac --func main.0\n"
        "    only the first nested function\n",
        "hermes cil winmd",
        "all"});
}

} // namespace rmhelp
