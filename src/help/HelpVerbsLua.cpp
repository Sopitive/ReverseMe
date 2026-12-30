// HelpVerbsLua.cpp -- help entry (category: winapp): lua.
#include "help/HelpData.h"

namespace rmhelp {

void AddVerbsLua(std::vector<VerbDoc>& v) {
    v.push_back({"lua", "", "winapp",
        "disassemble compiled Lua bytecode (.luac): functions, constants, opcodes with resolved globals / upvalues / jumps",
        "reverseme lua <file.luac> [--func LABEL] [--strings]\n",
        "<file.luac>   a dumped Lua chunk (what `luac` writes, or string.dump produces)\n"
        "--func LABEL  disassemble only one function: main, main.0, main.1, main.0.2, ... (the CLOSURE labels)\n"
        "--strings     list the string constants across every function instead of disassembling\n",
        "(no flags)    disassemble every function\n",
        "Game scripting is very often Lua, shipped pre-compiled. This parses the dumped chunk header, walks the\n"
        "function-prototype tree, and disassembles each function's bytecode -- opcodes, A/B/C operands, and a\n"
        "trailing comment that resolves constants (LOADK), globals (GET/SETGLOBAL), upvalues, table keys and the\n"
        "destination of every jump (JMP / FOR* / TEST). The listing matches the official `luac -l` output, so it is\n"
        "directly verifiable, except that CLOSURE points at a readable sub-function label (main.0) instead of a raw\n"
        "pointer. Lua 5.1 is supported (the most common game version, and LuaJIT's source dialect); a 5.2 / 5.3 / 5.4\n"
        "chunk, or LuaJIT's own bytecode (\\x1bLJ), is detected and reported rather than mis-parsed. Read-only, offline;\n"
        "nothing is executed. RK operands print the way luac does (a constant index k shows as -k-1).\n"
        "Exit codes: 0 ok, 1 usage, 2 unreadable / unsupported / malformed chunk.\n",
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
