// McpAgent.cpp -- the MCP tools as an in-process tool set for `reverseme ai chat` (src/ai): the same read-only tools
// an MCP client sees, named and described the same way, run through CallTool (each one a child `reverseme` run).
#include "McpInternal.h"
#include "Mcp.h"

namespace rmmcp {

static Options AgentOptions() {
    Options o; o.lean = true; o.timeoutSec = 300; o.jobs = 1;
    o.self = plat::SelfExe();
    std::string note; ConfineIfReadOnly(o, note);      // what the model reads is text from the analysed program: it may try to give orders
    return o;
}

std::vector<AgentTool> AgentTools() {
    std::vector<AgentTool> v;
    Options o = AgentOptions();
    for (const auto& t : AllTools()) {
        if (!ToolVisible(t, o) || t.access != Access::Read) continue;      // read-only: the agent never writes the store
        v.push_back({ t.name, t.description, t.schema });
    }
    return v;
}

bool RunAgentTool(const std::string& name, const std::string& argsJson, std::string& text, bool& isError) {
    static const Options o = AgentOptions();
    Value args, result; std::string e;
    if (!rmjson::Parse(argsJson.empty() ? "{}" : argsJson, args, e) || !args.isObj()) { text = "arguments are not a JSON object: " + e; isError = true; return true; }
    std::string protoErr;
    if (!CallTool(o, name, args, nullptr, result, protoErr)) { text = protoErr; isError = true; return true; }
    isError = result["isError"].boolean();
    text.clear();
    const Value& c = result["content"];
    for (size_t i = 0; i < c.size(); ++i) if (c[i]["type"].str() == "text") text += c[i]["text"].str();
    return true;
}

} // namespace rmmcp
