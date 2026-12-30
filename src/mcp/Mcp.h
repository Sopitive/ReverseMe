#pragma once
// Mcp.h -- `reverseme mcp`: the built-in Model Context Protocol server (docs/MCP.md).
// The dispatcher's only view of src/mcp/.
#include <string>
#include <vector>
namespace rmmcp {
int RunMcp(int argc, char** argv);

// The read-only MCP tools as an agent tool set (`reverseme ai chat`): name, description, input JSON schema.
struct AgentTool { std::string name, description, schemaJson; };
std::vector<AgentTool> AgentTools();
// Run one tool in-process; text = its text result (isError when the call failed). Always true.
bool RunAgentTool(const std::string& name, const std::string& argsJson, std::string& text, bool& isError);
}
