#pragma once
#include <string>

namespace PipeClient {
    bool Send(const std::string& pipe, const std::string& cmd, std::string& response);
    bool SendNoReply(const std::string& pipe, const std::string& cmd);
}
