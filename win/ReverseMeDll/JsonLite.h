#pragma once
#include <string>
#include <cstdint>
#include <vector>

enum class ArgType {
    Value,
    Pointer,
    Buffer
};

struct ArgSpec {
    ArgType type = ArgType::Value;
    uint64_t value = 0;
    std::vector<uint8_t> buffer;
};

struct JsonCallSpec {
    std::string signature = "u64"; // "u64" or "void"
    std::string target;
    std::vector<ArgSpec> args;
};

bool ParseCallSpecFile_LiteJson(const std::string& path, JsonCallSpec& out, std::string& err);
