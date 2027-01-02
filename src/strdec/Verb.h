#pragma once
// strdec/Verb.h -- `strings <module> --hidden`: options and output. The caller supplies what belongs to the engine.
#include "strdec/Hidden.h"

namespace strdec {

struct Host {
    // module token (and --dll path, may be empty) -> file on disk and shown name; false = not found, already reported
    std::function<bool(const std::string& tok, const std::string& dll, std::string& path, std::string& name)> resolve;
    std::function<std::string(uint32_t rva)> name;         // a function's name, empty = none
    std::function<void*(const char*)> unicorn;             // a symbol of libunicorn; returns null when it is not installed
    std::function<std::string()> whyNoUnicorn;
    std::function<int()> usage;
};
int RunHidden(int argc, char** argv, const Host& host);

} // namespace strdec
