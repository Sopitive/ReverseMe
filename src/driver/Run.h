#pragma once
// driver/Run.h -- the `driver` verb (docs/DRIVER.md). argv[1] == "driver".
#include <functional>
#include <string>

namespace drv {

using Resolver = std::function<bool(const std::string& token, std::string& path)>;
int Run(int argc, char** argv, const Resolver& resolve);

} // namespace drv
