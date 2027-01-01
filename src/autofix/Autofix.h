#pragma once
#include <string>

namespace autofix {
// `reverseme autofix <module> <emit dir> [<va>...]`: options start at argv[3]. exe: this program, for the workers it starts; dll: the
// file `--dll` named, or "".
int Run(const std::string& exe, const std::string& module, const std::string& dll, int argc, char** argv);
}
