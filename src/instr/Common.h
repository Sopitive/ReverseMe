// instr/Common.h — what `instrument` and `trace` share: finding the process, opening the session,
// and the Ctrl-C flag.
#pragma once
#include "LiveSession.h"
#include "instr/Target.h"

#include <memory>
#include <string>

namespace instr {

extern volatile int g_stop;                  // set by SIGINT / SIGTERM
void InstallStopHandler();

struct Attached { std::unique_ptr<live::Session> session; int pid = 0; };
// "1234" or a module name ("game.exe": the process mapping that PE image). 0 on success; else the
// exit code, after printing why. Only ever attaches to the one process the user named.
int Attach(const std::string& target, Attached& out);

} // namespace instr
