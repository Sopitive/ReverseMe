// instr/Js.h — the JavaScript side of `reverseme instrument`: a QuickJS-ng context in the
// reverseme process with a Frida-compatible API subset (docs/INSTRUMENT.md), driven over the
// live hook-session API through instr::Target. The script never runs inside the target.
#pragma once
#include "instr/Target.h"

#include <memory>
#include <string>

namespace instr {

class Js {
public:
    // json: send() / console.log() print one JSON object per line instead of plain text.
    Js(Target& tg, bool json);
    ~Js();
    Js(const Js&) = delete;
    Js& operator=(const Js&) = delete;

    // Runs a script (a classic global script). false + err: a syntax error or an uncaught exception.
    bool eval(const std::string& src, const std::string& filename, std::string& err);

    // Serves breakpoint hits, timers and promise jobs until the script calls RM.exit(), stop
    // is set, or timeoutSec elapses (0 = no limit). Returns the exit code of RM.exit() (0 otherwise).
    int run(int timeoutSec, volatile int* stop);

    // Removes every breakpoint the script installed (also done by the destructor).
    void detachAll();
    bool exitRequested() const;
    int hookErrors() const;                    // exceptions thrown by hook callbacks

    struct Impl;
private:
    std::unique_ptr<Impl> p;
};

} // namespace instr
