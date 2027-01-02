#pragma once
// strdec/Hidden.h -- text a program does not store plainly (`strings <module> --hidden`):
//   stack    put together from constants by the function's own instructions, byte by byte or in wider pieces (Interp.h)
//   loop     decoded by a loop inside one function                                                            (Emu.h)
//   decoder  written or returned by a function that is called with different arguments, run once per call site (Emu.h)
// The last two need libunicorn. The file is only read; the program itself is never started.
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace strdec {

struct Hidden {
    enum Kind { Stack, Loop, Decoder } kind = Stack;
    bool wide = false; int conf = 0;           // 1 low, 2 medium, 3 high
    std::string text;
    uint32_t fn = 0;                           // the function it was found in (decoder: the caller)
    uint32_t at = 0;                           // stack: first instruction that writes it; loop: the writing instruction; decoder: the call
    uint32_t decoder = 0;
    std::string place;                         // where the text ends up: stack, memory behind a pointer, global
    bool plain = false, inner = false;         // it is also in the file as it is / as a part of a longer plain string
};

struct Options {
    size_t minLen = 4; int jobs = 0; double seconds = 180; bool noEmu = false;
    std::function<void*(const char*)> unicorn;  // a symbol of libunicorn; empty = not installed
};

struct Stats {
    size_t functions = 0, leaves = 0;
    size_t scanned = 0, noConstants = 0, tooBig = 0;                                     // stack
    size_t withLoop = 0, loopRun = 0, loopTooBig = 0, loopTime = 0;                      // loop
    size_t decoders = 0, decodersNoText = 0, decodersGood = 0, decoderTime = 0;          // decoder
    size_t sites = 0, sitesRun = 0, sitesNoArgs = 0, sitesCapped = 0;
    size_t copied = 0, unstable = 0, badInsn = 0, budget = 0;
    bool emulator = false, truncated = false; double seconds = 0;
};

bool FindHidden(const std::string& path, const Options& o, std::vector<Hidden>& out, Stats& st, uint64_t& base, std::string& err);
const char* KindName(Hidden::Kind k);
const char* ConfidenceName(int c);

} // namespace strdec
