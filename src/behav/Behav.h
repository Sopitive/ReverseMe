// behav/Behav.h -- recognise functions by what they do (`behaves`).
//
// Every function runs in an emulator (Unicorn) in the same few made-up worlds: fixed arguments, fixed memory. What it did is
// written down in a form that does not depend on the build: the final contents of the memory it changed, the memory it read, the
// imports it called with what, what it returned. Two compilations of one source give the same answers to the same inputs, so most
// of these features agree whatever the optimiser did. Calls inside the program are followed, so inlining does not show.
//
// Ideas: Blanket Execution (Egele et al., USENIX Security 2014), microexecution (Godefroid, ICSE 2014), fnprint's read me.
#pragma once
#include "dc/Image.h"
#include <cstdint>
#include <functional>
#include <string>
#include <vector>

namespace bhv {

enum class Abi : uint8_t { Win64 = 0, SysV = 1 };   // which registers carry the arguments

struct Fn { uint32_t begin = 0, end = 0; std::string name; };

// What one function did. A feature is a hash; its low 4 bits are the class (how much it says, see kClass in BehavMatch.cpp),
// bit 4 says that calls were not followed.
enum Cls : uint8_t { cMem, cMemRun, cGlobal, cRead, cImport, cImpArg, cICall, cRet, cRet32, cRet8, cRetF, cEnd, cSlow, cCall, cClsCount };
struct Print {
    uint32_t rva = 0, size = 0;
    uint8_t done = 0, slow = 0, bad = 0;   // worlds that ended by themselves / ran out of steps / could not be run
    std::vector<uint64_t> f;               // sorted, distinct
    uint64_t code = 0;                     // of the bytes, call and data displacements left out
    std::vector<uint32_t> calls;           // direct callees, as indexes into Program::fns (sorted, distinct)
};

struct Program {
    std::string module, sha;
    std::vector<Fn> fns;          // sorted by begin; `name` is empty when it has none
    std::vector<Print> prints;    // one for each of fns
};

struct Options {
    int jobs = 1;
    uint32_t steps = 20000;       // instructions of one run, about
    std::function<void(size_t done, size_t all)> progress;
};
struct Stats { double seconds = 0; uint64_t runs = 0, blocks = 0; };

constexpr int kWorlds = 12;
constexpr uint64_t kFeatMask = 0xFFFFFFFFFFull;   // a feature is 40 bits, so that a database stays small

// Runs every function of `p.fns`. `unicorn` is libunicorn's dlopen handle. False with `err` when nothing could be run.
bool RunAll(const dc::Image& im, Abi abi, void* unicorn, const Options& o, Program& p, Stats& st, std::string& err);
// Checks that dc::Image::load does not make: the sizes in the headers of a file that may be damaged.
bool SaneFile(const std::string& path, std::string& err);

// Change it with anything that changes what is recorded: prints of different versions cannot be compared.
constexpr uint32_t kPrintVersion = 1;
// The database: names, prints and the call graph of one program.
bool Save(const std::string& path, const Program& p, std::string& err);
bool Load(const std::string& path, Program& p, std::string& err);
bool IsDatabase(const std::string& path);

enum class Why : uint8_t { Proposed, LowSignal, NoCandidate, Unlike, Alone, Twins };   // why a function of B got no proposal
const char* WhyText(Why w);
struct Match {
    int a = -1;                   // the function of A it is most like (-1: none)
    Why why = Why::LowSignal;
    float sim = 0, second = 0;    // likeness to `a` and to the next best, 0..1
    float stub = 0;               // the same with calls not followed
    float info = 0;               // how much the shared behaviour says, in bits (common behaviour says little)
    int neighbours = 0;           // matched callers and callees that agree
};
struct MatchOptions { float minSim = 0.55f, minInfo = 60.f, margin = 0.06f; int rounds = 4; };
// For every function of B the function of A that does the same, or the reason for saying nothing. One to one.
std::vector<Match> MatchAll(const Program& A, const Program& B, const MatchOptions& o);


// The names of both programs as truth. A pair whose two bodies are the same code says nothing about recompiled code, so it is
// counted on its own too.
// `part`: the name proposed is that of the function this one was split from (gcc's f.part.0), or the other way round.
struct Score { size_t named = 0, signal = 0, right = 0, part = 0, wrong = 0, withheld = 0, lowSignal = 0, absentWrong = 0, rank1 = 0, diff = 0, diffSignal = 0, diffRight = 0, diffWrong = 0; };
Score Evaluate(const Program& A, const Program& B, const std::vector<Match>& m, std::vector<size_t>* wrong = nullptr);
std::string TruthName(std::string n);   // without the marks a compiler adds to a specialised copy (.constprop.0)

}  // namespace bhv
