#pragma once
// ---------------------------------------------------------------------------
// ask/AskQuestions.h  --  the questions `reverseme ask` puts to Jev, in ONE reviewable place
//
// Same contract as src/JevClassify.h (read its header first). TypeSafe's guidance, which every
// question below follows:
//   * CLOSED SETS. Each question is a Choice over a short list of options, each option DEFINED in
//     the `criteria` text. The model picks one and returns a calibrated probability over the set.
//   * THE FIRST OPTION IS THE ONE THE QUESTION HUNTS ("yes"). Candidates are ranked by its
//     probability. `unclear` is the model's way of declining; it is never forced into yes/no.
//   * AN EVIDENCE SCORE RIDES WITH EVERY QUESTION (`<id>_evidence`, 0..2): how much of the digest
//     bears on this question. A "yes" with no evidence behind it is noise, and the gate that
//     keeps such answers out of the annotation store reads this score.
//   * NO OPEN-ENDED GENERATION. Nothing here asks for a name, a summary or an explanation.
//   * A PROBABILITY IS NOT A PROOF. These questions produce a TRIAGE LIST; every candidate is to be
//     read before it is believed (docs/release/ASK.md).
//
// Bump kAskQuestionSetVersion on ANY edit of a question or of the shared wording. It is part of
// the cache key and of every stored answer, so answers from two wordings are never confused.
// ---------------------------------------------------------------------------
#include <cstring>
#include "rm_json.h"
#include <map>
#include <string>
#include <vector>

namespace jask {

static const char* kAskQuestionSetVersion = "rm-ask-1";

struct Question {
    std::string id;                           // key in the request, the tag name, answers.question_id
    std::string group;                        // robustness | security | behaviour (for --list-questions)
    std::string title;                        // one line
    std::string text;                         // the question as the model reads it
    std::vector<std::string> options;         // options[0] is the hunted option
    std::map<std::string, std::string> criteria;   // option -> what choosing it means
    std::string tag;                          // written by --apply when the hunted option wins ("" = id)
    std::string hint;                         // how to preselect candidates (--list-questions, howto)
    bool wantsText = false;                   // markedly better with --with-text (the decompiled C)
    std::string version;                      // question set this came from
};

// Said once per request: what the state is. Shared by every question.
static const char* kStatePreface =
    "The state is a static-analysis digest of ONE function from a compiled Windows x64 binary (a native "
    "game engine): its size, the string literals it references, the functions it calls and the arguments "
    "at each call site, the struct fields it reads and writes, its control-flow shape, `importCalls` (which "
    "imported API an otherwise unnamed callee really is, for example sub_18078933C = VCRUNTIME140.dll!_CxxThrowException) "
    "and, when present, `decompiled`: the C pseudo-code of the function. Names such as sub_<address>, v12 "
    "and a3 are placeholders and carry no information. Judge ONLY the code of THIS function; do not credit "
    "or blame it for what its callers do or for what a callee does internally, unless the callee's identity "
    "(an imported API or a named helper) makes the behaviour explicit here. ";

// Shared option definitions. A question may override any of them.
static const char* kUnclearDef =
    "The digest does not show enough to decide: the relevant operation is hidden behind an unidentified "
    "callee, the function is truncated, or the evidence is mixed. Prefer this to guessing.";

inline std::map<std::string, std::string> YesNo(const std::string& yes, const std::string& no) {
    return { { "yes", yes }, { "no", no }, { "unclear", kUnclearDef } };
}

inline std::vector<Question> BuiltinQuestions() {
    std::vector<Question> q;
    auto add = [&](const char* id, const char* group, const char* title, const std::string& text, const std::string& yes,
                   const std::string& no, const char* hint, bool wantsText) {
        Question x; x.id = id; x.group = group; x.title = title; x.text = text; x.options = { "yes", "no", "unclear" };
        x.criteria = YesNo(yes, no); x.hint = hint; x.wantsText = wantsText; x.version = kAskQuestionSetVersion;
        q.push_back(std::move(x));
    };
    // @@QUESTIONS-BEGIN

    // ---- robustness ----------------------------------------------------------------------------
    add("unhandled-exception", "robustness", "can raise an exception that nothing in the function handles",
        std::string(kStatePreface) + "Can this function raise an exception -- a C++ throw, RaiseException, __fastfail or abort, an "
        "integer division by a value that may be zero, a dereference of a pointer that may be null or invalid, an index outside "
        "its array -- at a point that no exception handler inside the function covers?",
        "There is a concrete operation in this function that can raise: a throw or RaiseException/__fastfail/abort/terminate call, "
        "a division by an unchecked possibly-zero value, a read or write through an unchecked possibly-null or invalid pointer, or "
        "an unchecked out-of-range index; AND no try/catch or __try/__except scope of this function covers it.",
        "Every operation that could raise is guarded (a check against null, zero or the bound dominates it) or is covered by a "
        "handler of this function, or the function contains no such operation.",
        "calls a throwing import: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%Throw%' OR "
        "import LIKE '%RaiseException%' OR import LIKE '%fastfail%'  (add AND eha = 0 after `db --import-emit`)", true);
    add("null-deref-unchecked", "robustness", "dereferences a pointer without checking it for null",
        std::string(kStatePreface) + "Does this function use a pointer that it received as an argument, loaded from a global or a "
        "field, or got back from a call that can return null (an allocator, a lookup, a cast), without first checking that it is not null?",
        "At least one such pointer is read through, written through or called through on a path where no null check dominates the use.",
        "Every such pointer is tested before use, or the function only dereferences pointers that are valid by construction (the "
        "address of a local or of a global object, `this`).",
        "calls a lookup / allocator and dereferences the result: SELECT rva FROM functions WHERE size > 40 AND is_thunk = 0", true);
    add("unchecked-bounds", "robustness", "indexes or copies using a length or index nobody checked",
        std::string(kStatePreface) + "Does this function use an index, offset or length that comes from an argument, from a field of "
        "an input structure or from data it has just read, to address an array or buffer, or as the size of a memcpy / memmove / memset / "
        "string copy, without first comparing it against the bound of the buffer it addresses?",
        "At least one such index or length reaches an array access or a copy size on a path where no comparison against the buffer's "
        "bound (or a clamp to it) dominates it.",
        "Every externally supplied index or length is compared with the buffer bound or clamped before use, or all indices are "
        "loop counters bounded by constants or by the buffer's own size.",
        "calls memcpy/memmove/strcpy-like helpers: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%memcpy%' OR "
        "import LIKE '%memmove%'", true);
    add("integer-overflow-in-size", "robustness", "size arithmetic that can wrap before an allocation or copy",
        std::string(kStatePreface) + "Does this function compute a size, count or offset with arithmetic that can overflow or wrap -- a "
        "multiplication of two non-constant values, an addition of an externally supplied length and a header size, a 32-bit product "
        "later widened -- and then use the result as an allocation size, a copy length or the bound of a loop over memory?",
        "A size-like value is built by unchecked arithmetic that can wrap, and the result sizes an allocation, a copy or a memory loop.",
        "Sizes are constants, come straight from a trusted single value, or the arithmetic is range-checked (or done in a wider type with "
        "a limit test) before it is used.",
        "calls an allocator with a computed size: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%alloc%'", true);
    add("uninitialized-use", "robustness", "reads a variable before every path has assigned it",
        std::string(kStatePreface) + "Does this function read a local variable, a stack buffer, or a field of a freshly allocated object "
        "before every path that reaches the read has assigned it?",
        "There is a path on which a local, a stack buffer or a field of a just-allocated object is read before any assignment to it.",
        "Every read is preceded, on every path, by an assignment, a memset / zero-initialisation, or a call that fills it in.",
        "functions with several locals and branches: SELECT rva FROM functions WHERE n_blocks > 6", true);
    add("use-after-free-risk", "robustness", "uses memory after releasing it or after it may have moved",
        std::string(kStatePreface) + "Does this function use a pointer or object after passing it to a free / release / destroy / Release "
        "call, or keep using a pointer into a buffer after an operation that can reallocate or move that buffer (container growth, "
        "realloc, compaction)?",
        "On some path a pointer or object is used (read, written, called, released twice) after it has been freed or released, or a "
        "pointer into a buffer is used after the buffer may have been reallocated.",
        "No pointer is used after its release or after an operation that may move its buffer, on any path of this function.",
        "calls a free / Release: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%free%' OR import LIKE '%Release%'", true);

    // ---- input handling --------------------------------------------------------------------------
    add("parses-untrusted-input", "security", "decodes data that comes from outside the process",
        std::string(kStatePreface) + "Does this function decode data that comes from outside the process -- the contents of a network packet, "
        "a file or cache file, a deserialised stream, text typed or pasted by a user -- reading lengths, offsets, counts or type fields out of it?",
        "It reads structured fields (lengths, counts, offsets, type or version tags) out of a buffer whose bytes were produced outside "
        "the program: a packet, a file or stream, user text, a loaded asset.",
        "It works only on in-memory structures the program itself built, or on trusted constants, with no externally sourced buffer.",
        "reads files / sockets: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%ReadFile%' OR import LIKE '%recv%' OR "
        "import LIKE '%fread%'", false);

    // ---- behaviour -------------------------------------------------------------------------------
    add("allocates-memory", "behaviour", "allocates memory itself",
        std::string(kStatePreface) + "Does this function itself allocate memory -- malloc, operator new, HeapAlloc, VirtualAlloc, or an "
        "allocator, pool or arena of the engine?",
        "It calls an allocation routine (an imported one, or one identifiable as an allocator, pool or arena by name or by how its "
        "result and size argument are used) directly.",
        "It makes no allocation call of its own; allocation, if any, happens only inside callees that the digest does not identify as allocators.",
        "calls an allocation import: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%alloc%' OR import LIKE '%operator new%'", false);
    add("takes-lock", "behaviour", "acquires or releases a synchronisation primitive",
        std::string(kStatePreface) + "Does this function acquire or release a synchronisation primitive -- a critical section, mutex, SRW lock, "
        "semaphore, event wait, spinlock, or an interlocked compare-exchange loop used as a lock?",
        "It enters or leaves a lock (EnterCriticalSection, AcquireSRWLock, WaitForSingleObject on a mutex, a spin on an interlocked flag, "
        "or an engine lock helper) directly.",
        "It takes and releases no lock of its own.",
        "calls a locking import: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%CriticalSection%' OR import LIKE '%SRWLock%' "
        "OR import LIKE '%WaitFor%'", false);
    add("thread-safety-risk", "robustness", "changes shared state with no lock and no atomic operation",
        std::string(kStatePreface) + "Does this function read-modify-write state that other threads can reach -- a global, or a field of a "
        "long-lived shared object -- while holding no lock and using no atomic (interlocked) operation?",
        "It updates (or does a check-then-act on) a global or a shared object's field, and neither a lock held in this function nor an "
        "interlocked operation protects that access.",
        "It touches only locals and its own arguments' state, or every shared access is under a lock or is an atomic operation.",
        "writes globals: SELECT DISTINCT src_func FROM xrefs WHERE kind = 'data_write' AND src_func IS NOT NULL", true);
    add("infinite-loop-risk", "robustness", "a loop that may never terminate",
        std::string(kStatePreface) + "Does this function contain a loop whose exit depends on something that may never happen -- a wait or "
        "retry loop with no timeout or bound, a counter that is not guaranteed to advance, a list or tree walk with no cycle protection, a "
        "`for(;;)` whose only exits depend on external state?",
        "It has a loop with no bound on its iterations (no counter limit, no timeout, no guaranteed progress), so a state it does not "
        "control could keep it running forever.",
        "Every loop is bounded by a constant, by the size of a structure it walks, or by a counter or timeout it controls; or it has no loop.",
        "has loops: SELECT rva FROM functions WHERE n_blocks > 3 AND size > 80", true);
    add("returns-error-code-ignored", "robustness", "calls something that can fail and ignores the result",
        std::string(kStatePreface) + "Does this function call something that reports failure through its return value or a status -- an "
        "HRESULT, NTSTATUS, BOOL, a null pointer, a negative code -- and then ignore that value, discarding it or continuing as if the call "
        "had succeeded?",
        "At least one call whose result signals success or failure is made and its result is discarded or never tested before the code "
        "relies on the call having worked.",
        "Every such result is tested (or deliberately propagated to the caller), or the function makes no call that can fail.",
        "calls file / registry / handle APIs: SELECT DISTINCT func FROM import_calls_v WHERE import LIKE '%CreateFile%' OR "
        "import LIKE '%Reg%' OR import LIKE '%CloseHandle%'", false);

    // @@QUESTIONS-END
    return q;
}

} // namespace jask
