#pragma once
#include <functional>
#include <string>
#include <vector>

namespace dc {
struct Function;
// Callbacks run synchronously, in registration order, on the top function only.
// The function and its expressions are borrowed for the duration of the callback.
struct Activity {
    std::string stage;
    std::function<void(const Function&)> visit;
};
struct Inspection {
    std::string stage;  // empty for C
    std::string assumptions;
    std::vector<Activity> workflow;
};
inline bool ValidStage(const std::string& s) {
    return s == "ssa" || s == "calls" || s == "opt1" || s == "cookie" ||
           s == "narrow1" || s == "signature" || s == "final";
}
}
