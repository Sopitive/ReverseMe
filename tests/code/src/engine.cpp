// engine.cpp -- C++ fixture
#include <string>
#include <vector>

namespace game {

class Engine {
public:
    Engine() : ticks_(0) {}
    virtual ~Engine() {}
    int Tick(int dt) { ticks_ += dt; return ticks_; }
    void Reset();
private:
    int ticks_;
};

void Engine::Reset()
{
    ticks_ = 0;
}

struct Config {
    int players = 4;
    std::string title = "engine fixture";
};

template <typename T>
T Clamp(T v, T lo, T hi)
{
    return v < lo ? lo : (v > hi ? hi : v);
}

} // namespace game

int RunEngineFixture(int argc, char **argv)
{
    game::Engine e;
    return e.Tick(argc) + game::Clamp(argc, 0, 3);
}
