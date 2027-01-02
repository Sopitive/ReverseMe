#pragma once
// live/DataCmds.h -- the live server's ptr_* (pointer scan, live/PtrScan.h) and struct_* (structure view,
// live/StructView.h) commands. live/Server.cpp owns one and passes those commands on; everything about the process comes
// through Host, so this needs neither the debugger nor the CLI.
#include "live/PtrScan.h"
#include "live/StructView.h"
#include "rm_json.h"
#include <chrono>
#include <map>
#include <memory>
#include <thread>

namespace livedata {

struct Map { uint64_t lo, hi; std::string perm, path; };
struct Mod { std::string name, path; uint64_t base, end; };

struct Host {
    std::function<int()> pid;
    liveptr::Reader read;                                   // the program's memory now; called from several threads
    liveptr::Reader shown;                                  // as the user sees it (breakpoints hidden, a recorded moment)
    std::function<std::vector<Map>()> maps;
    std::function<std::vector<Mod>()> modules;              // PE images
    std::function<bool(const std::string& expr, uint64_t& a, std::string& err)> resolve;
    std::function<std::string(const Mod&, uint32_t rva)> label;   // the user's name for exactly this address, "" = none
    // where the user types of a module file are kept (types::LoadUserStore's directory and build)
    std::function<bool(const std::string& path, std::string& dir, std::string& sha, std::string& err)> types;
};

// Linux images (ELF) among the mappings, with the size their program headers give: .bss included, no neighbours.
std::vector<Mod> ElfImages(const std::vector<Map>& maps, const liveptr::Reader& rd);

class Data {
public:
    explicit Data(Host h) : h_(std::move(h)) {}
    ~Data() { stop(); }
    static bool mine(const std::string& cmd) { return cmd.compare(0, 4, "ptr_") == 0 || cmd.compare(0, 7, "struct_") == 0; }
    std::string handle(const std::string& cmd, const rmjson::Value& r);
    void stop();   // before the target changes: ends a running scan. The list of paths stays (it is for the next run).

private:
    Host h_;
    liveptr::Scanner ps_;
    std::thread th_;
    std::atomic<bool> running_{false};
    std::mutex mu_; std::string err_; uint64_t target_ = 0;   // of the last scan

    struct Images { std::vector<Mod> v; size_t main = 0; };
    Images images();
    struct Store { std::string dir, sha, stamp; types::UserStore s; };
    std::map<std::string, Store> stores_;                    // by module file; read again when its files change
    std::map<std::string, std::pair<std::string, std::string>> shas_;   // path -> (size and time, sha256)
    bool store(const std::string& module, const Mod*& m, Store*& s, std::string& err);

    int seenPid_ = 0; std::chrono::steady_clock::time_point seenAt_; Images seen_; std::vector<Map> seenMaps_;
    void look();                                             // seen_ / seenMaps_, at most two seconds old
    std::string what(uint64_t a);

    std::string ptrCmd(const std::string& cmd, const rmjson::Value& r);
    std::string structCmd(const std::string& cmd, const rmjson::Value& r);
};

} // namespace livedata
