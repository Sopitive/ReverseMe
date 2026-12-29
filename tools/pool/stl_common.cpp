// stl_common.cpp -- instantiates the standard-library templates almost every MSVC C++ program contains, so their
// MSVC-built bodies (with real names from the PDB) seed the public name pool (tools/pool/seed.sh). Also main().
#include <algorithm>
#include <chrono>
#include <cstdio>
#include <deque>
#include <functional>
#include <iostream>
#include <list>
#include <map>
#include <memory>
#include <mutex>
#include <set>
#include <sstream>
#include <string>
#include <thread>
#include <unordered_map>
#include <unordered_set>
#include <vector>
#include <fstream>
#include <stdexcept>

template class std::basic_string<char>;
template class std::basic_string<wchar_t>;
template class std::vector<int>;
template class std::vector<unsigned char>;
template class std::vector<std::string>;
template class std::vector<std::wstring>;
template class std::vector<void*>;
template class std::map<std::string, int>;
template class std::map<int, std::string>;
template class std::set<std::string>;
template class std::set<int>;
template class std::unordered_map<std::string, int>;
template class std::unordered_map<std::string, std::string>;
template class std::unordered_map<int, int>;
template class std::unordered_set<std::string>;
template class std::deque<int>;
template class std::list<int>;
template class std::shared_ptr<std::string>;
template class std::function<void()>;
template class std::function<int(int)>;

int run(int argc, char** argv) {
    std::vector<std::string> args(argv, argv + argc);
    std::sort(args.begin(), args.end());
    std::map<std::string, int> m; for (auto& a : args) ++m[a];
    std::unordered_map<std::string, std::string> u; u["a"] = "b";
    std::ostringstream os; os << args.size() << ' ' << 3.5 << std::endl;
    std::istringstream is(os.str()); int n = 0; is >> n;
    std::wstring w = L"wide"; w += L"x";
    auto sp = std::make_shared<std::string>("x"); auto up = std::make_unique<std::vector<int>>(10, 1);
    std::mutex mu; { std::lock_guard<std::mutex> g(mu); }
    std::thread t([&] { n += (int)up->size(); }); t.join();
    auto t0 = std::chrono::steady_clock::now(); (void)t0;
    try { if (argc > 99) throw std::runtime_error("x"); } catch (const std::exception& e) { std::cerr << e.what(); }
    std::ifstream f(argc > 1 ? argv[1] : "nul"); std::string line; while (std::getline(f, line)) n += (int)line.size();
    std::cout << os.str() << sp->size() << n << std::to_string(n) << std::stoi("1") << std::endl;
    return n & 1;
}
int main(int argc, char** argv) { return run(argc, argv); }
