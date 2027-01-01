// crash/CrashReport.cpp -- `reverseme crashreport`: what happened in a minidump, in plain words, as one JSON object a dump.
//
// `crash` reads the dump, names the faulting instruction and unwinds; this puts it together: the failed operation and the register
// that explains it, the decompiled fault function and its first callers, what each of them seems to do, what Unreal wrote about the
// same crash, and an earlier diagnosis of the same one. Statements say how sure they are; nothing is guessed from the module list.
#include "crash/CrashReport.h"
#include "mcp/McpPlatform.h"
#include "rm_json.h"
#include "text/Text.h"
#include <chrono>
#include <cmath>
#include <cstring>
#include <filesystem>
#include <fstream>
#include <map>
#include <optional>
#include <set>
#include <sstream>
#include <thread>
#ifndef _WIN32
#include <sys/stat.h>
#include <unistd.h>
#else
#include "compat/win/rm_win_posix.h"
#endif

namespace crashreport {
namespace {

using namespace txt;
namespace fs = std::filesystem;
namespace plat = rmmcp::plat;
using Json = rmjson::Value;
using U64 = unsigned long long;

struct Error : std::runtime_error { using std::runtime_error::runtime_error; };

Str Lower(Str s) { for (char& c : s) if (c >= 'A' && c <= 'Z') c += 32; return s; }
Str Hex(U64 v) { return F("0x%llx", v); }
bool Same(const Str& a, const Str& b) { return Lower(a) == Lower(b); }
Str Utf8(const fs::path& p) { auto s = p.u8string(); return Str(s.begin(), s.end()); }
fs::path Path(const Str& s) { return fs::path(std::u8string(s.begin(), s.end())); }
std::optional<Str> Read(const fs::path& p) { std::ifstream f(p, std::ios::binary); if (!f) return {}; std::ostringstream s; s << f.rdbuf(); return s.str(); }

// Decompiled text can hold any byte; a line of JSON has to be UTF-8.
Str Valid(const Str& s) {
    Str o;
    for (size_t i = 0; i < s.size();) {
        const unsigned char c = (unsigned char)s[i]; size_t n = c < 0x80 ? 1 : c >= 0xC2 && c < 0xE0 ? 2 : c >= 0xE0 && c < 0xF0 ? 3 : c >= 0xF0 && c < 0xF5 ? 4 : 0;
        for (size_t k = 1; k < n; ++k) if (i + k >= s.size() || ((unsigned char)s[i + k] & 0xC0) != 0x80) n = 0;
        if (n) o.append(s, i, n), i += n; else o += "\xEF\xBF\xBD", ++i;
    }
    return o;
}

// ---- the dump itself ----
struct Module { U64 base = 0, size = 0; uint32_t stamp = 0; Str name; };
struct Fault { bool any = false; uint32_t code = 0; U64 addr = 0; std::vector<U64> params; long pid = -1; };

// Read what the report needs, and check every stream's bounds: the file may still be being copied.
void Snapshot(const fs::path& path, Fault& fault, std::vector<Module>& modules) {
    auto file = Read(path); if (!file) throw Error("cannot read " + Utf8(path));
    const Str& d = *file;
    auto bounds = [&](U64 off, U64 n) { if (off > d.size() || n > d.size() - off) throw Error("incomplete dump stream"); };
    auto u32 = [&](U64 o) { bounds(o, 4); uint32_t v; memcpy(&v, d.data() + o, 4); return v; };
    auto u64 = [&](U64 o) { bounds(o, 8); uint64_t v; memcpy(&v, d.data() + o, 8); return (U64)v; };
    if (d.size() < 32 || d.compare(0, 4, "MDMP")) throw Error("missing minidump header");
    const uint32_t count = u32(8), dir = u32(12); bounds(dir, 12ull * count); long pid = -1;
    for (uint32_t i = 0; i < count; ++i) {
        const U64 e = dir + 12ull * i; const uint32_t kind = u32(e), size = u32(e + 4), at = u32(e + 8); bounds(at, size);
        if (kind == 6) {
            if (size < 168) throw Error("incomplete exception record");
            fault.any = true; fault.code = u32(at + 8); fault.addr = u64(at + 24); fault.params.clear();
            const uint32_t n = u32(at + 32); if (n > 15) throw Error("invalid exception parameter count");
            for (uint32_t k = 0; k < n; ++k) fault.params.push_back(u64(at + 40 + 8 * k));
            bounds(u32(at + 164), u32(at + 160));
        } else if (kind == 15 && size >= 12 && (u32(at + 4) & 1)) pid = (long)u32(at + 8);
        else if (kind == 4) {
            const uint32_t n = u32(at); if (4 + n * 108ull > size) throw Error("incomplete module table");
            for (uint32_t k = 0; k < n; ++k) {
                const U64 m = at + 4 + k * 108ull; const uint32_t name = u32(m + 20), len = u32(name); bounds(name + 4ull, len);
                std::u16string w(len / 2, u'\0'); memcpy(w.data(), d.data() + name + 4, len / 2 * 2);
                size_t cut = w.find_last_of(u"/\\"); if (cut != std::u16string::npos) w.erase(0, cut + 1);
                Str s; for (char16_t c : w) { if (c < 0x80) s += (char)c; else if (c < 0x800) s += (char)(0xC0 | c >> 6), s += (char)(0x80 | (c & 63)); else s += (char)(0xE0 | c >> 12), s += (char)(0x80 | (c >> 6 & 63)), s += (char)(0x80 | (c & 63)); }
                modules.push_back({ u64(m), u32(m + 8), u32(m + 16), s });
            }
        } else if (kind == 9) {
            const U64 n = u64(at), off = u64(at + 8); if (n > size || 16 + n * 16 > size) throw Error("incomplete memory table");
            U64 sum = 0; for (U64 k = 0; k < n; ++k) { const U64 x = u64(at + 24 + k * 16); if (x > d.size()) throw Error("incomplete dump stream"); sum += x; }
            bounds(off, sum);
        } else if (kind == 5) {
            const uint32_t n = u32(at); if (4 + n * 16ull > size) throw Error("incomplete memory table");
            for (uint32_t k = 0; k < n; ++k) bounds(u32(at + 16 + k * 16ull), u32(at + 12 + k * 16ull));
        }
    }
    fault.pid = pid;
}

// ---- what Unreal wrote beside it ----
Str UnrealSummary(const Str& message) {
    const Str m = Lower(message);
    if (Has(m, "fmallocbinned2") && Has(m, "realloc an unrecognized block")) return "Unreal stopped because its memory allocator was asked to resize a block it did not recognize.";
    if (Has(m, "createpixelshader") && Has(m, "failed")) return "Direct3D failed to create a pixel shader.";
    if (Has(m, "resizebuffers") && Has(m, "dxgi_error_invalid_call")) return "DXGI rejected the request to resize the swap-chain buffers used to display the frame.";
    if (Has(m, "d3d device being lost")) return "Unreal stopped because it lost access to the Direct3D device.";
    return "";
}

struct Companion { Str message, caller; };
// CrashContext.runtime-xml, when it is about this very crash.
Companion UnrealContext(const fs::path& dump, const Fault& fault, const std::vector<Module>& modules, const Str& site) {
    static const Re frame("\\s*(\\S+)\\s+0x([a-fA-F0-9]+)\\s*\\+\\s*([a-fA-F0-9]+)\\s*"), entity("&(#x?[0-9A-Fa-f]+|\\w+);");
    Companion c; if (!Same(Utf8(dump.filename()), "ue4minidump.dmp")) return c;
    auto xml = Read(dump.parent_path() / "CrashContext.runtime-xml"); if (!xml || xml->size() > 1u << 21) return c;
    size_t a = xml->find("<RuntimeProperties>"), b = xml->find("</RuntimeProperties>"); if (a == Str::npos || b == Str::npos || b < a) return c;
    const Str props = xml->substr(a, b - a);
    auto text = [&](const Str& tag) {
        size_t p = props.find("<" + tag + ">"), e = props.find("</" + tag + ">"); if (p == Str::npos || e == Str::npos || e < p) return Str();
        p += tag.size() + 2;
        return entity.sub(props.substr(p, e - p), [](const Match& m) -> Str {
            const Str n = m[1]; if (n == "lt") return "<"; if (n == "gt") return ">"; if (n == "amp") return "&"; if (n == "quot") return "\""; if (n == "apos") return "'";
            if (n[0] != '#') return m[0];
            const long v = strtol(n.c_str() + (n[1] == 'x' ? 2 : 1), nullptr, n[1] == 'x' ? 16 : 10); return v > 0 && v < 0x80 ? Str(1, (char)v) : Str("?");
        });
    };
    if (text("CrashGUID") != Utf8(dump.parent_path().filename())) return c;
    if (fault.pid >= 0 && std::to_string(fault.pid) != text("ProcessId")) return c;
    Lines words; std::istringstream in(text("ErrorMessage")); for (Str w; in >> w;) words.push_back(w);
    c.message = Join(words, " ").substr(0, 1200);
    Lines stack; int seen = 0; Match m;
    for (auto& l : Split(Strip(text("PCallStack")))) {
        if (++seen > 8 || !frame.full(l, m)) break;
        const Module* mod = nullptr; for (auto& x : modules) if (Same(Utf8(Path(x.name).stem()), m[1])) mod = &x;
        if (!mod) break;
        const U64 base = strtoull(m[2].c_str(), nullptr, 16), off = strtoull(m[3].c_str(), nullptr, 16);
        if ((base != mod->base && base != (mod->base & 0xffffffff)) || off >= mod->size) break;   // (some UE4 builds record only the low 32 bits)
        stack.push_back(mod->name + F("+0x%llX", off));
    }
    if (stack.size() >= 2 && Same(stack[0], site)) c.caller = stack[1];
    return c;
}

// ---- running the rest of ReverseMe ----
Str Invoke(const Lines& args) {
    static const Str self = plat::SelfExe();
    Lines a = args; if (a[0] == "reverseme") a[0] = self;
    auto r = plat::RunProcess(a, 120000, nullptr, 256u << 20);
    if (r.timedOut) throw Error("`" + args[0] + " " + args[1] + "` took more than 120 seconds");
    if (r.startFailed || r.exitCode) { const Str e = !r.err.empty() ? r.err : !r.out.empty() ? r.out : Str("ReverseMe analysis failed"); throw Error(Strip(e.substr(e.size() > 600 ? e.size() - 600 : 0))); }
    return r.out;
}

struct Image { fs::path path; U64 base = 0; };
// The file a module was loaded from: same name, time stamp and image size.
std::optional<Image> MatchingImage(const Module& m, const std::vector<fs::path>& paths) {
    for (auto& p : paths) {
        std::ifstream f(p, std::ios::binary); char dos[64], h[88]; uint32_t at = 0, stamp = 0, size = 0; uint16_t machine = 0, magic = 0;
        if (!f.read(dos, 64) || dos[0] != 'M' || dos[1] != 'Z') continue;
        memcpy(&at, dos + 60, 4); f.seekg(at); if (!f.read(h, 88) || memcmp(h, "PE\0\0", 4)) continue;
        memcpy(&machine, h + 4, 2); memcpy(&stamp, h + 8, 4); memcpy(&magic, h + 24, 2); memcpy(&size, h + 80, 4);
        if (machine != 0x8664 || stamp != m.stamp || size != m.size || !Same(Utf8(p.filename()), m.name)) continue;
        uint64_t base = 0; if (magic == 0x20b) memcpy(&base, h + 48, 8); else memcpy(&base, h + 52, 4);
        std::error_code e; auto full = fs::canonical(p, e); return Image{ e ? p : full, base };
    }
    return {};
}

struct Code { Str module, function, callerStatement, note; Lines mapped; };
Code Decompile(const Module& m, U64 offset, const std::optional<Image>& image, bool caller = false) {
    Code c; if (!image) { c.note = "Select the matching executable or DLL folder under File → Crash dumps → Choose module folder, then reopen the dump."; return c; }
    // --dll writes a module mapping, so it runs in a project of its own, with the selected project's names and cache
    static const std::unique_ptr<fs::path, void (*)(fs::path*)> root = [] {
        const char* own = getenv("REVERSEME_ROOT"); fs::path project = fs::absolute(own && *own ? Path(own) : fs::current_path()) / ".reverseme"; std::error_code e;
        if (!fs::is_directory(project, e) && !(own && *own)) for (fs::path p = Path(plat::SelfExe()).parent_path(); ; p = p.parent_path()) { if (fs::is_directory(p / ".reverseme", e)) { project = p / ".reverseme"; break; } if (p == p.parent_path()) break; }
        for (auto [key, sub] : { std::pair{ "REVERSEME_ANNOT_DIR", "annotations" }, std::pair{ "REVERSEME_CACHE_DIR", "cache" } }) {
            const char* v = getenv(key); fs::path d = v && *v ? Path(v) : project / sub; if (fs::is_directory(d, e)) plat::SetEnv(key, Utf8(fs::absolute(d)));
        }
        auto* t = new fs::path(fs::temp_directory_path() / F("rm_crashreport_%ld", (long)getpid())); fs::create_directories(*t); plat::SetEnv("REVERSEME_ROOT", Utf8(*t));
        return std::unique_ptr<fs::path, void (*)(fs::path*)>(t, [](fs::path* p) { std::error_code x; fs::remove_all(*p, x); delete p; });
    }();
    const Str rows = Invoke({ "reverseme", "func", m.name, Hex(offset), "--dll", Utf8(image->path), "--linemap" });
    const U64 at = image->base + offset; Lines text; U64 before = 0; Str said;
    for (auto& l : Split(rows)) {
        Json r; Str err; if (!Starts(l, "{") || !rmjson::Parse(l, r, err) || r["t"].str() != "line") continue;
        const Str s = r["text"].str(), kind = r["kind"].str(); text.push_back(s); if (kind == "s" || kind == "-") continue;
        bool here = false;
        for (auto& i : r["insns"].a) { const U64 va = strtoull(i.str().c_str(), nullptr, 16); here |= va == at; if (caller && va <= at && va > before) before = va, said = Strip(s); }
        if (here) c.mapped.push_back(Strip(s));
    }
    c.module = Utf8(image->path); c.function = Join(text); if (before && at - before < 15) c.callerStatement = said;
    return c;
}

// ---- what a function seems to do ----
// A small nearest-centroid text model. Each row holds ordinary function names of one activity. Only names and lines on the fault path
// are looked at, never the module list.
struct Activity { const char* label; std::vector<Str> samples; };
const std::vector<Activity>& Activities() {
    static const std::vector<Activity> a = {
        { "handling a connection response", { "SendConnectionResponse", "BuildConnectReply", "HandleConnectResponse" } },
        { "dispatching queued messages", { "DispatchQueuedMessage", "MessageQueue Dispatch", "ProcessEventQueue" } },
        { "forwarding a callback", { "DispatchSignal", "InvokeCallback", "SignalProxy NotifySubscriber" } },
        { "mixing or playing audio", { "MixAudioBuffer SubmitSourceBuffer", "DecodeVorbisAudio RenderAudioSamples", "XAudio2 PlaySoundVoice" } },
        { "submitting graphics work", { "PresentSwapChain RenderFrame", "DrawIndexedInstanced SubmitDrawCall", "ExecuteCommandLists RenderTarget" } },
        { "loading a game asset", { "DeserializeAsset LoadTextureResource", "ReadAssetHeader ParseAssetStream", "DecodeTextureMip LoadMeshAsset" } },
        { "processing network traffic", { "ReceiveNetworkPacket DispatchNetworkMessage", "SendSocketPacket HandleDatagram", "DecodeNetworkMessage RecvSocket" } },
        { "updating a physics simulation", { "IntegrateRigidBody StepPhysicsWorld", "ResolveCollision ContactManifold", "SimulatePhysics RigidBodyTransform" } },
        { "evaluating animation", { "SampleAnimationClip BlendAnimationPose", "EvaluateSkeletonPose BoneTransform", "UpdateAnimationTracks InterpolateBone" } },
        { "handling user input", { "DispatchInputEvent PollGamepadState", "ReadKeyboardInput ProcessMouseButton", "UpdateControllerInput HandleKeyEvent" } },
        { "saving game state", { "WriteSaveGame SerializeCheckpoint", "SavePlayerProgress WriteCheckpoint", "FlushSaveSlot SaveGameState" } },
    };
    return a;
}
std::set<Str> Tokens(const Str& text) {
    static const Re word("[A-Z]+(?=[A-Z][a-z]|[^a-zA-Z]|$)|[A-Z]?[a-z]+"), capital("[A-Z][a-z]+"), shout("\\b[A-Z]{6,}\\b");
    static const std::set<Str> dull = { "return", "fastcall", "unsigned", "int", "sub", "dll", "exe" };
    static const std::set<Str> terms = [] { std::set<Str> s; for (auto& a : Activities()) for (auto& x : a.samples) for (auto& m : capital.all(x)) s.insert(Lower(m[0])); return s; }();
    std::set<Str> out; for (auto& m : word.all(text)) if (Str w = Lower(m[0]); w.size() > 2 && !dull.count(w)) out.insert(w);
    // protocol verbs and debug strings often run together (CONNECTIONREPLY)
    for (auto& m : shout.all(text)) { const Str w = Lower(m[0]); for (auto& f : terms) if (Starts(w, f) && terms.count(w.substr(f.size()))) out.insert(f), out.insert(w.substr(f.size())); }
    return out;
}
struct Guess { Str label; Lines terms; };
std::optional<Guess> Recognize(const Lines& evidence) {
    std::set<Str> seen; for (auto& e : evidence) seen.merge(Tokens(e));
    struct Rank { double score; Str label; Lines terms; }; std::vector<Rank> ranked;
    for (auto& a : Activities()) {
        std::map<Str, int> n; for (auto& s : a.samples) for (auto& w : Tokens(s)) ++n[w];
        double all = 0, hit = 0; Lines shared; for (auto& [w, k] : n) { all += k * k; if (seen.count(w)) hit += k, shared.push_back(w); }
        if (shared.size() >= 2) ranked.push_back({ hit / std::sqrt((double)seen.size() * all), a.label, shared });
    }
    std::sort(ranked.begin(), ranked.end(), [](auto& a, auto& b) { return std::tie(a.score, a.label, a.terms) > std::tie(b.score, b.label, b.terms); });
    if (ranked.empty() || ranked[0].score < .18 || (ranked.size() > 1 && ranked[0].score - ranked[1].score < .08)) return {};
    return Guess{ ranked[0].label, ranked[0].terms };
}

Str SignatureName(const Str& body) {
    static const Re r("([A-Za-z_$][\\w:$~]*)\\s*\\("); auto m = r.all(body.substr(0, body.find('{'))); return m.empty() ? Str() : m.back()[1];
}

struct Role { Str role, clue; };
// A name describes intent; an exact short body can describe behaviour even in a stripped game. Calls elsewhere in a large routine are
// weaker clues.
Role FunctionRole(const Str& name, const Str& body) {
    static const Re call("\\b([A-Za-z_]\\w*)\\s*\\("), literal("\"([^\"\\n]{2,160})\""), forward("return\\s+\\(\\*.*__fastcall.*\\)\\(.*\\ba\\d+\\s*\\);"), ret("return\\s+([^;{}]+);"),
        divides("a\\d+\\s*[/]\\s*a\\d+"), reads("(?:\\*a\\d+|a\\d+->\\w+|a\\d+\\[[^\\]]+\\]|\\*\\([^;]+\\)\\s*\\(a\\d+\\s*[+-]\\s*(?:0x[0-9A-Fa-f]+|\\d+)\\))"), wraps("(\\w+)\\(([^()]*)\\)");
    static const std::map<Str, Str> apis = {                  // a direct API call says what is done even without game symbols
        { "ReadFile", "a routine that reads file or device data" }, { "fread", "a stream-reading routine" }, { "WriteFile", "a routine that writes file or device data" }, { "fwrite", "a stream-writing routine" },
        { "EnterCriticalSection", "a routine that acquires a critical section" }, { "HeapAlloc", "a routine that allocates heap storage" }, { "HeapFree", "a routine that releases heap storage" },
        { "WaitForSingleObject", "a routine that waits on a synchronization object" }, { "memcmp", "a routine that compares memory" }, { "strcmp", "a routine that compares strings" } };
    const size_t open = body.find('{'); const Str inside = open == Str::npos ? "" : body.substr(open + 1);
    Lines calls, literals; for (auto& m : call.all(inside)) calls.push_back(m[1]);
    if (name == "main" || name == "wmain" || name == "WinMain" || name == "wWinMain") return { "the application entry function", name };
    if (Has(Lower(name), "crtstartup")) return { "C runtime startup", name };
    for (auto& m : literal.all(body)) if (std::find(literals.begin(), literals.end(), m[1]) == literals.end()) literals.push_back(m[1]);
    // Each string by itself, so unrelated fragments of different branches cannot add up to evidence. Paths of diagnostics do not count.
    std::vector<std::pair<Str, Str>> hits; std::set<Str> labels;
    for (auto& l : literals) if (!Has(l, "/") && !Has(l, "\\")) if (auto g = Recognize({ l })) hits.push_back({ l, g->label }), labels.insert(g->label);
    if (auto g = Recognize({ name })) { for (auto& [l, label] : hits) if (label == g->label) return { "a routine " + g->label, name + " · " + l }; return { "a routine " + g->label, name }; }
    if (labels.size() == 1) return { "a routine apparently " + hits[0].second, "embedded string '" + hits[0].first + "'" };
    if (forward.search(body)) return { "a routine forwarding a call through an object", "indirect return call forwarding an argument" };
    if (auto g = Recognize(calls)) return { "a routine associated with " + g->label, Join(g->terms, ", ") };
    const size_t close = inside.rfind('}'); const Str statements = Strip(close == Str::npos ? "" : inside.substr(0, close)); Match m, w;
    if (ret.full(statements, m)) {
        const Str e = m[1];
        if (divides.full(e)) return { "an arithmetic helper that divides its first argument by its second", statements };
        if (reads.full(e)) return { "an accessor that returns a value from memory", statements };
        if (wraps.full(e, w)) return { "a wrapper that returns the result of " + w[1], statements };
    }
    for (auto& c : calls) if (auto i = apis.find(c); i != apis.end()) return { i->second, c + "() in the recovered function" };
    return {};
}

// ---- the call path ----
struct Frame { Str site, name, role, clue, source, callerStatement, body; };

Lines Columns(const Str& s) { static const Re gap("\\s{2,}"); Lines o; int p = 0; for (auto& m : gap.all(s)) o.push_back(s.substr(p, m.start() - p)), p = m.end(); o.push_back(s.substr(p)); return o; }

Str Which(const Str& program) {
#ifdef _WIN32
    const char sep = ';'; const Str file = program + ".exe";
#else
    const char sep = ':'; const Str file = program;
#endif
    const char* p = getenv("PATH"); std::error_code e; if (p) for (auto& d : Split(p, sep)) if (!d.empty() && fs::is_regular_file(Path(d) / file, e)) return Utf8(Path(d) / file);
    return "";
}

std::vector<Frame> ResolveFrames(const Lines& stack, const std::vector<Module>& modules, const std::function<std::vector<fs::path>(const Module&)>& pathsFor, const Str& site, const Str& faultBody) {
    static const Re at("(.+)\\+0x([\\da-fA-F]+)"), offset("\\+0x[0-9A-Fa-f]+$"), line("[^:/\\\\]+:\\d+");
    std::vector<Frame> frames(stack.size()); std::map<fs::path, std::vector<std::pair<size_t, U64>>> batches; std::map<Str, std::optional<Image>> images;
    for (size_t i = 0; i < stack.size(); ++i) {
        Frame& f = frames[i]; Match m; f.site = stack[i];
        const Lines c = Columns(stack[i]); f.site = c[0];          // `game.exe+0x12A0  Name+0x10  file.c:4   (inlined)`
        if (c.size() > 1 && !Starts(c[1], "(")) f.name = offset.sub(c[1], Str());
        if (c.size() > 2 && line.full(c[2])) f.source = c[2];
        if (!at.full(f.site, m)) continue;
        const Module* mod = nullptr; for (auto& x : modules) if (Same(x.name, m[1])) mod = &x;
        if (!mod) continue;
        auto img = images.find(mod->name); if (img == images.end()) img = images.emplace(mod->name, MatchingImage(*mod, pathsFor(*mod))).first;
        const U64 off = strtoull(m[2].c_str(), nullptr, 16); if (!img->second || off >= mod->size) continue;
        // a caller's address is just past its call, which can be the next function's first byte
        const U64 look = i && off ? off - 1 : off; batches[img->second->path].push_back({ i, look });
        if (!i && Same(f.site, site)) f.body = faultBody;
        else if (i && i <= 3) try { Code c = Decompile(*mod, look, img->second, true); f.body = c.function; f.callerStatement = c.callerStatement; } catch (std::exception&) {}
    }
    if (const Str tool = Which("llvm-symbolizer"); !tool.empty()) for (auto& [path, entries] : batches) try {
        Lines a = { tool, "--obj=" + Utf8(path), "--relative-address", "--no-inlines", "--output-style=JSON" }; for (auto& e : entries) a.push_back(Hex(e.second));
        Json rows; Str err; if (!rmjson::Parse(Invoke(a), rows, err)) continue;
        for (size_t k = 0; k < rows.size() && k < entries.size(); ++k) {
            const Json &r = rows[k], &s = r["Symbol"][0]; if (strtoull(r["Address"].str().c_str(), nullptr, 16) != entries[k].second) continue;
            Frame& f = frames[entries[k].first]; if (const Str n = s["FunctionName"].str(); !n.empty() && n != "??") f.name = n;
            if (const Str n = Replace(s["FileName"].str(), "\\", "/"); !n.empty() && s["Line"].num()) f.source = Split(n, '/').back() + F(":%d", (int)s["Line"].num());
        }
    } catch (std::exception&) {}
    for (auto& f : frames) { if (f.name.empty()) f.name = SignatureName(f.body); const Role r = FunctionRole(f.name, f.body); f.role = r.role; f.clue = r.clue; }
    for (size_t i = 0; i < frames.size(); ++i) if (frames[i].role == "a routine forwarding a call through an object")
        for (size_t k = i + 1; k < frames.size() && k < i + 4; ++k) if (Has(frames[k].role, "dispatching queued messages")) { frames[i].role = "a routine forwarding a callback through an object"; frames[i].clue += "; dispatching caller: " + frames[k].clue; break; }
    return frames;
}

// ---- earlier diagnoses ----
Str MatchingCase(const Json& sig, const std::vector<Json>& cases) {
    std::vector<std::pair<int, Str>> ranked; if (sig["build"].str().empty()) return "";
    for (auto& c : cases) {
        const Json& old = c["signature"]; bool same = true;
        for (auto k : { "code", "build", "site", "access" }) same &= old.has(k) && rmjson::Dump(old[k]) == rmjson::Dump(sig[k]);
        if (!same) continue;
        const auto &a = sig["callers"].a, &b = old["callers"].a; std::set<Str> x, y; for (auto& s : a) x.insert(s.str()); for (auto& s : b) y.insert(s.str());
        if (const double least = c["min_caller_agreement"].num(); least > 0) {
            const size_t n = std::max(a.size(), b.size()); size_t agree = 0; for (size_t k = 0; k < std::min(a.size(), b.size()); ++k) agree += a[k].str() == b[k].str();
            if (!n || (double)agree / (double)n < least) continue;
        }
        int score = 0; for (auto& s : x) score += (int)y.count(s);
        for (auto k : { "instruction", "statement" }) score += !sig[k].str().empty() && sig[k].str() == old[k].str();
        if (score) ranked.push_back({ score, c["cause"].str() });
    }
    int best = 0; for (auto& r : ranked) best = std::max(best, r.first);
    std::set<Str> causes; for (auto& r : ranked) if (r.first == best) causes.insert(r.second);
    return causes.size() == 1 ? *causes.begin() : Str();
}

// ---- the report ----
Str CauseOf(uint32_t code) {
    switch (code) {
        case 0xc0000094: return "an integer division by zero"; case 0xc000008e: return "a floating-point division by zero"; case 0xc00000fd: return "a stack overflow"; case 0xc000001d: return "an illegal instruction";
        case 0xc0000374: return "detected heap corruption"; case 0xc0000409: return "a fail-fast exception"; case 0xe06d7363: return "a C++ exception"; case 0xe0434352: return "a managed exception";
        case 0x80000003: return "a breakpoint exception"; case 0xc0000420: return "an assertion failure";
    }
    return F("exception 0x%08X", code);
}

struct Access { Str headline, why; Lines evidence; };
Access ExplainAccess(const Fault& f, const Str& site, const Str& asmText, const std::map<Str, U64>& regs) {
    static const Re operand("(?<!:)\\[\\s*(r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))(?:\\s*([+-])\\s*(0x[0-9a-f]+|[0-9]+))?\\s*\\]");
    if (f.params.size() < 2) return { Str(f.code == 0xc0000005 ? "Access violation" : "In-page error") + " at " + site + ". The exception record omits the operation or target address.",
                                      "The available record cannot distinguish a failed read, write, or instruction fetch.", {} };
    const U64 mode = f.params[0], target = f.params[1]; Access a;
    a.headline = "The thread at " + site + " tried to " + (mode == 0 ? "read from" : mode == 1 ? "write to" : mode == 8 ? "execute code at" : "access") + " " + Hex(target) + ".";
    a.evidence.push_back(F("Access type: %llu    Target address: ", mode) + Hex(target));
    if (f.code == 0xc0000006) { a.why = "Windows could not bring the requested memory page into the process."; if (f.params.size() >= 3) a.evidence.push_back(F("Underlying I/O status: 0x%08X", (uint32_t)f.params[2])); }
    else if (!target) a.why = "The access targeted the null address.";
    else if (target < 65536) a.why = "The low address is consistent with a field access through a null pointer. The address alone cannot establish how the pointer got its value.";
    else if (mode == 8) a.why = "Windows rejected the instruction fetch at this address. The dump alone does not establish how control reached it.";
    else a.why = "Windows rejected access to that memory address. An unmapped page or incompatible page permissions can produce this exception.";
    // a register explains it only when its effective address is the one in the exception record (indexed, segmented and RIP-relative
    // operands are left alone), and only when the registers are those of the fault
    auto rip = regs.find("RIP"); Match m; const Str low = Lower(asmText);
    if (rip == regs.end() || rip->second != f.addr || mode > 1 || !operand.search(low, m)) return a;
    Str reg = m[1]; for (char& c : reg) c = (char)toupper(c);
    auto r = regs.find(reg); const U64 disp = m.has(3) ? strtoull(m[3].c_str(), nullptr, Starts(m[3], "0x") ? 16 : 10) : 0; if (r == regs.end()) return a;
    if ((m[2] == "-" ? r->second - disp : r->second + disp) != target) return a;
    a.evidence.push_back(reg + " = " + Hex(r->second) + "; " + m[0] + " resolves to " + Hex(target) + ".");
    if (!r->second && f.code == 0xc0000005) a.why = disp ? reg + " held a null pointer. The instruction applied an offset of " + (m[2] == "-" ? "-" : "") + Hex(disp) + ", producing the reported address."
                                                        : reg + " held a null pointer, which the instruction dereferenced directly.";
    return a;
}

Json List(const Lines& l) { rmjson::Array a; for (auto& x : l) a.push_back(Valid(x)); return Json(a); }
Str Drop(const Str& s, const Str& prefix) { return Starts(s, prefix) ? s.substr(prefix.size()) : s; }

Json Describe(const fs::path& path, const std::vector<fs::path>& dirs, const std::vector<Json>& cases) {
    static const Re disk("^\\s+[^\\n]*?\\[disk: ([^\\n]+)\\]$", rx::kM), unwound("\\.pdata from disk: ([^;\\n]+)"), section("^Call stack[^\\n]*\\n((?:[ \\t]+[^\\n]*\\n)*)", rx::kM | rx::kI), sites("^\\s*\\d+\\s+([^\\n]+?)(?:   .*|$)", rx::kM),
        raw("^[ \\t]*\\d+[ \\t]+([^\\n]+)", rx::kM), stopped("^  -- unwind stopped: (.+)$", rx::kM), instruction("^Faulting instruction @ [^\\n]*:\\n\\s+([a-z][^\\n]*)", rx::kM), reg("^   (R[A-Z0-9]+)\\s+([0-9A-Fa-f]{16})\\b", rx::kM),
        divisor("i?div (e(?:ax|bx|cx|dx|si|di|bp|sp)|r(?:ax|bx|cx|dx|si|di|bp|sp|[89]|1[0-5]))"), loadThis("mov \\w+, qword ptr \\[\\w+\\]"), receiver("\\(\\*(a\\d+)\\s*\\+\\s*0x[0-9a-fA-F]+\\)\\)\\(\\(__int64\\)\\1\\b");
    Fault fault; std::vector<Module> modules; Snapshot(path, fault, modules);
    Lines cmd = { "reverseme", "crash", Utf8(path), "--frames", "32" }; for (auto& d : dirs) cmd.push_back("--modules"), cmd.push_back(Utf8(d));
    const Str report = Invoke(cmd); rmjson::Object out; out["dump"] = Utf8(path); Match m;
    if (!fault.any) { out["summary"] = "This snapshot has no exception record. The cause of termination is unknown."; out["stack"] = rmjson::Array(); out["decompiled"] = rmjson::Object(); out["signature"] = rmjson::Object(); return Json(out); }
    // the list of loaded modules is capped, but the unwinder also says which verified file it used for each frame
    std::vector<fs::path> files; for (auto& x : disk.all(report)) files.push_back(Path(x[1])); for (auto& x : unwound.all(report)) files.push_back(Path(x[1]));
    auto pathsFor = [&](const Module& x) { std::vector<fs::path> p = { path.parent_path() / Path(x.name) }; for (auto& d : dirs) p.push_back(d / Path(x.name)); p.insert(p.end(), files.begin(), files.end()); return p; };
    Str site = Hex(fault.addr), build; Code code;
    for (auto& x : modules) if (x.base <= fault.addr && fault.addr < x.base + x.size) {
        const U64 off = fault.addr - x.base; site = x.name + F("+0x%llX", off); build = Lower(x.name) + F(":%llx:%x", x.size, x.stamp);
        try { code = Decompile(x, off, MatchingImage(x, pathsFor(x))); } catch (std::exception& e) { code.note = e.what(); }
        break;
    }
    Lines stack, route; if (section.search(report, m)) { const Str s = m[1]; for (auto& x : sites.all(s)) stack.push_back(x[1]); for (auto& x : raw.all(s)) route.push_back(x[1]); }
    if (stopped.search(report, m)) out["unwind_note"] = "Unwinding stopped: " + m[1];
    const Str asmText = instruction.search(report, m) ? Strip(m[1]) : ""; std::map<Str, U64> regs; for (auto& x : reg.all(report)) regs[x[1]] = strtoull(x[2].c_str(), nullptr, 16);
    const bool access = fault.code == 0xc0000005 || fault.code == 0xc0000006; Str kind, summary = site + " recorded " + CauseOf(fault.code) + ".", why;
    if (access && fault.params.size() >= 2) kind = Str(fault.params[0] == 0 ? "reading" : fault.params[0] == 1 ? "writing" : fault.params[0] == 8 ? "executing" : "accessing") + (fault.params[1] < 65536 ? " low address" : " address");
    Lines evidence = { F("Exception: 0x%08X    Fault location: ", fault.code) + site }; if (!asmText.empty()) evidence.push_back("Instruction: " + asmText);
    if (access) { Access a = ExplainAccess(fault, site, asmText, regs); summary = a.headline; why = a.why; evidence.insert(evidence.end(), a.evidence.begin(), a.evidence.end()); out["interpretation"] = why; }
    if (fault.code == 0xc0000094 && divisor.full(asmText, m)) {
        Str r = m[1], whole = "R" + r.substr(1); for (char& c : whole) c = (char)toupper(c); for (char& c : r) c = (char)toupper(c);
        if (auto i = regs.find(whole); i != regs.end() && !(r[0] == 'E' ? i->second & 0xffffffff : i->second)) summary += " The divisor in " + r + " was zero.";
    }
    std::map<Str, int> repeats; int most = 0; for (auto& s : stack) most = std::max(most, ++repeats[s]);
    if (fault.code == 0xc00000fd && stack.size() >= 6 && most >= 4) summary += " Repeated frames suggest recursive calls exhausted the stack.";
    Str notify = summary; if (!why.empty()) { size_t p = why.find(". "); Str first = p == Str::npos ? why : why.substr(0, p); while (Ends(first, ".")) first.pop_back(); notify += " " + first + "."; }
    const Str statement = code.mapped.empty() ? "" : code.mapped[0]; if (!statement.empty() && !access && statement.size() <= 95) summary += " Decompiled statement: " + statement;
    { rmjson::Object s; s["code"] = Hex(fault.code); s["build"] = build; s["site"] = site; s["access"] = kind; s["instruction"] = asmText; s["callers"] = List(Slice(stack, 1, 5)); s["statement"] = Valid(statement); out["signature"] = s; }
    if (const Str c = MatchingCase(out["signature"], cases); !c.empty()) { out["related_case"] = c; notify += " Prior matching case: " + c; }

    // the exception's location is what counts: a fallback thread context can begin elsewhere
    const bool aligned = !stack.empty() && Same(Columns(stack[0])[0], site);
    const auto frames = ResolveFrames(aligned ? route : Lines{ site }, modules, pathsFor, site, code.function); const Frame& at = frames[0];
    auto called = [](const Frame& f) { return f.name.empty() ? f.site : f.name; };
    auto action = [](const Frame& f) { return Drop(Drop(f.role, "a routine "), "apparently "); };
    Lines known, chain, words; for (size_t k = std::min<size_t>(4, frames.size()); k-- > 0;) { chain.push_back(called(frames[k])); if (!frames[k].role.empty()) known.push_back(action(frames[k])); }
    if (known.size() > 1) words.push_back("The recovered call path includes " + Join(known, " → ") + ".");
    words.push_back("The fault occurred in " + called(at) + (at.role.empty() ? ", whose purpose is unresolved" : ", " + at.role) + ".");
    const Companion unreal = UnrealContext(path, fault, modules, site); const Str engineCaller = aligned && stack.size() == 1 ? unreal.caller : "";
    if (frames.size() == 1 && engineCaller.empty()) words.push_back("The dump did not establish an immediate caller.");
    else if (frames.size() > 1 && known.size() < 2) words.push_back("Recovered path (caller to fault): " + Join(chain, " → ") + ".");
    Str noReceiver;
    if (fault.code == 0xc0000005 && fault.params.size() >= 2 && !fault.params[0] && !fault.params[1] && Has(why, "held a null pointer") && loadThis.full(asmText) && code.mapped.size() == 1 && receiver.search(statement, m) && Has(statement, "__fastcall **")) {
        const Str a = m[1]; noReceiver = "The handler tried to call a method on its " + (a == "a1" ? Str("first argument") : a == "a2" ? Str("second argument") : a == "a3" ? Str("third argument") : a) + ". That object was null, so the method never ran.";
        words.push_back(noReceiver + " The dump does not establish why the object was missing.");
    }
    if (fault.code == 0x80000003 && asmText == "int3") words.push_back("The captured instruction is an explicit software breakpoint. Its presence alone does not identify the condition that led here.");
    Str context = Join(words, " ");
    if (!noReceiver.empty() && (Starts(at.role, "a routine ") || Starts(at.role, "a handler "))) {
        Lines before; for (size_t k = std::min<size_t>(4, frames.size()); k-- > 1;) if (Starts(frames[k].role, "a routine ")) before.push_back(action(frames[k]));
        summary = "The stack suggests the thread was " + action(at) + (before.empty() ? "" : " after " + Join(before, " and ")) + ". " + noReceiver;
        context = "Recovered frames (caller to fault): " + Join(chain, " → ") + ". The dump does not establish why the object was missing.";
    }
    if (!at.name.empty()) { Str topic = Drop(at.role.empty() ? called(at) : at.role, "a routine "); for (size_t k = 0; k < topic.size(); ++k) topic[k] = (char)(k ? tolower((unsigned char)topic[k]) : toupper((unsigned char)topic[k])); notify = topic + ": " + (noReceiver.empty() ? notify : noReceiver); }
    if (!engineCaller.empty()) { context += " Unreal’s companion crash report lists " + engineCaller + " as the immediate caller."; out["engine_caller"] = engineCaller; }
    if (!unreal.message.empty()) {
        const Str plain = UnrealSummary(unreal.message); out["engine_message"] = Valid(unreal.message);
        summary = (plain.empty() ? "" : plain + "\n") + "Unreal Engine reported: " + unreal.message + "\n" + summary; notify = plain.empty() ? "Unreal Engine reported: " + unreal.message.substr(0, 220) : plain;
    }
    rmjson::Object d; if (!code.note.empty()) d["note"] = Valid(code.note); else if (!code.module.empty()) { d["module"] = code.module; d["function"] = Valid(code.function); d["mapped"] = List(code.mapped); }
    rmjson::Array r; for (auto& f : frames) { rmjson::Object o; o["site"] = f.site; o["name"] = Valid(f.name); o["role"] = f.role; o["clue"] = Valid(f.clue); if (!f.source.empty()) o["source"] = Valid(f.source); if (!f.callerStatement.empty()) o["caller_statement"] = Valid(f.callerStatement); r.push_back(Json(o)); }
    out["decompiled"] = d; out["route"] = r; out["stack"] = List(stack); out["instruction"] = asmText; out["evidence"] = List(evidence);
    out["summary"] = Valid(summary); out["notification"] = Valid(notify); out["execution_context"] = Valid(context);
    return Json(out);
}

// ---- a folder ----
using Stamp = std::tuple<U64, U64, long long>;                // which file, its size and time
std::map<fs::path, Stamp> Dumps(const fs::path& folder) {
    std::map<fs::path, Stamp> out; std::error_code e;
    for (auto& f : fs::directory_iterator(folder, e)) {
        const Str x = Lower(Utf8(f.path().extension())); if ((x != ".dmp" && x != ".mdmp") || !f.is_regular_file(e)) continue;
        U64 id = 0;
#ifndef _WIN32
        struct stat s; if (stat(f.path().c_str(), &s)) continue; id = (U64)s.st_ino;
#endif
        const U64 size = fs::file_size(f.path(), e); const auto time = fs::last_write_time(f.path(), e); if (!e) out[f.path()] = { id, size, (long long)time.time_since_epoch().count() };
    }
    if (e && !fs::is_directory(folder)) throw Error("cannot read the folder " + Utf8(folder));
    return out;
}
// Each dump that appears or changes there, once it has stopped growing. Never returns.
void Watch(const fs::path& folder, const std::function<Json(const fs::path&)>& handle, const std::function<void(const Json&)>& tell) {
    struct Wait { Stamp stamp; int ticks = 0, attempts = 0; };
    auto done = Dumps(folder); std::map<fs::path, Wait> pending;
    for (;;) {
        std::this_thread::sleep_for(std::chrono::seconds(1)); const auto now = Dumps(folder);
        std::erase_if(done, [&](auto& x) { return !now.count(x.first); }); std::erase_if(pending, [&](auto& x) { return !now.count(x.first); });
        for (auto& [p, stamp] : now) {
            if (auto d = done.find(p); d != done.end() && d->second == stamp) continue;
            auto w = pending.find(p); if (w == pending.end() || w->second.stamp != stamp) { pending[p] = { stamp }; continue; }
            if (w->second.ticks++ < 1) continue;
            Json r;
            try { r = handle(p); const auto after = Dumps(folder); auto a = after.find(p); if (a == after.end() || a->second != stamp) continue; }
            catch (std::exception& e) {
                if (w->second.attempts++ < 3) { w->second.ticks = 0; continue; }
                rmjson::Object o; o["dump"] = Utf8(p); o["error"] = Valid(e.what()); r = Json(o);
            }
            done[p] = stamp; pending.erase(p); tell(r);
        }
    }
}

}   // namespace

int Run(int argc, char** argv) {
    fs::path watch, dump, casesFile; std::vector<fs::path> dirs; Str label; bool notify = false;
    auto bad = [](const Str& s) { fprintf(stderr, "[ERROR] %s\n", s.c_str()); return 2; };
    for (int i = 2; i < argc; ++i) {
        const Str a = argv[i]; const bool value = a == "--watch" || a == "--modules" || a == "--cases" || a == "--label";
        if (value && i + 1 >= argc) return bad(a + " needs a value");
        if (a == "--watch") watch = fs::absolute(Path(argv[++i])); else if (a == "--modules") dirs.push_back(fs::absolute(Path(argv[++i]))); else if (a == "--cases") casesFile = Path(argv[++i]); else if (a == "--label") label = argv[++i];
        else if (a == "--notify") notify = true; else if (Starts(a, "-")) return bad("unknown option " + a); else if (dump.empty()) dump = fs::absolute(Path(a)); else return bad("one dump at a time (or --watch a folder)");
    }
    if (dump.empty() == watch.empty()) return bad("give a dump, or --watch and a folder");
    if (notify && watch.empty()) return bad("--notify needs --watch");
    if (!label.empty() && dump.empty()) return bad("--label needs a dump");
    std::vector<Json> cases;
    if (!casesFile.empty()) {
        auto s = Read(casesFile); if (!s) return bad("cannot read " + Utf8(casesFile));
        for (auto& l : Split(*s)) {
            if (Strip(l).empty()) continue;
            Json c; Str e; if (!rmjson::Parse(l, c, e) || !c["signature"].isObj() || !c["cause"].isStr()) return bad("each line of " + Utf8(casesFile) + " needs a signature and a cause");
            if (const Json& n = c["min_caller_agreement"]; !n.isNull() && (!n.isNum() || n.num() < 0 || n.num() > 1)) return bad("min_caller_agreement is a number between 0 and 1");
            cases.push_back(c);
        }
    }
    auto print = [](const Json& j) { plat::WriteStdout(rmjson::Dump(j) + "\n"); };
    auto handle = [&](const fs::path& p) { return Describe(p, dirs, cases); };
    try {
        if (!watch.empty()) {
            const Str tool = notify ? Which("notify-send") : "";
            Watch(watch, handle, [&](const Json& r) {
                print(r); if (tool.empty() || !r.has("summary")) return;
                Str t = r["notification"].str(r["summary"].str()).substr(0, 320); t = Replace(Replace(Replace(Valid(t), "&", "&amp;"), "<", "&lt;"), ">", "&gt;");
                plat::RunProcess({ tool, "--app-name=ReverseMe", "--", Utf8(Path(r["dump"].str()).filename()), t }, 4000, nullptr, 4096);
            });
        }
        const Json r = handle(dump); if (label.empty()) { print(r); return 0; }
        if (r["signature"]["build"].str().empty()) return bad("a labeled case needs an exception in a known module");
        rmjson::Object o; o["signature"] = r["signature"]; o["cause"] = label; print(Json(o)); return 0;
    } catch (std::exception& e) { fprintf(stderr, "%s\n", Valid(e.what()).c_str()); return 1; }
}

}   // namespace crashreport
