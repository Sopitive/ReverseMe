// live/DataCmds.cpp -- see DataCmds.h.
#include "live/DataCmds.h"
#include "types/UserVerb.h"
#include <algorithm>
#include <cstdio>
#include <cstdlib>
#include <cstring>
#include <filesystem>
#include <sstream>
#ifdef __linux__
#include <fcntl.h>
#include <unistd.h>
#endif

namespace livedata {

namespace {

std::string Esc(const std::string& s) {
    std::string o; char b[8];
    for (unsigned char c : s) { if (c == '"' || c == '\\') { o += '\\'; o += (char)c; } else if (c < 0x20) { snprintf(b, sizeof b, "\\u%04x", c); o += b; } else o += (char)c; }
    return o;
}
std::string Hex(uint64_t v) { char b[24]; snprintf(b, sizeof b, "0x%llX", (unsigned long long)v); return b; }
std::string Q(const std::string& s) { return "\"" + Esc(s) + "\""; }
std::string Fail(const std::string& e) { return "\"ok\":false,\"error\":" + Q(e); }
std::string Low(std::string s) { for (char& c : s) c = (char)tolower((unsigned char)c); return s; }
bool IsFile(const std::string& p) { return p.size() > 2 && (p[0] == '/' || p[1] == ':' || (p[0] == '\\' && p[1] == '\\')); }

// A number argument (or text: 4096, 0x1000) within limits; false with a message that names it.
bool Arg(const rmjson::Value& r, const char* k, uint64_t lo, uint64_t hi, uint64_t& v, std::string& err) {
    if (!r.has(k)) return true;
    bool ok = false; uint64_t x = 0;
    if (r[k].isNum()) { double d = r[k].num(); ok = d >= 0 && d <= 9e15 && d == (double)(uint64_t)d; if (ok) x = (uint64_t)d; }
    else { const std::string s = r[k].str(); char* e = nullptr; if (!s.empty() && isdigit((unsigned char)s[0])) { x = strtoull(s.c_str(), &e, 0); ok = !*e; } }
    if (!ok || x < lo || x > hi) { err = std::string(k) + ": a whole number from " + std::to_string(lo) + " to " + std::to_string(hi); return false; }
    v = x; return true;
}

#ifdef __linux__
// The pages of private memory that exist (in memory or swapped out). The rest was reserved and never touched: zeros, and
// reading them would only make the program's page tables grow.
bool Resident(int pid, uint64_t lo, uint64_t hi, std::vector<liveptr::Range>& out, const std::atomic<bool>& cancel) {
    int fd = open(("/proc/" + std::to_string(pid) + "/pagemap").c_str(), O_RDONLY);
    if (fd < 0) return false;
    const uint64_t page = (uint64_t)sysconf(_SC_PAGESIZE);
    std::vector<uint64_t> b(1 << 16); bool ok = true;
    for (uint64_t a = lo; a < hi && ok && !cancel;) {
        size_t n = (size_t)std::min<uint64_t>(b.size(), (hi - a) / page);
        ssize_t got = pread(fd, b.data(), n * 8, (off_t)(a / page * 8));
        if (got < 8) { ok = false; break; }
        for (size_t i = 0; i < (size_t)got / 8; ++i, a += page) if (b[i] >> 62) { if (!out.empty() && out.back().hi == a) out.back().hi = a + page; else out.push_back({ a, a + page }); }
    }
    close(fd); return ok;
}
#endif

// What a pointer scan reads: readable memory, without what cannot hold a pointer (data files mapped read-only, pages
// never touched) and without devices, where reading may have effects.
std::vector<liveptr::Range> Readable(int pid, const std::vector<Map>& maps, const std::vector<Mod>& images, const std::atomic<bool>& cancel) {
    std::vector<liveptr::Range> v; (void)pid; (void)cancel;
    for (auto& m : maps) {
        if (m.perm.size() < 2 || m.perm[0] != 'r' || m.lo >= m.hi) continue;
        if (m.path == "[vvar]" || m.path == "[vsyscall]" || m.path == "[vdso]" || m.path == "[vvar_vclock]") continue;
        if (m.path.compare(0, 5, "/dev/") == 0 && m.path.compare(0, 9, "/dev/shm/") != 0 && m.path.compare(0, 9, "/dev/zero") != 0) continue;
        if (IsFile(m.path) && m.perm[1] != 'w') {
            bool in = false; for (auto& i : images) in |= m.lo < i.end && i.base < m.hi;
            if (!in) continue;
        }
#ifdef __linux__
        if (!IsFile(m.path) && m.hi - m.lo >= (1u << 20)) {
            std::vector<liveptr::Range> r;
            if (Resident(pid, m.lo, m.hi, r, cancel)) { v.insert(v.end(), r.begin(), r.end()); continue; }
        }
#endif
        v.push_back({ m.lo, m.hi });
    }
    return v;
}

std::string FileStamp(const std::string& p) {
    std::error_code ec; auto n = std::filesystem::file_size(p, ec); if (ec) return "-";
    auto t = std::filesystem::last_write_time(p, ec); return std::to_string(n) + "/" + std::to_string((long long)t.time_since_epoch().count());
}

std::string RowJson(const livestruct::Row& r) {
    using K = livestruct::Row;
    std::string o = "{\"kind\":\"" + std::string(r.kind == K::Raw ? "raw" : r.kind == K::Note ? "note" : "field") + "\",\"path\":" + Q(r.path) + ",\"depth\":" + std::to_string(r.depth) + ",\"value\":" + Q(r.value);
    if (r.kind == K::Note) return o + ",\"more\":" + std::to_string(r.more) + "}";
    o += ",\"addr\":\"" + Hex(r.addr) + "\",\"off\":" + std::to_string(r.off) + ",\"size\":" + std::to_string(r.size) + ",\"name\":" + Q(r.name) + ",\"type\":" + Q(r.type) + ",\"hex\":\"" + r.hex + "\"";
    if (!r.readable) o += ",\"unreadable\":true";
    if (r.expandable) o += std::string(",\"expandable\":true,\"open\":") + (r.open ? "true" : "false");
    if (r.ptr) o += ",\"ptr\":\"" + Hex(r.ptr) + "\",\"leads\":" + Q(r.leads);
    if (!r.scan.empty()) o += ",\"scan\":\"" + r.scan + "\"";
    if (!r.owner.empty()) o += ",\"owner\":" + Q(r.owner) + ",\"nth\":" + std::to_string(r.nth);
    if (r.kind == K::Raw && r.readable) o += ",\"i64\":" + Q(r.i64) + ",\"f32a\":" + Q(r.f32a) + ",\"f32b\":" + Q(r.f32b) + ",\"f64\":" + Q(r.f64) + ",\"text\":" + Q(r.text);
    return o + "}";
}

} // namespace

std::vector<Mod> ElfImages(const std::vector<Map>& maps, const liveptr::Reader& rd) {
    std::map<std::string, uint64_t> low;
    for (auto& m : maps) if (m.path.size() > 1 && m.path[0] == '/' && m.path.compare(0, 5, "/dev/") != 0) { auto it = low.emplace(m.path, m.lo).first; it->second = std::min(it->second, m.lo); }
    std::vector<Mod> v;
    for (auto& [path, lo] : low) {
        uint8_t h[64]; if (rd(lo, h, sizeof h) != sizeof h || memcmp(h, "\x7f" "ELF\x02\x01", 6) != 0) continue;
        uint64_t phoff; uint16_t sz, n; memcpy(&phoff, h + 32, 8); memcpy(&sz, h + 54, 2); memcpy(&n, h + 56, 2);
        if (sz != 56 || !n || n > 128 || phoff > 0x10000) continue;
        std::vector<uint8_t> ph((size_t)n * 56); if (rd(lo + phoff, ph.data(), ph.size()) != ph.size()) continue;
        uint64_t a = ~0ull, b = 0; bool sane = true;
        for (size_t i = 0; i < n; ++i) {
            uint32_t type; uint64_t va, msz; memcpy(&type, &ph[i * 56], 4); memcpy(&va, &ph[i * 56 + 16], 8); memcpy(&msz, &ph[i * 56 + 40], 8);
            if (type != 1) continue;
            if (va >= 1ull << 47 || msz >= 1ull << 32) sane = false;
            a = std::min<uint64_t>(a, va & ~0xFFFull); b = std::max<uint64_t>(b, va + msz);
        }
        if (!sane || b <= a || b - a >= 1ull << 32) continue;
        std::string name = path.substr(path.rfind('/') + 1); if (size_t d = name.rfind(" (deleted)"); d != std::string::npos) name.resize(d);
        v.push_back({ name, path, lo, lo + ((b - a + 0xFFF) & ~0xFFFull) });
    }
    return v;
}

Data::Images Data::images() {
    Images o; o.main = (size_t)-1;
    for (auto& m : h_.modules()) {
        // the image's own size: a file mapped at two places (Wine does that) would otherwise span everything between them
        uint8_t h[0x1000]; uint32_t lfa = 0, size = 0;
        if (h_.read(m.base, h, sizeof h) != sizeof h || h[0] != 'M' || h[1] != 'Z') continue;
        memcpy(&lfa, h + 0x3C, 4);
        if (lfa > sizeof h - 0x60 || memcmp(h + lfa, "PE\0\0", 4) != 0) continue;
        memcpy(&size, h + lfa + 24 + 56, 4);
        if (size < 0x1000 || size >= 1u << 31) continue;
        o.v.push_back(m); o.v.back().end = m.base + size;
        std::string p = Low(m.path); for (char& c : p) if (c == '\\') c = '/';
        if (o.main == (size_t)-1 && p.size() > 4 && p.compare(p.size() - 4, 4, ".exe") == 0 && p.find("/windows/") == std::string::npos && p.find("/wine/") == std::string::npos) o.main = o.v.size() - 1;
    }
#ifdef __linux__
    auto elf = ElfImages(h_.maps(), h_.read);
    char exe[4096]; ssize_t n = readlink(("/proc/" + std::to_string(h_.pid()) + "/exe").c_str(), exe, sizeof exe);
    for (auto& m : elf) { if (o.main == (size_t)-1 && n > 0 && m.path == std::string(exe, (size_t)n)) o.main = o.v.size(); o.v.push_back(m); }
#endif
    if (o.main == (size_t)-1) o.main = 0;
    return o;
}

void Data::stop() { ps_.cancel = true; if (th_.joinable()) th_.join(); seenPid_ = 0; }

void Data::look() {
    auto now = std::chrono::steady_clock::now();
    if (seenPid_ == h_.pid() && now - seenAt_ < std::chrono::seconds(2)) return;
    seen_ = images(); seenMaps_ = h_.maps(); seenPid_ = h_.pid(); seenAt_ = now;
    std::sort(seenMaps_.begin(), seenMaps_.end(), [](const Map& a, const Map& b) { return a.lo < b.lo; });
}

std::string Data::what(uint64_t a) {
    auto it = std::upper_bound(seenMaps_.begin(), seenMaps_.end(), a, [](uint64_t x, const Map& m) { return x < m.lo; });
    if (it == seenMaps_.begin() || a >= (--it)->hi || it->perm.empty() || it->perm[0] != 'r') return "";
    for (auto& m : seen_.v) if (a >= m.base && a < m.end) { std::string n = h_.label ? h_.label(m, (uint32_t)(a - m.base)) : ""; return m.name + "+" + Hex(a - m.base).substr(2) + (n.empty() ? "" : "  " + n); }
    if (it->path == "[heap]") return "heap";
    if (it->path.compare(0, 6, "[stack") == 0) return "stack";
    return IsFile(it->path) ? it->path.substr(it->path.find_last_of("/\\") + 1) : "memory";
}

std::string Data::handle(const std::string& cmd, const rmjson::Value& r) { return cmd[0] == 'p' ? ptrCmd(cmd, r) : structCmd(cmd, r); }

// ---- pointer scan ------------------------------------------------------------------------------------------------
std::string Data::ptrCmd(const std::string& cmd, const rmjson::Value& r) {
    if (cmd == "ptr_status") {
        std::ostringstream o; auto st = ps_.stats(); std::lock_guard<std::mutex> g(mu_);
        o << "\"ok\":true,\"running\":" << (running_ ? "true" : "false") << ",\"phase\":" << Q(ps_.phase()) << ",\"done\":" << ps_.done.load() << ",\"total\":" << ps_.total.load()
          << ",\"found\":" << ps_.found.load() << ",\"count\":" << ps_.count() << ",\"pointers\":" << st.pointers << ",\"bytes\":" << st.bytesRead << ",\"memory\":" << st.memory
          << ",\"secs\":" << st.seconds << ",\"target\":\"" << Hex(target_) << "\",\"error\":" << Q(running_ ? "" : err_) << ",\"notes\":[";
        auto n = ps_.notes(); for (size_t i = 0; i < n.size(); ++i) o << (i ? "," : "") << Q(n[i]);
        o << "]"; return o.str();
    }
    if (cmd == "ptr_cancel") { ps_.cancel = true; return "\"ok\":true"; }
    if (running_) return Fail("a pointer scan is running: wait for it, or cancel it first");
    std::string err;
    if (cmd == "ptr_scan" || cmd == "ptr_rescan") {
        liveptr::Limits lim; uint64_t depth = (uint64_t)lim.depth, off = lim.maxOff, mb = lim.maxBytes >> 20, secs = (uint64_t)lim.seconds, thr = (uint64_t)lim.threads, a = 0;
        if (!Arg(r, "depth", 1, liveptr::kMaxDepth, depth, err) || !Arg(r, "max_offset", 0, 0x7FFFFFFF, off, err) || !Arg(r, "max_paths", 1, 20000000, lim.maxPaths, err) ||
            !Arg(r, "max_mb", 16, 1u << 20, mb, err) || !Arg(r, "seconds", 1, 86400, secs, err) || !Arg(r, "threads", 1, 16, thr, err)) return Fail(err);
        lim.depth = (int)depth; lim.maxOff = (uint32_t)off; lim.maxBytes = mb << 20; lim.seconds = (double)secs; lim.threads = (int)thr;
        if (!h_.resolve(r["addr"].str(), a, err)) return Fail("address: " + err);
        const bool first = cmd == "ptr_scan";
        if (!first && !ps_.count()) return Fail("there are no paths to check: scan first, or load a list");
        if (th_.joinable()) th_.join();
        { std::lock_guard<std::mutex> g(mu_); err_.clear(); target_ = a; }
        ps_.cancel = false; running_ = true;
        th_ = std::thread([this, lim, a, first] {
            std::string e;
            try {
                Images im = images(); std::vector<liveptr::Image> v;
                for (size_t i = 0; i < im.v.size(); ++i) v.push_back({ im.v[i].name, im.v[i].base, im.v[i].end, i == im.main });
                if (first) {
                    auto rs = Readable(h_.pid(), h_.maps(), im.v, ps_.cancel);
                    uint8_t b[8]; if (h_.read(a, b, 1) == 1) rs.push_back({ a & ~0xFFFull, (a & ~0xFFFull) + 0x1000 });   // whatever it is in, the target counts
                    ps_.scan(rs, v, a, lim, h_.read, e);
                } else ps_.rescan(v, a, lim.threads, h_.read, e);
            } catch (const std::bad_alloc&) { e = "not enough memory: lower the limits"; }
            std::lock_guard<std::mutex> g(mu_); err_ = e; running_ = false;
        });
        return "\"ok\":true,\"started\":true,\"target\":\"" + Hex(a) + "\"";
    }
    if (cmd == "ptr_results") {
        uint64_t off = 0, n = 100; if (!Arg(r, "offset", 0, 1ull << 40, off, err) || !Arg(r, "limit", 1, 2000, n, err)) return Fail(err);
        auto s = ps_.page((size_t)off, (size_t)n); look();
        std::vector<liveptr::Image> v; for (auto& m : seen_.v) v.push_back({ m.name, m.base, m.end, false });
        std::ostringstream o; o << "\"ok\":true,\"count\":" << ps_.count() << ",\"items\":[";
        for (size_t i = 0; i < s.paths.size(); ++i) {
            uint64_t a = 0; bool ok = liveptr::Follow(s, s.paths[i], v, h_.read, a);
            o << (i ? "," : "") << "{\"path\":" << Q(liveptr::PathText(s, s.paths[i])) << ",\"expr\":" << Q(liveptr::PathExpr(s, s.paths[i])) << ",\"steps\":" << s.paths[i].n << ",\"now\":\"" << (ok ? Hex(a) : "") << "\"}";
        }
        o << "]"; return o.str();
    }
    if (cmd == "ptr_clear") { ps_.clear(); std::lock_guard<std::mutex> g(mu_); err_.clear(); return "\"ok\":true"; }
    if (cmd == "ptr_save") {
        if (r["path"].str().empty()) return Fail("ptr_save needs a path");
        if (!ps_.count()) return Fail("there are no paths to save: scan first");
        return ps_.save(r["path"].str(), err) ? "\"ok\":true,\"count\":" + std::to_string(ps_.count()) : Fail(err);
    }
    if (cmd == "ptr_load") {
        liveptr::PathSet s; if (!liveptr::Load(r["path"].str(), s, err)) return Fail(err);
        ps_.set(std::move(s)); { std::lock_guard<std::mutex> g(mu_); err_.clear(); target_ = 0; }
        return "\"ok\":true,\"count\":" + std::to_string(ps_.count());
    }
    return Fail("unknown command '" + cmd + "'");
}

// ---- structure view ----------------------------------------------------------------------------------------------
// The user types of a module ("" = the program itself), as they are on disk now.
bool Data::store(const std::string& module, const Mod*& m, Store*& s, std::string& err) {
    look(); m = nullptr;
    if (module.empty()) { if (seen_.main < seen_.v.size()) m = &seen_.v[seen_.main]; }
    else for (auto& x : seen_.v) if (Low(x.name) == Low(module)) { m = &x; break; }
    if (!m) { err = module.empty() ? "no module of this program was found" : "module " + module + " is not loaded: choose another one"; return false; }
    if (!h_.types) { err = "this build has no type store"; return false; }
    Store n; std::string fs = FileStamp(m->path); auto& sh = shas_[m->path];
    if (sh.first != fs || sh.second.empty()) { if (!h_.types(m->path, n.dir, n.sha, err)) return false; sh = { fs, n.sha }; }
    auto it = stores_.find(m->path);
    if (it != stores_.end() && it->second.sha == sh.second) n.dir = it->second.dir; else if (n.dir.empty() && !h_.types(m->path, n.dir, n.sha, err)) return false;
    n.sha = sh.second;
    const std::string base = n.dir + "/" + n.sha.substr(0, 16);
    n.stamp = FileStamp(base + ".types.json") + " " + FileStamp(base + ".applied.json");
    if (it == stores_.end() || it->second.sha != n.sha || it->second.stamp != n.stamp) {
        if (!types::LoadUserStore(n.dir, n.sha, n.s, err)) { err = "the types of " + m->name + " cannot be read: " + err; return false; }
        if (n.s.module.empty()) n.s.module = m->name;
        it = stores_.insert_or_assign(m->path, std::move(n)).first;
    }
    s = &it->second; return true;
}

std::string Data::structCmd(const std::string& cmd, const rmjson::Value& r) {
    std::string err; const Mod* m = nullptr; Store* s = nullptr; uint64_t a = 0;
    if (cmd == "struct_types") {
        if (!store(r["module"].str(), m, s, err)) return Fail(err);
        uint64_t n = 300; if (!Arg(r, "limit", 1, 100000, n, err)) return Fail(err);
        const std::string f = Low(r["filter"].str()); size_t all = 0, hit = 0;
        std::ostringstream o; o << "\"ok\":true,\"module\":" << Q(m->name) << ",\"types\":[";
        for (auto& [name, sid] : s->s.t.byName) {
            auto& S = s->s.t.structs[(size_t)sid]; if (S.anon) continue;
            ++all; if (!f.empty() && Low(name).find(f) == std::string::npos) continue;
            if (hit++ < n) o << (hit > 1 ? "," : "") << "{\"name\":" << Q(name) << ",\"size\":" << S.size << ",\"fields\":" << S.m.size() << ",\"union\":" << (S.isUnion ? "true" : "false") << "}";
        }
        o << "],\"count\":" << hit << ",\"all\":" << all; return o.str();
    }
    if (cmd == "struct_at" || cmd == "struct_apply") {   // the type applied to the global at an address (`types <module> set-global`)
        if (!h_.resolve(r["addr"].str(), a, err)) return Fail("address: " + err);
        look(); const Mod* in = nullptr; for (auto& x : seen_.v) if (a >= x.base && a < x.end) { in = &x; break; }
        if (!in) return cmd == "struct_at" ? "\"ok\":true,\"addr\":\"" + Hex(a) + "\"" : Fail(Hex(a) + " is not inside a module, so it is no global: only the type's fields can be kept, not its place");
        const uint32_t rva = (uint32_t)(a - in->base); const std::string name = in->name;
        if (!store(name, m, s, err)) return Fail(err);
        if (cmd == "struct_apply") {
            types::Inputs io; types::UserStore ns = s->s;
            if (!types::ApplyOne(io, ns, "global", Hex(rva), "", r["type"].str(), err)) return Fail(err);
            if (!types::SaveUserApplied(s->dir, ns, err)) return Fail(err);
            return "\"ok\":true,\"module\":" + Q(name) + ",\"rva\":\"" + Hex(rva) + "\"";
        }
        auto g = s->s.a.globals.find(rva);
        return "\"ok\":true,\"addr\":\"" + Hex(a) + "\",\"module\":" + Q(name) + ",\"rva\":\"" + Hex(rva) + "\"" + (g == s->s.a.globals.end() ? "" : ",\"type\":" + Q(g->second));
    }
    if (cmd == "struct_view") {
        if (!h_.resolve(r["addr"].str(), a, err)) return Fail("address: " + err);
        uint64_t rows = 64; if (!Arg(r, "rows", 1, livestruct::kMaxRows, rows, err)) return Fail(err);
        const std::string type = r["type"].str(); types::UserTypes none; const types::UserTypes* u = &none;
        if (type.empty()) look(); else { if (!store(r["module"].str(), m, s, err)) return Fail(err); u = &s->s.t; }
        livestruct::Open open; if (r["open"].isObj()) for (auto& [k, v] : r["open"].o) open[k] = v.isNum() && v.num() > 0 && v.num() < 1e9 ? (uint64_t)v.num() : 0;
        std::vector<livestruct::Row> v;
        if (!livestruct::View(*u, type, a, open, (size_t)rows, h_.shown, [this](uint64_t x) { return what(x); }, v, err)) return Fail(err);
        std::string o = "\"ok\":true,\"addr\":\"" + Hex(a) + "\",\"at\":" + Q(what(a));
        if (int sid = type.empty() ? -1 : u->find(type); sid >= 0) o += ",\"size\":" + std::to_string(u->structs[(size_t)sid].size);
        o += ",\"rows\":["; for (size_t i = 0; i < v.size(); ++i) { if (i) o += ","; o += RowJson(v[i]); }
        return o + "]";
    }
    if (cmd == "struct_edit") {
        if (!store(r["module"].str(), m, s, err)) return Fail(err);
        livestruct::Edit e; uint64_t off = 0, nth = 0;
        if (!Arg(r, "off", 0, 0xFFFFFFFF, off, err) || !Arg(r, "nth", 0, 1000000, nth, err) || !Arg(r, "size", 0, 1ull << 40, e.size, err)) return Fail(err);
        e.op = r["op"].str(); e.owner = r["owner"].str(); e.off = (uint32_t)off; e.nth = (int)nth; e.name = r["name"].str(); e.type = r["type"].str(); e.replace = r["replace"].boolean(false);
        e.check = r.has("was_name") || r.has("was_type"); e.wasName = r["was_name"].str(); e.wasType = r["was_type"].str();
        types::UserStore ns = s->s; std::string note;
        if (!livestruct::Apply(ns.t, e, note, err)) return Fail(err);
        if (!types::SaveUserTypes(s->dir, ns, err)) return Fail(err + ": the change was not kept");
        stores_.erase(m->path);   // what is shown next is what was written
        return "\"ok\":true,\"note\":" + Q(note);
    }
    return Fail("unknown command '" + cmd + "'");
}

} // namespace livedata
