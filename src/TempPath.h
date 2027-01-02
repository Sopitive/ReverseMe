#pragma once
// TempPath.h -- temporary files nobody else can prepare or read. A fixed name in a shared /tmp can be created first by
// another user of the machine, as a link to one of ours; and two runs at once would overwrite each other's file.
#include <cerrno>
#include <cstdio>
#include <cstdlib>
#include <filesystem>
#include <string>
#include <vector>
#include <sys/stat.h>
#include <unistd.h>

namespace tmppath {

// This process's own folder (0700, an unguessable name), made on first use and removed at exit. "" = could not be made.
inline const std::string& Dir() {
    struct Holder {
        std::string d; long owner = (long)::getpid();
        Holder() {
            std::error_code ec;
            std::string t = (std::filesystem::temp_directory_path(ec) / "reverseme-XXXXXX").string();
            std::vector<char> b(t.begin(), t.end()); b.push_back(0);
            if (const char* m = mkdtemp(b.data())) d = m;
        }
        ~Holder() {   // not in a forked child: the folder is its parent's
            if (!d.empty() && (long)::getpid() == owner) { std::error_code ec; std::filesystem::remove_all(d, ec); }
        }
    };
    static Holder h;
    return h.d;
}
inline std::string File(const std::string& name) {
    if (Dir().empty()) { std::fprintf(stderr, "[ERROR] cannot make a temporary folder (is TMPDIR or /tmp writable?)\n"); std::exit(2); }
    return (std::filesystem::path(Dir()) / name).string();
}

#ifndef _WIN32
// The folder for sockets and session files: $XDG_RUNTIME_DIR/reverseme, else /tmp/reverseme-<uid>. Used only when it is
// really ours: a folder another user made there first could hand us a false session.
inline std::string RunDir() {
    const char* xdg = std::getenv("XDG_RUNTIME_DIR");
    const std::string d = xdg && *xdg ? std::string(xdg) + "/reverseme" : "/tmp/reverseme-" + std::to_string((unsigned long)::getuid());
    ::mkdir(d.c_str(), 0700);
    struct stat st{};
    if (::lstat(d.c_str(), &st) == 0 && S_ISDIR(st.st_mode) && st.st_uid == ::getuid()) {
        if ((st.st_mode & 022) == 0 || ::chmod(d.c_str(), 0700) == 0) return d;
    }
    std::fprintf(stderr, "[ERROR] %s is not a folder that belongs to you alone, so it is not used. Remove it, or set XDG_RUNTIME_DIR.\n", d.c_str());
    std::exit(4);
}
#endif

} // namespace tmppath
