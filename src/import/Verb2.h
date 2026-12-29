#pragma once
// import/Verb2.h -- importverb::Run: get an rm-import-v1 document (IDA, Ghidra or a file), check it is THIS
// build's, apply it. Included into Cli.cpp right after import/Verb.h.

namespace importverb {

// write the embedded exporter into dir; its path
inline std::string StageScript(const std::string& dir, const std::string& name) {
    const char* t = ScriptText(name); if (!t) return "";
    std::string p = dir + "/" + name; std::ofstream f(p, std::ios::binary); f << t; return f ? p : "";
}

inline std::string DefaultIdaPython() {
    if (const char* py = getenv("REVERSEME_IDA_PYTHON"); py && *py) return py;
    if (const char* h = getenv("HOME")) { std::string v = std::string(h) + "/.cache/reverseme/idavenv/bin/python"; if (rmnames::FileExists(v)) return v; }
    return "python3";
}

// --from ida / ghidra: run the exporter, read its output. rc 0 ok.
inline int Export(const std::string& from, const std::vector<std::string>& pos, bool noCopy, const std::string& only, std::string& doc,
                  std::string& srcDesc, std::string& tmp) {
    tmp = namesverb::MakeTempDir(); if (tmp.empty()) { std::cerr << "[ERROR] mkdtemp failed\n"; return 2; }
    std::string out = tmp + "/export.json";
    if (from == "ida") {
        if (pos.size() < 2) { std::cerr << "[ERROR] import --from ida <db.i64|db.idb>\n"; return 1; }
        std::string db = pos[1];
        if (!rmnames::FileExists(db)) { std::cerr << "[ERROR] no such IDA database: " << db << "\n"; return 2; }
        std::string use = db;
        if (!noCopy) {   // idalib unpacks / repacks next to the database: only ever open a copy
            use = tmp + "/" + std::filesystem::path(db).filename().string();
            std::error_code ec; std::filesystem::copy_file(db, use, ec);
            if (ec) { std::cerr << "[ERROR] copying " << db << ": " << ec.message() << "\n"; return 2; }
        }
        std::string script = StageScript(tmp, "ida_export.py");
        std::vector<std::pair<std::string, std::string>> env;
        if (const char* idd = getenv("REVERSEME_IDADIR"); idd && *idd) env.push_back({ "IDADIR", idd });
        std::vector<std::string> args = { DefaultIdaPython(), script, use, "-o", out };
        if (!only.empty()) { args.push_back("--only"); args.push_back(only); }
        fprintf(stderr, "// running the IDA exporter (idalib) on %s\n", use.c_str());
        int rc = namesverb::RunProc(args, env);
        if (rc != 0 || !rmnames::FileExists(out)) {
            std::cerr << "[ERROR] the IDA exporter failed (exit " << rc << "). Set REVERSEME_IDA_PYTHON to a python that can `import idapro` "
                         "(pip install <IDA>/idalib/python/idapro-*.whl) and REVERSEME_IDADIR to the IDA install.\n"
                         "        No idalib? Run `reverseme import-script ida` inside the IDA GUI, then `import <module> --from file <export.json>`.\n";
            return 3; }
        srcDesc = "IDA database " + db;
    } else {
        if (pos.size() < 3) { std::cerr << "[ERROR] import --from ghidra <project.gpr|project-dir> <program>\n"; return 1; }
        std::string proj = pos[1], program = pos[2], loc, name; namespace fs = std::filesystem;
        if (proj.size() > 4 && proj.compare(proj.size() - 4, 4, ".gpr") == 0) { fs::path p(proj); loc = p.parent_path().string(); name = p.stem().string(); }
        else { std::error_code ec; std::vector<std::string> gprs;
            for (auto& e : fs::directory_iterator(proj, ec)) if (e.path().extension() == ".gpr") gprs.push_back(e.path().stem().string());
            if (gprs.size() == 1) { loc = proj; name = gprs[0]; } else { fs::path p(proj); loc = p.parent_path().string(); name = p.filename().string(); } }
        if (loc.empty()) loc = ".";
        // Ghidra refuses a project path with a dot-directory in it (~/.cache/...): reach it through a symlink
        std::string link; { std::error_code aec; loc = std::filesystem::absolute(loc, aec).string(); }
        {   bool dot = false; std::string comp;
            for (size_t i = 0; i <= loc.size(); ++i) { if (i == loc.size() || loc[i] == '/') { if (comp.size() > 1 && comp[0] == '.' && comp != "..") dot = true; comp.clear(); } else comp += loc[i]; }
            if (dot) { const char* rt = getenv("XDG_RUNTIME_DIR"); link = std::string(rt && *rt ? rt : "/tmp") + "/reverseme_ghidra_" + std::to_string((long)getpid());
                       std::error_code lec; std::filesystem::remove(link, lec); std::filesystem::create_directory_symlink(std::filesystem::absolute(loc), link, lec);
                       if (!lec) loc = link; else link.clear(); } }
        const char* gh = getenv("REVERSEME_GHIDRA_HOME"); std::string home = (gh && *gh) ? gh : "/opt/ghidra";
        std::string sdir = tmp + "/scripts"; std::error_code ec; fs::create_directories(sdir, ec);
        StageScript(sdir, "ghidra_export.java");
        std::vector<std::string> args = { home + "/support/analyzeHeadless", loc, name, "-process", program, "-noanalysis", "-readOnly",
                                          "-scriptPath", sdir, "-postScript", "ghidra_export.java", out };
        if (!only.empty()) args.push_back(only);
        fprintf(stderr, "// running Ghidra headless (read-only): project %s/%s program %s\n", loc.c_str(), name.c_str(), program.c_str());
        int rc = namesverb::RunProc(args);
        if (!link.empty()) { std::error_code lec; std::filesystem::remove(link, lec); }
        if (rc != 0 || !rmnames::FileExists(out)) {
            std::cerr << "[ERROR] the Ghidra export failed (exit " << rc << "). Is the project open in the GUI (lock)? Set REVERSEME_GHIDRA_HOME if Ghidra is not in /opt/ghidra.\n"
                         "        In the Ghidra GUI use `reverseme import-script ghidra`, then `import <module> --from file <export.json>`.\n";
            return 3; }
        srcDesc = "Ghidra project " + loc + "/" + name + " program " + program;
    }
    doc = namesverb::ReadFile(out);
    return 0;
}

} // namespace importverb
