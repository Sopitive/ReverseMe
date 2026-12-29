#pragma once
// ClassifierVerb.h -- `reverseme classifier`: which model answers `ask`, `locate` and `classify` (Classifier.h).
//
//   reverseme classifier [status] [--json]
//   reverseme classifier use jev|ai|google|openai [--model M] [--url URL] [--key-env NAME] [--price-in $ --price-out $] [--json-object]
//   reverseme classifier test [--classifier P] [--model M]     one small made-up question (no code from any binary)
//   reverseme classifier reset                                  back to automatic
//
// Included INTO Cli.cpp next to the ai verb.
#include "Classifier.h"

namespace clfverb {

using rmjson::Value; using rmjson::Object; using rmjson::Array;

inline int Status(bool json, const std::string& flag = "", const std::string& model = "") {
    clf::Backend b; std::string err;
    bool resolved = clf::Resolve(flag, model, false, b, err);
    clf::Backend b2; std::string credErr; bool ready = resolved && clf::Resolve(flag, model, true, b2, credErr);
    if (json) {
        Object o; o["provider"] = Value(b.kind); o["model"] = Value(b.model); o["label"] = Value(b.label()); o["from"] = Value(b.from);
        o["ready"] = Value(ready); if (!ready) o["problem"] = Value(resolved ? credErr : err); o["config"] = Value(clf::ConfigPath());
        if (resolved) o["describe"] = Value(b.describe());
        printf("%s\n", rmjson::Dump(Value(o)).c_str()); return 0;
    }
    if (!resolved) { printf("classifier   not usable: %s\n", err.c_str()); return 2; }
    printf("classifier   %s\n", b.describe().c_str());
    printf("chosen by    %s\n", b.from.c_str());
    printf("tags by      %s   (written by `ask --apply` / `classify --apply`)\n", b.label().c_str());
    if (!b.keySource.empty()) printf("key from     %s\n", b.keySource.c_str());
    printf("status       %s\n", ready ? "ready" : ("not ready: " + credErr).c_str());
    printf("\nused by      ask, locate, classify. Change: reverseme classifier use jev|ai|google|openai ...; one run: --classifier P[:model]\n");
    if (b.isLlm()) printf("note         an LLM's stated confidence is not a calibrated probability like Jev's; the thresholds were tuned on Jev.\n");
    return 0;
}

inline int Use(int argc, char** argv) {
    if (argc < 4) { std::cerr << "usage: reverseme classifier use jev|ai|google|openai [--model M] [--url URL] [--key-env NAME] [--price-in $ --price-out $] [--json-object]\n"; return rmhelp::UsageHint("classifier"); }
    std::string kind = argv[3];
    if (kind == "reverseme" || kind == "gateway" || kind == "claude" || kind == "anthropic") kind = "ai";
    if (kind == "local" || kind == "llm") kind = "openai";
    if (kind == "gemini") kind = "google";
    if (kind != "jev" && kind != "ai" && kind != "google" && kind != "openai") { std::cerr << "[ERROR] classifier: unknown provider '" << kind << "' (jev | ai | google | openai)\n"; return 2; }
    Object c; c["provider"] = Value(kind);
    for (int i = 4; i < argc; ++i) {
        std::string a = argv[i]; auto nx = [&]() -> std::string { return i + 1 < argc ? argv[++i] : ""; };
        if (a == "--model") c["model"] = Value(nx());
        else if (a == "--url") c["url"] = Value(nx());
        else if (a == "--key-env") c["key_env"] = Value(nx());
        else if (a == "--price-in") c["price_in"] = Value(atof(nx().c_str()));
        else if (a == "--price-out") c["price_out"] = Value(atof(nx().c_str()));
        else if (a == "--json-object") c["json"] = Value("object");
        else { std::cerr << "[ERROR] classifier use: unknown option " << a << "\n"; return 2; }
    }
    if (kind == "openai" && !c.count("url")) { std::cerr << "[ERROR] classifier use openai: give --url (for example http://127.0.0.1:8080/v1 for llama.cpp, http://127.0.0.1:11434/v1 for Ollama)\n"; return 2; }
    if (kind == "openai" && !c.count("model")) { std::cerr << "[ERROR] classifier use openai: give --model (the name the endpoint knows the model by)\n"; return 2; }
    if (c.count("key_env") && c["key_env"].str().find_first_of(" =$") != std::string::npos) { std::cerr << "[ERROR] --key-env takes the NAME of an environment variable holding the key, not the key itself\n"; return 2; }
    if (!clf::SaveConfig(Value(c))) { std::cerr << "[ERROR] cannot write " << clf::ConfigPath() << "\n"; return 3; }
    printf("saved %s\n", clf::ConfigPath().c_str());
    return Status(false);
}

inline int Test(const std::string& flag, const std::string& model) {
    clf::Backend b; std::string err;
    if (!clf::Resolve(flag, model, true, b, err)) { std::cerr << "[ERROR] classifier: " << err << "\n"; return 2; }
    // a made-up digest: nothing from any binary leaves the computer
    Value state; std::string e;
    rmjson::Parse(R"J({"name":"sub_140001000","strings":["config.ini","rb","failed to open %s"],"calls":["fopen","fread","fclose","sscanf"],"size":212})J", state, e);
    Object crit; crit["io-file"] = Value("Reads or writes files."); crit["math"] = Value("Numeric routines with no I/O."); crit["other"] = Value("Anything else.");
    Object q; q["type"] = "choice"; q["instructions"] = Value("What is this function mainly for?"); q["criteria"] = Value(crit);
    Object n; n["type"] = "noul"; n["instructions"] = Value("Does this function read a configuration file?");
    Object nc; nc["true"] = Value("It opens and reads a configuration file."); nc["false"] = Value("Anything else."); n["criteria"] = Value(nc);
    Object qs; qs["domain"] = Value(q); qs["reads-config"] = Value(n);
    printf("// classifier test: %s -- one made-up function, no code from any binary\n", b.describe().c_str());
    jev::Result r = clf::Ask(b, state, Value(qs), 2);
    if (!r.err.empty()) { printf("FAILED: %s\n", r.err.c_str()); return 3; }
    if (r.status != 200) { printf("FAILED: HTTP %d: %s\n", r.status, r.body.substr(0, 400).c_str()); return 3; }
    jevc::Classification c; if (!jevc::ParseAnswers(r.body, c, err)) { printf("FAILED: %s\n", err.c_str()); return 3; }
    for (auto& a : c.answers) {
        if (a.type == "choice") printf("  %-14s %s (confidence %.2f)\n", a.id.c_str(), a.choice.c_str(), a.confidence);
        else if (a.type == "noul") printf("  %-14s %.2f\n", a.id.c_str(), a.noul);
    }
    printf("ok in %.1f s, %d input tokens (expected: io-file, and a high reads-config)\n", r.seconds, c.inputTokens);
    return 0;
}

inline int Run(int argc, char** argv) {
    std::string sub = argc >= 3 ? argv[2] : "status";
    bool json = false; std::string flag, model;
    for (int i = 2; i < argc; ++i) {
        std::string a = argv[i];
        if (a == "--json") json = true;
        else if (a == "--classifier" && i + 1 < argc) flag = argv[++i];
        else if (a == "--model" && i + 1 < argc && sub != "use") model = argv[++i];
    }
    if (sub == "status" || sub == "--json" || sub == "--classifier") return Status(json, flag, model);
    if (sub == "use") return Use(argc, argv);
    if (sub == "test") return Test(flag, model);
    if (sub == "reset") {
        std::error_code ec; std::filesystem::remove(clf::ConfigPath(), ec);
        printf("removed %s: the classifier is chosen automatically again\n", clf::ConfigPath().c_str());
        return Status(false);
    }
    std::cerr << "usage: reverseme classifier [status|use|test|reset] (reverseme help classifier)\n";
    return rmhelp::UsageHint("classifier");
}

} // namespace clfverb
