#pragma once
// ask/AskModel.h -- from a Question to the request Jev gets, the cache key, and user-supplied
// questions (--question-text, questions.json). The wording itself lives in AskQuestions.h.
#include "ask/AskQuestions.h"
#include "sha256.h"
#include <algorithm>
#include <fstream>

namespace jask {

inline std::string Slug(const std::string& s) {
    std::string o; bool dash = false;
    for (char c : s) {
        if (isalnum((unsigned char)c)) { o += (char)tolower((unsigned char)c); dash = false; }
        else if (!dash && !o.empty()) { o += '-'; dash = true; }
        if (o.size() >= 40) break;
    }
    while (!o.empty() && o.back() == '-') o.pop_back();
    return o;
}

inline std::string EvidenceId(const Question& q) { return q.id + "_evidence"; }

// What a changed question must change: id, wording, options, definitions, and whether the decompiled
// C went with the digest. Cached answers are only reused under an identical hash (and set version).
inline std::string QHash(const Question& q, bool withText, const std::string& classifier = "") {
    std::string k = q.id + "\n" + q.text + "\n" + (withText ? "text" : "digest") + "\n";
    if (!classifier.empty() && classifier.compare(0, 4, "jev:") != 0) k += "classifier=" + classifier + "\n";
    for (auto& o : q.options) { auto it = q.criteria.find(o); k += o + "=" + (it == q.criteria.end() ? "" : it->second) + "\n"; }
    return rm_sha256_hex(k.data(), k.size()).substr(0, 12);
}

inline rmjson::Value EvidenceQuestion(const Question& q) {
    using rmjson::Value; using rmjson::Object; rmjson::Array lv;
    lv.push_back(Value("Almost none: nothing in the state bears on this question; any answer would be speculation."));
    lv.push_back(Value("Partial: some relevant operations are visible, but the decisive part is hidden behind unidentified callees or truncated."));
    lv.push_back(Value("Strong: the operations the question is about, and the checks or handlers around them, are plainly visible."));
    Object e; e["type"] = Value("score");
    e["instructions"] = Value("How much of the state bears on this question: \"" + q.title + "\"? Rate the EVIDENCE the digest contains, not your confidence in any answer.");
    e["criteria"] = Value(lv);
    return Value(e);
}

// The `questions` object of one request: each question plus its evidence score.
inline rmjson::Value RequestQuestions(const std::vector<const Question*>& qs) {
    using rmjson::Value; using rmjson::Object;
    Object all;
    for (const Question* q : qs) {
        Object c; for (auto& o : q->options) { auto it = q->criteria.find(o); c[o] = Value(it == q->criteria.end() ? "The answer is " + o + "." : it->second); }
        Object x; x["type"] = Value("choice"); x["instructions"] = Value(q->text); x["criteria"] = Value(c);
        all[q->id] = Value(x);
        all[EvidenceId(*q)] = EvidenceQuestion(*q);
    }
    return Value(all);
}

// --question-text "..." --options a,b,c [--criteria a=...]: a one-off question
inline Question CustomQuestion(const std::string& text, const std::string& id, const std::vector<std::string>& options,
                               const std::vector<std::string>& criteriaArgs) {
    Question q; q.text = std::string(kStatePreface) + text;
    q.id = id.empty() ? Slug(text) : id; if (q.id.empty()) q.id = "custom";
    q.group = "custom"; q.title = text.size() > 90 ? text.substr(0, 87) + "..." : text; q.version = "custom";
    q.options = options.empty() ? std::vector<std::string>{ "yes", "no", "unclear" } : options;
    for (auto& o : q.options) {
        if (o == "yes") q.criteria[o] = "The answer to the question is yes for this function.";
        else if (o == "no") q.criteria[o] = "The answer to the question is no for this function.";
        else if (o == "unclear") q.criteria[o] = kUnclearDef;
        else q.criteria[o] = "The best answer is: " + o + ".";
    }
    for (auto& c : criteriaArgs) { size_t eq = c.find('='); if (eq != std::string::npos && eq > 0) q.criteria[c.substr(0, eq)] = c.substr(eq + 1); }
    return q;
}

// questions.json: {"version": "...", "questions": [ {"id", "text", "options"?, "criteria"?, "tag"?, "title"?, "wants_text"?} ]}
// or a bare array of those objects, or {"<id>": {...}}.
inline bool LoadQuestionsFile(const std::string& path, std::vector<Question>& out, std::string& err) {
    std::ifstream f(path, std::ios::binary); if (!f) { err = "cannot read " + path; return false; }
    std::string t((std::istreambuf_iterator<char>(f)), std::istreambuf_iterator<char>());
    rmjson::Value v; std::string pe; if (!rmjson::Parse(t, v, pe)) { err = path + ": " + pe; return false; }
    std::string version = "custom";
    rmjson::Array items;
    if (v.isArr()) items = v.a;
    else if (v.isObj() && v.has("questions") && v["questions"].isArr()) { items = v["questions"].a; if (v["version"].isStr()) version = v["version"].s; }
    else if (v.isObj()) for (auto& kv : v.o) { rmjson::Value e = kv.second; if (e.isObj() && !e.has("id")) e.o["id"] = rmjson::Value(kv.first); items.push_back(e); }
    if (items.empty()) { err = path + ": no questions (expected {\"questions\":[{\"id\":..,\"text\":..}]})"; return false; }
    for (size_t i = 0; i < items.size(); ++i) {
        const rmjson::Value& e = items[i];
        if (!e.isObj() || !e["text"].isStr() || e["text"].s.empty()) { err = path + ": question " + std::to_string(i + 1) + " has no \"text\""; return false; }
        std::vector<std::string> opts, crit;
        if (e["options"].isArr()) for (auto& o : e["options"].a) if (o.isStr()) opts.push_back(o.s);
        if (e["criteria"].isObj()) for (auto& kv : e["criteria"].o) if (kv.second.isStr()) crit.push_back(kv.first + "=" + kv.second.s);
        Question q = CustomQuestion(e["text"].s, e["id"].str(), opts, crit);
        q.version = version; if (e["tag"].isStr()) q.tag = e["tag"].s; if (e["title"].isStr()) q.title = e["title"].s;
        q.wantsText = e["wants_text"].boolean(false); q.hint = e["hint"].str();
        for (auto& o : q.options) if (o.empty() || o.find_first_of(" \t,") != std::string::npos) { err = path + ": option '" + o + "' of " + q.id + " must be one word"; return false; }
        out.push_back(std::move(q));
    }
    return true;
}

} // namespace jask
