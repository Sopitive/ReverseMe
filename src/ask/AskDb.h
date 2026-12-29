#pragma once
// ask/AskDb.h -- the `answers` table of the module database (sql/Schema.h): the result store and
// the cache. Key: (question id, question set version, question hash, rva). A re-run asks only the
// (question, function) pairs with no row; --force asks them all again and replaces the rows.
#include "ask/AskModel.h"
#include "code/CodeWrite.h"
#include "sql/Sqlite.h"
#include <set>

namespace jask {

struct AnswerRow {
    std::string qid, version, qhash, choice, model, trimmed, ts;
    uint32_t rva = 0; double prob = 0, pyes = 0, score = 0, evidence = 1.0; int tokens = 0; bool withText = false;
};

inline bool EnsureAnswersTable(rmsql::Db& db, std::string& err) {
    if (db.hasTable("answers")) return true;
    return db.exec("CREATE TABLE answers(question_id TEXT, question_set_version TEXT, qhash TEXT, rva INTEGER, choice TEXT, prob REAL, "
                   "p_yes REAL, score REAL, evidence REAL, model TEXT, input_tokens INTEGER, trimmed TEXT, with_text INTEGER, ts TEXT, "
                   "PRIMARY KEY(question_id, question_set_version, qhash, rva))", err);
}

inline std::set<uint32_t> CachedRvas(rmsql::Db& db, const Question& q, const std::string& qhash) {
    std::set<uint32_t> have; std::string e; rmsql::Stmt s;
    if (s.prepare(db.get(), "SELECT rva FROM answers WHERE question_id=?1 AND question_set_version=?2 AND qhash=?3", e)) {
        s.t(1, q.id).t(2, q.version).t(3, qhash);
        while (s.step() == SQLITE_ROW) have.insert((uint32_t)s.int64(0));
    }
    return have;
}

inline bool WriteRows(rmsql::Db& db, const std::vector<AnswerRow>& rows, std::string& err) {
    rmsql::Stmt s;
    if (!s.prepare(db.get(), "INSERT OR REPLACE INTO answers VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?)", err)) return false;
    db.exec("BEGIN", err);
    for (auto& r : rows) {
        s.t(1, r.qid).t(2, r.version).t(3, r.qhash).i(4, r.rva).t(5, r.choice).d(6, r.prob).d(7, r.pyes).d(8, r.score).d(9, r.evidence)
         .tn(10, r.model).i(11, r.tokens).tn(12, r.trimmed).i(13, r.withText ? 1 : 0).t(14, r.ts);
        if (!s.run(err)) { db.exec("ROLLBACK", err); return false; }
    }
    return db.exec("COMMIT", err);
}

// every stored answer to this question (same version and hash) for the given functions
inline std::vector<AnswerRow> LoadRows(rmsql::Db& db, const Question& q, const std::string& qhash, const std::set<uint32_t>& fns) {
    std::vector<AnswerRow> out; std::string e; rmsql::Stmt s;
    if (!s.prepare(db.get(), "SELECT rva, choice, prob, p_yes, score, evidence, model, input_tokens, trimmed, with_text, ts FROM answers "
                             "WHERE question_id=?1 AND question_set_version=?2 AND qhash=?3", e)) return out;
    s.t(1, q.id).t(2, q.version).t(3, qhash);
    while (s.step() == SQLITE_ROW) {
        AnswerRow r; r.rva = (uint32_t)s.int64(0);
        if (!fns.count(r.rva)) continue;
        r.qid = q.id; r.version = q.version; r.qhash = qhash; r.choice = s.text(1); r.prob = sqlite3_column_double(s.get(), 2);
        r.pyes = sqlite3_column_double(s.get(), 3); r.score = sqlite3_column_double(s.get(), 4); r.evidence = sqlite3_column_double(s.get(), 5);
        r.model = s.text(6); r.tokens = (int)s.int64(7); r.trimmed = s.text(8); r.withText = s.int64(9) != 0; r.ts = s.text(10);
        out.push_back(std::move(r));
    }
    return out;
}

} // namespace jask
