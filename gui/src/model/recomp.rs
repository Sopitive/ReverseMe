//! Recompile results: which functions of a module recompile to a STABLE function and which need a person.
//!
//! A function's recompile is stable when it is
//!   - byte-exact with the original (outside relocation fields),
//!   - the same instructions with only the registers chosen differently (`bytecmp` `regs_only`),
//!   - different instructions that `behavecmp` ran side by side with the original and found behaving the same
//!     (`behave: "ok"`: at least 4 compared worlds and half of the original's instructions run; a `"partial"` pass is
//!     not stable), or
//!   - verified by the user after a manual review (a grade on the C text it was given for; a grade on older C is stale).
//! Everything else needs review: different code, a compile failure, a function still kept as the original machine code
//! (`emit --bytes`), or left out of the C. A behavecmp `"differs"` puts the function first in the review queue.
//!
//! Inputs, all inside one decompile / emit folder (docs/EMIT.md): `status.jsonl` (every decompiled function), `rows.json`
//! (`reverseme bytecmp`, here or in `build/`), `bytes.json` + `externs.h` (kept as bytes / left out), `compile.jsonl` or
//! `build/excluded.txt` (compile failures), `fn/<RVA>.c` (the C each grade is tied to), and `recompile_grades.json` (the grades).
use super::diff::{eq_kind, EqKind, EquivSet};
use serde_json::Value;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// What the build says about a function.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Auto {
    /// Byte-identical outside the fields relocations patch.
    Exact,
    /// Same instructions, only register choice differs.
    Regs,
    /// Different code, but run against the original on seeded inputs it does the same thing (`reverseme behavecmp`).
    Behaves,
    /// Compiled, but to different code.
    Differs,
    /// The C did not compile (or the compiler dropped it).
    NoCompile,
    /// Still the original machine code (`emit --bytes*`): no C rebuild of it yet.
    KeptBytes,
    /// Left out of the C for another reason (assembly-only, a thunk the linker makes ...).
    LeftOut,
    /// Decompiled, but no compiled object for it was compared.
    NotBuilt,
}

impl Auto {
    pub fn label(self) -> &'static str {
        match self {
            Auto::Exact => "Byte-exact",
            Auto::Regs => "Registers only",
            Auto::Behaves => "Behaves the same",
            Auto::Differs => "Different code",
            Auto::NoCompile => "Does not compile",
            Auto::KeptBytes => "Original bytes",
            Auto::LeftOut => "Left out",
            Auto::NotBuilt => "Not built",
        }
    }
    pub fn help(self) -> &'static str {
        match self {
            Auto::Exact => "The recompiled function is byte-for-byte the original (relocated addresses aside).",
            Auto::Regs => "The same instructions as the original; only which registers hold the values differs.",
            Auto::Behaves => "Different instructions, but run side by side with the original on seeded inputs it returns the same value, makes the same calls with the same arguments and writes the same memory.",
            Auto::Differs => "Compiles, but to different instructions: read it against the original before trusting it.",
            Auto::NoCompile => "The C did not compile, or the compiler dropped the function.",
            Auto::KeptBytes => "This build keeps the original machine code for it: it has no working C rebuild yet.",
            Auto::LeftOut => "Not emitted as C (assembly-only, a linker-made thunk, ...).",
            Auto::NotBuilt => "Decompiled, but no compiled object of it was compared.",
        }
    }
    /// Is there C of it to change? (not kept as bytes, nor left out)
    pub fn has_c(self) -> bool {
        !matches!(self, Auto::KeptBytes | Auto::LeftOut)
    }
    pub fn stable(self) -> bool {
        matches!(self, Auto::Exact | Auto::Regs | Auto::Behaves)
    }
}

/// The user's verdict after reviewing a function.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Grade {
    /// Reviewed: the recompile is right as it is.
    Verified,
    /// Reviewed: wrong, needs fixing.
    NeedsFix,
}

impl Grade {
    pub fn key(self) -> &'static str {
        match self { Grade::Verified => "verified", Grade::NeedsFix => "needs-fix" }
    }
    pub fn from_key(s: &str) -> Option<Grade> {
        match s { "verified" => Some(Grade::Verified), "needs-fix" => Some(Grade::NeedsFix), _ => None }
    }
}

#[derive(Clone, Debug)]
pub struct GradeRec {
    pub grade: Grade,
    pub note: String,
    /// Hash of the C the grade was given for (`fn/<RVA>.c`); another hash now = the grade is stale.
    pub c_hash: String,
    pub at: String,
}

/// Where a function stands overall.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Verdict {
    Stable,
    Review,
}

/// A function's place in a library's published source.
#[derive(Clone, Debug, PartialEq)]
pub struct LibSource {
    /// "OpenSSL 1.0.2j"
    pub lib: String,
    pub file: String,
    pub symbol: String,
    /// Other functions of the library with the very same code: it could be any of them.
    pub also: Vec<String>,
    /// "cl 14.0 /O2 /Gs0"
    pub built: String,
    /// Compiling it gives the original's bytes (relocations aside). false: this is where it belongs, but the bytes differ.
    pub exact: bool,
}

/// `<dir>/library/matches.jsonl`, by rva.
pub fn library_matches(dir: &Path, image_base: u64) -> HashMap<u64, LibSource> {
    let t = std::fs::read_to_string(dir.join("library").join("matches.jsonl")).unwrap_or_default();
    t.lines().filter_map(|l| {
        let v: Value = serde_json::from_str(l).ok()?;
        let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
        Some((num(&v["va"])?.checked_sub(image_base)?, LibSource { lib: format!("{} {}", s("lib"), s("version")).trim().to_string(), file: s("file"), symbol: s("symbol"), also: v["also"].as_array().into_iter().flatten().filter_map(|x| x.as_str().map(String::from)).collect(), built: if s("toolset").is_empty() { "your built library".into() } else { format!("cl {} {}", s("toolset"), s("flags")) }, exact: v["exact"].as_bool().unwrap_or(false) }))
    }).collect()
}

#[derive(Clone, Debug)]
pub struct Row {
    pub rva: u64,
    pub name: String,
    /// Bytes of the original function.
    pub size: u64,
    /// Bytes of the recompiled function (0: none).
    pub new_size: u64,
    pub auto: Auto,
    /// Instruction-sequence similarity 0..1 (`bytecmp` sim), when compiled.
    pub sim: Option<f32>,
    /// Behaviour class from `equiv.py` (raw class), when loaded.
    pub eq: Option<Box<str>>,
    pub grade: Option<GradeRec>,
    /// The grade was given for other C than the current one.
    pub stale: bool,
    pub c_hash: String,
    /// Why it was left out / kept as bytes / failed, when known.
    pub why: String,
    /// The published library source this function was built from, when it was found (`sdk match`).
    pub lib: Option<Box<LibSource>>,
}

impl Row {
    /// A valid (not stale) user grade.
    pub fn live_grade(&self) -> Option<Grade> {
        self.grade.as_ref().filter(|_| !self.stale).map(|g| g.grade)
    }
    pub fn verdict(&self) -> Verdict {
        match self.live_grade() {
            Some(Grade::Verified) => Verdict::Stable,
            Some(Grade::NeedsFix) => Verdict::Review,
            None if self.auto.stable() => Verdict::Stable,
            None => Verdict::Review,
        }
    }
    pub fn eq_kind(&self) -> Option<EqKind> {
        self.eq.as_deref().map(eq_kind)
    }
    /// The behaviour check saw it do something else than the original: wrong, not just unproven.
    pub fn proven_wrong(&self) -> bool {
        self.eq_kind() == Some(EqKind::Divergent) || (self.auto == Auto::Differs && self.why.starts_with(WRONG))
    }
    /// Review-queue order: lower first. Proven wrong (the smallest first: the quickest to understand), then what the user
    /// flagged, then build failures, then the least similar code, bigger functions first. `reverseme todo` lists the same way.
    pub fn priority(&self) -> (u8, u32, std::cmp::Reverse<u64>) {
        if self.proven_wrong() { return (0, self.size as u32, std::cmp::Reverse(0)); }
        let g = if self.live_grade() == Some(Grade::NeedsFix) {
            1
        } else {
            match self.auto { Auto::NoCompile => 2, Auto::Differs => 3, Auto::NotBuilt => 4, Auto::KeptBytes => 5, Auto::LeftOut => 6, _ => 7 }
        };
        (g, (self.sim.unwrap_or(0.0) * 1000.0) as u32, std::cmp::Reverse(self.size))
    }
}

/// The headline numbers.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct Stats {
    pub total: usize,
    pub stable: usize,
    pub review: usize,
    pub exact: usize,
    pub regs: usize,
    pub verified: usize,
    pub needs_fix: usize,
    pub stale: usize,
    pub differs: usize,
    pub behaves: usize,
    pub no_compile: usize,
    pub kept_bytes: usize,
    pub left_out: usize,
    pub not_built: usize,
    pub divergent: usize,
    pub bytes_total: u64,
    pub bytes_stable: u64,
}

impl Stats {
    pub fn pct_stable(&self) -> f32 {
        if self.total == 0 { 0.0 } else { self.stable as f32 * 100.0 / self.total as f32 }
    }
    pub fn pct_stable_bytes(&self) -> f32 {
        if self.bytes_total == 0 { 0.0 } else { self.bytes_stable as f32 * 100.0 / self.bytes_total as f32 }
    }
}

pub fn stats(rows: &[Row]) -> Stats {
    let mut s = Stats { total: rows.len(), ..Default::default() };
    for r in rows {
        s.bytes_total += r.size;
        let stable = r.verdict() == Verdict::Stable;
        if stable { s.stable += 1; s.bytes_stable += r.size; } else { s.review += 1; }
        match r.auto {
            Auto::Exact => s.exact += 1,
            Auto::Regs => s.regs += 1,
            Auto::Behaves => s.behaves += 1,
            Auto::Differs => s.differs += 1,
            Auto::NoCompile => s.no_compile += 1,
            Auto::KeptBytes => s.kept_bytes += 1,
            Auto::LeftOut => s.left_out += 1,
            Auto::NotBuilt => s.not_built += 1,
        }
        match r.live_grade() {
            Some(Grade::Verified) if !r.auto.stable() => s.verified += 1,
            Some(Grade::NeedsFix) => s.needs_fix += 1,
            _ => {}
        }
        if r.stale { s.stale += 1; }
        if r.eq_kind() == Some(EqKind::Divergent) { s.divergent += 1; }
    }
    s
}

const WRONG: &str = "behaves differently";

/// A compared function's result: byte-exact (relocations aside), registers-only, and the behaviour check's class
/// (`ok` / `partial` / `differs` / `uncheckable`, "" = not run) with its reason. The second value says where to look.
pub fn classify(exact: bool, regs: bool, behave: &str, behave_why: &str) -> (Auto, String) {
    let auto = if exact { Auto::Exact } else if regs { Auto::Regs } else if behave == "ok" { Auto::Behaves } else { Auto::Differs };
    // the first difference the behaviour check saw (or why it could not run) says where to look
    let why = if auto == Auto::Differs && !behave.is_empty() {
        match behave {
            "differs" => format!("{WRONG}: {behave_why}"),
            "partial" => format!("behaves the same as far as it ran, but too little of it ran to trust ({behave_why})"),
            _ => format!("behaviour not checked: {behave_why}"),
        }
    } else {
        String::new()
    };
    (auto, why)
}

/// 64-bit FNV-1a of a function's C text, as hex: what a grade is tied to.
pub fn c_hash(text: &str) -> String {
    let mut h: u64 = 0xcbf29ce484222325;
    for b in text.as_bytes() {
        h ^= *b as u64;
        h = h.wrapping_mul(0x100000001b3);
    }
    format!("{h:016x}")
}

fn num(v: &Value) -> Option<u64> {
    if let Some(n) = v.as_u64() { return Some(n); }
    let s = v.as_str()?;
    let s = s.trim();
    let h = s.strip_prefix("0x").or_else(|| s.strip_prefix("0X"));
    match h { Some(h) => u64::from_str_radix(h, 16).ok(), None => u64::from_str_radix(s, 16).ok() }
}

/// Where the byte comparison of a folder is, if anywhere.
pub fn find_rows(dir: &Path) -> Option<PathBuf> {
    let cands = [dir.join("rows.json"), dir.join("build").join("rows.json"), dir.join("lbuild").join("rows.json")];
    if let Some(p) = cands.iter().find(|p| p.is_file()) { return Some(p.clone()); }
    // `bytecmp` writes next to the object folder: a sibling build folder of the tree
    let parent = dir.parent()?;
    for name in ["build", "lbuild"] {
        let p = parent.join(name).join("rows.json");
        if p.is_file() { return Some(p); }
    }
    None
}

/// Everything known about a folder's recompile, before the user's grades.
pub struct Inputs {
    pub dir: PathBuf,
    pub rows_path: Option<PathBuf>,
    pub rows: Vec<Row>,
    pub notes: Vec<String>,
}

/// Read a decompile / emit folder. `image_base` turns the VAs of `rows.json` / `externs.h` into RVAs; `names` gives each
/// function its current name (rva -> name, from the open module).
pub fn load(dir: &Path, rows_override: Option<&Path>, image_base: u64, names: &dyn Fn(u64) -> Option<(String, u64)>) -> Result<Inputs, String> {
    let mut notes = vec![];
    // 1. the universe: every function the folder decompiled
    let mut rows: HashMap<u64, Row> = HashMap::new();
    let mk = |rva: u64, names: &dyn Fn(u64) -> Option<(String, u64)>| {
        let (name, size) = names(rva).unwrap_or_else(|| (format!("sub_{:X}", image_base + rva), 0));
        Row { rva, name, size, new_size: 0, auto: Auto::NotBuilt, sim: None, eq: None, grade: None, stale: false, c_hash: String::new(), why: String::new(), lib: None }
    };
    if let Ok(t) = std::fs::read_to_string(dir.join("status.jsonl")) {
        for line in t.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            let Some(rva) = num(&v["rva"]) else { continue };
            let mut r = mk(rva, names);
            if v["status"].as_str().is_some_and(|s| s != "ok") {
                r.auto = Auto::NoCompile;
                r.why = format!("decompile: {}", v["err"].as_str().unwrap_or(v["status"].as_str().unwrap_or("")));
            }
            rows.insert(rva, r);
        }
    } else {
        notes.push("no status.jsonl here: only the compared functions are listed (is this a decompile-all / emit folder?)".into());
    }
    // 2. left out / kept as bytes (externs.h comments name each with its reason)
    if let Ok(t) = std::fs::read_to_string(dir.join("externs.h")) {
        for line in t.lines() {
            let Some(rest) = line.strip_prefix("/* not emitted") else { continue };
            let rest = rest.trim_start_matches(" (MSVC)").trim_start_matches(':').trim();
            let Some(va) = rest.split_whitespace().next().and_then(|w| u64::from_str_radix(w.trim_start_matches("0x"), 16).ok()) else { continue };
            let rva = va.wrapping_sub(image_base);
            let why = rest.split_once(" -- ").map(|(_, w)| w.trim_end_matches("*/").trim().to_string()).unwrap_or_default();
            if why.contains(": part of the C of ") { rows.remove(&rva); continue; }   // no function of its own any more: its function's row covers it
            let r = rows.entry(rva).or_insert_with(|| mk(rva, names));
            r.auto = if why.contains("original machine code") || why.contains("bytes.S") { Auto::KeptBytes } else { Auto::LeftOut };
            r.why = why;
        }
    }
    if let Ok(t) = std::fs::read_to_string(dir.join("bytes.json")) {
        if let Ok(v) = serde_json::from_str::<Value>(&t) {
            for b in v["blobs"].as_array().into_iter().flatten() {
                let Some(rva) = num(&b["rva"]) else { continue };
                let r = rows.entry(rva).or_insert_with(|| mk(rva, names));
                r.auto = Auto::KeptBytes;
                if r.why.is_empty() {
                    r.why = format!("kept as original bytes: {}", b["why"].as_array().map(|w| w.iter().filter_map(|x| x.as_str()).collect::<Vec<_>>().join(", ")).unwrap_or_default());
                }
            }
        }
    }
    // 3. compile failures
    if let Ok(t) = std::fs::read_to_string(dir.join("compile.jsonl")) {
        for line in t.lines() {
            let Ok(v) = serde_json::from_str::<Value>(line) else { continue };
            if v["ok"].as_bool() != Some(false) { continue }
            let Some(rva) = num(&v["rva"]) else { continue };
            let r = rows.entry(rva).or_insert_with(|| mk(rva, names));
            if !matches!(r.auto, Auto::KeptBytes | Auto::LeftOut) {
                r.auto = Auto::NoCompile;
                r.why = format!("compile: {}", v["first"].as_str().unwrap_or(""));
            }
        }
    }
    for ex in [dir.join("build").join("excluded.txt"), dir.parent().map(|p| p.join("build").join("excluded.txt")).unwrap_or_default()] {
        let Ok(t) = std::fs::read_to_string(&ex) else { continue };
        for w in t.split_whitespace() {
            let Ok(va) = u64::from_str_radix(w.trim_start_matches("0x"), 16) else { continue };
            let rva = va.wrapping_sub(image_base);
            let r = rows.entry(rva).or_insert_with(|| mk(rva, names));
            if !matches!(r.auto, Auto::KeptBytes | Auto::LeftOut) {
                r.auto = Auto::NoCompile;
                r.why = "the compiler dropped it (build excluded.txt)".into();
            }
        }
        break;
    }
    // 4. the byte comparison
    let rows_path = rows_override.map(Path::to_path_buf).or_else(|| find_rows(dir));
    match &rows_path {
        Some(p) => {
            let t = std::fs::read_to_string(p).map_err(|e| format!("{}: {e}", p.display()))?;
            let v: Value = serde_json::from_str(&t).map_err(|e| format!("{}: not bytecmp rows ({e})", p.display()))?;
            let arr = v.as_array().ok_or_else(|| format!("{}: not bytecmp rows (want a JSON array)", p.display()))?;
            let mut no_regs = false;
            for x in arr {
                let Some(va) = num(&x["va"]) else { continue };
                let rva = va.wrapping_sub(image_base);
                let r = rows.entry(rva).or_insert_with(|| mk(rva, names));
                if matches!(r.auto, Auto::KeptBytes | Auto::LeftOut) { continue; }   // the object holds a stand-in, not its C
                r.new_size = num(&x["new"]).unwrap_or(0);
                if r.size == 0 { r.size = num(&x["orig"]).unwrap_or(0); }
                r.sim = x["sim"].as_f64().map(|s| s as f32);
                let exact = x["exact_reloc"].as_bool().unwrap_or(false) || x["exact"].as_bool().unwrap_or(false);
                let regs = match x.get("regs_only").and_then(|v| v.as_bool()) { Some(b) => b, None if exact => true, None => { no_regs = true; false } };
                let behave = x.get("behave").and_then(|v| v.as_str()).unwrap_or("");
                let w = x.get("behave_why").and_then(|v| v.as_str()).unwrap_or("");
                (r.auto, r.why) = classify(exact, regs, behave, w);
                // a one-function recheck (after an auto-fix or a hand edit) whose C did not compile
                if x.get("recheck").and_then(|v| v.as_str()) == Some("compile-error") {
                    r.auto = Auto::NoCompile;
                    r.why = "compile: the C did not compile when this function was last rechecked".into();
                }
            }
            if no_regs {
                notes.push("the registers-only check did not run (rows from an older version: run the comparison again)".into());
            }
        }
        None => notes.push("no byte comparison (rows.json) found: compile the folder and run `reverseme bytecmp`, or choose rows.json".into()),
    }
    // the library source found for it: the same bytes from the code it was really built from
    for (rva, lib) in library_matches(dir, image_base) {
        let r = rows.entry(rva).or_insert_with(|| mk(rva, names));
        if lib.exact {
            r.auto = Auto::Exact;
            r.sim = Some(1.0);
            r.why = String::new();
        }
        r.lib = Some(Box::new(lib));
    }
    // 5. the C each function has now (grades are tied to it)
    for r in rows.values_mut() {
        if let Ok(t) = std::fs::read_to_string(dir.join("fn").join(format!("{:08X}.c", r.rva))) {
            r.c_hash = c_hash(&t);
        }
    }
    let mut rows: Vec<Row> = rows.into_values().collect();
    rows.sort_by_key(|r| r.rva);
    Ok(Inputs { dir: dir.to_path_buf(), rows_path, rows, notes })
}

pub fn grades_path(dir: &Path) -> PathBuf {
    dir.join("recompile_grades.json")
}

pub fn read_grades(dir: &Path) -> HashMap<u64, GradeRec> {
    let mut out = HashMap::new();
    let Ok(t) = std::fs::read_to_string(grades_path(dir)) else { return out };
    let Ok(v) = serde_json::from_str::<Value>(&t) else { return out };
    for (k, g) in v.as_object().into_iter().flatten() {
        let Ok(rva) = u64::from_str_radix(k.trim_start_matches("0x"), 16) else { continue };
        let Some(grade) = g["grade"].as_str().and_then(Grade::from_key) else { continue };
        out.insert(rva, GradeRec { grade, note: g["note"].as_str().unwrap_or("").into(), c_hash: g["c_hash"].as_str().unwrap_or("").into(), at: g["at"].as_str().unwrap_or("").into() });
    }
    out
}

/// Write all grades (temp file + rename, so a crash never leaves half a file).
pub fn write_grades(dir: &Path, grades: &HashMap<u64, GradeRec>) -> Result<(), String> {
    let mut m = serde_json::Map::new();
    let mut keys: Vec<_> = grades.keys().copied().collect();
    keys.sort();
    for k in keys {
        let g = &grades[&k];
        m.insert(format!("0x{k:X}"), serde_json::json!({ "grade": g.grade.key(), "note": g.note, "c_hash": g.c_hash, "at": g.at }));
    }
    let text = serde_json::to_string_pretty(&Value::Object(m)).map_err(|e| e.to_string())?;
    let p = grades_path(dir);
    let tmp = p.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, &p).map_err(|e| format!("{}: {e}", p.display()))
}

/// Attach grades (marking those given for other C stale) and behaviour classes.
pub fn merge(rows: &mut [Row], grades: &HashMap<u64, GradeRec>, equiv: Option<&EquivSet>) {
    for r in rows.iter_mut() {
        r.grade = grades.get(&r.rva).cloned();
        r.stale = r.grade.as_ref().is_some_and(|g| !g.c_hash.is_empty() && !r.c_hash.is_empty() && g.c_hash != r.c_hash);
        r.eq = equiv.and_then(|e| e.rows.get(&r.rva)).map(|e| e.cls.clone());
    }
}

/// Which rows a view shows.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum View {
    Review,
    Stable,
    All,
}

/// Rows of a view, filtered by text (name or address) and an optional build class, in display order.
pub fn select(rows: &[Row], view: View, only: Option<Auto>, text: &str, image_base: u64) -> Vec<usize> {
    let t = text.trim().to_lowercase();
    let mut v: Vec<usize> = (0..rows.len())
        .filter(|&i| {
            let r = &rows[i];
            let ok_view = match view { View::Review => r.verdict() == Verdict::Review, View::Stable => r.verdict() == Verdict::Stable, View::All => true };
            ok_view && only.is_none_or(|a| r.auto == a)
                && (t.is_empty() || r.name.to_lowercase().contains(&t) || format!("{:x}", image_base + r.rva).contains(t.trim_start_matches("0x")))
        })
        .collect();
    match view {
        View::Review => v.sort_by_key(|&i| rows[i].priority()),
        _ => v.sort_by_key(|&i| rows[i].rva),
    }
    v
}

#[cfg(test)]
mod tests {
    use super::*;

    fn row(rva: u64, auto: Auto) -> Row {
        Row { rva, name: format!("f{rva:x}"), size: 10, new_size: 10, auto, sim: Some(0.5), eq: None, grade: None, stale: false, lib: None, c_hash: "h".into(), why: String::new() }
    }

    #[test]
    fn stable_means_exact_registers_or_verified() {
        let mut v = vec![row(1, Auto::Exact), row(2, Auto::Regs), row(3, Auto::Differs), row(4, Auto::NoCompile), row(5, Auto::KeptBytes)];
        let s = stats(&v);
        assert_eq!((s.total, s.stable, s.review), (5, 2, 3));
        // a verified review makes a different-code function stable; a needs-fix flag keeps it in review
        let mut g = HashMap::new();
        g.insert(3, GradeRec { grade: Grade::Verified, note: String::new(), c_hash: "h".into(), at: String::new() });
        g.insert(1, GradeRec { grade: Grade::NeedsFix, note: String::new(), c_hash: "h".into(), at: String::new() });
        merge(&mut v, &g, None);
        let s = stats(&v);
        assert_eq!((s.stable, s.verified, s.needs_fix), (2, 1, 1), "verified 3 counts, flagged-exact 1 does not");
        assert!((s.pct_stable() - 40.0).abs() < 0.01);
    }

    #[test]
    fn a_grade_on_other_c_is_stale_and_does_not_count() {
        let mut v = vec![row(3, Auto::Differs)];
        let mut g = HashMap::new();
        g.insert(3, GradeRec { grade: Grade::Verified, note: String::new(), c_hash: "old".into(), at: String::new() });
        merge(&mut v, &g, None);
        assert!(v[0].stale);
        assert_eq!(v[0].verdict(), Verdict::Review);
        assert_eq!(stats(&v).stale, 1);
    }

    #[test]
    fn review_queue_puts_proven_wrong_before_unproven() {
        let mut unproven = row(1, Auto::Differs);
        unproven.sim = Some(0.1);
        unproven.why = classify(false, false, "partial", "2 seeds").1;
        let (mut big, mut small) = (row(2, Auto::Differs), row(3, Auto::Differs));
        for (r, size) in [(&mut big, 900), (&mut small, 40)] { r.size = size; r.why = classify(false, false, "differs", "return rax").1; }
        let rows = vec![unproven, big, small, row(4, Auto::NoCompile)];
        assert_eq!(select(&rows, View::Review, None, "", 0), vec![2, 1, 3, 0]);
    }

    #[test]
    fn review_queue_puts_divergent_behaviour_first() {
        let mut a = row(1, Auto::Differs);
        a.sim = Some(0.2);
        let mut b = row(2, Auto::Differs);
        b.sim = Some(0.9);
        b.eq = Some("mem".into());
        let c = row(3, Auto::NoCompile);
        let rows = vec![a, b, c];
        let order = select(&rows, View::Review, None, "", 0);
        assert_eq!(order.iter().map(|&i| rows[i].rva).collect::<Vec<_>>(), vec![2, 3, 1]);
    }

    #[test]
    fn grades_round_trip_and_folder_load() {
        let dir = std::env::temp_dir().join(format!("rm-recomp-test-{}", std::process::id()));
        let _ = std::fs::create_dir_all(dir.join("fn"));
        std::fs::write(dir.join("status.jsonl"), "{\"rva\":\"0x1000\",\"status\":\"ok\"}\n{\"rva\":\"0x2000\",\"status\":\"ok\"}\n{\"rva\":\"0x3000\",\"status\":\"ok\"}\n").unwrap();
        std::fs::write(dir.join("rows.json"), "[{\"va\":6442455040,\"orig\":5,\"new\":5,\"exact\":false,\"exact_reloc\":true,\"regs_only\":true,\"sim\":1.0},{\"va\":6442459136,\"orig\":9,\"new\":9,\"exact\":false,\"exact_reloc\":false,\"regs_only\":true,\"sim\":1.0}]").unwrap();
        std::fs::write(dir.join("externs.h"), "/* not emitted: 0x180003000 sub_180003000 -- original machine code (--bytes: user); see bytes.json */\n").unwrap();
        std::fs::write(dir.join("fn").join("00002000.c"), "int f(void) { return 1; }").unwrap();
        let inp = load(&dir, None, 0x180000000, &|_| None).unwrap();
        let auto: Vec<_> = inp.rows.iter().map(|r| r.auto).collect();
        assert_eq!(auto, vec![Auto::Exact, Auto::Regs, Auto::KeptBytes]);
        let mut g = HashMap::new();
        g.insert(0x2000, GradeRec { grade: Grade::NeedsFix, note: "x".into(), c_hash: inp.rows[1].c_hash.clone(), at: "now".into() });
        write_grades(&dir, &g).unwrap();
        let back = read_grades(&dir);
        assert_eq!(back[&0x2000].grade, Grade::NeedsFix);
        assert_eq!(back[&0x2000].note, "x");
        let _ = std::fs::remove_dir_all(&dir);
    }

    /// A function found in a library's published source is byte-exact whatever its decompiled C does; one only located
    /// there keeps its own result.
    #[test]
    fn library_source_counts() {
        let d = std::env::temp_dir().join(format!("rm_lib_{}", std::process::id()));
        std::fs::create_dir_all(d.join("library")).unwrap();
        let row = |va: u64| serde_json::json!({"va": va, "name": "f", "orig": 40, "new": 44, "exact": false, "exact_reloc": false, "regs_only": false, "sim": 0.6});
        std::fs::write(d.join("rows.json"), serde_json::json!([row(0x180001000), row(0x180002000), row(0x180003000)]).to_string()).unwrap();
        let m = |va: &str, exact: bool| serde_json::json!({"va": va, "lib": "OpenSSL", "version": "1.0.2j", "file": "crypto/sha/sha1dgst.c", "symbol": "SHA1_Final", "size": 40, "toolset": "14.0", "flags": "/O2 /Gs0", "exact": exact}).to_string();
        std::fs::write(d.join("library").join("matches.jsonl"), [m("0x180001000", true), m("0x180002000", false)].join("\n")).unwrap();
        let names = |_: u64| None;
        let rows = load(&d, None, 0x180000000, &names).unwrap().rows;
        assert_eq!(rows.iter().map(|r| r.auto).collect::<Vec<_>>(), [Auto::Exact, Auto::Differs, Auto::Differs]);
        assert_eq!(rows[0].lib.as_ref().unwrap().lib, "OpenSSL 1.0.2j");
        assert_eq!(stats(&rows).bytes_stable, 40);
        std::fs::remove_dir_all(&d).ok();
    }
}
