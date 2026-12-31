//! Driving `tools/edit_model/autovar.py` from the recompile tab: take a function that recompiled to DIFFERENT code
//! (not byte-exact) and search C variants that make it match, so a person can fix it up without hand-trying every type.
//!
//! autovar is the model-free variant search (ret/local/callee/cast/rule families). It writes, per function, `<out>/<VA>.c`
//! (the best C it found) and `<out>/<VA>.json` ({start,best} verdict + edit count). We run it, stream its progress, and
//! read those results back. Every result that is byte-exact, or closer and checked to behave the same, is put into the
//! source as it arrives (kept in edits/) and recorded in rows.json, so the numbers on screen move while the search runs.
use crate::rm::{Cancel, Env};
use std::collections::{HashMap, VecDeque};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

pub type Shared = Arc<Mutex<Progress>>;

/// Live progress of an autovar run (one function or a batch).
#[derive(Default)]
pub struct Progress {
    pub log: VecDeque<String>,
    pub done: u64,
    pub total: u64,
    pub matches: u64,
    pub behaves: u64,
    pub improved: u64,
    /// Shown to do what the original does: these left the review queue.
    pub settled: u64,
    /// Results put into the source so far, and those a hand edit kept out.
    pub applied: u64,
    pub skipped: u64,
    /// Could not be searched at all (the log says why).
    pub failed: u64,
    /// Closer in bytes, but it did something else than the original: not used.
    pub unsafe_: u64,
    /// Original code bytes of the functions that became byte-exact in this run.
    pub exact_bytes: u64,
    pub results: HashMap<u64, FixResult>,
    /// Set once the run ends: Ok on a clean exit, Err with a short message otherwise.
    pub finished: Option<Result<(), String>>,
}
impl Progress {
    fn push(&mut self, s: String) {
        if self.log.len() >= 400 {
            self.log.pop_front();
        }
        self.log.push_back(s);
    }
}

/// What autovar made of one function.
#[derive(Clone, Debug)]
pub struct FixResult {
    pub start_verdict: String,
    pub start_edits: u64,
    pub best_verdict: String,
    pub best_edits: u64,
    pub matching_bytes: Option<(u64, u64)>,
    pub quick: bool,
    pub seconds: u64,
    /// The C autovar wrote (`<out>/<VA>.c`), if present.
    pub c_path: Option<PathBuf>,
    pub error: String,
    /// Its definition is what the source now uses (edits/<RVA>.c holds it): Apply has been done.
    pub applied: bool,
    /// The behaviour check of the result: ok / partial / differs / uncheckable ("" = not run).
    pub behavior: String,
    /// ... and of the C it started from (a review queue search checks that first; "" = not run).
    pub start_behavior: String,
    /// Similarity of the result to the original, 0..1.
    pub score: Option<f32>,
}
impl FixResult {
    /// May it replace the C without a person reading it? Byte-exact, or closer and it behaves at least as well (the search
    /// keeps a behaviour verdict only for those).
    pub fn safe_to_apply(&self) -> bool {
        self.c_path.is_some() && self.error.is_empty() && self.improved() && (self.matched() || !self.behavior.is_empty())
    }
    /// The same outcome as a one-function recheck: what the function's row shows once it is applied.
    pub fn as_recheck(&self) -> Recheck {
        Recheck { verdict: self.best_verdict.clone(), edits: self.best_edits, behave: if self.matched() { String::new() } else { self.behavior.clone() }, behave_why: String::new(), error: String::new() }
    }
    /// Now byte-exact (relocations aside).
    pub fn matched(&self) -> bool {
        self.best_verdict == "exact" || self.best_verdict == "exact_reloc"
    }
    /// It did not do what the original does (or could not be shown to), and now it does.
    pub fn fixed(&self) -> bool {
        self.behavior == "ok" && !self.start_behavior.is_empty() && self.start_behavior != "ok"
    }
    /// The C as it was already does what the original does: nothing to change, only the check's result to record.
    pub fn already_right(&self) -> bool {
        self.start_behavior == "ok" && self.error.is_empty()
    }
    /// Fewer differing instructions than it started with, or it now does what the original does.
    pub fn improved(&self) -> bool {
        self.matched() || self.fixed() || if self.quick {
            self.matching_bytes.is_some_and(|(before, after)| after > before)
        } else {
            self.best_edits < self.start_edits
        }
    }
    /// A one-line summary of the outcome.
    pub fn summary(&self) -> String {
        if !self.error.is_empty() {
            return format!("autovar error: {}", self.error);
        }
        if self.start_verdict == "compile-error" {
            return "the current C does not compile, so autovar has nothing to vary (fix the compile error first)".into();
        }
        if self.start_verdict == "exact" || self.start_verdict == "exact_reloc" {
            return "already byte-exact: nothing to fix".into();
        }
        if self.matched() {
            return format!("now byte-exact (was {} edits), {}s", self.start_edits, self.seconds);
        }
        if self.already_right() {
            return format!("already behaves the same: nothing to change, {}s", self.seconds);
        }
        if self.fixed() {
            return format!("now behaves the same, {}s", self.seconds);
        }
        if self.quick {
            if let Some((before, after)) = self.matching_bytes {
                return if after > before {
                    format!("{before} → {after} matching bytes, {} ({}s)", if self.behavior.is_empty() { "behavior unchecked" } else { "behavior checked" }, self.seconds)
                } else {
                    format!("no improvement ({after} matching bytes), {}s", self.seconds)
                };
            }
        }
        if self.improved() {
            return format!("improved {} \u{2192} {} edits ({}), {}s", self.start_edits, self.best_edits, self.best_verdict, self.seconds);
        }
        format!("no improvement ({} edits, {}), {}s", self.best_edits, self.best_verdict, self.seconds)
    }
}

/// One autovar invocation.
pub struct RunCfg {
    pub module: String,
    pub tree: PathBuf,
    pub out_dir: PathBuf,
    pub base: u64,
    /// RVAs to fix (single or a hand-picked set). Empty with `rows` set = whole-module batch.
    pub targets: Vec<u64>,
    /// bytecmp rows.json: batch every non-exact-but-behaving function autovar chooses from it.
    pub rows: Option<PathBuf>,
    /// The rows.json applied results are recorded in (a one-function run has no `rows` but still records).
    pub record: Option<PathBuf>,
    pub budget_s: u32,
    pub jobs: u32,
    pub quick: bool,
    /// Only these functions (the review queue as the list shows it), each until one version behaves like the original.
    pub review: Option<Vec<u64>>,
    /// The toolset the tree was last built with: a search under another compiler finds matches the build does not have.
    pub msvc_ver: String,
}

/// Puts results into the source while the search runs, and keeps rows.json in step (written every few seconds).
struct Applier {
    tree: PathBuf,
    base: u64,
    rows: Option<PathBuf>,
    /// Source file of every function (groups.json, read once).
    files: HashMap<u64, PathBuf>,
    pending: Vec<RowUpdate>,
    saved: std::time::Instant,
}
impl Applier {
    fn new(tree: &Path, base: u64, rows: Option<PathBuf>) -> Applier {
        Applier { tree: tree.into(), base, rows, files: super::recomp::source_files(tree), pending: vec![], saved: std::time::Instant::now() }
    }
    /// Apply one result. Ok(false): nothing to apply, or it is not safe to.
    fn apply(&mut self, rva: u64, name: &str, r: &mut FixResult) -> Result<bool, String> {
        if r.already_right() {   // its row leaves the review queue as it is
            self.pending.push(RowUpdate { va: self.base + rva, name: name.into(), orig: 0, check: r.as_recheck(), sim: r.score });
            return Ok(false);
        }
        if r.applied || !r.safe_to_apply() { return Ok(false); }
        let (Some(c), Some(src)) = (r.c_path.clone(), self.files.get(&rva)) else { return Ok(false) };
        let start = c.with_extension("start.c");
        if start.is_file() && !same_definition(src, self.base + rva, &start) {
            return Err(format!("0x{:X} was edited while it was being searched: your version is kept", self.base + rva));
        }
        apply_result(&self.tree, src, self.base, rva, &c)?;
        r.applied = true;
        self.pending.push(RowUpdate { va: self.base + rva, name: name.into(), orig: 0, check: r.as_recheck(), sim: r.score });
        if self.saved.elapsed().as_secs() >= 5 { self.save()?; }
        Ok(true)
    }
    fn save(&mut self) -> Result<(), String> {
        self.saved = std::time::Instant::now();
        let Some(rows) = &self.rows else { return Ok(()) };
        if self.pending.is_empty() { return Ok(()); }
        record_rechecks(rows, &self.pending)?;
        self.pending.clear();
        Ok(())
    }
}

/// The shipped tools: `python` (the bundled venv if present, else system) and the autovar script. None if not found.
pub fn tooling(tools: &Path) -> Option<(PathBuf, PathBuf)> {
    let script = tools.join("edit_model").join("autovar.py");
    if !script.is_file() {
        return None;
    }
    Some((python(tools)?, script))
}

/// The Python the shipped tools run with: the bundled one if present, else the system's.
pub fn python(tools: &Path) -> Option<PathBuf> {
    [
        tools.join(".uvenv").join("bin").join("python"),
        tools.join(".uvenv").join("bin").join("python3"),
    ]
    .into_iter()
    .find(|p| p.is_file())
    .or_else(|| which("python3"))
    .or_else(|| which("python"))
}

/// Run a tool of ours in its own process group with its output going to the progress log, until it ends or is cancelled.
pub fn stream(env: &Env, mut cmd: Command, p: &Shared, cancel: &Cancel) -> Result<(), String> {
    crate::rm::proc::configure(&mut cmd, env);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    std::os::unix::process::CommandExt::process_group(&mut cmd, 0);
    let mut child = cmd.spawn().map_err(|e| format!("could not start {} ({e})", cmd.get_program().to_string_lossy()))?;
    let streams = [child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)];
    let readers: Vec<_> = streams.into_iter().flatten().map(|s| {
        let p2 = p.clone();
        std::thread::spawn(move || for l in BufReader::new(s).lines().map_while(Result::ok) {
            let l = l.trim_end().trim_start_matches("[libmatch] ").to_string();
            if !l.is_empty() { if let Ok(mut g) = p2.lock() { g.push(l); } }
        })
    }).collect();
    let status = loop {
        if cancel.is_cancelled() { kill_tree(&mut child); return Err("cancelled".into()); }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => std::thread::sleep(std::time::Duration::from_millis(100)),
            Err(e) => return Err(e.to_string()),
        }
    };
    for r in readers { r.join().ok(); }
    if status.success() { return Ok(()); }
    Err(p.lock().map(|g| g.log.iter().rev().take(4).rev().cloned().collect::<Vec<_>>().join("\n")).unwrap_or_default())
}

fn which(name: &str) -> Option<PathBuf> {
    std::env::var_os("PATH").and_then(|ps| std::env::split_paths(&ps).map(|d| d.join(name)).find(|p| p.is_file()))
}

/// Run autovar, streaming its output into `p`, and read the per-function results it wrote. `base` turns a VA back
/// into the module RVA the GUI keys on.
pub fn run(env: &Env, python: &Path, script: &Path, cfg: &RunCfg, p: &Shared, cancel: &Cancel) -> Result<HashMap<u64, FixResult>, String> {
    std::fs::create_dir_all(&cfg.out_dir).map_err(|e| format!("could not make the autovar folder: {e}"))?;
    let mut cmd = Command::new(python);
    cmd.arg(script)
        .arg("--module").arg(&cfg.module)
        .arg("--tree").arg(&cfg.tree)
        .arg("--out-dir").arg(&cfg.out_dir)
        .arg("--budget-s").arg(cfg.budget_s.to_string())
        .arg("-j").arg(cfg.jobs.max(1).to_string());
    if let Some(rows) = &cfg.rows {
        cmd.arg("--rows").arg(rows).arg("--resume");
    }
    if cfg.quick { cmd.arg("--quick"); }
    if let Some(queue) = &cfg.review {
        let list = cfg.out_dir.join("review.txt");
        std::fs::write(&list, queue.iter().map(|rva| format!("0x{:X}\n", cfg.base + rva)).collect::<String>()).map_err(|e| format!("cannot write {}: {e}", list.display()))?;
        cmd.arg("--review").arg("--vas-file").arg(list);
    }
    for rva in &cfg.targets {
        cmd.arg(format!("0x{:X}", cfg.base + rva));
    }
    // autovar's localfix.py runs `recomp1` through RM_BIN; everything else (cwd, store) matches the other backend calls.
    cmd.env("RM_BIN", &env.exe);
    if !cfg.msvc_ver.is_empty() { cmd.env("RM_MSVC_VER", &cfg.msvc_ver); }
    crate::rm::proc::configure(&mut cmd, env);
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    #[cfg(unix)]
    {
        use std::os::unix::process::CommandExt;
        cmd.process_group(0);
        // Run autovar's whole process tree (the Python pool, and the `reverseme` behave workers it forks) at a
        // lower CPU priority, so a decompile launched at normal priority is not starved: autovar yields the cores
        // to it and uses only what is spare, instead of pinning every core for its full budget. Children inherit
        // this niceness across fork, so the entire tree is deprioritised. A failure here is non-fatal.
        unsafe {
            cmd.pre_exec(|| {
                // setpriority(PRIO_PROCESS=0, who=0 -> this process, nice=+10). c_int is i32 on every Linux ABI.
                extern "C" {
                    fn setpriority(which: i32, who: u32, prio: i32) -> i32;
                }
                let _ = setpriority(0, 0, 10); // non-fatal: ignore the result
                Ok(())
            });
        }
    }
    if let Ok(mut g) = p.lock() {
        g.push(format!("$ {:?}", cmd));
    }
    let mut child = cmd.spawn().map_err(|e| format!("could not start autovar ({e}). Is python available?"))?;
    let mut readers = vec![];
    for stream in [
        child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
        child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>),
    ]
    .into_iter()
    .flatten()
    {
        let p2 = p.clone();
        let out = cfg.out_dir.clone();
        let base = cfg.base;
        let quick = cfg.quick;
        let mut applier = Applier::new(&cfg.tree, base, cfg.record.clone());
        readers.push(std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let l = line.trim_end().to_string();
                if l.is_empty() {
                    continue;
                }
                if let Some(payload) = l.strip_prefix("[autovar-result] ") {
                    if let Ok(value) = serde_json::from_str::<serde_json::Value>(payload) {
                        if let Some((rva, mut result)) = result_from_json(&out, base, &value, quick) {
                            let put = applier.apply(rva, value["name"].as_str().unwrap_or(""), &mut result);
                            if let Ok(mut g) = p2.lock() {
                                g.done += 1;
                                if !result.error.is_empty() { g.failed += 1; if g.failed <= 3 { g.push(format!("0x{:X}: {}", base + rva, result.error)); } }
                                g.unsafe_ += u64::from(value["unsafe"].as_u64().unwrap_or(0) > 0 && !result.improved());
                                match put {
                                    Ok(yes) => {
                                        g.applied += u64::from(yes);
                                        if yes && result.matched() { g.exact_bytes += result.matching_bytes.map_or(0, |b| b.1); }
                                    }
                                    Err(e) => { g.skipped += 1; g.push(e); }
                                }
                                g.settled += u64::from(result.matched() || result.fixed() || result.already_right());
                                g.matches += u64::from(result.matched());
                                g.improved += u64::from(result.improved() && !result.matched());
                                g.behaves += u64::from(value["best"]["behavior"].as_str() == Some("ok"));
                                g.results.insert(rva, result);
                            }
                        }
                    }
                    continue;
                }
                if let Ok(mut g) = p2.lock() {
                    if let Some(n) = l.strip_suffix(" functions").and_then(|x| x.trim().parse::<u64>().ok()) {
                        g.total = n;
                    }
                    g.push(l);
                }
            }
            if let Err(e) = applier.save() { if let Ok(mut g) = p2.lock() { g.push(e); } }
        }));
    }
    let status = loop {
        if cancel.is_cancelled() {
            kill_tree(&mut child);
            for r in readers { r.join().ok(); }   // what was applied so far is recorded before the run ends
            return Err("cancelled".into());
        }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => return Err(format!("autovar: {e}")),
        }
        std::thread::sleep(std::time::Duration::from_millis(250));
    };
    for r in readers {
        r.join().ok();
    }
    if !status.success() {
        let tail = p.lock().map(|g| g.log.iter().rev().take(6).rev().cloned().collect::<Vec<_>>().join("\n")).unwrap_or_default();
        return Err(format!("autovar exited with {status}:\n{tail}"));
    }
    Ok(read_results(&cfg.out_dir, cfg.base))
}

/// Read every `<VA>.json` autovar wrote in `out`, keyed by module RVA (VA - base).
pub fn read_results(out: &Path, base: u64) -> HashMap<u64, FixResult> {
    let mut m = HashMap::new();
    let Ok(rd) = std::fs::read_dir(out) else { return m };
    for e in rd.flatten() {
        let path = e.path();
        if path.extension().is_none_or(|x| x != "json") {
            continue;
        }
        let Some(stem) = path.file_stem().and_then(|s| s.to_str()) else { continue };
        let Ok(va) = u64::from_str_radix(stem.trim_start_matches("0x").trim_start_matches("0X"), 16) else { continue };
        let Ok(txt) = std::fs::read_to_string(&path) else { continue };
        let Ok(v) = serde_json::from_str::<serde_json::Value>(&txt) else { continue };
        let rva = va.wrapping_sub(base);
        let c = out.join(format!("{stem}.c"));
        let quick = out.file_name().is_some_and(|name| name == "autovar-quick");
        m.insert(rva, fix_result(out, c, rva, &v, quick));
    }
    m
}

fn result_from_json(out: &Path, base: u64, value: &serde_json::Value, quick: bool) -> Option<(u64, FixResult)> {
    let va = u64::from_str_radix(value["va"].as_str()?.strip_prefix("0x")?, 16).ok()?;
    let rva = va.checked_sub(base)?;
    let path = out.join(format!("{va:X}.c"));
    Some((rva, fix_result(out, path, rva, value, quick)))
}

fn fix_result(out: &Path, path: PathBuf, rva: u64, value: &serde_json::Value, quick: bool) -> FixResult {
    let start = &value["start"];
    let best = &value["best"];
    let c_path = path.is_file().then_some(path);
    let applied = c_path.as_ref().is_some_and(|c| out.parent().is_some_and(|tree| is_applied(tree, rva, c)));
    FixResult {
        start_verdict: start["verdict"].as_str().unwrap_or_default().to_string(),
        start_edits: start["edits"].as_u64().unwrap_or_default(),
        best_verdict: best["verdict"].as_str().unwrap_or_default().to_string(),
        best_edits: best["edits"].as_u64().unwrap_or_default(),
        matching_bytes: start["matching_bytes"].as_u64().zip(best["matching_bytes"].as_u64()),
        quick,
        seconds: value["seconds"].as_u64().unwrap_or_default(),
        c_path,
        error: value["error"].as_str().unwrap_or_default().to_string(),
        applied,
        start_behavior: start["behavior"].as_str().unwrap_or_default().to_string(),
        behavior: best["behavior"].as_str().unwrap_or_default().to_string(),
        score: best["score"].as_f64().map(|x| x as f32),
    }
}

pub fn merge_results(current: &mut HashMap<u64, FixResult>, incoming: HashMap<u64, FixResult>) {
    let quality = |r: &FixResult| (r.applied, r.matched(), r.improved(), r.error.is_empty());
    for (rva, result) in incoming {
        if current.get(&rva).is_none_or(|old| {
            if old.quick == result.quick {
                return true;
            }
            let ranking = quality(&result).cmp(&quality(old))
                .then_with(|| match (result.matching_bytes, old.matching_bytes) {
                    (Some((_, new_bytes)), Some((_, old_bytes))) => new_bytes.cmp(&old_bytes),
                    _ => old.best_edits.cmp(&result.best_edits),
                })
                .then_with(|| old.quick.cmp(&result.quick));
            ranking.is_gt()
        }) {
            current.insert(rva, result);
        }
    }
}

// ---- applying a result to the source ---------------------------------------------------------------------------------
// A source file is a run of blocks: `/* 0x<VA>  [how] */`, annotation lines (comments, RM_PROBE / RM_EHA / RM_GS macros),
// then the definition. These mirror the emitter's own rules (EmitWrite.cpp SplitBlocks / DefinitionOf) so an applied
// result looks exactly like a hand edit: emit's next run captures it into edits/<RVA>.c.

/// Emitted C is bytes: a string comment can hold any of them, and such a file is not UTF-8. Every byte is one char here
/// (as autovar reads and writes it), so a file goes back exactly as it was.
fn read_c(p: impl AsRef<Path>) -> std::io::Result<String> {
    Ok(std::fs::read(p)?.into_iter().map(char::from).collect())
}
fn write_c(p: impl AsRef<Path>, text: impl AsRef<str>) -> std::io::Result<()> {
    std::fs::write(p, text.as_ref().chars().map(|c| c as u32 as u8).collect::<Vec<u8>>())
}

/// `/* 0x<VA>  [how] */` -> VA.
fn block_header_va(l: &str) -> Option<u64> {
    if !l.starts_with("/* 0x") || !l.contains("  [") { return None; }
    let hex: String = l[5..].chars().take_while(|c| c.is_ascii_hexdigit()).collect();
    u64::from_str_radix(&hex, 16).ok()
}
fn is_annotation(l: &str) -> bool {
    (l.starts_with("/* ") && l.ends_with("*/")) || l.starts_with("RM_PROBE(") || l == "RM_EHA" || l.starts_with("RM_GS(") || l == "RM_GS_STRICT_ON"
}
/// The definition lines of a block body (or of autovar's region text): after the leading annotations, up to
/// RM_GS_STRICT_OFF, trailing blank lines dropped. Returns the [start, end) line range.
fn definition_range(lines: &[&str]) -> (usize, usize) {
    let start = lines.iter().position(|l| !is_annotation(l)).unwrap_or(lines.len());
    let mut end = lines[start..].iter().position(|l| *l == "RM_GS_STRICT_OFF").map(|k| start + k).unwrap_or(lines.len());
    while end > start && lines[end - 1].trim().is_empty() { end -= 1; }
    (start, end)
}

/// Does the source still hold the definition the search started from?
fn same_definition(src_file: &Path, va: u64, start: &Path) -> bool {
    let (Ok(text), Ok(from)) = (read_c(src_file), read_c(start)) else { return false };
    let lines: Vec<&str> = text.split('\n').collect();
    let Some(h) = lines.iter().position(|l| block_header_va(l) == Some(va)) else { return false };
    let next = lines[h + 1..].iter().position(|l| block_header_va(l).is_some()).map(|k| h + 1 + k).unwrap_or(lines.len());
    let body = &lines[h + 1..next];
    let (s, e) = definition_range(body);
    let fl: Vec<&str> = from.lines().collect();
    let (fs, fe) = definition_range(&fl);
    body[s..e] == fl[fs..fe]
}

/// Is autovar's definition for `rva` (in `c_path`) the one the tree's hand edit (edits/<RVA>.c) holds?
pub fn is_applied(tree: &Path, rva: u64, c_path: &Path) -> bool {
    let Ok(cand) = read_c(c_path) else { return false };
    let Ok(ed) = read_c(tree.join("edits").join(format!("{:08X}.c", rva as u32))) else { return false };
    let cl: Vec<&str> = cand.lines().collect();
    let (s, e) = definition_range(&cl);
    s < e && cl[s..e].join("\n").trim_end() == ed.trim_end()
}

/// Put autovar's C for `rva` into its source file: replace that function's definition in `src_file` (header and annotation
/// lines kept), and record it as a hand edit (edits/<RVA>.c, with the definition it replaced in edits/<RVA>.base.c unless an
/// earlier edit already saved the original). The replaced definition is also kept in `<out>/<VA>.before.c` to undo by hand.
/// Returns a one-line description.
pub fn apply_result(tree: &Path, src_file: &Path, base: u64, rva: u64, c_path: &Path) -> Result<String, String> {
    let va = base + rva;
    let cand = read_c(c_path).map_err(|e| format!("cannot read {}: {e}", c_path.display()))?;
    let cand_lines: Vec<&str> = cand.lines().collect();
    let (cs, ce) = definition_range(&cand_lines);
    if cs >= ce { return Err(format!("{} has no function definition", c_path.display())); }
    let new_def = cand_lines[cs..ce].join("\n");

    let text = read_c(src_file).map_err(|e| format!("cannot read {}: {e}", src_file.display()))?;
    let lines: Vec<&str> = text.split('\n').collect();
    let h = lines.iter().position(|l| block_header_va(l) == Some(va))
        .ok_or_else(|| format!("0x{va:X} has no block in {}", src_file.display()))?;
    let next = lines[h + 1..].iter().position(|l| block_header_va(l).is_some()).map(|k| h + 1 + k).unwrap_or(lines.len());
    let body = &lines[h + 1..next];
    let (ds, de) = definition_range(body);
    if ds >= de { return Err(format!("0x{va:X} has no definition in {} (left out of the C?)", src_file.display())); }
    let old_def = body[ds..de].join("\n");
    if old_def == new_def { return Ok(format!("{} already has autovar's version of 0x{va:X}", src_file.display())); }

    let mut out: Vec<&str> = Vec::with_capacity(lines.len() + cand_lines.len());
    out.extend_from_slice(&lines[..h + 1 + ds]);
    out.extend(new_def.split('\n'));
    out.extend_from_slice(&lines[h + 1 + de..]);
    let tmp = src_file.with_extension("c.autovar-tmp");
    write_c(&tmp, out.join("\n")).map_err(|e| format!("cannot write {}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, src_file).map_err(|e| format!("cannot replace {}: {e}", src_file.display()))?;

    // the hand-edit record, so a full re-run (decompile + emit) keeps it
    let edits = tree.join("edits");
    std::fs::create_dir_all(&edits).map_err(|e| format!("cannot make {}: {e}", edits.display()))?;
    let hx = format!("{:08X}", rva as u32);
    let base_c = edits.join(format!("{hx}.base.c"));
    if !base_c.exists() { write_c(&base_c, format!("{old_def}\n")).map_err(|e| e.to_string())?; }
    write_c(edits.join(format!("{hx}.c")), format!("{new_def}\n")).map_err(|e| e.to_string())?;
    if let Some(dir) = c_path.parent() { let _ = write_c(dir.join(format!("{va:X}.before.c")), format!("{old_def}\n")); }
    Ok(format!("applied autovar's C for 0x{va:X} to {}", src_file.display()))
}

/// One function compiled from the source as it is now and compared with the original (`recomp1 --behave`).
#[derive(Clone, Debug)]
pub struct Recheck {
    /// exact / exact_reloc / regs_only / differs / compile-error
    pub verdict: String,
    pub edits: u64,
    /// ok / partial / differs / uncheckable ("" when it was byte-exact or did not compile)
    pub behave: String,
    pub behave_why: String,
    pub error: String,
}
impl Recheck {
    pub fn exact(&self) -> bool {
        self.verdict == "exact" || self.verdict == "exact_reloc"
    }
    pub fn regs(&self) -> bool {
        self.exact() || self.verdict == "regs_only"
    }
    /// Its place in the recompile results, and what to say about it.
    pub fn auto(&self) -> (crate::model::recomp::Auto, String) {
        if self.verdict == "compile-error" {
            return (crate::model::recomp::Auto::NoCompile, format!("compile: {}", self.error.lines().next().unwrap_or("")));
        }
        crate::model::recomp::classify(self.exact(), self.regs(), &self.behave, &self.behave_why)
    }
}

/// The result line of `recomp1 --json` for the current C (candidate 0).
pub fn parse_recheck(out: &str) -> Result<Recheck, String> {
    for l in out.lines().rev() {
        let Ok(v) = serde_json::from_str::<serde_json::Value>(l.trim()) else { continue };
        if v.get("cand").and_then(|c| c.as_u64()) != Some(0) { continue }
        let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        return Ok(Recheck { verdict: s("verdict"), edits: v.get("edits").and_then(|x| x.as_u64()).unwrap_or(0), behave: s("behave"), behave_why: s("behave_why"), error: s("error") });
    }
    Err(format!("recomp1 gave no result: {}", out.lines().last().unwrap_or("(no output)")))
}

/// One function's new place in the byte comparison.
pub struct RowUpdate {
    pub va: u64,
    pub name: String,
    pub orig: u64,
    pub check: Recheck,
    pub sim: Option<f32>,
}

pub fn record_recheck(rows_json: &Path, va: u64, name: &str, orig: u64, r: &Recheck) -> Result<(), String> {
    record_rechecks(rows_json, &[RowUpdate { va, name: name.into(), orig, check: r.clone(), sim: None }])
}

/// Record rechecks in the byte comparison (rows.json), so the functions keep their new places after a reload. Written
/// to a temp file and renamed in. A function missing from rows.json is added.
pub fn record_rechecks(rows_json: &Path, updates: &[RowUpdate]) -> Result<(), String> {
    use serde_json::{json, Value};
    let t = std::fs::read_to_string(rows_json).map_err(|e| format!("{}: {e}", rows_json.display()))?;
    let mut v: Value = serde_json::from_str(&t).map_err(|e| format!("{}: {e}", rows_json.display()))?;
    let arr = v.as_array_mut().ok_or_else(|| format!("{}: not a JSON array", rows_json.display()))?;
    let mut at: HashMap<u64, usize> = arr.iter().enumerate().filter_map(|(i, x)| Some((x.get("va").and_then(|n| n.as_u64().or_else(|| n.as_str().and_then(|s| u64::from_str_radix(s.trim_start_matches("0x"), 16).ok())))?, i))).collect();
    for RowUpdate { va, name, orig, check: r, sim } in updates {
    let i = *at.entry(*va).or_insert_with(|| { arr.push(json!({ "va": va, "name": name, "orig": orig })); arr.len() - 1 });
    let e = &mut arr[i];
    let o = e.as_object_mut().ok_or("rows.json entry is not an object")?;
    if r.verdict == "compile-error" {
        // not compared: leave the old comparison, the row shows the compile error until the next build
        o.insert("recheck".into(), json!("compile-error"));
    } else {
        o.insert("exact".into(), json!(r.verdict == "exact"));
        o.insert("exact_reloc".into(), json!(r.exact()));
        o.insert("regs_only".into(), json!(r.regs()));
        if r.exact() { o.insert("sim".into(), json!(1.0)); } else if let Some(s) = sim { o.insert("sim".into(), json!(s)); }
        if r.behave.is_empty() { o.remove("behave"); o.remove("behave_why"); } else {
            o.insert("behave".into(), json!(r.behave));
            o.insert("behave_why".into(), json!(r.behave_why));
        }
        o.insert("recheck".into(), json!(r.verdict));
    }
    }
    // one row per line, as `bytecmp` writes it: behavecmp (and --missing / --baseline) read rows.json line by line
    let rows: Vec<String> = v.as_array().unwrap().iter().map(|x| serde_json::to_string(x).unwrap_or_default()).collect();
    let text = format!("[{}]\n", rows.join(",\n "));
    let tmp = rows_json.with_extension("json.tmp");
    std::fs::write(&tmp, text).map_err(|e| format!("{}: {e}", tmp.display()))?;
    std::fs::rename(&tmp, rows_json).map_err(|e| format!("{}: {e}", rows_json.display()))
}

fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let pid = child.id() as i32;
        let _ = Command::new("kill").args(["-KILL", "--", &format!("-{pid}")]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    let _ = child.kill();
    let _ = child.wait();
}

#[cfg(test)]
mod tests {
    use super::*;

    fn scratch(name: &str) -> PathBuf {
        let d = std::env::temp_dir().join(format!("rm_autovar_{name}_{}", std::process::id()));
        let _ = std::fs::remove_dir_all(&d);
        std::fs::create_dir_all(d.join("src")).unwrap();
        std::fs::create_dir_all(d.join("autovar")).unwrap();
        d
    }

    #[test]
    fn apply_replaces_only_the_definition() {
        let tree = scratch("apply");
        let src = tree.join("src").join("text.c");
        std::fs::write(&src, "/* text.c */\n#include \"../externs.h\"\n\n/* 0x180001000  [bucket] */\n/* RM:probe 0x28 */\nRM_PROBE(0x28)\nint __fastcall f(int a1)\n{\n  return a1 + 1;\n}\n\n/* 0x180001010  [bucket] */\nint __fastcall g(int a1)\n{\n  return a1;\n}\n").unwrap();
        // autovar's region text: header (or RM:fn marker), annotations, the improved definition
        let c = tree.join("autovar").join("180001000.c");
        std::fs::write(&c, "/* 0x180001000  [bucket] */\n/* RM:probe 0x28 */\nRM_PROBE(0x28)\nint __fastcall f(unsigned int a1)\n{\n  return a1 + 1u;\n}\n").unwrap();
        let msg = apply_result(&tree, &src, 0x180000000, 0x1000, &c).unwrap();
        assert!(msg.contains("applied"), "{msg}");
        let now = std::fs::read_to_string(&src).unwrap();
        // the new definition is in, the annotations stayed exactly once, the next function is untouched
        assert!(now.contains("int __fastcall f(unsigned int a1)\n{\n  return a1 + 1u;\n}\n\n/* 0x180001010  [bucket] */"), "{now}");
        assert_eq!(now.matches("RM_PROBE(0x28)").count(), 1);
        assert!(now.contains("int __fastcall g(int a1)\n{\n  return a1;\n}\n"));
        assert!(!now.contains("return a1 + 1;\n"));
        // recorded as a hand edit, with the original kept as its base
        let ed = std::fs::read_to_string(tree.join("edits").join("00001000.c")).unwrap();
        let base = std::fs::read_to_string(tree.join("edits").join("00001000.base.c")).unwrap();
        assert!(ed.contains("unsigned int a1") && base.contains("return a1 + 1;"));
        assert!(is_applied(&tree, 0x1000, &c));
        // applying again is a no-op, not a double insert
        let again = apply_result(&tree, &src, 0x180000000, 0x1000, &c).unwrap();
        assert!(again.contains("already"), "{again}");
        assert_eq!(std::fs::read_to_string(&src).unwrap(), now);
        let _ = std::fs::remove_dir_all(&tree);
    }

    #[test]
    fn apply_refuses_a_function_left_out_of_the_c() {
        let tree = scratch("leftout");
        let src = tree.join("src").join("text.c");
        std::fs::write(&src, "/* 0x180001000  [bucket] */\n/* not emitted (MSVC): uses ymm */\n").unwrap();
        let c = tree.join("autovar").join("180001000.c");
        std::fs::write(&c, "int f(void)\n{\n  return 0;\n}\n").unwrap();
        assert!(apply_result(&tree, &src, 0x180000000, 0x1000, &c).is_err());
        let _ = std::fs::remove_dir_all(&tree);
    }

    fn found(tree: &Path, va: u64, start: &str, best: &str, verdict: &str, behavior: &str, bytes: (u64, u64)) -> FixResult {
        let out = tree.join("autovar-quick");
        std::fs::create_dir_all(&out).unwrap();
        std::fs::write(out.join(format!("{va:X}.start.c")), start).unwrap();
        std::fs::write(out.join(format!("{va:X}.c")), best).unwrap();
        let v = serde_json::json!({"va": format!("0x{va:X}"), "start": {"verdict": "differs", "edits": 5, "matching_bytes": bytes.0}, "best": {"verdict": verdict, "edits": 2, "matching_bytes": bytes.1, "score": 0.9, "behavior": behavior}});
        result_from_json(&out, 0x180000000, &v, true).unwrap().1
    }

    /// Results go into the source as they arrive: exact ones, and closer ones whose behaviour was checked. Never an
    /// unchecked one, and never over a function edited meanwhile. rows.json and the page's counts follow.
    #[test]
    fn results_are_applied_as_they_arrive() {
        let tree = scratch("live");
        let f = |va: u64, n: &str, body: &str| format!("/* 0x{va:X}  [bucket] */\n/* RM:fn 0x{va:X} */\nint __fastcall {n}(int a1)\n{{\n  return {body};\n}}\n");
        let region = |va: u64, n: &str, body: &str| f(va, n, body).split_once('\n').unwrap().1.to_string();
        let vas = [(0x180001000u64, "a"), (0x180001010, "b"), (0x180001020, "c"), (0x180001030, "d")];
        // (a byte that is not UTF-8 in the same file, as string comments have)
        let mut text = vas.iter().map(|(v, n)| f(*v, n, "a1")).collect::<Vec<_>>().join("\n").into_bytes();
        text.extend_from_slice(b"\n/* \"\xa6\xa6CAMELLIA\" */\n");
        std::fs::write(tree.join("src").join("text.c"), text).unwrap();
        std::fs::write(tree.join("groups.json"), serde_json::json!({"functions": vas.iter().map(|(v, _)| serde_json::json!({"rva": format!("0x{:X}", v - 0x180000000), "group": "text"})).collect::<Vec<_>>()}).to_string()).unwrap();
        let rows = tree.join("rows.json");
        std::fs::write(&rows, serde_json::json!(vas.iter().map(|(v, n)| serde_json::json!({"va": v, "name": n, "orig": 16, "new": 16, "exact": false, "exact_reloc": false, "regs_only": false, "sim": 0.5})).collect::<Vec<_>>()).to_string()).unwrap();
        let mut ap = Applier::new(&tree, 0x180000000, Some(rows.clone()));
        let mut put = |i: usize, start: &str, verdict: &str, behavior: &str| {
            let (va, n) = vas[i];
            let mut r = found(&tree, va, &region(va, n, start), &region(va, n, "a1 + 1"), verdict, behavior, (4, 12));
            let got = ap.apply(va - 0x180000000, n, &mut r);
            (got, r)
        };
        let (exact, r0) = put(0, "a1", "exact_reloc", "");
        assert_eq!(exact, Ok(true));
        assert_eq!(put(1, "a1", "differs", "ok").0, Ok(true));
        assert_eq!(put(2, "a1", "differs", "").0, Ok(false), "not checked: not applied");
        assert!(put(3, "a1 * 7", "exact_reloc", "").0.is_err(), "the source no longer holds what the search started from");
        ap.save().unwrap();
        assert!(std::fs::read(tree.join("src").join("text.c")).unwrap().ends_with(b"\n/* \"\xa6\xa6CAMELLIA\" */\n"), "other bytes stay as they were");
        let src = read_c(tree.join("src").join("text.c")).unwrap();
        assert_eq!(src.matches("return a1 + 1;").count(), 2, "{src}");
        let names = |_rva: u64| None;
        let inp = crate::model::recomp::load(&tree, Some(&rows), 0x180000000, &names).unwrap();
        let s = crate::model::recomp::stats(&inp.rows);
        assert_eq!((s.exact, s.behaves, s.differs), (1, 1, 2));
        // the page: the row moves on the next frame, without a reload
        use crate::app::recomp::{AutoRun, RecompData, RecompState};
        let mut row = inp.rows.iter().find(|x| x.rva == 0x1000).unwrap().clone();
        row.auto = crate::model::recomp::Auto::Differs;
        let mut st = RecompState::default();
        st.data = crate::app::slot::Slot::Ready(RecompData { dir: tree.clone(), rows_path: None, equiv_label: None, rows: vec![row], grades: Default::default(), notes: vec![] });
        let shared: Shared = Default::default();
        shared.lock().unwrap().results.insert(0x1000, r0);
        st.auto = Some(AutoRun { shared, cancel: Cancel::new(), rva: None, quick: true, review: false, library: false });
        st.take_auto_results();
        assert_eq!(st.data.ready().unwrap().rows[0].auto, crate::model::recomp::Auto::Exact);
        // a search that found nothing better, for a function that already holds an earlier result: its row stays where it is
        let mut same = found(&tree, vas[1].0, &region(vas[1].0, "b", "a1 + 1"), &region(vas[1].0, "b", "a1 + 1"), "differs", "", (12, 12));
        same.applied = true;
        st.auto.as_ref().unwrap().shared.lock().unwrap().results.insert(0x1000, same);
        st.take_auto_results();
        assert_eq!(st.data.ready().unwrap().rows[0].auto, crate::model::recomp::Auto::Exact);
        let _ = std::fs::remove_dir_all(&tree);
    }

    /// A review queue result counts by what it does, not by its bytes: fixed ones go into the source, right ones leave the queue.
    #[test]
    fn review_results_count_by_behaviour() {
        let dir = std::env::temp_dir().join(format!("rm-review-{}", std::process::id()));
        std::fs::create_dir_all(&dir).unwrap();
        std::fs::write(dir.join("1800.c"), "int f(void)\n{\n}\n").unwrap();
        let read = |start: &str, best: &str, after: u64| {
            let v = serde_json::json!({"va": "0x1800", "start": {"verdict": "differs", "edits": 5, "matching_bytes": 50, "behavior": start}, "best": {"verdict": "differs", "edits": 9, "matching_bytes": after, "behavior": best}, "seconds": 3});
            result_from_json(&dir, 0x1000, &v, true).unwrap().1
        };
        let fixed = read("differs", "ok", 40);   // fewer bytes match, but it now does the right thing
        assert!(fixed.fixed() && fixed.improved() && fixed.safe_to_apply() && !fixed.already_right(), "{fixed:?}");
        let right = read("ok", "ok", 50);
        assert!(right.already_right() && !right.fixed() && !right.improved(), "{right:?}");
        let still = read("differs", "differs", 40);
        assert!(!still.fixed() && !still.improved() && !still.already_right(), "{still:?}");
        assert!(!read("", "ok", 40).fixed(), "an ordinary search does not say what it started from");
        std::fs::remove_dir_all(&dir).ok();
    }

    /// Opt-in: a real quick run on a SCRATCH COPY of a recompile folder. RM_LIVE_TREE, RM_LIVE_MODULE, RM_BIN, RM_LIVE_SECS.
    /// Prints the page's counts every few seconds while it runs, then cancels and checks that a reload shows the same.
    #[test]
    #[ignore]
    fn live_run_on_a_real_tree_copy() {
        let tree = PathBuf::from(std::env::var("RM_LIVE_TREE").unwrap());
        let rows = crate::model::recomp::find_rows(&tree).unwrap();
        let base = 0x180000000u64;
        let names = |_rva: u64| None;
        let load = || crate::model::recomp::load(&tree, Some(&rows), base, &names).unwrap().rows;
        let env = Env { exe: PathBuf::from(std::env::var("RM_BIN").unwrap()), root: std::env::current_dir().unwrap().parent().unwrap().into(), annot: std::env::var_os("REVERSEME_ANNOT_DIR").map(PathBuf::from), timeout_secs: 600, extra: vec![] };
        let (py, script) = tooling(&crate::app::recomp_run::find_tools(&env.exe).unwrap()).unwrap();
        let cfg = RunCfg { module: std::env::var("RM_LIVE_MODULE").unwrap(), tree: tree.clone(), out_dir: tree.join("autovar-quick"), base, targets: vec![], review: None, rows: Some(rows.clone()), record: Some(rows.clone()), budget_s: 60, jobs: 8, quick: true, msvc_ver: "14.16".into() };
        let shared: Shared = Default::default();
        let cancel = Cancel::new();
        let (s2, c2) = (shared.clone(), cancel.clone());
        let t = std::thread::spawn(move || run(&env, &py, &script, &cfg, &s2, &c2));
        use crate::app::recomp::{AutoRun, RecompData, RecompState};
        let mut st = RecompState::default();
        st.data = crate::app::slot::Slot::Ready(RecompData { dir: tree.clone(), rows_path: Some(rows.clone()), equiv_label: None, rows: load(), grades: Default::default(), notes: vec![] });
        st.auto = Some(AutoRun { shared: shared.clone(), cancel: cancel.clone(), rva: None, quick: true, review: false, library: false });
        let secs: u64 = std::env::var("RM_LIVE_SECS").ok().and_then(|s| s.parse().ok()).unwrap_or(60);
        let t0 = std::time::Instant::now();
        while t0.elapsed().as_secs() < secs && !t.is_finished() {
            st.take_auto_results();
            let s = crate::model::recomp::stats(&st.data.ready().unwrap().rows);
            let g = shared.lock().unwrap();
            println!("{:3}s  exact {}  regs {}  behaves {}  differs {}  stable {:.2}%  | done {}/{} applied {} turned down {} kept {}", t0.elapsed().as_secs(), s.exact, s.regs, s.behaves, s.differs, s.pct_stable(), g.done, g.total, g.applied, g.unsafe_, g.skipped);
            drop(g);
            std::thread::sleep(std::time::Duration::from_secs(5));
        }
        cancel.cancel();
        let r = t.join().unwrap();
        println!("{:?}", r.map(|m| m.len()));
        st.take_auto_results();
        let (a, b) = (crate::model::recomp::stats(&st.data.ready().unwrap().rows), crate::model::recomp::stats(&load()));
        assert_eq!((a.exact, a.behaves, a.differs), (b.exact, b.behaves, b.differs), "a reload shows what the page showed");
    }

    /// Opt-in: point RM_APPLY_TREE at a SCRATCH COPY of a real recompile folder (src/ + autovar/), RM_APPLY_SRC at the
    /// function's source file inside it, RM_APPLY_BASE / RM_APPLY_RVA at the image base and function.
    #[test]
    #[ignore]
    fn apply_on_a_real_tree_copy() {
        let tree = PathBuf::from(std::env::var("RM_APPLY_TREE").unwrap());
        let src = PathBuf::from(std::env::var("RM_APPLY_SRC").unwrap());
        let base = u64::from_str_radix(std::env::var("RM_APPLY_BASE").unwrap().trim_start_matches("0x"), 16).unwrap();
        let rva = u64::from_str_radix(std::env::var("RM_APPLY_RVA").unwrap().trim_start_matches("0x"), 16).unwrap();
        let c = tree.join("autovar").join(format!("{:X}.c", base + rva));
        println!("{}", apply_result(&tree, &src, base, rva, &c).unwrap());
        assert!(is_applied(&tree, rva, &c));
    }

    #[test]
    fn recheck_parses_and_records() {
        let out = "noise\n{\"cand\": 0, \"label\": \"current\", \"verdict\": \"differs\", \"edits\": 3, \"shape\": 0, \"score\": 0.9, \"ni_orig\": 6, \"ni_new\": 6, \"error\": \"\", \"behave\": \"ok\", \"behave_why\": \"8 seeds\"}\n";
        let r = parse_recheck(out).unwrap();
        assert_eq!(r.auto().0, crate::model::recomp::Auto::Behaves);
        assert!(parse_recheck("[ERROR] x\n").is_err());
        let d = std::env::temp_dir().join(format!("rm_recheck_{}", std::process::id()));
        std::fs::create_dir_all(&d).unwrap();
        let rows = d.join("rows.json");
        std::fs::write(&rows, r#"[{"va": 4096, "name": "a", "orig": 10, "new": 11, "exact": false, "exact_reloc": false, "regs_only": false, "sim": 0.5}]"#).unwrap();
        record_recheck(&rows, 4096, "a", 10, &r).unwrap();
        let ex = Recheck { verdict: "exact_reloc".into(), edits: 0, behave: String::new(), behave_why: String::new(), error: String::new() };
        record_recheck(&rows, 8192, "b", 20, &ex).unwrap();
        // behavecmp reads one row per line
        let t = std::fs::read_to_string(&rows).unwrap();
        assert_eq!(t.lines().filter(|l| l.contains("\"va\"")).count(), 2, "{t}");
        let names = |_rva: u64| None;
        let inp = crate::model::recomp::load(&d, Some(&rows), 0, &names).unwrap();
        let get = |rva: u64| inp.rows.iter().find(|x| x.rva == rva).unwrap().auto;
        assert_eq!(get(4096), crate::model::recomp::Auto::Behaves);
        assert_eq!(get(8192), crate::model::recomp::Auto::Exact);
        let ce = Recheck { verdict: "compile-error".into(), edits: 0, behave: String::new(), behave_why: String::new(), error: "x.c(3): error".into() };
        record_recheck(&rows, 4096, "a", 10, &ce).unwrap();
        let inp = crate::model::recomp::load(&d, Some(&rows), 0, &names).unwrap();
        assert_eq!(inp.rows.iter().find(|x| x.rva == 4096).unwrap().auto, crate::model::recomp::Auto::NoCompile);
        std::fs::remove_dir_all(&d).ok();
    }

    /// RM_RECHECK_TREE=<scratch copy of an emit folder> RM_RECHECK_VA=0x... RM_RECHECK_MODULE=<m> RM_BIN=<reverseme>
    /// cargo test recheck_on_a_real_tree_copy -- --ignored --nocapture
    #[test]
    #[ignore]
    fn recheck_on_a_real_tree_copy() {
        let tree = PathBuf::from(std::env::var("RM_RECHECK_TREE").unwrap());
        let va = u64::from_str_radix(std::env::var("RM_RECHECK_VA").unwrap().trim_start_matches("0x"), 16).unwrap();
        let module = std::env::var("RM_RECHECK_MODULE").unwrap();
        let out = Command::new(std::env::var("RM_BIN").unwrap()).args(["recomp1", &module, tree.to_str().unwrap(), &format!("0x{va:X}"), "--behave", "--json"]).output().unwrap();
        let r = parse_recheck(&String::from_utf8_lossy(&out.stdout)).unwrap();
        let rows = crate::model::recomp::find_rows(&tree).unwrap();
        let t0 = std::time::Instant::now();
        record_recheck(&rows, va, "x", 0, &r).unwrap();
        let base = 0x180000000u64;
        let names = |_rva: u64| None;
        let inp = crate::model::recomp::load(&tree, None, base, &names).unwrap();
        let row = inp.rows.iter().find(|x| x.rva == va - base).unwrap();
        eprintln!("{r:?} -> {:?} ({}) recorded+reloaded in {:?}", row.auto, row.why, t0.elapsed());
        assert_eq!(row.auto, r.auto().0);
    }
}
