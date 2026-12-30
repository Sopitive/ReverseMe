//! Running the recompile check from the GUI: decompile -> emit -> compile -> compare bytes, with live progress.
//!
//! The four steps are all `reverseme` verbs -- no Python: `decompile-all`, `emit`, `msvcbuild` (MSVC, also under wine; or clang
//! per source file, run here), and `bytecmp` (docs/EMIT.md, docs/BYTECMP.md). Every child gets the GUI's backend environment (same
//! store, same registered module). Progress comes from the verbs' own progress lines: `[warm] settled a/b` and `[decompile] a/b`
//! (decompile-all), `[build] round R: n/N files compiled` (msvcbuild), `[bytecmp] a/b objects compared`; emit reports time.
use crate::rm::{Cancel, Env, RmError};
use crate::settings::{RecompBuild, RecompCompiler};
use std::io::{BufRead, BufReader};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant, SystemTime};

pub const STEPS: [&str; 6] = ["Decompile", "Emit C", "Compile", "Compare bytes", "Check behaviour", "Link DLL"];
/// Share of the whole run each step usually takes (for the overall bar and the time estimate).
pub const WEIGHTS: [f32; 6] = [0.22, 0.42, 0.10, 0.03, 0.23, 0.05];

/// What a run does: the whole check, a rebuild after hand edits (no decompile / emit, behaviour only where the code changed), or a DLL.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum RunKind {
    /// Decompile, emit (hand edits kept: edits/), compile, compare, behaviour.
    Full,
    /// Compile the tree as it is (your edits in src/), compare, behaviour of what changed.
    Rebuild,
    /// Compile and link rebuilt/<module>.
    Dll,
}

impl RunKind {
    pub fn uses(self, step: usize) -> bool {
        match self { RunKind::Full => step <= 4, RunKind::Rebuild => (2..=4).contains(&step), RunKind::Dll => step == 2 || step == 5 }
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum StepState {
    Pending,
    Running,
    Done,
    Failed,
    /// Not part of this kind of run.
    Skipped,
}

#[derive(Clone, Debug)]
pub struct Step {
    pub state: StepState,
    /// Units done / total in this step; total 0 = no count (an activity indicator instead).
    pub done: u64,
    pub total: u64,
    /// What it is doing (`round 2: 3 files failed`, the last log line ...).
    pub detail: String,
    pub started: Option<Instant>,
    pub took: Option<Duration>,
}

#[derive(Clone, Debug)]
pub struct Progress {
    pub steps: Vec<Step>,
    pub started: Instant,
    pub finished: Option<Instant>,
    /// The whole run's outcome once it ended: Ok = results ready, Err = what failed.
    pub outcome: Option<Result<String, String>>,
    /// The last lines of every step's output.
    pub log: Vec<String>,
    /// Compared functions, exact matches, register-only matches.
    pub byte_results: Option<[u64; 3]>,
    /// Behavior results of an earlier check used again (the rebuilt code is the same).
    pub reused: u64,
    /// Total to check, matching behavior, partial, differing, uncheckable.
    pub behavior_results: Option<[u64; 5]>,
}

impl Progress {
    pub fn new() -> Progress {
        Progress { steps: STEPS.iter().map(|_| Step { state: StepState::Pending, done: 0, total: 0, detail: String::new(), started: None, took: None }).collect(), started: Instant::now(), finished: None, outcome: None, log: vec![], byte_results: None, reused: 0, behavior_results: None }
    }
    /// The whole run done so far, 0..1: finished steps by weight plus the running one's own fraction (half when it has no count).
    pub fn fraction(&self) -> f32 {
        let mut f = 0.0;
        let total: f32 = self.steps.iter().enumerate().filter(|(_, s)| s.state != StepState::Skipped).map(|(i, _)| WEIGHTS[i]).sum::<f32>().max(0.01);
        for (i, s) in self.steps.iter().enumerate() {
            f += WEIGHTS[i] / total * match s.state {
                StepState::Done | StepState::Failed => 1.0,   // over either way: the bar never moves back
                StepState::Running if s.total > 0 => (s.done as f32 / s.total as f32).min(1.0),
                StepState::Running => {
                    // no count: creep toward half over the step's typical length so the bar still moves
                    let t = s.started.map(|t| t.elapsed().as_secs_f32()).unwrap_or(0.0);
                    0.5 * (1.0 - (-t / 60.0).exp())
                }
                _ => 0.0,
            };
        }
        f.min(1.0)
    }
    /// Remaining time from the rate so far, once there is enough of a run to judge it.
    pub fn eta(&self) -> Option<Duration> {
        let f = self.fraction();
        let el = self.started.elapsed().as_secs_f32();
        if self.finished.is_some() || f < 0.04 || el < 5.0 { return None; }
        Some(Duration::from_secs_f32(el / f * (1.0 - f)))
    }
    pub fn running(&self) -> Option<usize> {
        self.steps.iter().position(|s| s.state == StepState::Running)
    }
    fn push_log(&mut self, line: String) {
        self.log.push(line);
        if self.log.len() > 400 { self.log.drain(..self.log.len() - 400); }
    }
}

pub type Shared = Arc<Mutex<Progress>>;

fn result_counts<const N: usize>(line: &str, prefix: &str) -> Option<[u64; N]> {
    let mut fields = line.strip_prefix(prefix)?.split_whitespace();
    let mut counts = [0; N];
    for count in &mut counts { *count = fields.next()?.parse().ok()?; }
    fields.next().is_none().then_some(counts)
}

/// Everything a run needs, captured on the UI thread.
#[derive(Clone)]
pub struct RunCfg {
    pub module: String,
    pub pe: String,
    pub total_fns: u64,
    pub dir: PathBuf,
    pub build: RecompBuild,
    pub kind: RunKind,
}

const TOOLSET_FILE: &str = "toolset.txt";

fn toolset_dir() -> Option<PathBuf> {
    std::env::var_os("RM_MSVC_DIR").map(PathBuf::from).or_else(|| dirs::home_dir().map(|h| h.join("tools").join("msvc")))
}

/// The toolset to build a tree with: the one chosen in Build settings, else the one the original was built with (emit reads
/// it from the Rich header into the Makefile), else VS 2017's when installed. "" = the wrapper's default.
pub fn toolset_for(tree: &Path, b: &crate::settings::RecompBuild) -> String {
    let set = b.msvc_ver.trim();
    if !set.is_empty() { return set.into(); }
    let make = std::fs::read_to_string(tree.join("Makefile")).unwrap_or_default();
    let val = |k: &str| make.lines().find_map(|l| l.strip_prefix(k)).map(|v| v.trim().to_string()).unwrap_or_default();
    let have = |v: &str| toolset_dir().is_some_and(|d| d.join(v).join("bin").join("x64").join("cl.exe").is_file());
    let ver = val("MSVC_VER ?=");
    let build: u32 = val("MSVC_CL_BUILD ?=").parse().unwrap_or(0);
    // (msvcbuild itself picks the exact servicing build when that is installed beside the toolset)
    if !ver.is_empty() { return if have(&format!("{ver}.{build}")) { format!("{ver}.{build}") } else { ver }; }
    if (23026..25000).contains(&build) && have("14.0") { return "14.0".into(); }
    if have("14.16") { "14.16".into() } else { String::new() }
}

/// The toolset the tree's current objects were built with (a build before this was recorded used 14.16 unless set).
pub fn built_toolset(tree: &Path, b: &crate::settings::RecompBuild) -> String {
    match std::fs::read_to_string(tree.join("build").join(TOOLSET_FILE)) {
        Ok(v) => v.trim().into(),
        Err(_) if !b.msvc_ver.trim().is_empty() => b.msvc_ver.trim().into(),
        Err(_) if toolset_dir().is_some_and(|d| d.join("14.16").is_dir()) => "14.16".into(),
        Err(_) => String::new(),
    }
}

/// Where the shipped Python tools are: next to the reverseme executable (a release folder), or one level up (a source
/// checkout: build/reverseme -> tools/).
pub fn find_tools(exe: &Path) -> Option<PathBuf> {
    let d = exe.parent()?;
    [d.join("tools"), d.parent().map(|p| p.join("tools")).unwrap_or_default()].into_iter().find(|t| t.join("emit").join("bytecmp.py").is_file())
}

/// The MSVC compiler the build will run: the configured one, else a wine wrapper in the usual places.
pub fn find_msvc_cl(cfg: &RecompBuild, tools: Option<&Path>) -> Option<PathBuf> {
    if !cfg.msvc_cl.trim().is_empty() { return Some(PathBuf::from(cfg.msvc_cl.trim())); }
    let mut c = vec![];
    if let Some(h) = dirs::home_dir() { c.push(h.join("tools").join("msvc").join("cl.sh")); }
    if let Some(t) = tools { c.push(t.join("msvc").join("cl_wine.sh")); }
    c.into_iter().find(|p| p.is_file())
}

pub fn on_path(name: &str) -> bool {
    let p = Path::new(name);
    if p.is_absolute() { return p.is_file(); }
    std::env::var_os("PATH").map(|ps| std::env::split_paths(&ps).any(|d| d.join(name).is_file() || d.join(format!("{name}.exe")).is_file())).unwrap_or(false)
}

/// What is missing before a run can start (empty = ready).
pub fn preflight(cfg: &RecompBuild, tools: Option<&Path>) -> Vec<String> {
    let mut v = vec![];
    match cfg.compiler {
        RecompCompiler::Msvc => if find_msvc_cl(cfg, tools).is_none() && !on_path("cl") { v.push("No MSVC compiler found: set the cl to run below (on Linux a wine wrapper such as ~/tools/msvc/cl.sh; tools/msvc/get_toolset.sh installs MSVC under wine), or choose clang.".into()) },
        RecompCompiler::Clang => if !on_path(cfg.clang.trim()) { v.push(format!("clang ({}) was not found. Set it below.", cfg.clang.trim())) },
    }
    v
}

fn set<F: FnOnce(&mut Progress)>(p: &Shared, f: F) {
    if let Ok(mut g) = p.lock() { f(&mut g); }
}

fn begin(p: &Shared, i: usize, total: u64) {
    set(p, |g| { let s = &mut g.steps[i]; s.state = StepState::Running; s.done = 0; s.total = total; s.started = Some(Instant::now()); s.detail.clear(); });
}

fn end(p: &Shared, i: usize, ok: bool) {
    set(p, |g| { let s = &mut g.steps[i]; s.state = if ok { StepState::Done } else { StepState::Failed }; s.took = s.started.map(|t| t.elapsed()); if ok && s.total > 0 { s.done = s.total; } });
}

/// Files in `dir` with `ext` written since `since` (a step's own output, not a previous run's).
fn count_new(dir: &Path, ext: &str, since: SystemTime) -> u64 {
    let Ok(rd) = std::fs::read_dir(dir) else { return 0 };
    rd.filter_map(|e| e.ok())
        .filter(|e| e.path().extension().is_some_and(|x| x == ext))
        .filter(|e| e.metadata().and_then(|m| m.modified()).map(|t| t >= since).unwrap_or(false))
        .count() as u64
}

fn count_ext(dir: &Path, ext: &str) -> u64 {
    std::fs::read_dir(dir).map(|rd| rd.filter_map(|e| e.ok()).filter(|e| e.path().extension().is_some_and(|x| x == ext)).count() as u64).unwrap_or(0)
}

/// Run one child to the end: its output lines go to the log (and `on_line` sees each), `poll` runs every 250 ms (progress
/// from files), Cancel kills it. Returns an error with the output's tail when it fails.
fn run_child(p: &Shared, mut cmd: Command, what: &str, cancel: &Cancel, on_line: impl Fn(&Shared, &str) + Send + Sync + 'static, poll: impl Fn(&Shared)) -> Result<(), String> {
    cmd.stdin(Stdio::null()).stdout(Stdio::piped()).stderr(Stdio::piped());
    // its own process group: decompile-all forks workers and build.py runs compilers; Cancel stops all of them, not just the parent
    #[cfg(unix)]
    { use std::os::unix::process::CommandExt; cmd.process_group(0); }
    let shown = format!("{:?}", cmd);
    set(p, |g| g.push_log(format!("$ {shown}")));
    let mut child = cmd.spawn().map_err(|e| format!("{what}: could not start ({e})"))?;
    let on_line = Arc::new(on_line);
    let mut readers = vec![];
    for stream in [child.stdout.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>), child.stderr.take().map(|s| Box::new(s) as Box<dyn std::io::Read + Send>)].into_iter().flatten() {
        let (p2, ol) = (p.clone(), on_line.clone());
        readers.push(std::thread::spawn(move || {
            for line in BufReader::new(stream).lines().map_while(Result::ok) {
                let l = line.trim_end().to_string();
                if l.is_empty() || l.starts_with("MESA") || l.starts_with("pci id") { continue; }
                ol(&p2, &l);
                set(&p2, |g| g.push_log(l));
            }
        }));
    }
    let status = loop {
        if cancel.is_cancelled() {
            kill_tree(&mut child);
            return Err("cancelled".into());
        }
        match child.try_wait() {
            Ok(Some(s)) => break s,
            Ok(None) => {}
            Err(e) => return Err(format!("{what}: {e}")),
        }
        poll(p);
        std::thread::sleep(Duration::from_millis(250));
    };
    for r in readers { r.join().ok(); }
    poll(p);
    if status.success() {
        Ok(())
    } else {
        let tail = p.lock().map(|g| g.log.iter().rev().take(6).rev().cloned().collect::<Vec<_>>().join("\n")).unwrap_or_default();
        Err(format!("{what} failed ({status}):\n{tail}"))
    }
}

/// Stop a step and everything it started (unix: the whole process group it leads).
fn kill_tree(child: &mut std::process::Child) {
    #[cfg(unix)]
    {
        let _ = Command::new("kill").args(["-KILL", "--", &format!("-{}", child.id())]).stdout(Stdio::null()).stderr(Stdio::null()).status();
    }
    child.kill().ok();
    child.wait().ok();
}

/// `a/b` right after `prefix` in a progress line.
fn frac_after(l: &str, prefix: &str) -> Option<(u64, u64)> {
    let rest = l.strip_prefix(prefix)?.trim_start();
    let w = rest.split_whitespace().next()?;
    let (a, b) = w.split_once('/')?;
    Some((a.parse().ok()?, b.parse().ok()?))
}

/// decompile-all's three phases as one 0..1000 count: planned warm-up 60%, the per-function warm pass 10%, decompiling 30%.
fn decompile_line(p: &Shared, l: &str) {
    let (base, span, what) = if let Some(x) = frac_after(l, "[warm] settled") { (0.0, 600.0, ("Analysing the call graph", x)) }
        else if let Some(x) = frac_after(l, "[warm]") { (600.0, 100.0, ("Settling the rest", x)) }
        else if let Some(x) = frac_after(l, "[decompile]") { (700.0, 300.0, ("Decompiling", x)) }
        else { if l.starts_with("[warm] levels settled") { set(p, |g| g.steps[0].done = g.steps[0].done.max(600)); } return last_line_detail(p, l) };
    let (label, (a, b)) = what;
    let v = base + span * (a as f64 / b.max(1) as f64);
    set(p, |g| { let s = &mut g.steps[0]; s.done = s.done.max(v as u64); s.detail = format!("{label}: {a} / {b} functions"); });
}

fn last_line_detail(p: &Shared, l: &str) {
    if l.starts_with("[ReverseMe]") || l.starts_with("$ ") { return; }   // the CLI's store / names banner: log only
    let s: String = l.chars().take(140).collect();
    set(p, |g| if let Some(i) = g.running() { g.steps[i].detail = s });
}

/// The whole pipeline. Writes into `cfg.dir`; on success the folder holds everything the Recompile tab reads.
pub fn run(env: &Env, cfg: &RunCfg, p: &Shared, cancel: &Cancel) -> Result<(), RmError> {
    let fail = |e: String| RmError::new("recompile check", e);
    std::fs::create_dir_all(&cfg.dir).map_err(|e| fail(format!("{}: {e}", cfg.dir.display())))?;
    let jobs = cfg.build.jobs.max(1).to_string();
    let rm = |args: &[&str]| { let mut c = Command::new(&env.exe); c.args(args); crate::rm::proc::configure(&mut c, env); c };
    let dir = cfg.dir.to_string_lossy().into_owned();
    let step = |i: usize, r: Result<(), String>| -> Result<(), RmError> {
        end(p, i, r.is_ok());
        r.map_err(|e| { set(p, |g| { g.outcome = Some(Err(e.clone())); g.finished = Some(Instant::now()); }); fail(e) })
    };

    set(p, |g| for (i, s) in g.steps.iter_mut().enumerate() { if !cfg.kind.uses(i) { s.state = StepState::Skipped; } });
    if cfg.kind != RunKind::Full && !cfg.dir.join("src").is_dir() {
        let e = "this folder has no emitted source yet: run the whole check once first".to_string();
        set(p, |g| { g.outcome = Some(Err(e.clone())); g.finished = Some(Instant::now()); });
        return Err(fail(e));
    }

    if cfg.kind == RunKind::Full {
        // 1. decompile every function (progress: decompile-all's own phase lines)
        begin(p, 0, 1000);
        let r = run_child(p, rm(&["decompile-all", &cfg.module, "--out", &dir, "--jobs", &jobs]), "decompile-all", cancel, decompile_line, |_| {});
        step(0, r)?;

        // 2. emit the C (MSVC flavour for the MSVC build); hand edits in src/ are kept (edits/)
        begin(p, 1, 0);
        let target = if cfg.build.compiler == RecompCompiler::Msvc { "msvc" } else { "clang" };
        // --bytes none: the few functions C cannot express (AVX ymm, __int128, inline asm) stay original machine code, so the
        // tree always links (Build DLL); they show as "Original bytes"
        let mut eargs = vec!["emit", cfg.module.as_str(), "--out", dir.as_str(), "--target", target];
        if cfg.build.compiler == RecompCompiler::Msvc { eargs.extend(["--bytes", "none"]); }
        let r = run_child(p, rm(&eargs), "emit", cancel, last_line_detail, |_| {});
        step(1, r)?;
    }

    // 3. compile (progress: objects written against the source files)
    let srcs = count_ext(&cfg.dir.join("src"), "c");
    begin(p, 2, srcs);
    let build = cfg.dir.join("build");
    let obj = build.join("obj");
    std::fs::create_dir_all(&obj).ok();
    let since = SystemTime::now() - Duration::from_secs(1);
    let r = match cfg.build.compiler {
        RecompCompiler::Msvc => {
            let mut args: Vec<String> = vec!["msvcbuild".into(), dir.clone(), build.to_string_lossy().into_owned(), "--jobs".into(), jobs.clone()];
            let ver = toolset_for(&cfg.dir, &cfg.build);
            if !ver.is_empty() { args.push("--msvc-ver".into()); args.push(ver.clone()); }
            std::fs::create_dir_all(&build).ok();
            std::fs::write(build.join(TOOLSET_FILE), &ver).ok();   // auto-fix and rechecks compile with what the build used
            if !cfg.build.msvc_flags.trim().is_empty() { args.push("--flags".into()); args.push(cfg.build.msvc_flags.trim().into()); }
            if let Some(cl) = find_msvc_cl(&cfg.build, None) { args.push("--cl".into()); args.push(cl.to_string_lossy().into_owned()); }
            if cfg.kind == RunKind::Dll { args.push("--link".into()); }
            let a: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
            run_child(p, rm(&a), "MSVC build", cancel, |p, l| {
                // `[link] i/N what` (msvcbuild --link): compiling is over, the link step runs
                if let Some(rest) = l.strip_prefix("[link] ") {
                    let x = frac_after(&format!("x {rest}"), "x");
                    let what = rest.splitn(2, ' ').nth(1).unwrap_or("").to_string();
                    set(p, |g| {
                        if g.steps[2].state == StepState::Running { g.steps[2].state = StepState::Done; g.steps[2].took = g.steps[2].started.map(|t| t.elapsed()); }
                        let s = &mut g.steps[5];
                        if s.state != StepState::Running { s.state = StepState::Running; s.started = Some(Instant::now()); }
                        if let Some((a, b)) = x { s.done = a; s.total = b; }
                        s.detail = if let Some(path) = rest.strip_prefix("linked ") { format!("linked {path}") } else { what };
                    });
                    return;
                }
                // `[build] round R: n/N files compiled`; a new round recompiles only the files that failed
                if let Some(rest) = l.strip_prefix("[build] round ") {
                    if let Some((r, x)) = rest.split_once(": ").and_then(|(r, t)| frac_after(&format!("x {t}"), "x").map(|x| (r.to_string(), x))) {
                        set(p, |g| { let s = &mut g.steps[2]; if r == "0" { s.done = x.0; s.total = x.1; } s.detail = if r == "0" { format!("{} of {} source files compiled", x.0, x.1) } else { format!("round {r}: recompiling {} / {} files after dropping what MSVC rejected", x.0, x.1) }; });
                    }
                } else if l.starts_with("round ") {
                    let s2 = l.to_string(); set(p, |g| g.steps[2].detail = s2);
                }
            }, |_| {})
        }
        RecompCompiler::Clang if cfg.kind == RunKind::Dll => Err("linking a DLL needs MSVC (Build settings: compiler)".to_string()),
        RecompCompiler::Clang => compile_clang(p, cfg, &obj, cancel),
    };
    if cfg.kind == RunKind::Dll {
        let linked = p.lock().ok().map(|g| g.steps[5].detail.clone()).unwrap_or_default();
        let ok = r.is_ok();
        set(p, |g| {
            for i in [2usize, 5] {
                let s = &mut g.steps[i];
                if s.state == StepState::Running || s.state == StepState::Pending { s.state = if ok { StepState::Done } else { StepState::Failed }; s.took = s.started.map(|t| t.elapsed()); }
            }
        });
        return match r {
            Ok(()) => { let out = cfg.dir.join("build").join("rebuilt").join(&cfg.module); set(p, |g| { g.outcome = Some(Ok(format!("Built {}", out.display()))); g.finished = Some(Instant::now()); }); let _ = linked; Ok(()) }
            Err(e) => { set(p, |g| { g.outcome = Some(Err(e.clone())); g.finished = Some(Instant::now()); }); Err(fail(e)) }
        };
    }
    // a build that "finished" with no object at all (every file failed) has nothing to compare: say so here
    let r = r.and_then(|_| if count_ext(&obj, "obj") + count_ext(&obj, "o") == 0 { Err("nothing compiled: every source file failed (Show output has the compiler's errors)".to_string()) } else { Ok(()) });
    step(2, r)?;

    // 4. compare with the original, byte by byte (writes build/rows.json)
    begin(p, 3, 0);
    let c = rm(&["bytecmp", &cfg.module, &dir, &obj.to_string_lossy()]);
    let r = run_child(p, c, "byte comparison", cancel, |p, l| {
        if let Some(counts) = result_counts(l, "[bytecmp-results]") { set(p, |g| g.byte_results = Some(counts)); }
        else if let Some((a, b)) = frac_after(l, "[bytecmp]") { set(p, |g| { let s = &mut g.steps[3]; s.done = a; s.total = b; s.detail = format!("{a} of {b} objects compared"); }); }
        else { last_line_detail(p, l) }
    }, |_| {});
    step(3, r)?;

    // 5. run every function that is not byte-exact against the original on seeded inputs (adds "behave" to rows.json):
    // different code that does the same thing is stable without a review
    begin(p, 4, 0);
    let objs = obj.to_string_lossy().into_owned();
    // (code an earlier check has already run keeps its result: behavecmp's own cache; its worker count is behavecmp's default,
    // from the CPU and the free memory -- the build's job count is about compilers)
    let c = rm(&["behavecmp", &cfg.module, &dir, &objs]);
    let r = run_child(p, c, "behaviour check", cancel, |p, l| {
        if let Some(counts) = result_counts(l, "[behave-results]") {
            let [total, same, partial, differs, uncheckable] = counts;
            let done = same + partial + differs + uncheckable;
            set(p, |g| {
                g.behavior_results = Some(counts);
                let s = &mut g.steps[4];
                s.done = done;
                s.total = total;
                s.detail = format!("{done} of {total} functions checked");
            });
        }
        else if let Some((done, total)) = frac_after(l, "[warm] settled") { set(p, |g| g.steps[4].detail = format!("first check of this binary: analysing the functions the original calls, {done} of {total}")); }
        else if let Some((a, b)) = frac_after(l, "[behave]") {
            let left = l.split_once(", about ").map(|(_, t)| format!(", about {t}")).unwrap_or_default();
            set(p, |g| { let s = &mut g.steps[4]; s.done = a; s.total = b; s.detail = format!("{a} of {b} functions checked{left}"); });
        }
        else if let Some(n) = l.split_once(" settled without running, ").and_then(|(_, r)| r.split_whitespace().next()?.parse().ok()) { set(p, |g| g.reused = n); }
        else { last_line_detail(p, l) }
    }, |_| {});
    // without it the byte results still stand: a failed behaviour check is a warning on its step, not a failed run
    if let Err(e) = &r {
        if e == "cancelled" { return step(4, r); }
        let msg = format!("not run: {}  (the byte comparison is loaded without it)", error_line(e));
        end(p, 4, false);
        set(p, |g| g.steps[4].detail = msg);
    } else { end(p, 4, true); }
    set(p, |g| { g.outcome = Some(Ok("Results ready".into())); g.finished = Some(Instant::now()); });
    Ok(())
}

/// The reason in a failed tool's output, for a one-line detail: its `[ERROR]` line, else the message as it is.
fn error_line(e: &str) -> &str {
    e.lines().rev().find_map(|l| l.trim().strip_prefix("[ERROR] ")).unwrap_or(e)
}

#[cfg(test)]
mod error_line_tests {
    #[test]
    fn the_reason_comes_first() {
        let e = "behaviour check failed (exit status: 3):\nrows: x\n$ rm behavecmp\n[ERROR] behavecmp: libunicorn not found (install it)";
        assert_eq!(super::error_line(e), "behavecmp: libunicorn not found (install it)");
        assert_eq!(super::error_line("spawn failed"), "spawn failed");
    }
}

/// clang, one object per source file, `jobs` at a time (the flags emit wrote to compile_flags.txt, plus one section per
/// function so bytecmp can find each).
fn compile_clang(p: &Shared, cfg: &RunCfg, obj: &Path, cancel: &Cancel) -> Result<(), String> {
    let flags: Vec<String> = std::fs::read_to_string(cfg.dir.join("compile_flags.txt")).unwrap_or_default().lines().map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    let mut srcs: Vec<PathBuf> = std::fs::read_dir(cfg.dir.join("src")).map(|rd| rd.filter_map(|e| e.ok()).map(|e| e.path()).filter(|p| p.extension().is_some_and(|x| x == "c")).collect()).unwrap_or_default();
    srcs.sort();
    let queue = Arc::new(Mutex::new(srcs));
    let failed = Arc::new(Mutex::new(Vec::<String>::new()));
    let mut ws = vec![];
    for _ in 0..cfg.build.jobs.max(1) {
        let (q, f, p2, flags, clang, obj, cancel) = (queue.clone(), failed.clone(), p.clone(), flags.clone(), cfg.build.clang.trim().to_string(), obj.to_path_buf(), cancel.clone());
        ws.push(std::thread::spawn(move || loop {
            if cancel.is_cancelled() { break; }
            let Some(src) = q.lock().unwrap().pop() else { break };
            let out = obj.join(src.file_stem().unwrap()).with_extension("o");
            let r = Command::new(&clang).args(&flags).args(["-c", "-O2", "-ffunction-sections", "-fno-asynchronous-unwind-tables"]).arg(&src).arg("-o").arg(&out).stdin(Stdio::null()).stdout(Stdio::null()).stderr(Stdio::piped()).output();
            let ok = matches!(&r, Ok(o) if o.status.success());
            if !ok {
                let first = r.ok().map(|o| String::from_utf8_lossy(&o.stderr).lines().find(|l| l.contains("error")).unwrap_or("").to_string()).unwrap_or_default();
                f.lock().unwrap().push(format!("{}: {first}", src.display()));
            }
            set(&p2, |g| { let s = &mut g.steps[2]; s.done += 1; s.detail = format!("{} of {} source files compiled", s.done, s.total); });
        }));
    }
    for w in ws { w.join().ok(); }
    if cancel.is_cancelled() { return Err("cancelled".into()); }
    let f = failed.lock().unwrap();
    if !f.is_empty() {
        set(p, |g| { for l in f.iter().take(20) { g.push_log(format!("clang: {l}")); } g.steps[2].detail = format!("{} files did not compile (their functions count as not compiling)", f.len()); });
    }
    Ok(())
}
