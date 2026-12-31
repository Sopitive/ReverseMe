//! The Recompile tab's state and actions: which results folder belongs to the module, loading it off-thread, the user's
//! grades (written at once to `recompile_grades.json` in that folder), and the view's filters.
use super::core::{Core, Screen};
use super::slot::Slot;
use crate::model::recomp::{self, Auto, Grade, GradeRec, Row, View};
use crate::rm::RmError;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

/// One module's loaded results.
pub struct RecompData {
    pub dir: PathBuf,
    pub rows_path: Option<PathBuf>,
    pub equiv_label: Option<String>,
    pub rows: Vec<Row>,
    pub grades: HashMap<u64, GradeRec>,
    pub notes: Vec<String>,
}

pub struct RecompState {
    pub data: Slot<RecompData>,
    pub view: View,
    pub only: Option<Auto>,
    pub text: String,
    /// The selected row (an rva, so it survives reloads and re-sorts).
    pub sel: Option<u64>,
    pub note_buf: String,
    pub note_for: Option<u64>,
    /// The visible order, rebuilt when the data or a filter changes.
    pub order: Vec<usize>,
    pub dirty: bool,
    /// A build running now (or the last one, until dismissed): its progress and cancel handle.
    pub run: Option<(super::recomp_run::Shared, crate::rm::Cancel)>,
    pub show_setup: bool,
    /// An autovar auto-fix run in flight (or the last, until dismissed): its progress, cancel, and whether it is a batch.
    pub auto: Option<AutoRun>,
    /// The best autovar result seen for each function (rva), shown in its detail.
    pub auto_results: HashMap<u64, super::autovar::FixResult>,
    /// Functions being compiled and compared on their own right now (after Apply, or Recheck).
    pub rechecking: std::collections::HashSet<u64>,
    /// The last one-function recheck of each function: (where it was before, what it is now), shown in its detail.
    pub recheck_note: HashMap<u64, String>,
}

/// A running (or finished) autovar auto-fix.
pub struct AutoRun {
    pub shared: super::autovar::Shared,
    pub cancel: crate::rm::Cancel,
    /// The function it targets (None = a whole-module batch).
    pub rva: Option<u64>,
    pub quick: bool,
    /// Only the review queue.
    pub review: bool,
    /// Matching library source (`sdk match`), not a search.
    pub library: bool,
}

impl Default for RecompState {
    fn default() -> Self {
        RecompState { data: Slot::Empty, view: View::Review, only: None, text: String::new(), sel: None, note_buf: String::new(), note_for: None, order: vec![], dirty: true, run: None, show_setup: false, auto: None, auto_results: HashMap::new(), rechecking: Default::default(), recheck_note: HashMap::new() }
    }
}

#[derive(Clone, Debug)]
pub enum RecompAct {
    /// Pick the decompile / emit folder (a file dialog).
    ChooseFolder,
    /// Pick the byte comparison file when it is not where the folder keeps it.
    ChooseRows,
    /// Pick (or forget, None-like via Reload) behavioural results (equiv.py JSONL).
    ChooseEquiv,
    Reload,
    Grade(u64, Option<Grade>),
    Note(u64, String),
    /// Decompile, emit, compile and compare now (Build settings say how).
    Run,
    /// Compile the tree as it is now (hand edits in src/), compare, and check behaviour where the code changed.
    Rebuild,
    /// Compile and link rebuilt/<module>.
    BuildDll,
    CancelRun,
    /// Forget a finished run's progress panel.
    DismissRun,
    /// Run autovar's variant search on one function that is not byte-exact, to try to make it match.
    AutoFix(u64),
    /// Run autovar over every not-yet-matching function in the module (uses the byte-comparison rows.json).
    AutoFixAll { quick: bool },
    /// The same for the review queue only: each function until one version of it behaves like the original.
    AutoFixReview,
    /// Fetch and compile the published source of the libraries inside the module, and find their functions in it.
    MatchLibraries,
    /// Open the window that says where each library's source comes from.
    LibrarySource,
    /// Pick the user's own copy of a library: a folder, or (true) one .lib file.
    ChooseLibSource(String, bool),
    /// Stop the autovar run.
    CancelAutoFix,
    /// Forget the finished autovar progress panel.
    DismissAutoFix,
    /// Open the C autovar produced for a function (`<out>/autovar/<VA>.c`), to copy into the source.
    OpenAutoFixC(u64),
    /// Put autovar's C for a function into its source file (kept as a hand edit, edits/<RVA>.c), then rebuild and compare.
    ApplyAutoFix(u64),
    /// Compile and compare just this function from the source as it is now (and check its behaviour), and move its
    /// row to the result: no rebuild of the module.
    Recheck(u64),
    ToggleSetup,
    /// Choose where results are written (Build settings).
    ChooseOutRoot,
    /// Open a file or folder with the desktop's default application (the file manager for a folder).
    Open(PathBuf),
    /// Show a file in its folder (selected where the platform's file manager can do that).
    Reveal(PathBuf),
    /// Write the Visual Studio solution for the results folder (`reverseme project`), then open it.
    MakeProject,
    /// Open (false) or show in its folder (true) the source file that holds a function (src/<group>.c, from groups.json).
    Source(u64, bool),
}

/// The emitted source file that holds a function: src/<group>.c, the group from groups.json.
pub fn source_file_of(dir: &std::path::Path, rva: u64) -> Option<PathBuf> {
    let t = std::fs::read_to_string(dir.join("groups.json")).ok()?;
    let v: serde_json::Value = serde_json::from_str(&t).ok()?;
    for f in v.get("functions")?.as_array()? {
        let r = f.get("rva")?.as_str()?;
        if u64::from_str_radix(r.trim_start_matches("0x"), 16).ok() == Some(rva) {
            let p = dir.join("src").join(format!("{}.c", f.get("group")?.as_str()?));
            return p.exists().then_some(p);
        }
    }
    None
}

/// Every function's emitted source file (`source_file_of` for a whole batch).
pub fn source_files(dir: &std::path::Path) -> HashMap<u64, PathBuf> {
    let Some(v) = std::fs::read_to_string(dir.join("groups.json")).ok().and_then(|t| serde_json::from_str::<serde_json::Value>(&t).ok()) else { return HashMap::new() };
    v.get("functions").and_then(|f| f.as_array()).into_iter().flatten().filter_map(|f| {
        let rva = u64::from_str_radix(f.get("rva")?.as_str()?.trim_start_matches("0x"), 16).ok()?;
        Some((rva, dir.join("src").join(format!("{}.c", f.get("group")?.as_str()?))))
    }).collect()
}

impl RecompState {
    /// Take the results a running auto-fix has produced since the last frame: the rows of the functions it changed move to
    /// their new place, and with them every count and bar on the page.
    pub fn take_auto_results(&mut self) {
        let Some(fresh) = self.auto.as_ref().and_then(|a| a.shared.lock().ok().map(|mut g| std::mem::take(&mut g.results))) else { return };
        if fresh.is_empty() { return; }
        if let Slot::Ready(d) = &mut self.data {
            for row in d.rows.iter_mut() {
                let Some(r) = fresh.get(&row.rva).filter(|r| r.already_right() || (r.applied && r.safe_to_apply())) else { continue };   // (an older result still in place says nothing new)
                (row.auto, row.why) = r.as_recheck().auto();
                row.sim = if r.matched() { Some(1.0) } else { r.score.or(row.sim) };
                self.dirty = true;
            }
        }
        super::autovar::merge_results(&mut self.auto_results, fresh);
    }
}

/// The solution `reverseme project` writes in a results folder, if there is one.
pub fn project_file(dir: &std::path::Path) -> Option<PathBuf> {
    std::fs::read_dir(dir).ok()?.flatten().map(|e| e.path()).find(|p| p.extension().is_some_and(|x| x == "sln"))
}

/// Open with the desktop's default handler, detached (no window of ours waits on it).
pub fn open_with_desktop(p: &std::path::Path) -> Result<(), String> {
    let mut c = if cfg!(windows) {
        let mut c = std::process::Command::new("explorer"); c.arg(p); c
    } else if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open"); c.arg(p); c
    } else {
        let mut c = std::process::Command::new("xdg-open"); c.arg(p); c
    };
    c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null());
    c.spawn().map(|_| ()).map_err(|e| format!("{}: {e}", p.display()))
}

/// Show a file in the file manager: selected on Windows (explorer /select) and macOS (open -R) and in file managers that
/// take the freedesktop ShowItems call; otherwise its folder opens.
pub fn reveal_with_desktop(p: &std::path::Path) -> Result<(), String> {
    let quiet = |c: &mut std::process::Command| { c.stdin(std::process::Stdio::null()).stdout(std::process::Stdio::null()).stderr(std::process::Stdio::null()); };
    if cfg!(windows) {
        let mut c = std::process::Command::new("explorer"); c.arg(format!("/select,{}", p.display())); quiet(&mut c);
        return c.spawn().map(|_| ()).map_err(|e| e.to_string());
    }
    if cfg!(target_os = "macos") {
        let mut c = std::process::Command::new("open"); c.arg("-R").arg(p); quiet(&mut c);
        return c.spawn().map(|_| ()).map_err(|e| e.to_string());
    }
    let uri = format!("file://{}", p.display());
    let mut c = std::process::Command::new("dbus-send");
    c.args(["--session", "--print-reply", "--dest=org.freedesktop.FileManager1", "--type=method_call", "/org/freedesktop/FileManager1", "org.freedesktop.FileManager1.ShowItems"]);
    c.arg(format!("array:string:{uri}")).arg("string:");
    quiet(&mut c);
    if c.status().map(|s| s.success()).unwrap_or(false) { return Ok(()); }
    open_with_desktop(p.parent().unwrap_or(p))
}

impl Core {
    fn recomp_src(&self, module: &str) -> Option<crate::settings::RecompSrc> {
        self.settings.recompile.iter().find(|s| s.module == module).cloned()
    }

    fn set_recomp_src(&mut self, src: crate::settings::RecompSrc) {
        self.settings.recompile.retain(|s| s.module != src.module);
        self.settings.recompile.push(src);
        self.save_settings_now();
    }

    pub fn recomp_act(&mut self, a: RecompAct) {
        let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
        match a {
            RecompAct::ChooseFolder => {
                let start = self.recomp_src(&module).map(|s| s.dir);
                let mut d = rfd::FileDialog::new().set_title("Choose the decompile / emit folder of this module (it holds fn/, status.jsonl, src/)");
                if let Some(s) = start.filter(|s| !s.is_empty()) { d = d.set_directory(s); }
                if let Some(p) = d.pick_folder() {
                    self.set_recomp_src(crate::settings::RecompSrc { module, dir: p.to_string_lossy().into_owned(), rows: String::new(), equiv: String::new() });
                    self.load_recomp();
                }
            }
            RecompAct::ChooseRows => {
                let Some(mut src) = self.recomp_src(&module) else { return };
                if let Some(p) = rfd::FileDialog::new().set_title("Choose the byte comparison (rows.json of `reverseme bytecmp`)").add_filter("rows.json", &["json"]).pick_file() {
                    src.rows = p.to_string_lossy().into_owned();
                    self.set_recomp_src(src);
                    self.load_recomp();
                }
            }
            RecompAct::ChooseEquiv => {
                let Some(mut src) = self.recomp_src(&module) else { return };
                if let Some(p) = rfd::FileDialog::new().set_title("Choose behaviour results (tools/emit/equiv.py JSONL)").add_filter("Equivalence rows", &["jsonl"]).add_filter("All files", &["*"]).pick_file() {
                    src.equiv = p.to_string_lossy().into_owned();
                    self.set_recomp_src(src);
                    self.load_recomp();
                }
            }
            RecompAct::Reload => self.load_recomp(),
            RecompAct::Run => self.start_recomp_run(super::recomp_run::RunKind::Full),
            RecompAct::Rebuild => self.start_recomp_run(super::recomp_run::RunKind::Rebuild),
            RecompAct::BuildDll => self.start_recomp_run(super::recomp_run::RunKind::Dll),
            RecompAct::CancelRun => {
                if let Some(l) = self.loaded() { if let Some((_, c)) = &l.extra.recomp.run { c.cancel(); } }
            }
            RecompAct::DismissRun => {
                if let Some(l) = self.loaded() { if l.extra.recomp.run.as_ref().is_some_and(|(p, _)| p.lock().map(|g| g.finished.is_some()).unwrap_or(true)) { l.extra.recomp.run = None; } }
            }
            RecompAct::AutoFix(rva) => self.start_autovar(Some(rva), false, false),
            RecompAct::AutoFixAll { quick } => self.start_autovar(None, quick, false),
            RecompAct::AutoFixReview => self.start_autovar(None, true, true),
            RecompAct::MatchLibraries => self.start_libmatch(),
            RecompAct::LibrarySource => self.open_library_sources(),
            RecompAct::ChooseLibSource(lib, file) => self.choose_library_source(&module, lib, file),
            RecompAct::CancelAutoFix => {
                if let Some(l) = self.loaded() { if let Some(a) = &l.extra.recomp.auto { a.cancel.cancel(); } }
            }
            RecompAct::DismissAutoFix => {
                if let Some(l) = self.loaded() { if l.extra.recomp.auto.as_ref().is_some_and(|a| a.shared.lock().map(|g| g.finished.is_some()).unwrap_or(true)) { l.extra.recomp.auto = None; } }
            }
            RecompAct::OpenAutoFixC(rva) => {
                let c = self.loaded().and_then(|l| l.extra.recomp.auto_results.get(&rva).and_then(|r| r.c_path.clone()));
                match c {
                    Some(path) => { if let Err(e) = open_with_desktop(&path) { self.fail(RmError::new("open autovar result", e)); } }
                    None => self.fail(RmError::new("open autovar result", "no autovar result C for this function yet")),
                }
            }
            RecompAct::ApplyAutoFix(rva) => {
                let Some(l) = self.loaded() else { return };
                let base = l.md.image_base;
                let Some(dir) = l.extra.recomp.data.ready().map(|d| d.dir.clone()) else { return };
                let Some(c) = l.extra.recomp.auto_results.get(&rva).and_then(|r| r.c_path.clone()) else {
                    self.fail(RmError::new("apply auto-fix", "no autovar result C for this function yet: run Try auto-fix first"));
                    return;
                };
                let Some(src) = source_file_of(&dir, rva) else {
                    self.fail(RmError::new("apply auto-fix", "this function is not in the emitted source (groups.json): it was left out of the C"));
                    return;
                };
                match super::autovar::apply_result(&dir, &src, base, rva, &c) {
                    Ok(msg) => {
                        if let Some(l) = self.loaded() { if let Some(r) = l.extra.recomp.auto_results.get_mut(&rva) { r.applied = true; } }
                        self.toast(format!("{msg}; checking it"));
                        // compile and compare just this function, so its row (and the bar) move now
                        self.start_recheck(rva);
                    }
                    Err(e) => self.fail(RmError::new("apply auto-fix", e)),
                }
            }
            RecompAct::Recheck(rva) => self.start_recheck(rva),
            RecompAct::ToggleSetup => {
                if let Some(l) = self.loaded() { l.extra.recomp.show_setup = !l.extra.recomp.show_setup; }
            }
            RecompAct::ChooseOutRoot => {
                if let Some(p) = rfd::FileDialog::new().set_title("Where recompile results go (one folder per module inside)").pick_folder() {
                    self.settings.recompile_build.out_root = p.to_string_lossy().into_owned();
                    self.save_settings_now();
                }
            }
            RecompAct::Source(rva, reveal) => {
                let Some(dir) = self.loaded().and_then(|l| l.extra.recomp.data.ready().map(|d| d.dir.clone())) else { return };
                match source_file_of(&dir, rva) {
                    Some(f) => { let r = if reveal { reveal_with_desktop(&f) } else { open_with_desktop(&f) }; if let Err(e) = r { self.fail(RmError::new("open source", e)); } }
                    None => self.fail(RmError::new("open source", "this function is not in the emitted source (groups.json): it was left out of the C")),
                }
            }
            RecompAct::Open(p) => { if let Err(e) = open_with_desktop(&p) { self.fail(RmError::new("open", e)); } }
            RecompAct::Reveal(p) => { if let Err(e) = reveal_with_desktop(&p) { self.fail(RmError::new("show in folder", e)); } }
            RecompAct::MakeProject => {
                let Some(dir) = self.loaded().and_then(|l| l.extra.recomp.data.ready().map(|d| d.dir.clone())) else { return };
                let Some(env) = self.jobs.be.as_ref().map(|b| b.env.clone()) else { self.fail(RmError::new("project", "ReverseMe command line not found. Set its location in Settings.")); return };
                let d2 = dir.clone();
                self.jobs.spawn("Writing the Visual Studio project", move |_be, _c| {
                    let mut c = std::process::Command::new(&env.exe);
                    c.arg("project").arg(&d2);
                    crate::rm::proc::configure(&mut c, &env);
                    let out = c.output().map_err(|e| RmError::new("project", e.to_string()))?;
                    if !out.status.success() { return Err(RmError::new("project", String::from_utf8_lossy(&out.stderr).trim().to_string())); }
                    Ok(String::from_utf8_lossy(&out.stdout).trim().to_string())
                }, move |core, r| match r {
                    Ok(msg) => {
                        core.toast(format!("Project written: {msg}"));
                        if let Some(sln) = project_file(&dir) { if let Err(e) = open_with_desktop(&sln) { core.fail(RmError::new("open project", e)); } }
                    }
                    Err(e) => core.fail(e),
                });
            }
            RecompAct::Grade(rva, g) => self.recomp_grade(rva, g, None),
            RecompAct::Note(rva, n) => {
                let cur = self.loaded().and_then(|l| l.extra.recomp.data.ready().and_then(|d| d.grades.get(&rva).map(|g| g.grade)));
                // a note needs a grade to hang on; writing one without a grade records it as "needs fix"
                self.recomp_grade(rva, Some(cur.unwrap_or(Grade::NeedsFix)), Some(n));
            }
        }
    }

    /// The folder a run of this module writes to: the remembered one, else <out root or app data>/recompile/<module>.
    pub fn recomp_out_dir(&self, module: &str) -> PathBuf {
        if let Some(s) = self.recomp_src(module).filter(|s| !s.dir.is_empty()) { return PathBuf::from(s.dir); }
        let root = if self.settings.recompile_build.out_root.trim().is_empty() {
            dirs::data_dir().unwrap_or_else(|| PathBuf::from(".")).join("reverseme-gui").join("recompile")
        } else {
            PathBuf::from(self.settings.recompile_build.out_root.trim())
        };
        root.join(module)
    }

    /// Start the whole pipeline in the background; when it ends well the folder is remembered and its results loaded.
    pub fn start_recomp_run(&mut self, kind: super::recomp_run::RunKind) {
        let Some(l) = self.loaded() else { return };
        if l.extra.recomp.run.as_ref().is_some_and(|(p, _)| p.lock().map(|g| g.finished.is_none()).unwrap_or(false)) { return; }
        let module = l.md.name.clone();
        let pe = if l.md.open_path.is_empty() { l.md.path.clone() } else { l.md.open_path.clone() };
        let total = l.md.funcs.len() as u64;
        let build = self.settings.recompile_build.clone();
        let Some(env) = self.jobs.be.as_ref().map(|b| b.env.clone()) else { self.fail(RmError::new("recompile check", "ReverseMe command line not found. Set its location in Settings.")); return };
        let tools = super::recomp_run::find_tools(&env.exe);
        let missing = super::recomp_run::preflight(&build, tools.as_deref());
        if !missing.is_empty() { self.fail(RmError::new("recompile check", missing.join("\n"))); return; }
        let dir = self.recomp_out_dir(&module);
        let cfg = super::recomp_run::RunCfg { module: module.clone(), pe, total_fns: total, dir: dir.clone(), build, kind };
        let prog: super::recomp_run::Shared = std::sync::Arc::new(std::sync::Mutex::new(super::recomp_run::Progress::new()));
        let p2 = prog.clone();
        let m2 = module.clone();
        let cancel = self.jobs.spawn(format!("Recompile check: {module}"), move |be, c| super::recomp_run::run(&be.env, &cfg, &p2, c), move |core, r| {
            match r {
                Ok(()) => {
                    // remember the folder for the module, keeping any behaviour results already chosen
                    let equiv = core.recomp_src(&m2).map(|s| s.equiv).unwrap_or_default();
                    core.set_recomp_src(crate::settings::RecompSrc { module: m2.clone(), dir: dir.to_string_lossy().into_owned(), rows: String::new(), equiv });
                    if kind != super::recomp_run::RunKind::Dll && core.loaded().is_some_and(|l| l.md.name == m2) { core.load_recomp(); }
                    core.toast(match kind {
                        super::recomp_run::RunKind::Full => format!("Recompile check of {m2} finished"),
                        super::recomp_run::RunKind::Rebuild => format!("Rebuilt {m2} and checked what changed"),
                        super::recomp_run::RunKind::Dll => format!("Built {}", dir.join("build").join("rebuilt").join(&m2).display()),
                    });
                }
                Err(e) if e.cancelled || e.message == "cancelled" => core.toast("Recompile check cancelled"),
                Err(e) => core.fail(e),
            }
        });
        if let Some(l) = self.loaded() {
            l.extra.recomp.run = Some((prog, cancel));
        }
    }

    /// Find the functions of public libraries by compiling those libraries' own source (`sdk match`), then reload.
    pub fn start_libmatch(&mut self) {
        let Some(l) = self.loaded() else { return };
        if l.extra.recomp.auto.as_ref().is_some_and(|a| a.shared.lock().map(|g| g.finished.is_none()).unwrap_or(false)) { return; }
        let (module, image) = (l.md.name.clone(), l.md.path.clone());
        let Some(tree) = l.extra.recomp.data.ready().map(|d| d.dir.clone()) else { return };
        let before = l.extra.recomp.data.ready().map(|d| recomp::stats(&d.rows).exact).unwrap_or(0);
        let jobs = self.settings.recompile_build.jobs.clamp(1, 16);
        let args = super::libsrc::match_args(&self.settings.library_sources, &module);
        let shared: super::autovar::Shared = Default::default();
        let (s2, m2) = (shared.clone(), module.clone());
        let cancel = self.jobs.spawn(format!("Library source for {module}"), move |be, c| {
            let mut cmd = std::process::Command::new(&be.env.exe);
            cmd.args(["sdk", "match"]).arg(&image).arg("--tree").arg(&tree).arg("-j").arg(jobs.to_string()).args(&args);
            super::autovar::stream(&be.env, cmd, &s2, c).map_err(|e| RmError::new("library source", e))
        }, move |core, r| {
            if let Some(l) = core.module(&m2) {
                if let Some(a) = &l.extra.recomp.auto { if let Ok(mut g) = a.shared.lock() { g.finished = Some(r.as_ref().map(|_| ()).map_err(|e| e.message.clone())); } }
            }
            match r {
                Ok(()) => { core.toast(format!("Library source matched ({before} functions were byte-exact before)")); core.load_recomp(); }
                Err(e) if e.message.contains("cancelled") => core.toast("Cancelled"),
                Err(e) => core.fail(e),
            }
        });
        if let Some(l) = self.loaded() { l.extra.recomp.auto = Some(AutoRun { shared, cancel, rva: None, quick: false, review: false, library: true }); }
    }

    /// Run autovar's variant search: on one function (`Some(rva)`) or every not-yet-matching function (`None`, batch).
    /// Writes candidate C into `<folder>/autovar/`; the results are read back and shown per function.
    /// `review`: only the functions in the review queue.
    pub fn start_autovar(&mut self, rva: Option<u64>, quick: bool, review: bool) {
        let Some(l) = self.loaded() else { return };
        if l.extra.recomp.auto.as_ref().is_some_and(|a| a.shared.lock().map(|g| g.finished.is_none()).unwrap_or(false)) { return; }
        let module = l.md.name.clone();
        let base = l.md.image_base;
        let Slot::Ready(d) = &l.extra.recomp.data else {
            self.fail(RmError::new("auto-fix", "load the recompile results first"));
            return;
        };
        let tree = d.dir.clone();
        let rows = d.rows_path.clone();
        let queue = review.then(|| d.rows.iter().filter(|r| r.verdict() == crate::model::recomp::Verdict::Review && r.auto.has_c()).map(|r| r.rva).collect::<Vec<_>>());
        if queue.as_ref().is_some_and(|q| q.is_empty()) {
            self.toast("The review queue has no function auto-fix could change");
            return;
        }
        if rva.is_none() && rows.is_none() {
            self.fail(RmError::new("auto-fix", "a whole-module auto-fix needs the byte comparison (rows.json). Use \"Byte comparison\u{2026}\" first, or auto-fix one function at a time."));
            return;
        }
        let Some(env) = self.jobs.be.as_ref().map(|b| b.env.clone()) else {
            self.fail(RmError::new("auto-fix", "ReverseMe command line not found. Set its location in Settings."));
            return;
        };
        let Some(tools) = super::recomp_run::find_tools(&env.exe) else {
            self.fail(RmError::new("auto-fix", "the shipped tools/ folder (edit_model/autovar.py) was not found next to the reverseme executable"));
            return;
        };
        let Some((python, script)) = super::autovar::tooling(&tools) else {
            self.fail(RmError::new("auto-fix", "autovar needs Python (the bundled tools/.uvenv or python3 on PATH) and tools/edit_model/autovar.py"));
            return;
        };
        let cfg = super::autovar::RunCfg {
            module: module.clone(),
            tree: tree.clone(),
            out_dir: tree.join(if quick { "autovar-quick" } else { "autovar" }),
            base,
            targets: rva.into_iter().collect(),
            record: rows.clone(),
            rows: rva.is_none().then_some(rows).flatten(),
            msvc_ver: super::recomp_run::built_toolset(&tree, &self.settings.recompile_build),
            budget_s: if review { 120 } else if rva.is_some() { 180 } else { 600 },
            // (each worker is one cl at a time: as many as the build itself uses)
            jobs: if rva.is_some() { 1 } else { self.settings.recompile_build.jobs.clamp(1, 16) as u32 },
            quick,
            review: queue,
        };
        let shared: super::autovar::Shared = std::sync::Arc::new(std::sync::Mutex::new(super::autovar::Progress::default()));
        let s2 = shared.clone();
        let m2 = module.clone();
        let label = match rva {
            Some(r) => format!("Auto-fix 0x{:X}", base + r),
            None => format!("Auto-fix {module}"),
        };
        let cancel = self.jobs.spawn(label, move |be, c| super::autovar::run(&be.env, &python, &script, &cfg, &s2, c).map_err(|e| RmError::new("auto-fix", e)), move |core, r| {
            if let Some(l) = core.module(&m2) {
                l.extra.recomp.take_auto_results();
                match &r {
                    Ok(map) => super::autovar::merge_results(&mut l.extra.recomp.auto_results, map.clone()),
                    Err(_) => {}
                }
                if let Some(a) = &l.extra.recomp.auto {
                    if let Ok(mut g) = a.shared.lock() {
                        g.finished = Some(r.as_ref().map(|_| ()).map_err(|e| e.message.clone()));
                    }
                }
            }
            match r {
                // one function: say what happened to it (an autovar error is a failure, not a quiet "finished")
                Ok(map) if rva.is_some() => match rva.and_then(|k| map.get(&k)) {
                    Some(fr) if !fr.error.is_empty() => core.fail(RmError::new("auto-fix", fr.error.clone())),
                    Some(fr) => core.toast(format!("Auto-fix: {}", fr.summary())),
                    None => core.fail(RmError::new("auto-fix", "autovar wrote no result for this function; see the auto-fix log for why")),
                },
                Ok(map) => {
                    let failed = map.values().filter(|f| !f.error.is_empty()).count();
                    let better = map.values().filter(|f| f.applied && f.safe_to_apply()).count();
                    core.toast(format!("Auto-fix finished: {} function(s), {better} better versions in the source{}", map.len(), if failed > 0 { format!(", {failed} failed") } else { String::new() }))
                }
                Err(e) if e.cancelled || e.message.contains("cancelled") => core.toast("Auto-fix cancelled"),
                Err(e) => core.fail(e),
            }
        });
        if let Some(l) = self.loaded() {
            l.extra.recomp.auto = Some(AutoRun { shared, cancel, rva, quick, review, library: false });
        }
    }

    /// Compile and compare one function from the source as it is now (`recomp1 --behave`), then move its row: the
    /// headline bar and counts follow at once. The result is recorded in rows.json so a reload keeps it.
    pub fn start_recheck(&mut self, rva: u64) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        let base = l.md.image_base;
        let Some(d) = l.extra.recomp.data.ready() else { return };
        let dir = d.dir.clone();
        let rows_path = d.rows_path.clone();
        let build = self.settings.recompile_build.clone();
        let Some(l) = self.loaded() else { return };
        let Some(d) = l.extra.recomp.data.ready() else { return };
        let (name, size, before) = d.rows.iter().find(|r| r.rva == rva).map(|r| (r.name.clone(), r.size, Some(r.auto))).unwrap_or_else(|| (format!("sub_{:X}", base + rva), 0, None));
        if !l.extra.recomp.rechecking.insert(rva) { return; }   // already running for it
        let va = base + rva;
        let m2 = module.clone();
        let n2 = name.clone();
        let dir2 = dir.clone();
        self.jobs.spawn(format!("Checking {name}"), move |be, c| {
            let dirs = dir.to_string_lossy().into_owned();
            // recomp1 exits 3 when the function does not match: the verdict is in its JSON line either way
            let args: Vec<String> = ["recomp1", module.as_str(), dirs.as_str(), &format!("0x{va:X}"), "--behave", "--json"].iter().map(|s| s.to_string()).collect();
            // a warm server keeps the original's analysis between rechecks (seconds per function); a one-shot run if it
            // cannot start or dies
            let limit = std::time::Duration::from_secs(900);
            let ver = super::recomp_run::built_toolset(&dir, &build);
            let out = match super::recomp1_srv::call(&be.env, &module, &ver, &args[2..], c, limit) {
                Ok(r) => crate::rm::proc::Output { stdout: r.stdout, stderr: r.stderr },
                Err(e) if e.cancelled => return Err(e),
                Err(_) => crate::rm::proc::run_code(&be.env, &args, c, limit, true)?.0,
            };
            let r = super::autovar::parse_recheck(&out.stdout).map_err(|_| {
                let why = out.stderr.lines().rev().find(|l| l.contains("ERROR")).or_else(|| out.stderr.lines().last()).unwrap_or("no output").to_string();
                RmError::new("recheck", why).with_detail(out.stderr.clone())
            })?;
            let saved = match &rows_path {
                Some(p) => super::autovar::record_recheck(p, va, &n2, size, &r).err(),
                None => Some("no rows.json to record it in".to_string()),
            };
            Ok((r, saved))
        }, move |core, res| {
            if let Some(l) = core.module(&m2) { l.extra.recomp.rechecking.remove(&rva); }
            let (r, saved) = match res { Ok(x) => x, Err(e) => { core.fail(e); return; } };
            let Some(l) = core.module(&m2) else { return };
            let (auto, why) = r.auto();
            if let Slot::Ready(d) = &mut l.extra.recomp.data {
                if let Some(row) = d.rows.iter_mut().find(|x| x.rva == rva) {
                    row.auto = auto;
                    row.why = why;
                    if r.exact() { row.sim = Some(1.0); }
                }
            }
            l.extra.recomp.dirty = true;
            let what = match auto {
                Auto::Differs | Auto::Behaves => format!("{} ({} differing instructions)", auto.label(), r.edits),
                _ => auto.label().to_string(),
            };
            let msg = match before {
                Some(b) if b != auto => format!("{name}: {} \u{2192} {what}", b.label()),
                Some(_) => format!("{name}: still {what}"),
                None => format!("{name}: {what}"),
            };
            l.extra.recomp.recheck_note.insert(rva, msg.clone());
            if let Some(a) = l.extra.recomp.auto_results.get_mut(&rva) { a.applied = super::autovar::is_applied(&dir2, rva, a.c_path.as_deref().unwrap_or(Path::new(""))); }
            match saved {
                None => core.toast(msg),
                Some(e) => core.toast(format!("{msg} (not saved to rows.json: {e})")),
            }
        });
    }

    /// Load (or reload) the results folder remembered for the module on screen.
    pub fn load_recomp(&mut self) {
        let Some(l) = self.loaded() else { return };
        let module = l.md.name.clone();
        let md = l.md.clone();
        let Some(src) = self.recomp_src(&module) else { return };
        let m2 = module.clone();
        let image_base = md.image_base;
        let c = self.jobs.spawn("Reading recompile results", move |_be, _c| {
            let dir = PathBuf::from(&src.dir);
            let rows_override = (!src.rows.is_empty()).then(|| PathBuf::from(&src.rows));
            let names = |rva: u64| md.find(rva).map(|f| (f.name.clone(), f.size as u64));
            let inp = recomp::load(&dir, rows_override.as_deref(), md.image_base, &names).map_err(|e| RmError::new("recompile results", e))?;
            let mut notes = inp.notes;
            let equiv = if src.equiv.is_empty() {
                None
            } else {
                match std::fs::read_to_string(&src.equiv).map_err(|e| e.to_string()).and_then(|t| crate::model::diff::parse_equiv(&t, &src.equiv)) {
                    Ok(e) => Some(e),
                    Err(e) => { notes.push(format!("behaviour results not read: {e}")); None }
                }
            };
            let grades = recomp::read_grades(&dir);
            let mut rows = inp.rows;
            recomp::merge(&mut rows, &grades, equiv.as_ref());
            Ok(RecompData { dir, rows_path: inp.rows_path, equiv_label: equiv.map(|e| e.label), rows, grades, notes })
        }, move |core, r| {
            if let Some(l) = core.module(&m2) {
                // pick up autovar results already on disk for this folder (so a past auto-fix shows after a reload)
                if let Ok(d) = &r {
                    let mut results = super::autovar::read_results(&d.dir.join("autovar"), image_base);
                    let quick = super::autovar::read_results(&d.dir.join("autovar-quick"), image_base);
                    super::autovar::merge_results(&mut results, quick);
                    l.extra.recomp.auto_results = results;
                }
                l.extra.recomp.data.set(r);
                l.extra.recomp.dirty = true;
            }
        });
        if let Screen::Main(l) = &mut self.screen {
            l.extra.recomp.data.start(c);
        }
    }

    /// Set or clear a function's grade (and optionally its note); written to the folder's grades file at once.
    fn recomp_grade(&mut self, rva: u64, g: Option<Grade>, note: Option<String>) {
        let Some(l) = self.loaded() else { return };
        let Slot::Ready(d) = &mut l.extra.recomp.data else { return };
        let Some(row) = d.rows.iter_mut().find(|r| r.rva == rva) else { return };
        match g {
            Some(grade) => {
                let keep_note = d.grades.get(&rva).map(|x| x.note.clone()).unwrap_or_default();
                let rec = GradeRec { grade, note: note.unwrap_or(keep_note), c_hash: row.c_hash.clone(), at: now_text() };
                d.grades.insert(rva, rec.clone());
                row.grade = Some(rec);
                row.stale = false;
            }
            None => {
                d.grades.remove(&rva);
                row.grade = None;
                row.stale = false;
            }
        }
        let res = recomp::write_grades(&d.dir, &d.grades);
        l.extra.recomp.dirty = true;
        if let Err(e) = res {
            self.fail(RmError::new("save recompile grades", e));
        }
    }
}

fn now_text() -> String {
    let s = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    format!("{s}")
}
