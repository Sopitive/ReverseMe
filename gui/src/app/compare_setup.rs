//! "Compare two versions": pick any two files on disk, open each as a module (an older build of a file whose name
//! already means another build opens under an alias, see `model::versions`), then match them with builddiff and
//! show the Compare view. The dialog is drawn in `ui/dialogs.rs::compare_setup`; `tick_compare` drives the steps.
use super::core::*;
use super::diff::DiffAct;
use crate::model::versions::{self, Plan};
use std::path::{Path, PathBuf};
use std::time::Instant;

#[derive(Default)]
pub struct CompareDlg {
    pub a: String,
    pub b: String,
    /// The plan for the current (a, b), and the inputs it was made for.
    pub plan: Option<Result<(Plan, Plan), String>>,
    pub plan_for: (String, String),
    pub run: Option<CompareRun>,
    pub error: String,
}

pub struct CompareRun {
    pub plans: [Plan; 2],
    /// What each side opens: the file itself, or its alias link.
    pub open: [String; 2],
    pub started: [bool; 2],
    pub stage: String,
    pub since: Instant,
}

impl Core {
    fn project_root(&self) -> Option<PathBuf> {
        self.jobs.be.as_ref().map(|b| b.env.root.clone())
    }

    /// Every open module with the path it was opened from.
    fn open_with_paths(&self) -> Vec<(String, String)> {
        self.open_modules().into_iter().filter_map(|(n, _)| self.module_data(&n).map(|m| (n, if m.open_path.is_empty() { m.path.clone() } else { m.open_path.clone() }))).collect()
    }

    /// The Compare > Compare two versions dialog, prefilled with the comparison on screen (or the open modules).
    pub fn show_compare_setup(&mut self) {
        if self.dialogs.compare.as_ref().is_some_and(|d| d.run.is_some()) {
            return; // already running: keep showing its progress
        }
        let paths = self.open_with_paths();
        let path_of = |n: &str| paths.iter().find(|(m, _)| m == n).map(|(_, p)| p.clone()).unwrap_or_default();
        let (a, b) = match self.diff.as_ref() {
            Some(d) => (path_of(&d.a_mod), path_of(&d.b_mod)),
            None => (String::new(), self.loaded().map(|l| if l.md.open_path.is_empty() { l.md.path.clone() } else { l.md.open_path.clone() }).unwrap_or_default()),
        };
        self.dialogs.compare = Some(CompareDlg { a, b, ..Default::default() });
    }

    /// Re-plan the dialog's module names when its paths changed.
    pub fn refresh_compare_plan(&mut self) {
        let open = self.open_with_paths();
        let root = self.project_root();
        let Some(d) = self.dialogs.compare.as_mut() else { return };
        let key = (d.a.trim().to_string(), d.b.trim().to_string());
        if d.plan.is_some() && d.plan_for == key {
            return;
        }
        d.plan_for = key.clone();
        d.plan = Some(plan_for(&key.0, &key.1, &open, root.as_deref()));
    }

    pub fn start_compare(&mut self) {
        if self.jobs.be.is_none() {
            self.dialogs.locate = true;
            return;
        }
        self.dialogs.compare.as_mut().map(|d| d.plan = None);
        self.refresh_compare_plan();
        let Some(d) = self.dialogs.compare.as_mut() else { return };
        let (pa, pb) = match d.plan.clone() {
            Some(Ok(p)) => p,
            Some(Err(e)) => { d.error = e; return; }
            None => return,
        };
        let real = [d.a.trim().to_string(), d.b.trim().to_string()];
        let mut open = [String::new(), String::new()];
        for (k, p) in [&pa, &pb].into_iter().enumerate() {
            open[k] = match p {
                Plan::Alias { link, .. } => {
                    if let Err(e) = versions::make_link(link, Path::new(&real[k])) {
                        d.error = format!("Could not make the alias {}: {e}", link.display());
                        return;
                    }
                    link.to_string_lossy().into_owned()
                }
                _ => real[k].clone(),
            };
        }
        d.error.clear();
        d.run = Some(CompareRun { plans: [pa, pb], open, started: [false, false], stage: "Starting".into(), since: Instant::now() });
        self.log.push(format!("compare: A {} -> {}, B {} -> {}", real[0], d.run.as_ref().unwrap().plans[0].name(), real[1], d.run.as_ref().unwrap().plans[1].name()));
    }

    pub fn cancel_compare(&mut self) {
        if let Some(d) = self.dialogs.compare.as_mut() {
            d.run = None;
        }
    }

    /// Each frame: open what is not open yet (one file at a time), then match the two.
    pub fn tick_compare(&mut self) {
        let Some(run) = self.dialogs.compare.as_ref().and_then(|d| d.run.as_ref()) else { return };
        let names = [run.plans[0].name().to_string(), run.plans[1].name().to_string()];
        let opening = self.opening_bg.is_some() || matches!(self.screen, Screen::Opening { .. });
        for k in 0..2 {
            if self.module_data(&names[k]).is_some() {
                continue;
            }
            let side = if k == 0 { "A" } else { "B" };
            let run = self.dialogs.compare.as_mut().unwrap().run.as_mut().unwrap();
            if opening {
                if run.started[k] { run.stage = format!("Opening {side} as {} (indexing a new build takes a few seconds)", names[k]); }
                return; // one file opens at a time
            }
            if run.started[k] {
                // its open finished without the module: it failed (the error is shown by `fail`)
                let d = self.dialogs.compare.as_mut().unwrap();
                d.error = format!("Could not open {side} ({}). See the error for why.", run_path(d, k));
                d.run = None;
                return;
            }
            run.started[k] = true;
            run.stage = format!("Opening {side} as {}", names[k]);
            let p = run.open[k].clone();
            self.open_path(p);
            return;
        }
        // both open: show them in Compare and match
        self.dialogs.compare = None;
        self.diff_act(DiffAct::SetModules(names[0].clone(), names[1].clone()));
        self.show_diff = true;
        self.diff_act(DiffAct::RunBuildDiff);
    }
}

fn run_path(d: &CompareDlg, k: usize) -> String {
    d.run.as_ref().map(|r| r.open[k].clone()).unwrap_or_default()
}

/// Check the two paths and plan their module names.
pub fn plan_for(a: &str, b: &str, open: &[(String, String)], root: Option<&Path>) -> Result<(Plan, Plan), String> {
    if a.is_empty() || b.is_empty() {
        return Err("Choose both files.".into());
    }
    for (s, p) in [("A", a), ("B", b)] {
        if !Path::new(p).is_file() {
            return Err(format!("{s}: '{p}' is not a file."));
        }
    }
    if let (Ok(x), Ok(y)) = (crate::util::real_path(a), crate::util::real_path(b)) {
        if x == y {
            return Err("A and B are the same file.".into());
        }
    }
    let root = root.map(|r| r.to_path_buf()).unwrap_or_default();
    let reg = |n: &str| versions::registered_in(&root, n);
    Ok(versions::plan(Path::new(a), Path::new(b), open, &reg, &root.join(".reverseme").join("versions")))
}
