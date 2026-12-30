//! `reverseme-gui --compare-shots DIR --a OLD --b NEW [--project DIR] [--annot DIR] [--squat]`
//!
//! Compare two versions end to end, offscreen, the way the user starts it: from the start screen, Compare >
//! Compare two versions, the two paths, Run. Checks that both files open (a build whose name already means
//! another file through an alias, without re-pointing that name), builddiff runs, the matched / changed /
//! only-in-A / only-in-B lists fill, and a changed pair's side-by-side C loads. `--squat` first registers
//! OLD's file name to NEW in the throw-away project (the situation where the old build must not take the name).
//! The run uses a throw-away project / store unless `--project` / `--annot` say otherwise.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{Core, Screen};
use crate::app::diff::DiffAct;
use crate::model::diff::{Row, Show};
use crate::settings::{Settings, ThemeChoice};
use std::time::Instant;

struct T { pass: usize, fail: usize }
impl T {
    fn check(&mut self, name: &str, ok: bool, info: impl std::fmt::Display) {
        if ok { self.pass += 1; println!("PASS  {name}  ({info})"); } else { self.fail += 1; println!("FAIL  {name}: {info}"); }
    }
}

fn rows_with(h: &mut Harness, show: Show) -> usize {
    if let Some(d) = h.core.diff.as_mut() { d.filter.show = show; d.rows_dirty = true; }
    h.frame();
    h.core.diff.as_ref().map(|d| d.rows.len()).unwrap_or(0)
}

pub fn run(out: &std::path::Path, a: &str, b: &str, project: &str, annot: &str, squat: bool, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let mut t = T { pass: 0, fail: 0 };
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = if project.is_empty() { base.join("proj-compareshots").to_string_lossy().into_owned() } else { project.to_string() };
    s.scratch_dir = if annot.is_empty() { base.join("annot-compareshots").to_string_lossy().into_owned() } else { annot.to_string() };
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    s.reopen_last = false;
    s.call_timeout_secs = s.call_timeout_secs.max(600);
    let proj = std::path::PathBuf::from(&s.project_dir);
    let profile = proj.join(".reverseme").join("profile");
    if squat {
        std::fs::create_dir_all(profile.parent().unwrap()).ok();
        let _ = std::fs::write(&profile, format!("dll={}\n", b.replace(&crate::util::file_name(b), &crate::util::file_name(a))));
    }
    let squatted = crate::model::versions::registered_in(&proj, &crate::util::file_name(a));
    let mut h = Harness::new(base.join("cfg-compareshots"), s, (1600, 940));
    h.core.settings.theme = ThemeChoice::Dark;
    h.frame();

    // ---- 1. the dialog, from the start screen (no module open)
    t.check("starts with no module open", h.core.open_modules().is_empty(), h.core.open_modules().len());
    h.do_actions(vec![Action::Diff(DiffAct::ShowSetup)]);
    if let Some(d) = h.core.dialogs.compare.as_mut() { d.a = a.to_string(); d.b = b.to_string(); }
    h.frame();
    let plan = h.core.dialogs.compare.as_ref().and_then(|d| d.plan.clone());
    let names = match &plan { Some(Ok((x, y))) => (x.name().to_string(), y.name().to_string()), other => { println!("FAIL plan: {other:?}"); return 1; } };
    println!("plan: A -> {:?}, B -> {:?}", plan.as_ref().unwrap().as_ref().unwrap().0, plan.as_ref().unwrap().as_ref().unwrap().1);
    t.check("the two builds get two different module names", names.0 != names.1, format!("{} / {}", names.0, names.1));
    if squatted.is_some() {
        t.check("A's name means another file here: A opens under an alias", names.0 != crate::util::file_name(a), &names.0);
    }
    h.shot(out, "01-compare-dialog");

    // ---- 2. Run: both open, then builddiff
    let t0 = Instant::now();
    h.do_actions(vec![Action::Diff(DiffAct::StartCompare)]);
    h.frame();
    h.shot(out, "02-compare-running");
    let ok = h.settle(1200, |c: &mut Core| c.diff.as_ref().is_some_and(|d| d.corr.ready().is_some() || matches!(d.corr, crate::app::slot::Slot::Failed(_))) || c.dialogs.compare.as_ref().is_some_and(|d| d.run.is_none() && !d.error.is_empty()));
    let err = h.core.dialogs.compare.as_ref().map(|d| d.error.clone()).unwrap_or_default();
    let failed = h.core.diff.as_ref().and_then(|d| if let crate::app::slot::Slot::Failed(e) = &d.corr { Some(e.message.clone()) } else { None });
    t.check("opening both and matching finishes", ok && err.is_empty() && failed.is_none(), format!("{:.1}s err={err:?} builddiff={failed:?} log={:?}", t0.elapsed().as_secs_f32(), h.core.log.iter().rev().take(4).collect::<Vec<_>>()));
    if !ok || failed.is_some() || !err.is_empty() { h.shot(out, "02b-failed"); println!("{} passed, {} failed", t.pass, t.fail); return 1; }
    let mods: Vec<String> = h.core.open_modules().into_iter().map(|(n, _)| n).collect();
    t.check("both builds are open modules", mods.contains(&names.0) && mods.contains(&names.1), format!("{mods:?}"));
    t.check("the Compare view is on screen for A vs B", h.core.show_diff && h.core.diff.as_ref().is_some_and(|d| d.a_mod == names.0 && d.b_mod == names.1), format!("show={} {:?}", h.core.show_diff, h.core.diff.as_ref().map(|d| (d.a_mod.clone(), d.b_mod.clone()))));
    if let Some(sq) = &squatted {
        let now = crate::model::versions::registered_in(&proj, &crate::util::file_name(a));
        t.check("the name A's file goes by still means the file it meant", now.as_ref() == Some(sq), format!("{:?} -> {:?}", sq, now));
    }
    let (np, nch, fa, fb) = h.core.diff.as_ref().and_then(|d| d.corr.ready()).map(|c| (c.pairs.len(), c.changed, c.fn_a, c.fn_b)).unwrap_or_default();
    t.check("builddiff matched functions", np > 0, format!("{np} matched, {nch} changed, fnA {fa} fnB {fb}"));
    h.settle(30, |c| c.diff.as_ref().is_some_and(|d| !d.rows_dirty));
    let changed = rows_with(&mut h, Show::Changed);
    let matched = rows_with(&mut h, Show::Matched);
    let only_a = rows_with(&mut h, Show::OnlyA);
    let only_b = rows_with(&mut h, Show::OnlyB);
    t.check("lists: changed / matched / only in A / only in B", changed > 0 && matched == np && only_a > 0 && only_b > 0, format!("changed {changed}, matched {matched}, only A {only_a}, only B {only_b}"));
    h.shot(out, "03-only-in-a");

    // ---- 3. a changed pair, side by side
    rows_with(&mut h, Show::Changed);
    let first = h.core.diff.as_ref().and_then(|d| d.rows.iter().find(|r| matches!(r, Row::Pair(_))).copied());
    if let Some(r) = first { h.do_actions(vec![Action::Diff(DiffAct::Select(r))]); }
    let loaded = h.settle(600, |c| {
        let Some(d) = c.diff.as_ref() else { return false };
        let Some((Some(x), Some(y))) = d.sel_pair() else { return false };
        d.tdiff.get(&(x, y)).is_some_and(|s| s.ready().is_some() || matches!(s, crate::app::slot::Slot::Failed(_)))
    });
    let st = h.core.diff.as_ref().and_then(|d| { let (x, y) = d.sel_pair()?; d.tdiff.get(&(x?, y?)).and_then(|s| s.ready()).map(|td| (td.rows.len(), td.starts.len())) });
    t.check("a changed pair's decompiles load and align", loaded && st.is_some_and(|(n, _)| n > 0), format!("{st:?} (rows, change blocks)"));
    h.shot(out, "04-changed-pair");
    println!("{} passed, {} failed", t.pass, t.fail);
    if t.fail == 0 { 0 } else { 1 }
}

/// `reverseme-gui --open-shots DIR --first FILE --then FILE_OR_MODULE_NAME`: open one file, decompile, then open a
/// second -- by path or by bare module name, one the GUI's project has never seen -- next to it, and check its
/// decompile is real C (not the warm backend's "couldn't find <module> on disk").
pub fn open_run(out: &std::path::Path, first: &str, then: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let mut t = T { pass: 0, fail: 0 };
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-openshots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-openshots").to_string_lossy().into_owned();
    s.reverseme_path = exe.to_string();
    s.reopen_last = false;
    s.call_timeout_secs = s.call_timeout_secs.max(600);
    let mut h = Harness::new(base.join("cfg-openshots"), s, (1600, 940));
    let decomp_of = |c: &mut Core| -> Option<String> {
        let l = c.loaded()?;
        let r = l.current?;
        let st = l.fns.get(&r)?;
        match &st.decomp {
            crate::app::slot::Slot::Ready(d) => Some(d.text.clone()),
            crate::app::slot::Slot::Failed(e) => Some(format!("FAILED: {}", e.message)),
            _ => None,
        }
    };
    for (k, p) in [first, then].into_iter().enumerate() {
        let want = crate::util::file_name(p);
        h.core.open_path(p.to_string());
        let opened = h.settle(900, |c| c.opening_bg.is_none() && !matches!(c.screen, Screen::Opening { .. }) && c.loaded().is_some_and(|l| l.md.name == want));
        t.check(&format!("{} opens ({})", want, if k == 0 { "first" } else { "next to the first" }), opened, h.core.log.iter().rev().take(2).cloned().collect::<Vec<_>>().join(" | "));
        if !opened { break; }
        h.settle(600, |c| decomp_of(c).is_some());
        let txt = decomp_of(&mut h.core).unwrap_or_default();
        let head: String = txt.lines().take(3).collect::<Vec<_>>().join(" / ");
        t.check(&format!("{} decompiles to C", want), !txt.is_empty() && !txt.contains("couldn't find") && !txt.starts_with("FAILED") && !txt.trim_start().starts_with("$ "), head);
        h.shot(out, &format!("open-{}", k + 1));
    }
    println!("{} passed, {} failed", t.pass, t.fail);
    if t.fail == 0 { 0 } else { 1 }
}
