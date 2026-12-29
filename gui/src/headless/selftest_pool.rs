//! Self-test, pool part: File > Shared names through the real UI against the real command line. Names 20 functions of
//! the sample in a scratch store, pushes them to a scratch pool, opens a copy of the sample one byte longer (the same
//! code under another SHA-256, so another build), then Find names + Apply in the dialog. Writes
//! `<scratch>/pool-dialog.png`.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::Screen;
use crate::app::pool::PoolAct;
use crate::settings::Settings;

type Check<'a> = &'a mut dyn FnMut(&str, bool, String);

pub fn run(check: Check, sample: &str, exe_hint: &str) {
    let base = super::scratch_base();
    let (proj, pool, copy_dir, annot) = (base.join("proj-selftest-pool"), base.join("pool-selftest"), base.join("pool-copy"), base.join("annot-selftest-pool"));
    // every store this test writes: a name left by an earlier run would make the checks pass on nothing
    for d in [&proj, &pool, &copy_dir, &annot, &base.join("cfg-selftest-pool")] { let _ = std::fs::remove_dir_all(d); let _ = std::fs::create_dir_all(d); }
    let mut s = Settings::default();
    s.project_dir = proj.to_string_lossy().into_owned();
    s.scratch_dir = annot.to_string_lossy().into_owned();
    s.reverseme_path = exe_hint.to_string();
    let mut h = Harness::new(base.join("cfg-selftest-pool"), s, (1300, 860));
    h.core.open_path(sample.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) { check("pool: sample opens", false, "did not open".into()); return; }
    let (name, picks) = {
        let l = h.core.loaded().unwrap();
        // unnamed functions only: an export (memchr) keeps its own name in the copy and would count as "differs"
        let mut v: Vec<u64> = l.md.funcs.iter().filter(|f| f.size >= 80 && f.size <= 3000 && !f.named && f.name.starts_with("sub_")).map(|f| f.rva).collect();
        let step = (v.len() / 20).max(1);
        v = v.into_iter().step_by(step).take(20).collect();
        (l.md.name.clone(), v)
    };
    let Some(be) = h.core.jobs.be.clone() else { check("pool: backend", false, "none".into()); return; };
    let c = crate::rm::Cancel::new();
    for (i, rva) in picks.iter().enumerate() {
        let (a, n) = (format!("0x{rva:X}"), format!("pooltest_fn_{i}"));
        if let Err(e) = be.cli(&["tag", &name, &a, "--name", &n], &c) { check("pool: name a function", false, e.report()); return; }
    }
    let pool_s = pool.to_string_lossy().into_owned();
    let pushed = be.cli(&["pool", &name, "push", "--pool", &pool_s], &c);
    check("pool: push writes a pool file", pushed.as_ref().map(|o| o.contains("wrote")).unwrap_or(false), format!("{:?}", pushed.as_ref().map(|o| o.lines().last().unwrap_or("").to_string())));
    // another build of the same code
    let copy = copy_dir.join(format!("pooltest-{}", crate::util::file_name(sample)));
    let mut bytes = std::fs::read(sample).unwrap_or_default();
    bytes.push(0);
    if std::fs::write(&copy, &bytes).is_err() { check("pool: write the copy", false, copy.display().to_string()); return; }
    let copy_s = copy.to_string_lossy().into_owned();
    let copy_name = crate::util::file_name(&copy_s);
    h.core.open_path(copy_s.clone());
    let opened = h.settle(300, |c| c.loaded().map(|l| l.md.name == copy_name).unwrap_or(false));
    check("pool: the copy opens as its own module", opened, copy_name.clone());
    if !opened { return; }
    h.do_actions(vec![Action::Pool(PoolAct::Show)]);
    h.frame();
    check("pool: the dialog opens", h.core.dialogs.pool.is_some(), String::new());
    if let Some(d) = h.core.dialogs.pool.as_mut() { d.folder = pool_s.clone(); }
    h.do_actions(vec![Action::Pool(PoolAct::Find)]);
    let found = h.settle(300, |c| c.dialogs.pool.as_ref().map(|d| !d.found.is_loading()).unwrap_or(false));
    let (rows, differs, all_exact, err) = h.core.dialogs.pool.as_ref().map(|d| match &d.found {
        crate::app::slot::Slot::Ready(f) => (f.rows.iter().filter(|r| r.name.starts_with("pooltest_fn_")).count(), f.differs, f.rows.iter().all(|r| r.how == "exact"), String::new()),
        crate::app::slot::Slot::Failed(e) => (0, 0, false, e.report()),
        _ => (0, 0, false, "no result".into()),
    }).unwrap_or((0, 0, false, "dialog closed".into()));
    check("pool: Find names proposes most of the pushed names for the copy", found && rows >= 12, format!("{rows} of {} {err}", picks.len()));
    check("pool: every proposal for an identical build is exact and none differs", all_exact && differs == 0, format!("differs {differs}"));
    for _ in 0..3 { h.frame(); }
    h.shot(&base, "pool-dialog");
    let before = h.core.loaded().map(|l| l.md.funcs.iter().filter(|f| f.name.starts_with("pooltest_fn_")).count()).unwrap_or(99);
    check("pool: the copy has none of the names before Apply", before == 0, format!("{before} already named"));
    h.do_actions(vec![Action::Pool(PoolAct::Apply)]);
    let applied = h.settle(300, |c| c.loaded().map(|l| l.md.name == copy_name && l.md.funcs.iter().filter(|f| f.name.starts_with("pooltest_fn_")).count() >= 12).unwrap_or(false));
    let n = h.core.loaded().map(|l| l.md.funcs.iter().filter(|f| f.name.starts_with("pooltest_fn_")).count()).unwrap_or(0);
    check("pool: Apply names the copy's functions (after the reload)", applied, format!("{n} named"));
}
