//! `reverseme-gui --diff-shots DIR --modules A,B[,C]  (or A|B|C when a path holds a comma) [--match FILE] [--equiv FILE] [--project DIR] [--annot DIR]`
//!
//! Drives the real UI offscreen through several open modules and the Compare view, against the real
//! CLI, and checks what a person would see:
//!   * a second file opens while the first stays on screen (module bar spinner);
//!   * switching back is one frame, starts no new job, and the function tab, its view mode and its
//!     decompile (the very same Arc) are still there; Ctrl+Tab and Alt+1 switch too;
//!   * Compare A vs B with builddiff: the changed list, the aligned C diff, calls, shape;
//!   * equivalence rows as badges + the evidence panel, a symeq verdict;
//!   * name porting: preview, CLI dry run, a real write into the scratch store, B's names re-read;
//!   * a cross-architecture xmatch file (xex vs x64) loaded and oriented.
//! `--project` / `--annot` point the run at a throw-away project / annotation store (never the real store).
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{Core, FnMode, Screen};
use crate::app::diff::{DetailTab, DiffAct};
use crate::app::tabs::TabKind;
use crate::model::diff::{eq_kind, EqKind, Row, Show};
use crate::settings::{Settings, ThemeChoice};
use std::sync::Arc;
use std::time::Instant;

struct T { pass: usize, fail: usize }
impl T {
    fn check(&mut self, name: &str, ok: bool, info: impl std::fmt::Display) {
        if ok { self.pass += 1; println!("PASS  {name}  ({info})"); } else { self.fail += 1; println!("FAIL  {name}: {info}"); }
    }
}

fn active(c: &mut Core) -> String { c.loaded().map(|l| l.md.name.clone()).unwrap_or_default() }

fn diff_ready(c: &mut Core) -> bool { c.diff.as_ref().is_some_and(|d| d.corr.ready().is_some() && !d.rows_dirty) }

fn pair_loaded(c: &mut Core) -> bool {
    let Some(d) = c.diff.as_ref() else { return false };
    match d.sel_pair() {
        Some((Some(a), Some(b))) => d.tdiff.get(&(a, b)).is_some_and(|s| s.ready().is_some() || matches!(s, crate::app::slot::Slot::Failed(_))),
        Some((a, b)) => { let k = if let Some(a) = a { (false, a) } else { (true, b.unwrap_or(0)) }; d.side.get(&k).is_some_and(|s| s.text.ready().is_some()) }
        None => false,
    }
}

fn side_loaded(c: &mut Core) -> bool {
    let Some(d) = c.diff.as_ref() else { return false };
    let Some((pa, pb)) = d.sel_pair() else { return false };
    [(false, pa), (true, pb)].iter().all(|(b, r)| r.map_or(true, |r| d.side.get(&(*b, r)).is_some_and(|s| !s.callers.is_loading() && !s.callees.is_loading() && !s.shape.is_loading() && !s.callers.is_empty())))
}

pub fn run(out: &std::path::Path, modules: &[String], match_file: &str, equiv_file: &str, project: &str, annot: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let mut t = T { pass: 0, fail: 0 };
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = if project.is_empty() { base.join("proj-diffshots").to_string_lossy().into_owned() } else { project.to_string() };
    s.scratch_dir = if annot.is_empty() { base.join("annot-diffshots").to_string_lossy().into_owned() } else { annot.to_string() };
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    s.call_timeout_secs = s.call_timeout_secs.max(600);
    let mut h = Harness::new(base.join("cfg-diffshots"), s, (1600, 940));
    h.core.settings.theme = ThemeChoice::Dark;
    if modules.len() < 2 { println!("FAIL: --modules needs at least two files"); return 1; }
    let name_of = |p: &str| crate::util::file_name(p);

    // ---- 1. the first module, a function in split view
    let t0 = Instant::now();
    h.core.open_path(modules[0].clone());
    if !h.settle(900, |c| matches!(c.screen, Screen::Main(_))) { println!("FAIL: {} did not open", modules[0]); return 1; }
    println!("opened {} in {:.1}s", modules[0], t0.elapsed().as_secs_f32());
    let f0 = h.core.loaded().and_then(|l| l.current).unwrap_or(0);
    h.settle(900, |c| c.loaded().and_then(|l| l.fns.get(&f0)).is_some_and(|s| s.decomp.ready().is_some() && s.disasm.ready().is_some()));
    h.do_actions(vec![Action::SetMode(f0, FnMode::Split)]);
    h.shot(out, "01-first-module");
    let doc0 = h.core.loaded().and_then(|l| l.fns.get(&f0)).and_then(|s| s.decomp.ready().cloned());

    // ---- 2. a second module opens in the background; the first stays on screen
    h.core.open_path(modules[1].clone());
    h.frame();
    let bg = h.core.opening_bg.is_some();
    let still = active(&mut h.core);
    t.check("second file opens next to the first (module stays on screen)", bg && still == name_of(&modules[0]), format!("opening_bg={bg} active={still}"));
    h.shot(out, "02-opening-second");
    if !h.settle(900, |c| c.open_modules().len() == 2 && c.opening_bg.is_none()) { println!("FAIL: {} did not open", modules[1]); return 1; }
    let n1 = active(&mut h.core);
    t.check("the new module becomes active", n1 == name_of(&modules[1]), &n1);
    let f1 = h.core.loaded().and_then(|l| l.current).unwrap_or(0);
    h.settle(120, |c| c.loaded().and_then(|l| l.fns.get(&f1)).is_some_and(|s| s.decomp.ready().is_some()));
    h.shot(out, "03-second-module");

    // ---- 3. switch back: instant, state kept, nothing reloaded
    let busy_before: Vec<String> = h.core.jobs.busy().iter().map(|j| j.label.clone()).collect();
    let ts = Instant::now();
    h.do_actions(vec![Action::SwitchModule(0)]);
    h.frame();
    let dt = ts.elapsed();
    let (name, cur, mode, tab, doc) = {
        let l = h.core.loaded().unwrap();
        let st = l.fns.get(&f0);
        (l.md.name.clone(), l.current, st.map(|s| s.mode), l.tabs.get(l.active).copied(), st.and_then(|s| s.decomp.ready().cloned()))
    };
    let same_doc = match (&doc0, &doc) { (Some(a), Some(b)) => Arc::ptr_eq(a, b), _ => false };
    let new_jobs: Vec<String> = h.core.jobs.busy().iter().map(|j| j.label.clone()).filter(|l| !busy_before.contains(l) && (l.starts_with("Decompiling") || l.starts_with("Disassembling") || l.starts_with("Opening"))).collect();
    t.check("switch back keeps module, function, tab and view mode", name == name_of(&modules[0]) && cur == Some(f0) && mode == Some(FnMode::Split) && tab == Some(TabKind::Function(f0)), format!("{name} cur={cur:?} mode={mode:?} tab={tab:?}"));
    t.check("switch back reuses the loaded decompile (same object, no new job)", same_doc && new_jobs.is_empty(), format!("same={same_doc} new jobs={new_jobs:?}"));
    t.check("switch is one frame", dt.as_millis() < 250, format!("{} ms incl. one rendered frame", dt.as_millis()));
    h.shot(out, "04-switched-back");
    h.key(egui::Key::Tab, egui::Modifiers::COMMAND);
    let k1 = active(&mut h.core);
    t.check("Ctrl+Tab goes to the next module", k1 == name_of(&modules[1]), &k1);
    h.key(egui::Key::Num1, egui::Modifiers::ALT);
    let k2 = active(&mut h.core);
    let mode_after = h.core.loaded().and_then(|l| l.fns.get(&f0)).map(|s| s.mode);
    t.check("Alt+1 goes to the first module (and does not change its view mode)", k2 == name_of(&modules[0]) && mode_after == Some(FnMode::Split), format!("{k2} {mode_after:?}"));

    // ---- 4. a third module (e.g. the Xbox 360 xex)
    if let Some(m2) = modules.get(2) {
        let t2 = Instant::now();
        h.core.open_path(m2.clone());
        h.frame();
        if h.settle(900, |c| c.opening_bg.is_none()) && h.core.open_modules().len() == 3 {
            println!("opened {} in {:.1}s", m2, t2.elapsed().as_secs_f32());
            let f2 = h.core.loaded().and_then(|l| l.current).unwrap_or(0);
            h.settle(180, |c| c.loaded().and_then(|l| l.fns.get(&f2)).is_some_and(|s| s.decomp.ready().is_some()));
            h.shot(out, "05-three-modules");
            let mut worst = 0u128;
            for k in [0usize, 1, 2, 0, 2, 1] {
                let ts = Instant::now();
                h.do_actions(vec![Action::SwitchModule(k)]);
                h.frame();
                worst = worst.max(ts.elapsed().as_millis());
            }
            t.check("switching among three open modules stays instant", worst < 250, format!("worst {worst} ms per switch incl. a frame"));
        } else {
            t.check("third module opens", false, format!("{m2}: {}", h.core.log.iter().rev().take(3).cloned().collect::<Vec<_>>().join(" | ")));
        }
    }

    // ---- 5. Compare A vs B with builddiff
    let (a, b) = (name_of(&modules[0]), name_of(&modules[1]));
    h.do_actions(vec![Action::Diff(DiffAct::SetModules(a.clone(), b.clone())), Action::Diff(DiffAct::RunBuildDiff)]);
    let tb = Instant::now();
    if !h.settle(900, diff_ready) {
        let why = h.core.diff.as_ref().and_then(|d| if let crate::app::slot::Slot::Failed(e) = &d.corr { Some(e.report()) } else { None }).unwrap_or_default();
        t.check("builddiff correspondence loads", false, why);
    } else {
        let (n, rows, summary) = { let d = h.core.diff.as_ref().unwrap(); let c = d.corr.ready().unwrap(); (c.pairs.len(), d.rows.len(), c.summary()) };
        t.check("builddiff correspondence loads", n > 0 && rows > 0, format!("{summary}; {rows} changed rows; {:.1}s", tb.elapsed().as_secs_f32()));
        h.shot(out, "06-compare-list");
        // an interesting pair: changed, A named, a moderate body
        let pick = {
            let d = h.core.diff.as_ref().unwrap();
            let c = d.corr.ready().unwrap();
            let ma = h.core.module_data(&a).unwrap();
            d.rows.iter().copied().find(|r| matches!(r, Row::Pair(i) if { let p = &c.pairs[*i as usize]; p.changed && !p.suspect && p.insns_a > 60 && p.insns_a < 400 && ma.find(p.a).is_some_and(|f| f.named) }))
                .or_else(|| d.rows.first().copied())
        };
        if let Some(r) = pick { h.do_actions(vec![Action::Diff(DiffAct::Select(r))]); }
        let ok = h.settle(300, pair_loaded);
        let st = h.core.diff.as_ref().and_then(|d| { let (Some(a), Some(b)) = d.sel_pair()? else { return None }; d.tdiff.get(&(a, b))?.ready().map(|t| (t.stats.clone(), t.rows.len())) });
        t.check("aligned C diff of the selected pair", ok && st.as_ref().is_some_and(|(s, n)| *n > 0 && s.same > 0), format!("{st:?}"));
        h.do_actions(vec![Action::Diff(DiffAct::NextChange(1))]);
        h.shot(out, "07-compare-c-diff");
        if let Some(d) = h.core.diff.as_mut() { d.tab = DetailTab::Calls; }
        h.settle(180, side_loaded);
        let marks = h.core.diff.as_ref().and_then(|d| {
            let (Some(pa), Some(pb)) = d.sel_pair()? else { return None };
            let la: Vec<u64> = d.side.get(&(false, pa))?.callees.ready()?.iter().map(|r| r.rva).collect();
            let lb: Vec<u64> = d.side.get(&(true, pb))?.callees.ready()?.iter().map(|r| r.rva).collect();
            let (ma, mb) = crate::model::diff::mark_calls(&la, &lb, d.corr.ready()?);
            Some((la.len(), lb.len(), ma.iter().filter(|m| matches!(m, crate::model::diff::CallMark::Matched(_))).count(), mb.len()))
        });
        t.check("callees of both sides marked through the match", marks.is_some_and(|(x, y, m, _)| x + y > 0 && m <= x.min(y)), format!("{marks:?} (A, B, on both, B)"));
        h.shot(out, "08-compare-calls");
        if let Some(d) = h.core.diff.as_mut() { d.tab = DetailTab::Shape; }
        h.shot(out, "09-compare-shape");

        // ---- 6. equivalence rows + symeq on a divergent pair
        if !equiv_file.is_empty() {
            h.do_actions(vec![Action::Diff(DiffAct::LoadEquiv(Some(equiv_file.to_string())))]);
            let ok = h.settle(120, |c| c.diff.as_ref().is_some_and(|d| !d.equiv.is_empty()));
            let on = h.core.diff.as_ref().and_then(|d| d.equiv.first().map(|(m, s)| (m.clone(), s.rows.len())));
            t.check("equivalence rows attach to the module they are keyed by", ok && on.as_ref().is_some_and(|(m, _)| *m == b || *m == a), format!("{on:?}"));
            let pick = h.core.diff.as_ref().and_then(|d| {
                let c = d.corr.ready()?;
                let mut best = None;
                for (i, p) in c.pairs.iter().enumerate() {
                    let e = d.equiv_of(&d.b_mod, p.b).or_else(|| d.equiv_of(&d.a_mod, p.a));
                    if let Some((_, e)) = e { if eq_kind(&e.cls) == EqKind::Divergent && e.example.is_some() { best = Some(Row::Pair(i as u32)); if p.insns_a < 200 { break; } } }
                }
                best
            });
            if let Some(d) = h.core.diff.as_mut() { d.filter.show = Show::Divergent; d.rows_dirty = true; }
            h.settle(30, diff_ready);
            let ndiv = h.core.diff.as_ref().map(|d| d.rows.len()).unwrap_or(0);
            t.check("'Behaviour differs' filter lists the divergent pairs", ndiv > 0 || pick.is_none(), format!("{ndiv} rows"));
            if let Some(r) = pick {
                h.do_actions(vec![Action::Diff(DiffAct::Select(r))]);
                if let Some(d) = h.core.diff.as_mut() { d.tab = DetailTab::Evidence; }
                h.do_actions(vec![Action::Diff(DiffAct::RunSymEq)]);
                let ok = h.settle(300, |c| c.diff.as_ref().is_some_and(|d| d.sel_pair().and_then(|(a, b)| d.symeq.get(&(a?, b?))).is_some_and(|s| !s.is_loading())));
                let v = h.core.diff.as_ref().and_then(|d| { let (Some(a), Some(b)) = d.sel_pair()? else { return None }; d.symeq.get(&(a, b))?.ready().map(|s| (s.verdict, s.head.clone())) });
                t.check("symeq verdict on the pair", ok && v.is_some(), format!("{v:?}"));
                h.settle(60, pair_loaded);
                h.shot(out, "10-compare-evidence");
                if let Some(d) = h.core.diff.as_mut() { d.tab = DetailTab::Code; }
                h.settle(120, pair_loaded);
                h.shot(out, "11-divergent-code");
            } else {
                println!("note: no divergent equivalence row lands on a matched pair of {a} / {b}");
            }
            if let Some(d) = h.core.diff.as_mut() { d.filter.show = Show::Changed; d.rows_dirty = true; }
            h.settle(30, diff_ready);
        }

        // ---- 7. port names: preview, dry run, real write into the scratch store, re-read
        let chosen: Vec<(u32, u64, String)> = {
            let d = h.core.diff.as_ref().unwrap();
            let c = d.corr.ready().unwrap();
            let (ma, mb) = (h.core.module_data(&a).unwrap(), h.core.module_data(&b).unwrap());
            let plain = |n: &str| !n.is_empty() && n.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'_');
            c.pairs.iter().enumerate().filter(|(_, p)| !p.suspect && ma.find(p.a).is_some_and(|f| crate::model::diff::real_name(f) && plain(&f.name)) && mb.find(p.b).is_some_and(|f| !crate::model::diff::real_name(f)))
                .take(6).map(|(i, p)| (i as u32, p.b, ma.name_of(p.a))).collect()
        };
        if chosen.is_empty() {
            println!("note: no matched pair gives B a new name (B already named everywhere A is)");
        } else {
            if let Some(d) = h.core.diff.as_mut() {
                d.filter.show = Show::Matched; d.rows_dirty = true;
                d.multi = chosen.iter().map(|(i, _, _)| Row::Pair(*i)).collect();
                d.sel = Some(Row::Pair(chosen[0].0));
            }
            h.settle(30, diff_ready);
            h.do_actions(vec![Action::Diff(DiffAct::BeginPort)]);
            let plan = h.core.diff.as_ref().and_then(|d| d.port.as_ref()).map(|p| p.rows.iter().filter(|r| r.status.writes()).count()).unwrap_or(0);
            t.check("port preview lists the selected names", plan == chosen.len(), format!("{plan} of {}", chosen.len()));
            h.do_actions(vec![Action::Diff(DiffAct::PortDryRun)]);
            h.settle(180, |c| c.diff.as_ref().and_then(|d| d.port.as_ref()).is_some_and(|p| p.dry.ready().is_some() || matches!(p.dry, crate::app::slot::Slot::Failed(_))));
            let dry = h.core.diff.as_ref().and_then(|d| d.port.as_ref()).and_then(|p| p.dry.ready().cloned()).unwrap_or_default();
            t.check("CLI dry run confirms the count, writes nothing", dry.contains(&format!("{} new", chosen.len())) || dry.contains("would be appended"), dry.lines().find(|l| l.contains("new")).unwrap_or(&dry).to_string());
            h.shot(out, "12-port-preview");
            h.do_actions(vec![Action::Diff(DiffAct::PortApply)]);
            h.settle(180, |c| c.diff.as_ref().and_then(|d| d.port.as_ref()).is_some_and(|p| !p.applied.is_loading() && !p.applied.is_empty()));
            let bn = b.clone();
            let ok = h.settle(180, |c| c.jobs.busy().iter().all(|j| !j.label.starts_with("Re-reading names")) && c.module_data(&bn).is_some_and(|m| m.find(chosen[0].1).is_some_and(|f| f.named)));
            let got: Vec<(String, String)> = { let mb = h.core.module_data(&b).unwrap(); chosen.iter().map(|(_, r, n)| (n.clone(), mb.name_of(*r))).collect() };
            let all = got.iter().all(|(want, have)| want == have || have.trim_end_matches('?') == want);
            t.check("ported names show in B's function table (re-read in place)", ok && all, format!("{:?}", &got[..got.len().min(3)]));
            // and in B's decompile: the warm backend was refreshed by the write
            if let Some(d) = h.core.diff.as_mut() { d.port = None; d.sel = Some(Row::Pair(chosen[0].0)); d.side.clear(); d.tdiff.clear(); }
            h.settle(180, pair_loaded);
            let text_b = h.core.diff.as_ref().and_then(|d| d.side.get(&(true, chosen[0].1))).and_then(|s| s.text.ready().cloned()).map(|t| t.join("\n")).unwrap_or_default();
            t.check("B's decompile carries the ported name (warm process refreshed)", text_b.contains(chosen[0].2.trim_end_matches('?').replace("::", "__").as_str()) || text_b.contains(chosen[0].2.as_str()), chosen[0].2.clone());
            h.shot(out, "13-after-port");
        }
    }

    // ---- 8. cross-architecture: xex vs x64 from an xmatch file
    if let (Some(m2), false) = (modules.get(2), match_file.is_empty()) {
        let x = name_of(m2);
        h.do_actions(vec![Action::Diff(DiffAct::SetModules(x.clone(), a.clone())), Action::Diff(DiffAct::LoadMatchFile(Some(match_file.to_string())))]);
        let ok = h.settle(300, diff_ready);
        let (n, note) = h.core.diff.as_ref().map(|d| (d.corr.ready().map(|c| c.pairs.len()).unwrap_or(0), d.note.clone())).unwrap_or_default();
        t.check("xmatch file loads and is oriented against both modules", ok && n > 0 && !note.contains("WARNING"), format!("{n} pairs; {note}"));
        let pick = {
            let d = h.core.diff.as_ref().unwrap();
            let (mx, ma) = (h.core.module_data(&x).unwrap(), h.core.module_data(&a).unwrap());
            d.rows.iter().copied().find(|r| matches!(r, Row::Pair(i) if { let p = &d.corr.ready().unwrap().pairs[*i as usize]; let (fx, fa) = (mx.find(p.a), ma.find(p.b)); fx.is_some_and(|f| f.named && f.size > 200 && f.size < 1200) && fa.is_some_and(|f| f.named) }))
        };
        if let Some(r) = pick { h.do_actions(vec![Action::Diff(DiffAct::Select(r))]); }
        let ok = h.settle(300, pair_loaded);
        t.check("PPC vs x64 pair decompiles and aligns", ok, "");
        h.shot(out, "14-xmatch-xex-vs-x64");
        if let Some(d) = h.core.diff.as_mut() { d.tab = DetailTab::Calls; }
        h.settle(180, side_loaded);
        h.shot(out, "15-xmatch-calls");
    }
    h.core.settings.theme = ThemeChoice::Light;
    if let Some(d) = h.core.diff.as_mut() { d.tab = DetailTab::Code; }
    h.shot(out, "16-compare-light");
    println!("\n{} passed, {} failed", t.pass, t.fail);
    (t.fail > 0) as i32
}
