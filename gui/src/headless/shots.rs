//! Offscreen renders of the real UI code path, for review and docs.
use super::soft::Raster;
use crate::app::action::Action;
use crate::app::core::{Core, FnMode, Screen};
use crate::app::jobs::UiTask;
use crate::app::tabs::{TabKind, TableId};
use crate::settings::{Settings, StoreMode, ThemeChoice};
use std::sync::mpsc::{channel, Receiver};
use std::time::{Duration, Instant};

pub struct Harness {
    pub ctx: egui::Context,
    pub core: Core,
    rx: Receiver<UiTask>,
    pub mem: crate::ui::layout::UiMem,
    raster: Raster,
    size: (usize, usize),
    t0: Instant,
    /// Input events for the next frame (the offscreen window's own events; nothing touches the desktop).
    pub pending: Vec<egui::Event>,
    pub modifiers: egui::Modifiers,
    /// Text the app asked the clipboard to hold, most recent last.
    pub copied: Vec<String>,
    /// Every text of the last frame and where it is.
    pub texts: Vec<(String, egui::Rect)>,
}

impl Harness {
    pub fn new(cfg_dir: std::path::PathBuf, mut settings: Settings, size: (usize, usize)) -> Harness {
        settings.store_mode = StoreMode::Scratch;
        let ctx = egui::Context::default();
        crate::ui::theme::install_fonts(&ctx);
        let (tx, rx) = channel();
        let core = Core::new(settings, cfg_dir, tx, ctx.clone());
        Harness { ctx, core, rx, mem: Default::default(), raster: Raster::new(size.0, size.1, egui::Color32::BLACK), size, t0: Instant::now(), pending: vec![], modifiers: egui::Modifiers::NONE, copied: vec![], texts: vec![] }
    }

    pub fn frame(&mut self) {
        while let Ok(t) = self.rx.try_recv() {
            t(&mut self.core);
        }
        let mut raw = egui::RawInput::default();
        raw.screen_rect = Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(self.size.0 as f32, self.size.1 as f32)));
        raw.time = Some(self.t0.elapsed().as_secs_f64());
        raw.events = std::mem::take(&mut self.pending);
        raw.modifiers = self.modifiers;
        let (core, mem) = (&mut self.core, &mut self.mem);
        let out = self.ctx.run(raw, |ctx| crate::ui::layout::draw(ctx, core, mem));
        for c in &out.platform_output.commands {
            if let egui::OutputCommand::CopyText(t) = c {
                self.copied.push(t.clone());
            }
        }
        self.raster.apply_textures(&out.textures_delta);
        fn texts(s: &egui::Shape, v: &mut Vec<(String, egui::Rect)>) {
            match s {
                egui::Shape::Text(t) => v.push((t.galley.text().to_string(), t.visual_bounding_rect())),
                egui::Shape::Vec(x) => x.iter().for_each(|s| texts(s, v)),
                _ => {}
            }
        }
        self.texts.clear();
        for s in &out.shapes { texts(&s.shape, &mut self.texts); }
        let prims = self.ctx.tessellate(out.shapes, 1.0);
        let bg = self.ctx.style().visuals.panel_fill;
        self.raster.clear(bg);
        self.raster.paint(&prims, 1.0);
    }

    pub fn do_actions(&mut self, a: Vec<Action>) {
        for x in a {
            self.core.apply(x, &self.ctx.clone());
        }
    }

    /// `Action::ShowCallers` the normal way goes through `ui::layout::draw`, which scans this
    /// frame's actions and switches `mem.side_tab` itself (that bit is UI-only state outside
    /// `Core`, see layout.rs). `do_actions` calls `Core::apply` directly and skips that scan, so
    /// tests that want to see the same before/after a person would use this instead.
    pub fn show_callers(&mut self, rva: u64) {
        self.core.apply(Action::ShowCallers(rva), &self.ctx.clone());
        self.mem.side_tab = Some(crate::ui::side::SideTab::Calls);
        self.mem.raise_side = self.mem.side_tab;
        self.core.settings.set_side(crate::ui::side::SideTab::Calls, true);
    }

    /// Run frames until `done` holds (or time runs out).
    pub fn settle(&mut self, secs: u64, done: impl Fn(&mut Core) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs(secs);
        loop {
            self.frame();
            if done(&mut self.core) {
                self.frame();
                self.frame();
                return true;
            }
            if Instant::now() > end {
                return false;
            }
            std::thread::sleep(Duration::from_millis(30));
        }
    }

    pub fn raster_ink(&self) -> usize {
        self.raster.ink()
    }

    /// The rendered RGBA of one pixel (clamped to the canvas), for a headless caller that wants
    /// to check an actual rendered colour against what production code (e.g. `lib_color`) computes,
    /// rather than eyeballing the saved screenshot.
    pub fn pixel(&self, x: i32, y: i32) -> [u8; 4] {
        let (x, y) = (x.clamp(0, self.size.0 as i32 - 1) as usize, y.clamp(0, self.size.1 as i32 - 1) as usize);
        let i = (y * self.size.0 + x) * 4;
        self.raster.rgba[i..i + 4].try_into().unwrap()
    }

    pub fn shot(&mut self, dir: &std::path::Path, name: &str) {
        for _ in 0..3 {
            self.frame();
        }
        let p = dir.join(format!("{name}.png"));
        match self.raster.save_png(&p) {
            Ok(()) => println!("screenshot {}", p.display()),
            Err(e) => println!("screenshot FAILED {}: {e}", p.display()),
        }
    }
}

pub fn run(out: &std::path::Path, module: &str, func: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-shots").to_string_lossy().into_owned();
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-shots"), s, (1400, 860));
    h.core.settings.theme = ThemeChoice::Dark;
    h.shot(out, "01-welcome");
    h.core.open_path(module.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) {
        println!("FAIL: module did not open");
        return 1;
    }
    let f = func.to_string();
    let target = h.core.loaded().and_then(|l| l.md.funcs.iter().find(|x| x.name == f).map(|x| x.rva)).or_else(|| h.core.loaded().and_then(|l| l.current));
    let rva = target.unwrap_or(0);
    h.do_actions(vec![Action::Goto(rva)]);
    h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.decomp.ready().is_some() && s.disasm.ready().is_some() && s.callers.ready().is_some() && s.xrefs.ready().is_some()).unwrap_or(false));
    h.settle(60, |c| c.loaded().map(|l| l.overview.ready().is_some()).unwrap_or(false));
    h.core.loaded().map(|l| l.active = 0);
    h.shot(out, "02-overview");
    h.core.loaded().map(|l| l.active = l.tabs.iter().position(|t| matches!(t, TabKind::Function(_))).unwrap_or(0));
    h.shot(out, "03-code");
    h.do_actions(vec![Action::SetMode(rva, FnMode::Split)]);
    h.shot(out, "04-split");
    h.do_actions(vec![Action::SetMode(rva, FnMode::Graph)]);
    h.shot(out, "05-graph");
    h.do_actions(vec![Action::SetMode(rva, FnMode::Code), Action::OpenTab(TabKind::CallGraph(rva)), Action::LoadCallGraph(rva)]);
    h.settle(60, |c| c.loaded().and_then(|l| l.extra.cg.get(&rva)).map(|g| g.nodes.ready().is_some()).unwrap_or(false));
    h.shot(out, "06-callgraph");
    h.do_actions(vec![Action::OpenTab(TabKind::Table(TableId::Strings))]);
    h.settle(60, |c| c.loaded().and_then(|l| l.tables.get(&TableId::Strings)).map(|t| t.data.ready().is_some()).unwrap_or(false));
    h.shot(out, "07-strings");
    if let Some(l) = h.core.loaded() {
        l.extra.sql.text = crate::ui::sql::EXAMPLES[0].1.to_string();
    }
    h.do_actions(vec![Action::OpenTab(TabKind::Sql), Action::RunSql]);
    h.settle(60, |c| c.loaded().map(|l| l.extra.sql.ts.data.ready().is_some()).unwrap_or(false));
    h.shot(out, "08-sql");
    h.do_actions(vec![Action::OpenTab(TabKind::Hex), Action::SetDataView(crate::app::extra::DataView::Hex), Action::ReadHex(rva)]);
    h.settle(30, |c| c.loaded().map(|l| l.extra.hex.bytes.ready().is_some()).unwrap_or(false));
    h.shot(out, "09-hex");
    h.do_actions(vec![Action::OpenTab(TabKind::Sdk), Action::LoadSdk]);
    h.settle(60, |c| c.loaded().map(|l| l.extra.sdk.runs.ready().is_some()).unwrap_or(false));
    h.shot(out, "10-libmap");
    h.do_actions(vec![Action::Goto(rva), Action::Palette]);
    h.core.dialogs.palette.as_mut().map(|p| p.text = "mem".into());
    h.shot(out, "11-palette");
    h.core.dialogs.palette = None;
    h.do_actions(vec![Action::BeginRename(rva)]);
    h.shot(out, "12-rename");
    h.core.dialogs.rename = None;
    // Set type (Y) on the first local the real decompile declares
    let tt = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.decomp.ready()).and_then(|d| {
        d.lines.iter().enumerate().skip(2).find_map(|(li, ln)| {
            ln.toks.iter().position(|t| t.kind == crate::model::lex::Kind::Local).and_then(|ti| crate::model::settype::target_at(d, rva, li, ti, |_| false))
        })
    });
    if let Some(tt) = tt {
        h.do_actions(vec![Action::BeginSetType(tt)]);
        h.shot(out, "12b-settype");
        h.core.dialogs.set_type = None;
    } else {
        println!("FAIL: no typeable local for the Set type shot");
    }
    // Xrefs to (X) on the shot's function: the real loader against the CLI
    let (xr, fname) = h.core.loaded().and_then(|l| l.md.funcs.iter().max_by_key(|f| f.fan_in).map(|f| (f.rva, f.name.clone()))).unwrap_or((rva, String::new()));
    h.do_actions(vec![Action::ShowXrefs(crate::model::xrefs::XrefQuery::Addr(xr, fname))]);
    h.settle(60, |c| c.loaded().and_then(|l| l.extra.refs.current()).is_none_or(|d| d.rows.ready().is_some()));
    h.shot(out, "12c-xrefs");
    // an import: its xrefs from the table, then the data listing's own XREF mark, and a place followed from there
    h.do_actions(vec![Action::OpenTab(TabKind::Table(TableId::Imports))]);
    h.settle(60, |c| c.loaded().and_then(|l| l.tables.get(&TableId::Imports)).is_some_and(|t| t.data.ready().is_some()));
    let pick = h.core.loaded().and_then(|l| {
        let (base, t) = (l.md.image_base, l.tables.get(&TableId::Imports)?.data.ready()?);
        let c = t.cols.iter().position(|c| c == "call_sites")?;
        let row = t.rows.iter().find(|r| crate::util::parse_num(&r[c]).is_some_and(|n| (5..40).contains(&n)))?;
        crate::ui::tables::cell_action(t, row, c, base)
    });
    if let Some(Action::ShowXrefs(crate::model::xrefs::XrefQuery::Addr(iat, n))) = pick {
        h.do_actions(vec![Action::ShowXrefs(crate::model::xrefs::XrefQuery::Addr(iat, n))]);
        h.settle(60, |c| c.loaded().and_then(|l| l.extra.refs.current()).is_none_or(|d| d.rows.ready().is_some()));
        h.shot(out, "12d-xrefs-import");
        h.do_actions(vec![Action::SetDataView(crate::app::extra::DataView::Listing), Action::GotoAddr(iat)]);
        h.settle(60, |c| c.loaded().is_some_and(|l| l.extra.hex.listing.doc.ready().is_some()));
        h.key(egui::Key::F4, egui::Modifiers::NONE);
        h.settle(60, |c| c.loaded().is_some_and(|l| l.current.and_then(|r| l.fns.get(&r)).is_some_and(|s| s.decomp.ready().is_some())));
        h.shot(out, "12e-xrefs-followed");
        h.do_actions(vec![Action::OpenTab(TabKind::Hex)]);
        for _ in 0..3 { h.frame(); }
        let mark = h.texts.iter().filter(|t| t.0.starts_with("XREF[")).nth(1).cloned();
        if let Some((_, r)) = mark { h.click(r.center()); }
        h.settle(60, |c| c.loaded().and_then(|l| l.extra.refs.current()).is_none_or(|d| d.rows.ready().is_some()));
        h.shot(out, "12f-xrefs-listing");
        println!("{} lists kept", h.core.loaded().map_or(0, |l| l.extra.refs.lists.len()));
    } else { println!("FAIL: no import to show the xrefs of"); }
    h.core.settings.show_refs = false;
    h.core.settings.theme = ThemeChoice::Light;
    h.do_actions(vec![Action::SetMode(rva, FnMode::Code)]);
    h.shot(out, "13-light");
    h.core.dialogs.help = false;
    h.do_actions(vec![Action::ShowHelp("shortcuts".into())]);
    h.shot(out, "14-help");
    h.core.dialogs.help = false;
    h.core.settings.theme = ThemeChoice::Dark;
    // the Recompile tab: first with no results folder (how to make one), then over a synthetic folder for this module
    let module = h.core.loaded().map(|l| l.md.name.clone()).unwrap_or_default();
    h.core.settings.recompile.retain(|s| s.module != module);
    h.do_actions(vec![Action::OpenTab(TabKind::Recompile)]);
    h.shot(out, "15a-recompile-empty");
    let fx = out.join("recompile-fixture");
    if let Some(l) = h.core.loaded() {
        if let Err(e) = recompile_fixture(&fx, &l.md) { println!("FAIL: recompile fixture: {e}"); }
    }
    h.core.settings.recompile.push(crate::settings::RecompSrc { module: module.clone(), dir: fx.to_string_lossy().into_owned(), rows: String::new(), equiv: fx.join("equiv.jsonl").to_string_lossy().into_owned() });
    h.do_actions(vec![Action::Recomp(crate::app::recomp::RecompAct::Reload)]);
    h.settle(60, |c| c.loaded().map(|l| l.extra.recomp.data.ready().is_some() || matches!(l.extra.recomp.data, crate::app::slot::Slot::Failed(_))).unwrap_or(true));
    let ok = h.core.loaded().and_then(|l| l.extra.recomp.data.ready().map(|d| crate::model::recomp::stats(&d.rows)));
    match &ok {
        Some(s) => println!("PASS  recompile: {} functions, {} stable ({:.1}%), {} exact, {} registers only, {} verified, {} to review, {} divergent", s.total, s.stable, s.pct_stable(), s.exact, s.regs, s.verified, s.review, s.divergent),
        None => println!("FAIL: the recompile fixture did not load"),
    }
    h.shot(out, "15-recompile");
    // grading where the function is read: the header row of a function from the review queue
    let review = h.core.loaded().and_then(|l| l.extra.recomp.data.ready().and_then(|d| d.rows.iter().find(|r| r.auto == crate::model::recomp::Auto::Differs).map(|r| r.rva)));
    if let Some(r) = review {
        h.do_actions(vec![Action::Goto(r), Action::SetMode(r, FnMode::Split)]);
        h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&r)).map(|s| s.decomp.ready().is_some()).unwrap_or(false));
        h.shot(out, "16-recompile-fn");
    }
    0
}

/// A results folder for the module on screen: every function decompiled, a tenth of each kind of build result, two grades and
/// one behaviour difference -- enough to draw every part of the Recompile tab.
pub(super) fn recompile_fixture(dir: &std::path::Path, md: &crate::model::ModuleData) -> std::io::Result<()> {
    std::fs::create_dir_all(dir.join("fn"))?;
    let (mut status, mut rows, mut compile, mut blobs, mut equiv) = (String::new(), vec![], String::new(), vec![], String::new());
    let mut grades = serde_json::Map::new();
    for (i, f) in md.funcs.iter().enumerate() {
        status.push_str(&format!("{{\"rva\":\"0x{:X}\",\"status\":\"ok\"}}\n", f.rva));
        let text = format!("void f_{:X}(void) {{ }}\n", f.rva);
        std::fs::write(dir.join("fn").join(format!("{:08X}.c", f.rva)), &text)?;
        let va = md.image_base + f.rva;
        match i % 10 {
            0..=4 => rows.push(serde_json::json!({"va": va, "orig": f.size, "new": f.size, "exact": true, "exact_reloc": true, "regs_only": true, "sim": 1.0})),
            5 => rows.push(serde_json::json!({"va": va, "orig": f.size, "new": f.size, "exact": false, "exact_reloc": false, "regs_only": true, "sim": 1.0})),
            6 | 7 => rows.push(serde_json::json!({"va": va, "orig": f.size, "new": f.size + 4, "exact": false, "exact_reloc": false, "regs_only": false, "sim": 0.55 + (i % 7) as f64 * 0.06})),
            8 => compile.push_str(&format!("{{\"rva\":\"0x{:X}\",\"ok\":false,\"first\":\"error: incompatible pointer types\"}}\n", f.rva)),
            _ => blobs.push(serde_json::json!({"rva": format!("0x{:X}", f.rva), "why": ["user"]})),
        }
        if i % 10 == 6 && i % 20 == 6 {
            grades.insert(format!("0x{:X}", f.rva), serde_json::json!({"grade": "verified", "note": "read against the original", "c_hash": crate::model::recomp::c_hash(&text), "at": "0"}));
        }
        if i == 17 {
            grades.insert(format!("0x{:X}", f.rva), serde_json::json!({"grade": "needs-fix", "note": "loop bound off by one", "c_hash": crate::model::recomp::c_hash(&text), "at": "0"}));
        }
        if i % 10 == 7 && i % 30 == 7 {
            equiv.push_str(&format!("{{\"rva\":{},\"cls\":\"mem\",\"seeds\":16,\"classes\":{{\"mem\":3,\"\":13}}}}\n", f.rva));
        } else {
            equiv.push_str(&format!("{{\"rva\":{},\"cls\":\"eq\",\"seeds\":16}}\n", f.rva));
        }
    }
    std::fs::write(dir.join("status.jsonl"), status)?;
    std::fs::write(dir.join("rows.json"), serde_json::to_string(&rows).unwrap())?;
    std::fs::write(dir.join("compile.jsonl"), compile)?;
    std::fs::write(dir.join("bytes.json"), serde_json::json!({ "blobs": blobs }).to_string())?;
    std::fs::write(dir.join("equiv.jsonl"), equiv)?;
    std::fs::write(dir.join("recompile_grades.json"), serde_json::Value::Object(grades).to_string())?;
    Ok(())
}

/// A real Run check on the sample module: start it, sample the progress while it runs (it must only grow), screenshot it
/// mid-run and at the end, and check the results load. `compiler`: msvc | clang.
pub fn recomp_run(out: &std::path::Path, module: &str, compiler: &str, exe: &str, cancel_early: bool) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-shots").to_string_lossy().into_owned();
    s.reverseme_path = exe.to_string();
    s.recompile_build.compiler = if compiler == "msvc" { crate::settings::RecompCompiler::Msvc } else { crate::settings::RecompCompiler::Clang };
    s.recompile_build.out_root = out.join("results").to_string_lossy().into_owned();
    let mut h = Harness::new(base.join("cfg-recomp"), s, (1400, 860));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.settings.recompile.clear();
    h.core.open_path(module.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) { println!("FAIL: module did not open"); return 1; }
    h.do_actions(vec![Action::OpenTab(TabKind::Recompile)]);
    h.shot(out, "r1-before");
    h.do_actions(vec![Action::Recomp(crate::app::recomp::RecompAct::ToggleSetup)]);
    h.shot(out, "r1b-setup");
    h.do_actions(vec![Action::Recomp(crate::app::recomp::RecompAct::ToggleSetup), Action::Recomp(crate::app::recomp::RecompAct::Run)]);
    let prog = h.core.loaded().and_then(|l| l.extra.recomp.run.as_ref().map(|(p, _)| p.clone()));
    let Some(prog) = prog else { println!("FAIL: the run did not start (see the error: {:?})", h.core.dialogs.error.as_ref().map(|e| e.message.clone())); return 1; };
    let t0 = std::time::Instant::now();
    let (mut last, mut shot_mid, mut bad) = (0.0f32, false, 0);
    loop {
        h.frame();
        let g = prog.lock().unwrap().clone();
        let f = g.fraction();
        if f + 1e-4 < last { bad += 1; println!("FAIL: progress went back {last:.3} -> {f:.3}"); }
        last = last.max(f);
        if !shot_mid && g.steps[0].state == crate::app::recomp_run::StepState::Running && g.steps[0].done > 30 { h.shot(out, "r2-running"); shot_mid = true; }
        if !shot_mid && g.steps[2].state == crate::app::recomp_run::StepState::Running { h.shot(out, "r2-running"); shot_mid = true; }
        if cancel_early && g.steps[0].state == crate::app::recomp_run::StepState::Running {
            h.do_actions(vec![Action::Recomp(crate::app::recomp::RecompAct::CancelRun)]);
        }
        if g.finished.is_some() { break; }
        if t0.elapsed().as_secs() > 1800 { println!("FAIL: run did not finish in 30 min"); return 1; }
        std::thread::sleep(std::time::Duration::from_millis(200));
    }
    let g = prog.lock().unwrap().clone();
    if cancel_early {
        // the step's whole process group must be gone (workers included), not just the parent
        let mut left = 0;
        for _ in 0..15 {
            std::thread::sleep(std::time::Duration::from_millis(200));
            let o = std::process::Command::new("pgrep").args(["-af", "reverseme decompile-all"]).output().map(|o| String::from_utf8_lossy(&o.stdout).into_owned()).unwrap_or_default();
            let mine: Vec<&str> = o.lines().filter(|l| l.contains(&out.to_string_lossy().into_owned()) && !l.contains("pgrep")).collect();
            left = mine.len();
            for l in &mine { println!("  still running: {l}"); }
            if left == 0 { break; }
        }
        h.frame();
        h.shot(out, "r4-cancelled");
        let ok = matches!(&g.outcome, Some(Err(e)) if e == "cancelled") && left == 0;
        println!("{}  cancel: outcome {:?}, decompile-all processes left: {left}", if ok { "PASS" } else { "FAIL" }, g.outcome);
        return if ok { 0 } else { 1 };
    }
    for (i, st) in g.steps.iter().enumerate() {
        println!("  step {:<14} {:?} {}/{} took {:?}  {}", crate::app::recomp_run::STEPS[i], st.state, st.done, st.total, st.took, st.detail);
    }
    println!("  outcome {:?}", g.outcome);
    h.settle(60, |c| c.loaded().map(|l| l.extra.recomp.data.ready().is_some()).unwrap_or(false));
    let ok = h.core.loaded().and_then(|l| l.extra.recomp.data.ready().map(|d| crate::model::recomp::stats(&d.rows)));
    h.shot(out, "r3-done");
    match (ok, &g.outcome) {
        (Some(s), Some(Ok(_))) if bad == 0 => { println!("PASS  run: {} functions, {} stable ({:.1}%), {} exact, {} registers only, {} to review", s.total, s.stable, s.pct_stable(), s.exact, s.regs, s.review); 0 }
        _ => { println!("FAIL: run outcome {:?}, results loaded: {}", g.outcome, h.core.loaded().map(|l| l.extra.recomp.data.ready().is_some()).unwrap_or(false)); 1 }
    }
}
