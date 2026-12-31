//! The Recompile tab: how much of the module recompiles to a STABLE function (byte-exact, registers-only, or verified by
//! you), and a review queue for the rest with grading (V verified, F needs fix, U clear) and notes.
use super::theme::{medium, pal, Pal};
use super::widgets;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::recomp::{RecompAct, RecompState};
use crate::app::slot::Slot;
use crate::model::diff::EqKind;
use crate::model::recomp::{self, Auto, Grade, Row, Verdict, View};
use egui::{Color32, RichText, Sense, Ui, Vec2};

pub fn auto_color(p: &Pal, a: Auto) -> Color32 {
    match a {
        Auto::Exact => p.good,
        Auto::Regs => p.typ,
        Auto::Behaves => behaves_color(p),
        Auto::Differs => p.warn,
        Auto::NoCompile => p.bad,
        Auto::KeptBytes => p.lib,
        Auto::LeftOut | Auto::NotBuilt => p.faint,
    }
}

/// Between the teal of "registers only" and the blue of "verified by you": a good result, so never a red.
fn behaves_color(p: &Pal) -> Color32 {
    p.typ.lerp_to_gamma(p.accent, 0.5)
}

fn verified_color(p: &Pal) -> Color32 {
    p.accent
}

/// One line in a function tab's header when recompile results are loaded: the result, the verdict and the two grade
/// buttons, so a function can be graded where it is read.
pub fn fn_row(ui: &mut Ui, st: &RecompState, rva: u64, acts: &mut Vec<Action>) {
    let Slot::Ready(d) = &st.data else { return };
    let Some(r) = d.rows.iter().find(|r| r.rva == rva) else { return };
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.label(RichText::new("Recompile").color(p.muted).small());
        widgets::badge(ui, r.auto.label(), auto_color(&p, r.auto)).on_hover_text(r.auto.help());
        let live = r.live_grade();
        let stable = r.verdict() == Verdict::Stable;
        ui.label(RichText::new(if stable { "stable" } else if r.stale { "needs review (your grade is stale)" } else { "needs review" }).color(if stable { p.good } else { p.warn }).small());
        if !r.auto.stable() {
            let v = ui.add(egui::Button::new(RichText::new("Verified").small()).selected(live == Some(Grade::Verified)));
            if v.on_hover_text("I read it against the original: it is right. Counts as a stable recompile.").clicked() {
                acts.push(Action::Recomp(RecompAct::Grade(rva, if live == Some(Grade::Verified) { None } else { Some(Grade::Verified) })));
            }
        }
        let f = ui.add(egui::Button::new(RichText::new("Needs fix").small()).selected(live == Some(Grade::NeedsFix)));
        if f.on_hover_text("It is wrong and has to be fixed: it stays in the review queue").clicked() {
            acts.push(Action::Recomp(RecompAct::Grade(rva, if live == Some(Grade::NeedsFix) { None } else { Some(Grade::NeedsFix) })));
        }
    });
}

/// The list and the details never get less height than this: on a small window, or under open messages, the page scrolls instead.
const MIN_BODY_H: f32 = 360.0;

pub fn show(ui: &mut Ui, l: &mut Loaded, has_src: bool, build: &mut crate::settings::RecompBuild, tools: Option<&std::path::Path>, acts: &mut Vec<Action>) {
    let view_h = ui.available_height();
    egui::ScrollArea::vertical().id_salt("recomp-page").auto_shrink([false, false]).show(ui, |ui| page(ui, view_h, l, has_src, build, tools, acts));
}

fn page(ui: &mut Ui, view_h: f32, l: &mut Loaded, has_src: bool, build: &mut crate::settings::RecompBuild, tools: Option<&std::path::Path>, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let top = ui.cursor().top();
    let st = &mut l.extra.recomp;
    st.take_auto_results();
    let running = run_panel(ui, &l.extra.recomp, acts);
    auto_panel(ui, &l.extra.recomp, acts);
    if l.extra.recomp.show_setup {
        setup(ui, build, tools, acts);
        ui.add_space(10.0);
    }
    if !has_src {
        if !running { empty(ui, &l.md.name, build, tools, acts); }
        return;
    }
    let st = &mut l.extra.recomp;
    match &st.data {
        Slot::Empty => {
            acts.push(Action::Recomp(RecompAct::Reload));
            ui.spinner();
            return;
        }
        Slot::Loading { .. } => {
            ui.add_space(24.0);
            ui.horizontal(|ui| { ui.spinner(); ui.label("Reading the recompile results\u{2026}"); });
            return;
        }
        Slot::Failed(e) => {
            ui.add_space(16.0);
            ui.colored_label(p.bad, format!("Could not read the results: {}", e.message));
            ui.horizontal(|ui| {
                if ui.button("Choose another folder\u{2026}").clicked() { acts.push(Action::Recomp(RecompAct::ChooseFolder)); }
                if ui.button("Try again").clicked() { acts.push(Action::Recomp(RecompAct::Reload)); }
            });
            return;
        }
        Slot::Ready(_) => {}
    }
    let Slot::Ready(d) = &st.data else { return };
    let s = recomp::stats(&d.rows);
    if st.dirty {
        st.order = recomp::select(&d.rows, st.view, st.only, &st.text, l.md.image_base);
        st.dirty = false;
    }
    // ---- header
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("Recompile").size(22.0).family(medium()).color(p.text_strong));
        ui.add_space(6.0);
        let short = d.dir.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| d.dir.to_string_lossy().into_owned());
        ui.label(RichText::new(format!("{short}/")).color(p.muted)).on_hover_text(format!("{}\n\n", d.dir.to_string_lossy()) + &format!("Byte comparison: {}\nBehaviour results: {}\nGrades: {}",
            d.rows_path.as_ref().map(|x| x.to_string_lossy().into_owned()).unwrap_or_else(|| "none found".into()),
            d.equiv_label.clone().unwrap_or_else(|| "none loaded".into()),
            recomp::grades_path(&d.dir).to_string_lossy()));
    });
    ui.horizontal_wrapped(|ui| {
        if ui.add_enabled(!running, widgets::primary(ui.ctx(), "Run check")).on_hover_text("Decompile, emit, compile and compare this module again (Build settings say how). Functions you changed in src/ are kept (edits/).").on_disabled_hover_text("A check is running").clicked() {
            acts.push(Action::Recomp(RecompAct::Run));
        }
        if ui.add_enabled(!running, egui::Button::new("Build DLL")).on_hover_text(format!("Compile the source as it is now and link {}", d.dir.join("build").join("rebuilt").display())).on_disabled_hover_text("A check is running").clicked() {
            acts.push(Action::Recomp(RecompAct::BuildDll));
        }
        if ui.add_enabled(!running, egui::Button::new("Rebuild & check")).on_hover_text("After editing src/ (in Visual Studio or any editor): compile the source as it is, compare it, and check the behaviour of what changed. No decompile or emit.").on_disabled_hover_text("A check is running").clicked() {
            acts.push(Action::Recomp(RecompAct::Rebuild));
        }
        let auto_busy = st.auto.as_ref().is_some_and(|a| a.shared.lock().map(|g| g.finished.is_none()).unwrap_or(false));
        ui.add_enabled_ui(!running && !auto_busy && d.rows_path.is_some(), |ui| {
            if ui.button("Library source\u{2026}").on_hover_text("Match the libraries built into this module against their real source: the published one, or your own copy").clicked() {
                acts.push(Action::Recomp(RecompAct::LibrarySource));
            }
            ui.menu_button("Auto-fix\u{2026}", |ui| {
                if ui.button("Super quick: review queue only")
                    .on_hover_text("Only the functions in the review queue; everything already right is skipped. Each one is searched until a version behaves the same as the original, not until its bytes match.")
                    .clicked()
                {
                    acts.push(Action::Recomp(RecompAct::AutoFixReview));
                    ui.close_menu();
                }
                if ui.button("Quick auto-fix")
                    .on_hover_text("Search every function that is not byte-exact, likely wins first. Each fix goes into the source as soon as it is found, once it is byte-exact or closer and still behaves the same.")
                    .clicked()
                {
                    acts.push(Action::Recomp(RecompAct::AutoFixAll { quick: true }));
                    ui.close_menu();
                }
                if ui.button("Auto-fix with behavior checks")
                    .on_hover_text("Slower: only close matches that already behave the same, with a behavior check after every step.")
                    .clicked()
                {
                    acts.push(Action::Recomp(RecompAct::AutoFixAll { quick: false }));
                    ui.close_menu();
                }
            });
        }).response.on_disabled_hover_text(if d.rows_path.is_none() { "Needs the byte comparison (rows.json)" } else { "A run is in progress" });
        if ui.button("Build settings").clicked() { acts.push(Action::Recomp(RecompAct::ToggleSetup)); }
        if widgets::icon_button(ui, widgets::Icon::Reload, "Read the folder again (after a new build or comparison)").clicked() { acts.push(Action::Recomp(RecompAct::Reload)); }
        if ui.button("Folder\u{2026}").on_hover_text("Choose another decompile / emit folder").clicked() { acts.push(Action::Recomp(RecompAct::ChooseFolder)); }
        match crate::app::recomp::project_file(&d.dir) {
            Some(sln) => if ui.button("Open project").on_hover_text(format!("Open {} (Visual Studio: the same build as the Makefile)", sln.display())).clicked() { acts.push(Action::Recomp(RecompAct::Open(sln))); },
            None => if ui.button("Make project").on_hover_text("Write a Visual Studio solution for this folder (and compile_commands.json for clangd editors), then open it").clicked() { acts.push(Action::Recomp(RecompAct::MakeProject)); },
        }
        if ui.button("Open folder").on_hover_text(format!("Open {} in the file manager", d.dir.display())).clicked() { acts.push(Action::Recomp(RecompAct::Open(d.dir.clone()))); }
        if d.rows_path.is_none() && ui.button("Byte comparison\u{2026}").on_hover_text("Choose the rows.json `reverseme bytecmp` wrote").clicked() {
            acts.push(Action::Recomp(RecompAct::ChooseRows));
        }
    });
    for n in &d.notes {
        ui.label(RichText::new(format!("\u{2022} {n}")).color(p.warn).small());
    }
    ui.add_space(8.0);
    tiles(ui, &p, &s);
    ui.add_space(10.0);
    let mut only = st.only;
    breakdown(ui, &p, &s, &mut only);
    ui.add_space(8.0);
    by_size(ui, &p, &d.rows);
    if only != st.only { st.only = only; st.dirty = true; }
    ui.add_space(10.0);
    // ---- toolbar
    ui.horizontal(|ui| {
        let views = [View::Review, View::Stable, View::All];
        let labels = [format!("Review queue  {}", s.review), format!("Stable  {}", s.stable), format!("All  {}", s.total)];
        let items: Vec<(&str, &str)> = vec![(labels[0].as_str(), "Everything that is not a stable recompile, most urgent first: behaviour that differed, what you flagged, what does not compile, then the least similar code"), (labels[1].as_str(), "Byte-exact, registers only, or verified by you"), (labels[2].as_str(), "Every function, by address")];
        let cur = views.iter().position(|v| *v == st.view).unwrap_or(0);
        if let Some(i) = widgets::segmented(ui, cur, &items) { st.view = views[i]; st.dirty = true; }
        ui.add_space(8.0);
        let r = ui.add(egui::TextEdit::singleline(&mut st.text).hint_text("Filter by name or address").desired_width(220.0));
        if r.changed() { st.dirty = true; }
        if let Some(a) = st.only {
            if widgets::chip(ui, true, &format!("{}  \u{00D7}", a.label()), Some(auto_color(&p, a))).on_hover_text("Show every result again").clicked() { st.only = None; st.dirty = true; }
        }
    });
    ui.add_space(4.0);
    // ---- list + detail
    let body_h = (view_h - (ui.cursor().top() - top) - 4.0).max(MIN_BODY_H);
    let detail_w = 340.0_f32.min(ui.available_width() * 0.4);
    let mut open: Option<u64> = None;
    ui.horizontal_top(|ui| {
        let list_w = ui.available_width() - detail_w - 10.0 - 4.0 * ui.spacing().item_spacing.x;
        ui.allocate_ui_with_layout(Vec2::new(list_w, body_h), egui::Layout::top_down(egui::Align::Min), |ui| {
            list(ui, &p, st, &mut open);
        });
        ui.add_space(10.0);
        ui.allocate_ui_with_layout(Vec2::new(detail_w, body_h), egui::Layout::top_down(egui::Align::Min), |ui| {
            egui::ScrollArea::vertical().id_salt("recomp-detail").auto_shrink([false, false]).max_height(body_h).show(ui, |ui| detail(ui, &p, l.md.image_base, st, acts, &mut open));
        });
    });
    keys(ui, st, acts, &mut open);
    if let Some(r) = open {
        acts.push(Action::Goto(r));
    }
}

fn empty(ui: &mut Ui, module: &str, build: &crate::settings::RecompBuild, tools: Option<&std::path::Path>, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.add_space(30.0);
    ui.vertical_centered(|ui| {
        ui.set_max_width(680.0);
        ui.label(RichText::new("Recompile").size(24.0).family(medium()).color(p.text_strong));
        ui.label(RichText::new("How much of this module recompiles to a stable function, and which functions need you.").color(p.muted));
        ui.add_space(16.0);
        let w = ui.available_width() - 34.0;
        widgets::card(&p).show(ui, |ui| {
            ui.set_width(w);
            ui.with_layout(egui::Layout::top_down(egui::Align::Min), |ui| {
                ui.label(RichText::new("A function counts as a stable recompile when it is").family(medium()));
                for (c, t) in [(p.good, "byte-exact with the original,"), (p.typ, "the same instructions with only the registers chosen differently, or"), (p.accent, "verified by you after reading it.")] {
                    ui.horizontal(|ui| { dot(ui, c); ui.label(t); });
                }
                ui.add_space(6.0);
                ui.label(RichText::new("Everything else goes to a review queue, the functions whose behaviour differed in testing first.").color(p.muted));
                ui.add_space(12.0);
                ui.label(RichText::new("Run check does these steps for you; the same from a terminal:").family(medium()));
                let cmds = format!("reverseme decompile-all {module} --out OUT\nreverseme emit {module} --out OUT --target msvc\nreverseme msvcbuild OUT OUT/build --msvc-ver 14.16\nreverseme bytecmp {module} OUT OUT/build/obj");
                egui::Frame::new().fill(p.bg).corner_radius(p.r(6)).inner_margin(egui::Margin::same(10)).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.label(RichText::new(&cmds).monospace().size(12.0));
                });
                ui.add_space(4.0);
                if ui.small_button("Copy commands").clicked() { acts.push(Action::Copy(cmds.clone())); }
                ui.add(egui::Label::new(RichText::new("bytecmp also works on clang objects, but only MSVC can be byte-exact with an MSVC original.").color(p.faint).small()).wrap());
                ui.add_space(14.0);
                let missing = crate::app::recomp_run::preflight(build, tools);
                ui.horizontal(|ui| {
                    let r = ui.add_enabled(missing.is_empty(), widgets::primary(ui.ctx(), "Run check"));
                    if r.on_hover_text("Decompile, emit, compile and compare this module now, with live progress").on_disabled_hover_text("Something is missing: see Build settings").clicked() {
                        acts.push(Action::Recomp(RecompAct::Run));
                    }
                    if ui.button("Build settings").clicked() { acts.push(Action::Recomp(RecompAct::ToggleSetup)); }
                    if ui.button("Use an existing folder\u{2026}").on_hover_text("A folder you already built (it holds fn/, status.jsonl and src/)").clicked() {
                        acts.push(Action::Recomp(RecompAct::ChooseFolder));
                    }
                });
                for m in &missing { ui.label(RichText::new(format!("\u{2022} {m}")).color(p.warn).small()); }
            });
        });
    });
}

fn dot(ui: &mut Ui, c: Color32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(10.0), Sense::hover());
    ui.painter().circle_filled(r.center(), 4.0, c);
}

fn tiles(ui: &mut Ui, p: &Pal, s: &recomp::Stats) {
    let gap = 10.0;
    // six tiles in a row when they fit at a readable width, else rows of as many as do
    let avail = ui.available_width();
    let min_w = 160.0;
    let n = (((avail + gap) / (min_w + gap)).floor() as usize).clamp(2, 6);
    let w = (avail - gap * (n as f32 - 1.0)) / n as f32;
    let pct = |n: usize| if s.total == 0 { 0.0 } else { n as f32 * 100.0 / s.total as f32 };
    let stats: Vec<(usize, String, Color32, String)> = vec![
        (s.exact, format!("byte-exact  \u{00B7}  {:.1}%", pct(s.exact)), p.good, Auto::Exact.help().to_string()),
        (s.regs, format!("registers only  \u{00B7}  {:.1}%", pct(s.regs)), p.typ, Auto::Regs.help().to_string()),
        (s.behaves, format!("behaves the same  \u{00B7}  {:.1}%", pct(s.behaves)), behaves_color(p), Auto::Behaves.help().to_string()),
        (s.verified, format!("verified by you{}", if s.stale > 0 { format!("  \u{00B7}  {} stale", s.stale) } else { String::new() }), verified_color(p), "Different code you read and graded as right (V). A grade given for older C is stale and no longer counts.".to_string()),
        (s.review, format!("need review  \u{00B7}  {:.1}%", pct(s.review)), p.warn, "Different code that did not behave the same (or could not be run against the original), not compiling, still original bytes, or flagged by you (F).".to_string()),
    ];
    // tile 0 is the headline (stable recompile, with a ring); 1.. are the counts
    let count = 1 + stats.len();
    let mut i = 0;
    while i < count {
        ui.horizontal(|ui| {
            ui.spacing_mut().item_spacing.x = gap;
            for k in i..(i + n).min(count) {
                if k == 0 {
                    widgets::card(p).inner_margin(egui::Margin::symmetric(14, 12)).show(ui, |ui| {
                        ui.set_width(w - 30.0);
                        ui.horizontal(|ui| {
                            ring(ui, p, s.pct_stable() / 100.0);
                            ui.vertical(|ui| {
                                ui.spacing_mut().item_spacing.y = 1.0;
                                ui.label(RichText::new(format!("{:.1}%", s.pct_stable())).size(22.0).family(medium()).color(p.text_strong));
                                ui.label(RichText::new("stable recompile").color(p.muted).small());
                            });
                        });
                    }).response.on_hover_text(format!("{} of {} functions; {:.1}% of the code bytes ({} of {})", s.stable, s.total, s.pct_stable_bytes(), s.bytes_stable, s.bytes_total));
                    continue;
                }
                let (big, small, col, tip) = &stats[k - 1];
                widgets::card(p).inner_margin(egui::Margin::symmetric(14, 12)).show(ui, |ui| {
                    ui.set_width(w - 30.0);
                    ui.vertical(|ui| {
                        ui.spacing_mut().item_spacing.y = 1.0;
                        ui.horizontal(|ui| {
                            dot(ui, *col);
                            ui.label(RichText::new(big.to_string()).size(22.0).family(medium()).color(p.text_strong));
                        });
                        ui.label(RichText::new(small).color(p.muted).small());
                    });
                }).response.on_hover_text(tip.as_str());
            }
        });
        i += n;
        if i < count { ui.add_space(gap); }
    }
}

/// A progress ring: `f` of a circle in the accent colour over a faint track.
fn ring(ui: &mut Ui, p: &Pal, f: f32) {
    let (r, _) = ui.allocate_exact_size(Vec2::splat(40.0), Sense::hover());
    let c = r.center();
    let rad = 16.0;
    ui.painter().circle_stroke(c, rad, egui::Stroke::new(5.0, p.raised));
    let f = f.clamp(0.0, 1.0);
    if f > 0.0 {
        let n = (64.0 * f).ceil().max(2.0) as usize;
        let pts: Vec<_> = (0..=n).map(|i| { let a = -std::f32::consts::FRAC_PI_2 + std::f32::consts::TAU * f * i as f32 / n as f32; egui::pos2(c.x + rad * a.cos(), c.y + rad * a.sin()) }).collect();
        ui.painter().add(egui::Shape::line(pts, egui::Stroke::new(5.0, p.good)));
    }
}

/// One stacked bar of every function by result, the stable parts first; its legend chips filter the list.
fn breakdown(ui: &mut Ui, p: &Pal, s: &recomp::Stats, only: &mut Option<Auto>) {
    let parts: [(Auto, usize); 8] = [(Auto::Exact, s.exact), (Auto::Regs, s.regs), (Auto::Behaves, s.behaves), (Auto::Differs, s.differs), (Auto::NoCompile, s.no_compile), (Auto::KeptBytes, s.kept_bytes), (Auto::LeftOut, s.left_out), (Auto::NotBuilt, s.not_built)];
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), 12.0), Sense::hover());
    ui.painter().rect_filled(rect, p.r(6), p.raised);
    let total = s.total.max(1) as f32;
    let mut x = rect.left();
    for (a, n) in parts {
        if n == 0 { continue; }
        let w = rect.width() * n as f32 / total;
        let rr = egui::Rect::from_min_max(egui::pos2(x, rect.top()), egui::pos2((x + w).min(rect.right()), rect.bottom()));
        ui.painter().rect_filled(rr, 0.0, auto_color(p, a));
        x += w;
    }
    // verified-by-you is drawn over the "different code" part it came from, as a hatch-free overlay strip
    if s.verified > 0 {
        let w = rect.width() * s.verified as f32 / total;
        let x0 = rect.left() + rect.width() * (s.exact + s.regs + s.behaves) as f32 / total;
        ui.painter().rect_filled(egui::Rect::from_min_max(egui::pos2(x0, rect.top()), egui::pos2(x0 + w, rect.top() + 4.0)), 0.0, verified_color(p));
    }
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        for (a, n) in parts {
            if n == 0 { continue; }
            let on = *only == Some(a);
            if widgets::chip(ui, on, &format!("{} {}", a.label(), n), Some(auto_color(p, a))).on_hover_text(format!("{}\nClick to list only these.", a.help())).clicked() {
                *only = if on { None } else { Some(a) };
            }
        }
    });
}

fn grade_text(r: &Row) -> (String, Option<Grade>) {
    match (&r.grade, r.stale) {
        (Some(g), true) => (format!("{} (stale)", if g.grade == Grade::Verified { "verified" } else { "needs fix" }), None),
        (Some(g), false) => ((if g.grade == Grade::Verified { "verified" } else { "needs fix" }).to_string(), Some(g.grade)),
        (None, _) => (String::new(), None),
    }
}

fn eq_text(r: &Row) -> (String, Option<Color32>, &'static str) {
    match r.eq_kind() {
        None => (String::new(), None, ""),
        Some(EqKind::Equivalent) => ("same".into(), None, "Behaved like the original on every test input"),
        Some(EqKind::Modulo) => ("same*".into(), None, "Same except bits nobody reads (an unused or undefined return)"),
        Some(EqKind::Divergent) => (r.eq.as_deref().unwrap_or("").to_string(), Some(Color32::from_rgb(240, 106, 106)), "Behaved differently on a test input"),
        Some(EqKind::Unknown) => ("untested".into(), None, "Every test input faulted on both sides, or the harness could not run it"),
    }
}

/// The autovar auto-fix progress strip (streamed output), shown while a run is in flight or until dismissed.
fn auto_panel(ui: &mut Ui, st: &RecompState, acts: &mut Vec<Action>) {
    let Some(a) = &st.auto else { return };
    let Ok(g) = a.shared.lock() else { return };
    let p = pal(ui.ctx());
    let running = g.finished.is_none();
    if running {
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(250));
    }
    let w = ui.available_width() - 34.0;
    widgets::card(&p).show(ui, |ui| {
        ui.set_width(w);
        ui.horizontal(|ui| {
            let (title, col) = match &g.finished {
                None if a.library => ("Matching library source\u{2026}", p.text_strong),
                Some(Ok(())) if a.library => ("Library source matched", p.good),
                Some(Err(e)) if a.library && !e.contains("cancelled") => ("Library source could not be matched", p.bad),
                None if a.review => ("Searching the review queue\u{2026}", p.text_strong),
                None if a.quick => ("Quick auto-fix searching\u{2026}", p.text_strong),
                None => ("Auto-fix (autovar) searching\u{2026}", p.text_strong),
                Some(Ok(())) => ("Auto-fix finished", p.good),
                Some(Err(e)) if e.contains("cancelled") => ("Auto-fix cancelled", p.warn),
                Some(Err(_)) => ("Auto-fix failed", p.bad),
            };
            if running {
                ui.spinner();
            }
            ui.label(RichText::new(title).family(medium()).color(col));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if running {
                    if ui.button("Cancel").on_hover_text("Stop the search (what it found so far is kept)").clicked() {
                        acts.push(Action::Recomp(RecompAct::CancelAutoFix));
                    }
                } else if ui.small_button("Dismiss").clicked() {
                    acts.push(Action::Recomp(RecompAct::DismissAutoFix));
                }
            });
        });
        if g.total > 0 {
            let f = (g.done as f32 / g.total as f32).min(1.0);
            ui.add(egui::ProgressBar::new(f).desired_height(8.0).fill(p.accent));
            ui.label(RichText::new(format!("{} / {} functions ({:.0}%)", g.done, g.total, 100.0 * f)).color(p.muted).small());
        }
        if g.done > 0 {
            ui.horizontal_wrapped(|ui| {
                if a.review { ui.label(RichText::new(format!("{} left the review queue", g.settled)).family(medium()).color(p.good)).on_hover_text("They now behave the same as the original (or are byte-exact)"); }
                ui.label(RichText::new(format!("+{} byte-exact", g.matches)).family(medium()).color(p.good)).on_hover_text(format!("{} bytes of the original's code now come out identical", g.exact_bytes));
                ui.label(RichText::new(format!("+{} closer", g.improved)).family(medium()).color(p.accent)).on_hover_text("More of the original's bytes match, and it still behaves the same. In the source.");
                if g.unsafe_ > 0 { ui.label(RichText::new(format!("{} turned down", g.unsafe_)).color(p.muted)).on_hover_text("More bytes matched, but the function did something else than the original: your C was kept"); }
                if g.failed > 0 { ui.label(RichText::new(format!("{} failed", g.failed)).color(p.bad)).on_hover_text("The search could not run on these; the first reasons are in the log below"); }
                if g.skipped > 0 { ui.label(RichText::new(format!("{} kept as you edited them", g.skipped)).color(p.warn)).on_hover_text("You changed these while the search was running, so its version was not used"); }
            });
            ui.label(RichText::new("Fixes go into the source as they are found. The version each one replaced is kept in edits/.").color(p.muted).small());
        }
        if let Some(Err(e)) = &g.finished {
            if !e.contains("cancelled") {
                ui.label(RichText::new(e).color(p.bad).small());
            }
        }
        // the last few lines of output: what it is trying now; once it has ended, on request
        let lines = |ui: &mut Ui, n: usize| for line in g.log.iter().rev().take(n).rev() {
            ui.label(RichText::new(line).color(p.muted).monospace().small());
        };
        if running { lines(ui, 5); } else if !g.log.is_empty() {
            egui::CollapsingHeader::new(RichText::new("Show output").small()).id_salt("autofix-log").show(ui, |ui| {
                egui::ScrollArea::vertical().id_salt("autofix-log-lines").max_height(180.0).stick_to_bottom(true).show(ui, |ui| lines(ui, 200));
            });
        }
    });
    ui.add_space(8.0);
}

/// autovar can try a function unless it has no rebuildable C (already exact, kept as bytes, or left out).
fn can_autofix(a: Auto) -> bool {
    !matches!(a, Auto::Exact | Auto::KeptBytes | Auto::LeftOut)
}

fn list(ui: &mut Ui, p: &Pal, st: &mut RecompState, open: &mut Option<u64>) {
    let Slot::Ready(d) = &st.data else { return };
    let row_h = ui.spacing().interact_size.y + 2.0;
    // column header
    let cols = [("Function", 0.0), ("Size", 0.40), ("Result", 0.48), ("Match", 0.72), ("Tests", 0.82), ("Grade", 0.91)];
    let (hr, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h - 4.0), Sense::hover());
    for (t, f) in cols {
        ui.painter().text(egui::pos2(hr.left() + 22.0 + (hr.width() - 22.0) * f, hr.center().y), egui::Align2::LEFT_CENTER, t.to_uppercase(), egui::FontId::new(10.5, medium()), p.faint);
    }
    ui.painter().hline(hr.x_range(), hr.bottom(), egui::Stroke::new(1.0, p.border));
    if st.order.is_empty() {
        ui.add_space(20.0);
        ui.label(RichText::new(match st.view { View::Review => "Nothing to review here \u{2014} every function is a stable recompile.", _ => "No functions match." }).color(p.muted));
        return;
    }
    let sel = st.sel;
    let mut clicked = None;
    egui::ScrollArea::vertical().id_salt("recomp-list").auto_shrink([false, false]).max_height(ui.available_height()).show_rows(ui, row_h, st.order.len(), |ui, range| {
        for i in range {
            let r = &d.rows[st.order[i]];
            let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), row_h), Sense::click());
            let on = sel == Some(r.rva);
            if on { ui.painter().rect_filled(rect, p.r(5), p.sel_bg); } else if resp.hovered() { ui.painter().rect_filled(rect, p.r(5), p.hover_bg); }
            let x = |f: f32| rect.left() + 22.0 + (rect.width() - 22.0) * f;
            let y = rect.center().y;
            let stable = r.verdict() == Verdict::Stable;
            let dotc = if r.live_grade() == Some(Grade::Verified) { verified_color(p) } else { auto_color(p, r.auto) };
            ui.painter().circle_filled(egui::pos2(rect.left() + 10.0, y), 4.0, dotc);
            if r.live_grade() == Some(Grade::NeedsFix) { ui.painter().circle_stroke(egui::pos2(rect.left() + 10.0, y), 6.5, egui::Stroke::new(1.5, p.bad)); }
            let mono = super::theme::mono(ui.ctx());
            let clip = egui::Rect::from_min_max(rect.min, egui::pos2(x(0.39), rect.max.y));
            ui.painter().with_clip_rect(clip).text(egui::pos2(x(0.0), y), egui::Align2::LEFT_CENTER, &r.name, mono.clone(), if stable { p.text } else { p.text_strong });
            let small = egui::FontId::proportional(12.0);
            ui.painter().text(egui::pos2(x(0.40), y), egui::Align2::LEFT_CENTER, format!("{}", r.size), small.clone(), p.muted);
            ui.painter().text(egui::pos2(x(0.48), y), egui::Align2::LEFT_CENTER, r.auto.label(), small.clone(), auto_color(p, r.auto));
            if let Some(sim) = r.sim {
                // a thin similarity bar
                let bw = (rect.width() - 22.0) * 0.08;
                let br = egui::Rect::from_min_size(egui::pos2(x(0.72), y - 2.5), Vec2::new(bw, 5.0));
                ui.painter().rect_filled(br, p.r(2), p.raised);
                ui.painter().rect_filled(egui::Rect::from_min_size(br.min, Vec2::new(bw * sim.clamp(0.0, 1.0), 5.0)), p.r(2), if sim >= 0.999 { p.good } else if sim > 0.8 { p.typ } else { p.warn });
            }
            let (et, ec, _) = eq_text(r);
            if !et.is_empty() { ui.painter().text(egui::pos2(x(0.82), y), egui::Align2::LEFT_CENTER, et, small.clone(), ec.unwrap_or(p.muted)); }
            let (gt, g) = grade_text(r);
            if !gt.is_empty() {
                let gc = match g { Some(Grade::Verified) => verified_color(p), Some(Grade::NeedsFix) => p.bad, None => p.faint };
                ui.painter().text(egui::pos2(x(0.91), y), egui::Align2::LEFT_CENTER, gt, small, gc);
            }
            if resp.clicked() { clicked = Some(r.rva); }
            if resp.double_clicked() { *open = Some(r.rva); }
        }
    });
    if let Some(c) = clicked { st.sel = Some(c); }
}

fn detail(ui: &mut Ui, p: &Pal, base: u64, st: &mut RecompState, acts: &mut Vec<Action>, open: &mut Option<u64>) {
    let Slot::Ready(d) = &st.data else { return };
    let Some(r) = st.sel.and_then(|s| d.rows.iter().find(|r| r.rva == s)).or_else(|| st.order.first().map(|&i| &d.rows[i])) else { return };
    let rva = r.rva;
    if st.note_for != Some(rva) {
        st.note_buf = r.grade.as_ref().map(|g| g.note.clone()).unwrap_or_default();
        st.note_for = Some(rva);
    }
    // autovar auto-fix status for this function (computed before the card, so the note editor can still borrow st)
    let can_auto = can_autofix(r.auto);
    let auto_busy = st.auto.as_ref().is_some_and(|a| a.rva == Some(rva) && a.shared.lock().map(|g| g.finished.is_none()).unwrap_or(false));
    let auto_res = st.auto_results.get(&rva).cloned();
    // a recompile run (check / rebuild / DLL) in flight: applying would race its compile of the same source
    let run_busy = st.run.as_ref().is_some_and(|(prog, _)| prog.lock().map(|g| g.finished.is_none()).unwrap_or(false));
    let rechecking = st.rechecking.contains(&rva);
    let recheck_note = st.recheck_note.get(&rva).cloned();
    let w = ui.available_width() - 34.0;
    widgets::card(p).show(ui, |ui| {
        ui.set_width(w);
        ui.label(RichText::new(&r.name).monospace().size(15.0).color(p.text_strong));
        ui.label(RichText::new(format!("0x{:X}  \u{00B7}  {} bytes{}", base + rva, r.size, if r.new_size > 0 { format!(", rebuilt {} bytes", r.new_size) } else { String::new() })).color(p.muted).small());
        ui.add_space(8.0);
        let verdict = r.verdict();
        widgets::badge(ui, if verdict == Verdict::Stable { "Stable recompile" } else { "Needs review" }, if verdict == Verdict::Stable { p.good } else { p.warn });
        ui.add_space(6.0);
        widgets::kv(ui, "Result", RichText::new(r.auto.label()).color(auto_color(p, r.auto)), 86.0);
        ui.label(RichText::new(r.auto.help()).color(p.muted).small());
        if let Some(s) = r.sim { widgets::kv(ui, "Similarity", format!("{:.0}% of the instruction sequence", s * 100.0), 86.0); }
        let (et, ec, etip) = eq_text(r);
        if !et.is_empty() {
            widgets::kv(ui, "Behaviour", RichText::new(if et == "same" { "same on every test input".to_string() } else { et }).color(ec.unwrap_or(p.text)), 86.0);
            if !etip.is_empty() { ui.label(RichText::new(etip).color(p.muted).small()); }
        }
        if !r.why.is_empty() { ui.label(RichText::new(&r.why).color(p.muted).small()); }
        if let Some(l) = &r.lib {
            widgets::kv(ui, "Library", RichText::new(&l.lib).color(if l.exact { p.good } else { p.text }), 86.0);
            widgets::kv(ui, "Source", RichText::new(format!("{}: {}", l.file, l.symbol)).monospace().size(12.0), 86.0);
            if !l.also.is_empty() { ui.label(RichText::new(format!("Or, with the very same code: {}", l.also.join(", "))).color(p.muted).small()); }
            ui.label(RichText::new(if l.exact { format!("{} gives exactly these bytes.", if l.built.starts_with("cl ") { format!("This file, built with {},", l.built) } else { "The library you gave".to_string() }) } else { "This is its place in the library, from what calls it, but the bytes differ.".to_string() }).color(p.muted).small());
        }
        {   // the source file that is compiled (src/<group>.c): edit it there, or in the Visual Studio project
            ui.add_space(4.0);
            ui.horizontal(|ui| {
                if ui.button("Open source file").on_hover_text(format!("Open the emitted source file that holds 0x{:X} (src/<file>.c, the file the build compiles) in your editor. Your changes there are kept by later runs.", base + rva)).clicked() { acts.push(Action::Recomp(RecompAct::Source(rva, false))); }
                if ui.button("Show in folder").on_hover_text("Show that source file in the file manager").clicked() { acts.push(Action::Recomp(RecompAct::Source(rva, true))); }
                if rechecking {
                    ui.spinner();
                    ui.label(RichText::new("compiling and comparing\u{2026}").color(p.muted));
                } else if ui.add_enabled(!run_busy, egui::Button::new("Recheck")).on_hover_text("Compile just this function from its source file as it is now, compare it with the original and check its behaviour (seconds), and move it to its new result. No rebuild of the module.").on_disabled_hover_text("Wait for the running check to finish").clicked() {
                    acts.push(Action::Recomp(RecompAct::Recheck(rva)));
                }
            });
            if let Some(n) = &recheck_note {
                ui.label(RichText::new(format!("Last recheck: {n}")).color(auto_color(p, r.auto)).small());
            }
        }
        if can_auto {   // autovar: search C variants that make this function match, for a person to apply
            ui.add_space(10.0);
            widgets::section(ui, "Auto-fix (autovar)");
            ui.label(RichText::new("Searches type and idiom variants of this function's C for one that recompiles closer to the original (it compiles candidates and keeps what helps; no model). Apply puts the result in the source and rechecks this function.").color(p.muted).small());
            ui.add_space(4.0);
            // the result is worth applying when autovar found something better than the current C
            let applicable = auto_res.as_ref().is_some_and(|r| r.c_path.is_some() && r.error.is_empty() && r.improved()
                && r.start_verdict != "exact" && r.start_verdict != "exact_reloc");
            ui.horizontal(|ui| {
                if auto_busy {
                    ui.spinner();
                    ui.label(RichText::new("searching\u{2026}").color(p.muted));
                } else if ui.add(widgets::primary(ui.ctx(), if auto_res.is_some() { "Try auto-fix again" } else { "Try auto-fix" })).on_hover_text("Run autovar on this function (up to ~3 minutes). Your source is not changed until you Apply.").clicked() {
                    acts.push(Action::Recomp(RecompAct::AutoFix(rva)));
                }
                if let Some(res) = &auto_res {
                    if applicable && !res.applied {
                        let b = ui.add_enabled(!run_busy && !auto_busy && !rechecking, widgets::primary(ui.ctx(), "Apply"))
                            .on_hover_text("Replace this function's C in its source file with autovar's version (kept as a hand edit in edits/, so a full re-run keeps it), then compile and compare just this function: its result and the bar update in seconds")
                            .on_disabled_hover_text("Wait for the running check / search to finish");
                        if b.clicked() { acts.push(Action::Recomp(RecompAct::ApplyAutoFix(rva))); }
                    }
                    if res.c_path.is_some() && ui.button("Open result C").on_hover_text("Open the C autovar produced").clicked() {
                        acts.push(Action::Recomp(RecompAct::OpenAutoFixC(rva)));
                    }
                }
            });
            if let Some(res) = &auto_res {
                let col = if !res.error.is_empty() { p.bad } else if res.matched() { p.good } else if res.improved() { p.typ } else { p.muted };
                ui.label(RichText::new(res.summary()).color(col).small());
                if res.applied {
                    ui.label(RichText::new("\u{2713} Applied: the source uses autovar's version (edits/ keeps it). Delete edits/<RVA>.c to go back.").color(p.good).small());
                }
            }
        }
        ui.add_space(10.0);
        widgets::section(ui, "Your review");
        if r.stale {
            ui.label(RichText::new("The C changed since you graded it: read it again and grade it anew.").color(p.warn).small());
        }
        let live = r.live_grade();
        ui.horizontal(|ui| {
            let ver = if live == Some(Grade::Verified) { ui.add(widgets::primary(ui.ctx(), "Verified")) } else { ui.button("Verified") };
            if ver.on_hover_text("I read it against the original: it is right (V). Counts as a stable recompile.").clicked() { acts.push(Action::Recomp(RecompAct::Grade(rva, Some(Grade::Verified)))); }
            let fix = ui.add(egui::Button::new(RichText::new("Needs fix").color(if live == Some(Grade::NeedsFix) { p.accent_text } else { p.bad })).fill(if live == Some(Grade::NeedsFix) { p.bad } else { p.raised }));
            if fix.on_hover_text("It is wrong and has to be fixed (F). Stays in the review queue, near the top.").clicked() { acts.push(Action::Recomp(RecompAct::Grade(rva, Some(Grade::NeedsFix)))); }
            if r.grade.is_some() && ui.button("Clear").on_hover_text("Remove your grade (U)").clicked() { acts.push(Action::Recomp(RecompAct::Grade(rva, None))); }
        });
        ui.add_space(6.0);
        let te = ui.add(egui::TextEdit::multiline(&mut st.note_buf).hint_text("What is wrong, what you checked\u{2026}").desired_rows(3).desired_width(f32::INFINITY));
        let saved = r.grade.as_ref().map(|g| g.note.as_str()).unwrap_or("");
        if st.note_buf != saved {
            ui.horizontal(|ui| {
                if ui.small_button("Save note").clicked() || (te.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter) && i.modifiers.command)) {
                    acts.push(Action::Recomp(RecompAct::Note(rva, st.note_buf.clone())));
                }
                ui.label(RichText::new("Ctrl+Enter saves").color(p.faint).small());
            });
        }
        ui.add_space(10.0);
        ui.horizontal(|ui| {
            if ui.button("Open function").on_hover_text("Read its C and disassembly side by side (Enter, or double-click the row)").clicked() { *open = Some(rva); }
            if ui.button("Copy address").clicked() { acts.push(Action::Copy(format!("0x{:X}", base + rva))); }
        });
    });
}

fn keys(ui: &mut Ui, st: &mut RecompState, acts: &mut Vec<Action>, open: &mut Option<u64>) {
    if super::seltext::typing(ui.ctx()) || st.order.is_empty() { return; }
    let Slot::Ready(d) = &st.data else { return };
    let pos = st.sel.and_then(|s| st.order.iter().position(|&i| d.rows[i].rva == s));
    let k = |key| ui.ctx().input_mut(|i| i.consume_key(egui::Modifiers::NONE, key));
    let mut next = pos;
    if k(egui::Key::ArrowDown) { next = Some(pos.map(|p| (p + 1).min(st.order.len() - 1)).unwrap_or(0)); }
    if k(egui::Key::ArrowUp) { next = Some(pos.map(|p| p.saturating_sub(1)).unwrap_or(0)); }
    let cur = next.or(Some(0)).map(|p| d.rows[st.order[p]].rva);
    if next != pos { st.sel = cur; }
    let Some(rva) = cur else { return };
    if k(egui::Key::Enter) { *open = Some(rva); }
    // grading moves on to the next function, so a review is one key per function
    let mut graded = false;
    if k(egui::Key::V) { acts.push(Action::Recomp(RecompAct::Grade(rva, Some(Grade::Verified)))); graded = true; }
    if k(egui::Key::F) { acts.push(Action::Recomp(RecompAct::Grade(rva, Some(Grade::NeedsFix)))); graded = true; }
    if k(egui::Key::U) { acts.push(Action::Recomp(RecompAct::Grade(rva, None))); }
    if graded {
        let p = next.or(Some(0)).unwrap_or(0);
        if let Some(&i) = st.order.get(p + 1) { st.sel = Some(d.rows[i].rva); }
    }
}

fn dur(d: std::time::Duration) -> String {
    let s = d.as_secs();
    if s >= 3600 { format!("{}h {:02}m", s / 3600, s / 60 % 60) } else if s >= 60 { format!("{}m {:02}s", s / 60, s % 60) } else { format!("{s}s") }
}

/// The progress of a running (or just finished) check: overall bar with elapsed / remaining time, one row per step.
/// Returns whether a run is in progress.
fn run_panel(ui: &mut Ui, st: &RecompState, acts: &mut Vec<Action>) -> bool {
    use crate::app::recomp_run::{StepState, STEPS};
    let Some((prog, _)) = &st.run else { return false };
    let g = match prog.lock() { Ok(g) => g.clone(), Err(_) => return false };
    let p = pal(ui.ctx());
    let running = g.finished.is_none();
    if running { ui.ctx().request_repaint_after(std::time::Duration::from_millis(250)); }
    let w = ui.available_width() - 34.0;
    widgets::card(&p).show(ui, |ui| {
        ui.set_width(w);
        ui.horizontal(|ui| {
            let (title, col) = match &g.outcome {
                None => ("Running the recompile check", p.text_strong),
                Some(Ok(m)) if m.starts_with("Built ") => ("DLL built", p.good),
                Some(Ok(_)) => ("Recompile check finished", p.good),
                Some(Err(e)) if e == "cancelled" => ("Recompile check cancelled", p.warn),
                Some(Err(_)) => ("Recompile check failed", p.bad),
            };
            if running { ui.spinner(); }
            ui.label(RichText::new(title).family(medium()).color(col));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if running {
                    if ui.button("Cancel").on_hover_text("Stop the running step (what it wrote so far stays)").clicked() { acts.push(Action::Recomp(RecompAct::CancelRun)); }
                } else {
                    if ui.small_button("Dismiss").clicked() { acts.push(Action::Recomp(RecompAct::DismissRun)); }
                    if let Some(Ok(m)) = &g.outcome {
                        if let Some(path) = m.strip_prefix("Built ") {
                            if ui.small_button("Show DLL in folder").on_hover_text(path).clicked() { acts.push(Action::Recomp(RecompAct::Reveal(std::path::PathBuf::from(path)))); }
                        }
                    }
                }
            });
        });
        // overall
        let f = if g.outcome.as_ref().is_some_and(|o| o.is_ok()) { 1.0 } else { g.fraction() };
        let elapsed = g.finished.map(|t| t.duration_since(g.started)).unwrap_or_else(|| g.started.elapsed());
        let mut txt = format!("{:.0}%  \u{00B7}  {} elapsed", f * 100.0, dur(elapsed));
        if let Some(eta) = g.eta() { txt.push_str(&format!("  \u{00B7}  about {} left", dur(eta))); }
        ui.add(egui::ProgressBar::new(f).desired_height(8.0).fill(if g.outcome.as_ref().is_some_and(|o| o.is_err()) { p.bad } else { p.accent }));
        ui.label(RichText::new(txt).color(p.muted).small());
        if let Some([compared, exact, regs]) = g.byte_results {
            let pct = 100.0 * exact as f64 / compared.max(1) as f64;
            ui.label(format!("{exact} byte-exact ({pct:.1}% of {compared} compared) · {regs} registers only"));
        }
        if let Some([total, same, partial, differs, unchecked]) = g.behavior_results {
            let checked = same + partial + differs + unchecked;
            let pct = 100.0 * same as f64 / checked.max(1) as f64;
            ui.label(format!("{same} behave the same ({pct:.1}% of {checked} checked) · {partial} partial · {differs} differ · {unchecked} uncheckable · {total} queued"));
            if g.reused > 0 { ui.label(format!("{} results reused: that code has not changed since it was last checked", g.reused)); }
        }
        // steps: once everything went well they are history, shown with the output
        let steps = |ui: &mut Ui| for (i, s) in g.steps.iter().enumerate() {
            ui.horizontal(|ui| {
                let (r, _) = ui.allocate_exact_size(Vec2::splat(18.0), Sense::hover());
                match s.state {
                    StepState::Pending => { ui.painter().circle_stroke(r.center(), 5.0, egui::Stroke::new(1.5, p.faint)); }
                    StepState::Running => { egui::Spinner::new().size(14.0).paint_at(ui, r); }
                    StepState::Done => { ui.painter().circle_filled(r.center(), 5.5, p.good); }
                    StepState::Failed => { ui.painter().circle_filled(r.center(), 5.5, p.bad); }
                    StepState::Skipped => { ui.painter().line_segment([r.center() - egui::vec2(4.0, 0.0), r.center() + egui::vec2(4.0, 0.0)], egui::Stroke::new(1.5, p.faint)); }
                }
                let name_col = match s.state { StepState::Pending | StepState::Skipped => p.faint, StepState::Failed => p.bad, _ => p.text_strong };
                let (nr, _) = ui.allocate_exact_size(Vec2::new(110.0, 18.0), Sense::hover());
                ui.painter().text(egui::pos2(nr.left(), nr.center().y), egui::Align2::LEFT_CENTER, STEPS[i], egui::FontId::new(13.0, medium()), name_col);
                match s.state {
                    StepState::Running if s.total > 0 => {
                        ui.add(egui::ProgressBar::new((s.done as f32 / s.total as f32).min(1.0)).desired_width(180.0).desired_height(6.0));
                        ui.label(RichText::new(format!("{} / {}", s.done, s.total)).color(p.muted).small());
                    }
                    StepState::Done | StepState::Failed => {
                        if let Some(t) = s.took { ui.label(RichText::new(dur(t)).color(p.muted).small()); }
                    }
                    StepState::Running => {
                        if let Some(t) = s.started { ui.label(RichText::new(dur(t.elapsed())).color(p.muted).small()); }
                    }
                    StepState::Pending => {}
                    StepState::Skipped => { ui.label(RichText::new("not part of this run").color(p.faint).small()); }
                }
                if !s.detail.is_empty() && s.state != StepState::Pending {
                    ui.add(egui::Label::new(RichText::new(&s.detail).color(p.muted).small()).truncate());
                }
            });
        };
        let went_well = matches!(&g.outcome, Some(Ok(_)));
        if !went_well { ui.add_space(6.0); steps(ui); }
        if let Some(Err(e)) = &g.outcome {
            if e != "cancelled" {
                ui.add_space(4.0);
                ui.add(egui::Label::new(RichText::new(e).color(p.bad).monospace().size(11.5)).wrap());
            }
        }
        ui.add_space(4.0);
        egui::CollapsingHeader::new(RichText::new(if went_well { "Show steps and output" } else { "Show output" }).small()).id_salt("recomp-log").show(ui, |ui| {
            if went_well { steps(ui); ui.add_space(4.0); }
            egui::ScrollArea::vertical().max_height(180.0).stick_to_bottom(true).show(ui, |ui| {
                for line in g.log.iter().rev().take(200).rev() {
                    ui.label(RichText::new(line).monospace().size(11.0).color(p.muted));
                }
            });
        });
    });
    ui.add_space(10.0);
    running
}

/// How a check is built, and whether everything it needs is there.
fn setup(ui: &mut Ui, b: &mut crate::settings::RecompBuild, tools: Option<&std::path::Path>, acts: &mut Vec<Action>) {
    use crate::settings::RecompCompiler;
    let p = pal(ui.ctx());
    let w = ui.available_width() - 34.0;
    widgets::card(&p).show(ui, |ui| {
        ui.set_width(w);
        ui.horizontal(|ui| {
            ui.label(RichText::new("Build settings").family(medium()).color(p.text_strong));
            ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                if ui.small_button("Close").clicked() { acts.push(Action::Recomp(RecompAct::ToggleSetup)); }
            });
        });
        ui.add_space(4.0);
        let cur = if b.compiler == RecompCompiler::Msvc { 0 } else { 1 };
        ui.horizontal(|ui| {
            ui.label(RichText::new("Compiler").color(p.muted));
            if let Some(i) = widgets::segmented(ui, cur, &[("MSVC", "The original's compiler: the only way to byte-exact (under wine on Linux)"), ("clang", "Always available; compares instruction shape, rarely byte-exact against an MSVC original")]) {
                b.compiler = if i == 0 { RecompCompiler::Msvc } else { RecompCompiler::Clang };
            }
        });
        egui::Grid::new("recomp-build").num_columns(2).spacing([12.0, 6.0]).show(ui, |ui| {
            if b.compiler == RecompCompiler::Msvc {
                let auto = crate::app::recomp_run::find_msvc_cl(&crate::settings::RecompBuild { msvc_cl: String::new(), ..b.clone() }, tools);
                ui.label(RichText::new("cl").color(p.muted));
                ui.add(egui::TextEdit::singleline(&mut b.msvc_cl).hint_text(auto.map(|a| format!("found: {}", a.display())).unwrap_or_else(|| "path to cl.exe or a wine wrapper (cl.sh)".into())).desired_width(380.0));
                ui.end_row();
                ui.label(RichText::new("Toolset").color(p.muted));
                ui.add(egui::TextEdit::singleline(&mut b.msvc_ver).hint_text("automatic: the original's (14.0 = VS 2015, 14.16 = VS 2017, 14.29 = VS 2019)").desired_width(380.0)).on_hover_text("Match the original's compiler for byte-exact results (Reach and Halo Wars: 14.16)");
                ui.end_row();
                ui.label(RichText::new("Flags").color(p.muted));
                ui.add(egui::TextEdit::singleline(&mut b.msvc_flags).hint_text("empty = the emitted Makefile's calibrated flags (/O1 /Gy /Oi /fp:fast /GF /GS /Ob1 + per-region flags)").desired_width(380.0));
                ui.end_row();
            } else {
                ui.label(RichText::new("clang").color(p.muted));
                ui.add(egui::TextEdit::singleline(&mut b.clang).desired_width(380.0));
                ui.end_row();
            }
            ui.label(RichText::new("Parallel jobs").color(p.muted));
            ui.add(egui::Slider::new(&mut b.jobs, 1..=16)).on_hover_text("Compiler processes at once. Each MSVC-under-wine process takes about 1 GB.");
            ui.end_row();
            ui.label(RichText::new("Results go to").color(p.muted));
            ui.horizontal(|ui| {
                if ui.small_button("Change\u{2026}").clicked() { acts.push(Action::Recomp(RecompAct::ChooseOutRoot)); }
                let full = if b.out_root.is_empty() { "the app's data folder / recompile / <module>".to_string() } else { format!("{} / <module>", b.out_root) };
                ui.add(egui::Label::new(RichText::new(&full).small()).truncate()).on_hover_text(full);
            });
            ui.end_row();
        });
        ui.add_space(4.0);
        ui.horizontal(|ui| {   // the Python harness's results, for folders checked before behavecmp (the Run's own step 5)
            if ui.small_button("Load equiv.py results\u{2026}").on_hover_text("Older behaviour results (tools/emit/equiv.py JSONL). A Run checks behaviour itself (step 5); this is only for folders checked the old way.").clicked() {
                acts.push(Action::Recomp(RecompAct::ChooseEquiv));
            }
        });
        ui.add_space(6.0);
        let missing = crate::app::recomp_run::preflight(b, tools);
        if missing.is_empty() {
            ui.horizontal(|ui| { dot(ui, p.good); ui.label(RichText::new("Ready to run").color(p.good)); });
        } else {
            for m in &missing { ui.horizontal(|ui| { dot(ui, p.bad); ui.add(egui::Label::new(RichText::new(m).color(p.text)).wrap()); }); }
        }
    });
}

/// Stable share per function-size bucket: byte-exact recompiles get rarer as functions grow, and this shows where.
fn by_size(ui: &mut Ui, p: &Pal, rows: &[Row]) {
    const B: [(u64, u64, &str); 8] = [(0, 16, "<16"), (16, 32, "16-32"), (32, 64, "32-64"), (64, 128, "64-128"), (128, 256, "128-256"), (256, 512, "256-512"), (512, 1024, "512-1K"), (1024, u64::MAX, "1K+")];
    widgets::section(ui, "Stable by function size (bytes)");
    let n = B.len() as f32;
    let gap = 6.0;
    let w = ((ui.available_width() - gap * (n - 1.0)) / n).max(50.0);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        for (lo, hi, label) in B {
            let v: Vec<&Row> = rows.iter().filter(|r| r.size >= lo && r.size < hi).collect();
            let total = v.len();
            let stable = v.iter().filter(|r| r.verdict() == Verdict::Stable).count();
            let exact = v.iter().filter(|r| r.auto == Auto::Exact).count();
            let f = if total == 0 { 0.0 } else { stable as f32 / total as f32 };
            let (r, resp) = ui.allocate_exact_size(Vec2::new(w, 46.0), Sense::hover());
            let bar = egui::Rect::from_min_size(egui::pos2(r.left(), r.top() + 18.0), Vec2::new(w, 8.0));
            ui.painter().rect_filled(bar, p.r(4), p.raised);
            ui.painter().rect_filled(egui::Rect::from_min_size(bar.min, Vec2::new(w * f, 8.0)), p.r(4), p.good);
            ui.painter().text(egui::pos2(r.left(), r.top() + 7.0), egui::Align2::LEFT_CENTER, format!("{:.0}%", f * 100.0), egui::FontId::new(13.0, medium()), if total == 0 { p.faint } else { p.text_strong });
            ui.painter().text(egui::pos2(r.left(), r.top() + 38.0), egui::Align2::LEFT_CENTER, label, egui::FontId::proportional(11.0), p.muted);
            resp.on_hover_text(format!("{label} bytes: {total} functions, {stable} stable ({exact} byte-exact)"));
        }
    });
}
