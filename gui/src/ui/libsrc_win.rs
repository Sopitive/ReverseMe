//! Recompile > Library source: the libraries found in the module and where the source of each comes from.
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::libsrc::{named, origin_text, set_source, source_of, Fetched};
use crate::app::recomp::RecompAct;
use crate::settings::LibSource;
use egui::{Context, RichText, TextEdit};
use std::collections::BTreeMap;

struct Line { lib: String, functions: u64, version: String, fetched: Option<Fetched>, exact: usize }

pub fn show(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut win) = core.dialogs.library_sources.clone() else { return };
    let Some(l) = core.loaded() else { return };
    let module = l.md.name.clone();
    let loading = l.extra.sdk.runs.is_loading();
    let busy = l.extra.recomp.auto.as_ref().is_some_and(|a| a.shared.lock().map(|g| g.finished.is_none()).unwrap_or(false));
    // functions each library already gave, by the name it was matched under
    let mut exact: BTreeMap<String, usize> = BTreeMap::new();
    for r in l.extra.recomp.data.ready().map(|d| d.rows.as_slice()).unwrap_or_default() {
        if let Some(x) = r.lib.as_ref().filter(|x| x.exact) { *exact.entry(x.lib.to_lowercase()).or_default() += 1; }
    }
    let given = |lib: &str| exact.iter().filter(|(k, _)| k.as_str() == lib || k.strip_prefix(lib).is_some_and(|r| r.starts_with(' '))).map(|(_, n)| n).sum::<usize>();
    let mut lines: Vec<Line> = l.extra.sdk.runs.ready().map(|v| v.as_slice()).unwrap_or_default().iter().filter(|r| r.kind == "sdk" || r.kind == "crt" || r.kind == "stl").map(|r| Line {
        lib: r.sdk.clone(), functions: r.members, version: r.version.split(' ').next().filter(|v| *v != "unknown").unwrap_or("").into(),
        fetched: win.fetched.iter().flatten().find(|f| f.lib == r.sdk).cloned(), exact: 0,
    }).collect();
    lines.sort_by_key(|x| std::cmp::Reverse(x.functions));
    // libraries inside other ones (FLAC in FMOD), which detection counts as part of those
    if !loading {
        for f in win.fetched.iter().flatten() {
            if !lines.iter().any(|x| x.lib == f.lib) { lines.push(Line { lib: f.lib.clone(), functions: 0, version: f.version.clone(), fetched: Some(f.clone()), exact: 0 }); }
        }
    }
    for x in &mut lines {
        let (lib, title) = (x.lib.to_lowercase(), x.fetched.as_ref().map(|f| f.title.to_lowercase()).unwrap_or_default());
        x.exact = given(&lib) + if title.is_empty() || title == lib { 0 } else { given(&title) };
        if let Some(f) = x.fetched.as_ref().filter(|f| !f.version.is_empty()) { x.version = f.version.clone(); }
    }
    for n in named(&core.settings.library_sources, &module) {
        if !lines.iter().any(|x| x.lib == n) { lines.push(Line { exact: given(&n.to_lowercase()), lib: n, functions: 0, version: String::new(), fetched: None }); }
    }
    let (mut open, mut start, mut set) = (true, false, vec![]);
    egui::Window::new("Library source").open(&mut open).default_width(820.0).default_pos([120.0, 90.0]).show(ctx, |ui| {
        let p = super::theme::pal(ui.ctx());
        ui.label(RichText::new("A library built into a program can be matched against its real source: compiled with the program's own compiler, its functions come out byte for byte the same.").color(p.muted));
        ui.label(RichText::new("If a library's source is not public, or you have the exact version, give your own copy: a folder with its source or .lib files, or one .lib. It is only read, and nothing is sent anywhere.").color(p.muted));
        ui.add_space(6.0);
        if loading || win.fetched.is_none() { ui.horizontal(|ui| { ui.spinner(); ui.label("Looking for libraries\u{2026}"); }); }
        egui::ScrollArea::vertical().max_height((ctx.screen_rect().height() - 330.0).max(160.0)).auto_shrink([false, true]).show(ui, |ui| {
            for x in &lines {
                let was = source_of(&core.settings.library_sources, &module, &x.lib);
                let mut s = was.clone();
                ui.push_id(&x.lib, |ui| super::widgets::card(&p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        let mut on = !s.off;
                        if ui.checkbox(&mut on, RichText::new(format!("{} {}", x.lib, x.version).trim_end()).strong()).changed() { s.off = !on; }
                        if x.functions > 0 { ui.label(RichText::new(format!("{} functions", x.functions)).color(p.muted)); }
                        if x.exact > 0 { ui.label(RichText::new(format!("{} byte-exact", x.exact)).color(p.good)); }
                        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                            if ui.button("Choose .lib\u{2026}").clicked() { acts.push(Action::Recomp(RecompAct::ChooseLibSource(x.lib.clone(), true))); }
                            if ui.button("Choose folder\u{2026}").clicked() { acts.push(Action::Recomp(RecompAct::ChooseLibSource(x.lib.clone(), false))); }
                            if !s.path.is_empty() && ui.button("Clear").on_hover_text("Do not use this copy").clicked() { s.path.clear(); s.flags.clear(); }
                        });
                    });
                    if s.path.is_empty() {
                        let o = win.origins.get(&x.lib);
                        let (text, ready) = if win.fetched.is_none() { ("Looking for its source\u{2026}".into(), false) } else { origin_text(x.fetched.as_ref(), o, x.functions) };
                        ui.label(RichText::new(text).color(if ready { p.text } else { p.muted }));
                        if let Some(o) = o.filter(|o| !ready && x.functions > 0 && win.fetched.is_some() && !o.url.is_empty()) {
                            ui.horizontal_wrapped(|ui| for u in std::iter::once(&o.url).chain(&o.also) { ui.hyperlink_to(u.trim_start_matches("https://"), u); });
                        }
                    } else {
                        let there = std::path::Path::new(&s.path).exists();
                        ui.label(RichText::new(if there { format!("Your copy: {}", s.path) } else { format!("Not there any more: {}", s.path) }).color(if there { p.text } else { p.bad }));
                        if !s.path.to_lowercase().ends_with(".lib") && !s.path.to_lowercase().ends_with(".obj") {
                            ui.horizontal(|ui| {
                                ui.label(RichText::new("Compiler flags").color(p.muted));
                                ui.add(TextEdit::singleline(&mut s.flags).desired_width(f32::INFINITY).font(egui::TextStyle::Monospace).hint_text("empty: the usual ones are tried. Otherwise e.g. /O2 /GS- /DNAME /Ifolder"));
                            });
                        }
                    }
                }));
                if s != was { set.push(s); }
                ui.add_space(4.0);
            }
        });
        if lines.is_empty() && !loading && win.fetched.is_some() { ui.label("No known library was found in this module."); }
        ui.horizontal(|ui| {
            ui.label("Another library:");
            ui.add(TextEdit::singleline(&mut win.add).desired_width(170.0).hint_text("its name"));
            let name = win.add.trim().replace('=', "");
            if ui.add_enabled(!name.is_empty() && !lines.iter().any(|x| x.lib == name), egui::Button::new("Add")).clicked() {
                set.push(LibSource { module: module.clone(), lib: name, ..Default::default() });
                win.add.clear();
            }
        });
        ui.separator();
        let ready = lines.iter().any(|x| { let s = source_of(&core.settings.library_sources, &module, &x.lib); !s.off && (x.fetched.is_some() || !s.path.is_empty()) });
        if ui.add_enabled(ready && !busy, super::widgets::primary(ui.ctx(), "Match")).on_disabled_hover_text(if busy { "A search is running" } else { "No library here has source yet" }).clicked() { start = true; }
    });
    if start {   // what is on screen is what runs, copies remembered from another module included
        for x in &lines { let s = source_of(&core.settings.library_sources, &module, &x.lib); if s.off || !s.path.is_empty() { set.push(s); } }
        acts.push(Action::Recomp(RecompAct::MatchLibraries));
        open = false;
    }
    if !set.is_empty() {
        for s in set { set_source(&mut core.settings.library_sources, s); }
        core.save_settings_now();
    }
    core.dialogs.library_sources = open.then_some(win);
}
