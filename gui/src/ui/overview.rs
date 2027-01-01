//! "Start here" page for a freshly opened module.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use crate::app::tabs::{TabKind, TableId};
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = &l.md;
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        ui.add_space(8.0);
        ui.label(RichText::new(&md.name).size(24.0).family(super::theme::medium()).color(p.text_strong));
        ui.label(RichText::new(&md.path).color(p.muted).small());
        ui.add_space(12.0);
        tiles(ui, l, acts);
        ui.add_space(10.0);
        if let Some(m) = l.unity() {
            ui.horizontal(|ui| {
                ui.label(RichText::new("A Unity game: its C# classes, methods and texts can be named.").color(p.text));
                if ui.button("Load C# names").on_hover_text("Reads the game's global-metadata.dat. Names you gave are kept").clicked() {
                    acts.push(Action::RunImport(crate::app::core::ImportSource::Unity, m.to_string_lossy().into_owned(), String::new(), false, false));
                }
            });
            ui.add_space(10.0);
        }
        sdk_strip(ui, l, acts);
        ui.add_space(12.0);
        super::widgets::section(ui, "Explore");
        ui.horizontal_wrapped(|ui| {
            for (id, tip) in [(TableId::Strings, "Text inside the program"), (TableId::Exports, "What it offers to others"), (TableId::Imports, "What it borrows from Windows"), (TableId::Classes, "C++ classes"), (TableId::Segments, "Memory layout")] {
                if ui.button(id.title()).on_hover_text(tip).clicked() {
                    acts.push(Action::OpenTab(TabKind::Table(id)));
                }
            }
            if ui.button("Libraries").on_hover_text("See which parts of the file are CRT / SDK code").clicked() {
                acts.push(Action::OpenTab(TabKind::Sdk));
                acts.push(Action::LoadSdk);
            }
            if ui.button("Triage").on_hover_text("Hashes, signature, entropy, packer / compiler, anomalies").clicked() {
                acts.push(Action::OpenTab(TabKind::Triage));
            }
            if ui.button("SQL").on_hover_text("Ask your own questions").clicked() {
                acts.push(Action::OpenTab(TabKind::Sql));
            }
            if ui.button("Recompile").on_hover_text("How much recompiles to a stable function; review and grade the rest").clicked() {
                acts.push(Action::OpenTab(TabKind::Recompile));
            }
        });
        ui.add_space(14.0);
        ui.columns(2, |c| {
            // left: where to start reading
            card_list(&mut c[0], "Good places to start", "", |ui| {
                let mut shown = 0;
                if let Slot::Ready(o) = &l.overview {
                    for (n, r) in o.entries.iter().take(12) {
                        if row(ui, &crate::util::short_cxx(n), "", p.text, true).on_hover_text(n.as_str()).clicked() { acts.push(Action::Goto(*r)); }
                        shown += 1;
                    }
                }
                if shown == 0 {
                    let mut v: Vec<_> = md.funcs.iter().filter(|f| f.named && !f.is_lib()).collect();
                    v.sort_by_key(|f| std::cmp::Reverse(f.size));
                    for f in v.iter().take(10) {
                        if row(ui, &crate::util::short_cxx(&f.name), &format!("{} bytes", f.size), p.text, true).clicked() { acts.push(Action::Goto(f.rva)); }
                    }
                    if v.is_empty() { ui.label(RichText::new("No named program functions yet.").color(p.muted)); }
                }
            });
            c[0].add_space(12.0);
            card_list(&mut c[0], "Most-called functions with no name yet", "Small helpers everything uses: naming these helps the most.", |ui| {
                let mut v: Vec<_> = md.funcs.iter().filter(|f| !f.named && !f.is_lib()).collect();
                v.sort_by_key(|f| std::cmp::Reverse(f.fan_in));
                for f in v.iter().take(8) {
                    if row(ui, &f.name, &format!("{} caller{}", f.fan_in, if f.fan_in == 1 { "" } else { "s" }), p.text, true).clicked() { acts.push(Action::Goto(f.rva)); }
                }
            });
            // right: what the program says and what it uses
            card_list(&mut c[1], "Notable text", "Click to find the code that uses it", |ui| {
                if let Slot::Ready(o) = &l.overview {
                    for (t, r) in &o.top_strings {
                        if row(ui, &format!("\"{}\"", t.replace(['\n', '\r'], " ")), "", p.string, false).on_hover_text(t.as_str()).clicked() { acts.push(Action::GotoAddr(*r)); }
                    }
                } else if l.overview.is_loading() {
                    ui.spinner();
                }
            });
            c[1].add_space(12.0);
            card_list(&mut c[1], "Imports", "", |ui| {
                if let Slot::Ready(o) = &l.overview {
                    for (d, n) in &o.imports_by_dll {
                        if row(ui, d, &format!("{n} function{}", if *n == 1 { "" } else { "s" }), p.text, false).clicked() {
                            acts.push(Action::OpenTab(TabKind::Table(TableId::Imports)));
                        }
                    }
                } else if l.overview.is_loading() {
                    ui.spinner();
                }
            });
        });
        ui.add_space(16.0);
    });
}

/// Headline numbers as tiles; the library tile opens the Libraries tab.
fn tiles(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = &l.md;
    let total = md.funcs.len();
    let named = md.funcs.iter().filter(|f| f.named).count();
    let lib = md.funcs.iter().filter(|f| f.is_lib()).count();
    let pct = |a: usize| if total == 0 { 0.0 } else { a as f32 * 100.0 / total as f32 };
    let imports: usize = match &l.overview { Slot::Ready(o) => o.imports_by_dll.iter().map(|(_, n)| *n as usize).sum(), _ => 0 };
    let ready = md.attribution_ready;
    let items: [(String, String, &str, bool); 4] = [
        (thousands(total), "functions".into(), "", false),
        (thousands(named), format!("named  \u{00B7}  {:.0}%", pct(named)), "Functions with a real name (yours, exports, imported symbols, library matches)", false),
        (if ready { thousands(total - lib) } else { "\u{2026}".into() }, "program code".into(), "Functions that are not compiler / SDK library code", false),
        (if ready { thousands(lib) } else { "\u{2026}".into() }, if ready { format!("library code  \u{00B7}  {:.0}%", pct(lib)) } else { "detecting libraries\u{2026}".into() }, "CRT / STL / SDK code. Click for the Libraries tab.", true),
    ];
    let n = items.len() as f32 + if imports > 0 { 1.0 } else { 0.0 };
    let gap = 10.0;
    let w = ((ui.available_width() - gap * (n - 1.0)) / n).max(110.0);
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = gap;
        let tile = |ui: &mut Ui, big: &str, small: &str, tip: &str, click: bool| -> bool {
            let r = super::widgets::card(&p).inner_margin(egui::Margin::symmetric(14, 12)).show(ui, |ui| {
                ui.set_width(w - 30.0);
                ui.vertical(|ui| {
                    ui.spacing_mut().item_spacing.y = 1.0;
                    ui.label(RichText::new(big).size(22.0).family(super::theme::medium()).color(p.text_strong));
                    ui.label(RichText::new(small).color(p.muted).small());
                });
            }).response;
            let r = if click { r.interact(egui::Sense::click()) } else { r };
            let r = if tip.is_empty() { r } else { r.on_hover_text(tip) };
            r.clicked()
        };
        for (big, small, tip, click) in &items {
            if tile(ui, big, small, tip, *click) && *click {
                acts.push(Action::OpenTab(TabKind::Sdk));
                acts.push(Action::LoadSdk);
            }
        }
        if imports > 0 && tile(ui, &thousands(imports), "imported functions", "What it borrows from other DLLs. Click for the Imports table.", true) {
            acts.push(Action::OpenTab(TabKind::Table(TableId::Imports)));
        }
    });
}

/// A titled card holding clickable rows.
fn card_list(ui: &mut Ui, title: &str, sub: &str, body: impl FnOnce(&mut Ui)) {
    let p = pal(ui.ctx());
    super::widgets::card(&p).inner_margin(egui::Margin::symmetric(10, 10)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.horizontal(|ui| {
            ui.add_space(4.0);
            ui.label(RichText::new(title).family(super::theme::medium()).color(p.text_strong));
        });
        if !sub.is_empty() {
            ui.horizontal(|ui| { ui.add_space(4.0); ui.label(RichText::new(sub).color(p.muted).small()); });
        }
        ui.add_space(4.0);
        body(ui);
    });
}

/// One clickable row: `text` (monospace when `mono`) and a muted right-aligned note.
fn row(ui: &mut Ui, text: &str, note: &str, col: egui::Color32, mono: bool) -> egui::Response {
    let p = pal(ui.ctx());
    let h = ui.spacing().interact_size.y;
    let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), egui::Sense::click());
    if resp.hovered() { ui.painter().rect_filled(r, p.r(5), p.hover_bg); }
    let font = if mono { super::theme::mono(ui.ctx()) } else { egui::FontId::proportional(egui::TextStyle::Body.resolve(ui.style()).size - 0.5) };
    let note_w = if note.is_empty() { 0.0 } else { 110.0 };
    let col = if resp.hovered() { p.text_strong } else { col };
    let g = super::widgets::elided(ui, text, font, col, r.width() - note_w - 12.0);
    ui.painter().galley(egui::pos2(r.left() + 6.0, r.center().y - g.size().y / 2.0), g, col);
    if !note.is_empty() {
        ui.painter().text(egui::pos2(r.right() - 6.0, r.center().y), egui::Align2::RIGHT_CENTER, note, egui::FontId::proportional(12.0), p.muted);
    }
    resp
}

fn thousands(n: usize) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o.chars().rev().collect()
}

/// "8,662 library functions (1,204 named); 24,897 game code (3,100 named)" with the biggest libraries as links.
fn sdk_strip(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) {
    if !l.md.attribution_ready {
        return;
    }
    let p = pal(ui.ctx());
    let stats = crate::model::libs::stats(&l.md, &Default::default());
    if stats.is_empty() {
        return;
    }
    // where the code comes from: one stacked bar by share of code, then the libraries as chips
    super::widgets::section(ui, "Where the code comes from");
    let (rect, _) = ui.allocate_exact_size(egui::vec2(ui.available_width(), 10.0), egui::Sense::hover());
    ui.painter().rect_filled(rect, p.r(5), p.raised);
    let mut x = rect.left();
    for s in &stats {
        let w = rect.width() * (s.pct_code / 100.0).clamp(0.0, 1.0);
        if w < 0.5 { continue; }
        let rr = egui::Rect::from_min_max(egui::pos2(x, rect.top()), egui::pos2((x + w).min(rect.right()), rect.bottom()));
        ui.painter().rect_filled(rr, 0.0, super::sdk::lib_color(s.lib, p.dark));
        x += w;
    }
    ui.add_space(6.0);
    ui.horizontal_wrapped(|ui| {
        for s in stats.iter().take(10) {
            let r = super::widgets::chip(ui, false, &format!("{} {}", s.name, thousands(s.funcs)), Some(super::sdk::lib_color(s.lib, p.dark)));
            if r.on_hover_text(format!("{:.0}% named, {:.1}% of the code. Click to open it in the Libraries tab.", s.pct_named(), s.pct_code)).clicked() {
                acts.push(Action::Lib(crate::app::lib_state::LibAct::Select(s.name.clone())));
                acts.push(Action::OpenTab(TabKind::Sdk));
                acts.push(Action::LoadSdk);
            }
        }
    });
}
