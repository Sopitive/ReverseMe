//! RIGHT pane: everything the analysis knows about the current function.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::{FnState, Loaded};
use crate::app::slot::Slot;
use crate::model::detail::Related;
use egui::{RichText, Ui};

#[derive(Clone, Copy, PartialEq, Eq, Debug, Hash, serde::Serialize, serde::Deserialize)]
pub enum SideTab {
    Info,
    Calls,
    Xrefs,
    Strings,
    Types,
    Notes,
}

impl SideTab {
    pub const ALL: [SideTab; 6] = [SideTab::Info, SideTab::Calls, SideTab::Xrefs, SideTab::Strings, SideTab::Types, SideTab::Notes];
    pub fn title(self) -> &'static str { ["Info", "Calls", "Xrefs", "Strings", "Types", "Notes"][self as usize] }
    pub fn about(self) -> &'static str {
        ["Address, size, class and import notes of the function", "Who calls it, and what it calls", "Every place that refers to it", "The strings it uses", "The structures it uses", "Your notes and tags"][self as usize]
    }
}

/// All of it in one place, with a row of tabs: the floating panel of a narrow window.
pub fn show(ui: &mut Ui, l: &mut Loaded, tab: &mut SideTab, comment_buf: &mut String, acts: &mut Vec<Action>) {
    if l.current.is_some() {
        if let Some(i) = super::widgets::underline_tabs(ui, *tab as usize, &["Info", "Calls", "Xrefs", "Strings", "Types", "Notes"]) { *tab = SideTab::ALL[i]; }
    }
    panel(ui, l, *tab, comment_buf, acts);
}

/// One of the panels.
pub fn panel(ui: &mut Ui, l: &mut Loaded, tab: SideTab, comment_buf: &mut String, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    if l.current.is_none() && tab != SideTab::Info {
        ui.add_space(8.);
        ui.label(RichText::new("Open a function to see this.").color(p.muted));
        return;
    }
    let Some(rva) = l.current else {
        use crate::app::tabs::{TabKind, TableId};
        egui::ScrollArea::vertical().show(ui, |ui| {
            ui.add_space(8.);
            ui.heading("Start exploring");
            ui.label(RichText::new("Choose a function to see its callers, references, types and notes here.").color(p.muted));
            ui.separator();
            for (label, hint, id) in [
                ("Find a message", "Search the text stored in this file.", TableId::Strings),
                ("Check dependencies", "See which external functions the program uses.", TableId::Imports),
                ("Browse public functions", "Explore the entry points this file exports.", TableId::Exports),
                ("Inspect data layouts", "Review structures, enums and fields.", TableId::Types),
            ] {
                ui.add_space(6.);
                if ui.link(label).clicked() { acts.push(Action::OpenTab(TabKind::Table(id))); }
                ui.label(RichText::new(hint).small().color(p.muted));
            }
            ui.separator();
            if ui.button("Keyboard shortcuts   F1").clicked() { acts.push(Action::ShowHelp("shortcuts".into())); }
        });
        return;
    };
    let md = l.md.clone();
    let Some(st) = l.fns.get_mut(&rva) else { return };
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| match tab {
        SideTab::Info => info(ui, &md, rva, st, &mut l.extra.classes, acts),
        SideTab::Calls => {
            related(ui, "Called by", &st.callers, acts);
            ui.add_space(8.0);
            related(ui, "Calls", &st.callees, acts);
        }
        SideTab::Xrefs => xrefs(ui, Some(rva), &md, st, acts),
        SideTab::Strings => strings(ui, st, acts),
        SideTab::Types => types(ui, rva, st, acts),
        SideTab::Notes => notes(ui, rva, st, comment_buf, acts),
    });
}

fn info(ui: &mut Ui, md: &crate::model::ModuleData, rva: u64, st: &FnState, cs: &mut crate::app::class_state::ClassesState, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let f = md.find(rva).cloned().unwrap_or_default();
    ui.label(RichText::new(&f.name).monospace().size(15.0).color(p.text_strong));
    ui.add_space(4.0);
    for (k, v) in [("Address", md.va(rva)), ("Offset (RVA)", crate::util::hex(rva)), ("Size", format!("{} bytes", f.size)), ("Called from", format!("{} place{}", f.fan_in, if f.fan_in == 1 { "" } else { "s" })), ("Kind", if f.is_lib() { format!("library ({})", md.lib_name(&f)) } else { "program code".into() })] {
        let v = if v.starts_with("0x") { RichText::new(v).monospace() } else { RichText::new(v) };
        super::widgets::kv(ui, k, v, 96.0);
    }
    if let Slot::Ready(Some(a)) = &st.annot {
        imported(ui, &p, &a.note);
        ui.separator();
        if !a.tags.is_empty() {
            ui.label(format!("Tags: {}", a.tags.join(", ")));
        }
        if !a.by.is_empty() {
            ui.label(RichText::new(format!("Last edited by {}", a.by)).color(p.muted));
        }
    }
    super::classes::info_section(ui, cs, md, rva, acts);
    ui.separator();
    ui.horizontal_wrapped(|ui| {
        if ui.button("Rename").clicked() {
            acts.push(Action::BeginRename(rva));
        }
        if ui.button("Comment (;)").clicked() {
            acts.push(Action::BeginComment(rva));
        }
        if ui.button("Call graph").clicked() {
            acts.push(Action::OpenTab(crate::app::tabs::TabKind::CallGraph(rva)));
            acts.push(Action::LoadCallGraph(rva));
        }
    });
}

/// What an import (File > Import symbols) recorded for this function: its prototype and the
/// database's comments, read-only (they live in the function's note, `[import:...]` lines).
fn imported(ui: &mut Ui, p: &super::theme::Pal, note: &str) {
    let (lines, _own) = crate::model::tables::typecat::imported_lines(note);
    if lines.is_empty() {
        return;
    }
    let (protos, comments): (Vec<_>, Vec<_>) = lines.iter().partition(|l| l.kind == "proto");
    if !protos.is_empty() {
        ui.separator();
        ui.label(RichText::new("Prototype (imported)").color(p.muted));
        // two importers can each record it -- one with the function's name (`BOOL __fastcall DllMain(HINSTANCE ...)`)
        // and one without (`BOOL __fastcall(HINSTANCE ...)`): the same signature, shown once, the named form
        let unnamed = |t: &str| t.split('(').next().map_or(false, |h| h.trim_end().ends_with("__fastcall") || h.trim_end().ends_with("__cdecl")
            || h.trim_end().ends_with("__stdcall") || h.trim_end().ends_with("__thiscall") || h.trim_end().ends_with("__vectorcall"));
        let named: Vec<_> = protos.iter().filter(|l| !unnamed(&l.text)).collect();
        for l in if named.is_empty() { protos.iter().take(1).collect::<Vec<_>>() } else { named } {
            ui.add(egui::Label::new(RichText::new(&l.text).monospace().color(p.typ)).wrap());
        }
    }
    if !comments.is_empty() {
        ui.separator();
        let n_lines: usize = comments.iter().map(|l| l.text.lines().count()).sum();
        egui::CollapsingHeader::new(RichText::new(format!("Imported comments ({})", comments.len())).color(p.muted))
            .id_salt("imported_comments")
            .default_open(n_lines <= 24)
            .show(ui, |ui| {
                for l in &comments {
                    ui.label(RichText::new(&l.kind).small().color(p.hint));
                    ui.add(egui::Label::new(RichText::new(&l.text).color(p.comment)).wrap());
                    ui.add_space(2.0);
                }
            });
    }
}

fn related(ui: &mut Ui, title: &str, s: &Slot<Vec<Related>>, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    match s {
        Slot::Ready(v) => {
            ui.label(RichText::new(format!("{} ({})", title, v.len())).strong());
            if v.is_empty() {
                ui.label(RichText::new("none").color(p.muted));
            }
            for r in v.iter().take(500) {
                ui.horizontal(|ui| {
                    if ui.link(RichText::new(&r.name).monospace()).on_hover_text(format!("{} bytes - click to open", r.size)).clicked() {
                        acts.push(Action::Goto(r.rva));
                    }
                    if r.kind != "call" {
                        ui.label(RichText::new(&r.kind).small().color(p.hint));
                    }
                });
            }
            if v.len() > 500 {
                ui.label(RichText::new(format!("... and {} more", v.len() - 500)).color(p.muted));
            }
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
        }
        _ => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label(title);
            });
        }
    }
}

fn xrefs(ui: &mut Ui, f: Option<u64>, md: &crate::model::ModuleData, st: &FnState, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    match &st.xrefs {
        Slot::Ready(t) => {
            ui.horizontal_wrapped(|ui| {
                ui.label(RichText::new(format!("{} references to this function", t.rows.len())).strong());
                if let Some(f) = f { if ui.small_button("Keep this list").on_hover_text("Open it in the References panel, where it stays while you go through it").clicked() {
                    acts.push(Action::ShowXrefs(crate::model::xrefs::XrefQuery::Addr(f, md.name_of(f))));
                } }
            });
            for r in &t.rows {
                let site = crate::util::parse_num(&r[0]).unwrap_or(0);
                ui.horizontal(|ui| {
                    if ui.link(RichText::new(md.va(site)).monospace()).on_hover_text("Open the function containing this reference").clicked() {
                        acts.push(Action::Goto(site));
                    }
                    ui.label(RichText::new(&r[1]).color(p.hint));
                    ui.label(&r[2]);
                });
            }
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
        }
        _ => {
            ui.spinner();
        }
    }
}

fn strings(ui: &mut Ui, st: &FnState, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    match &st.strings {
        Slot::Ready(t) => {
            ui.label(RichText::new(format!("{} string(s) used", t.rows.len())).strong());
            for r in &t.rows {
                let rva = crate::util::parse_num(&r[0]).unwrap_or(0);
                ui.horizontal_wrapped(|ui| {
                    if ui.link(RichText::new(format!("\"{}\"", r[1])).color(p.string)).on_hover_text("Show these bytes").clicked() {
                        acts.push(Action::GotoAddr(rva));
                    }
                    if ui.link("xrefs").on_hover_text("List every place that uses this text").clicked() {
                        acts.push(Action::ShowXrefs(crate::model::xrefs::XrefQuery::Addr(rva, r[1].chars().take(60).collect())));
                    }
                });
            }
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
        }
        _ => {
            ui.spinner();
        }
    }
}

fn types(ui: &mut Ui, rva: u64, st: &FnState, acts: &mut Vec<Action>) {
    match &st.types {
        Slot::Ready(t) => {
            ui.label(RichText::new(t).monospace().size(12.0));
        }
        Slot::Loading { .. } => {
            ui.spinner();
        }
        _ => {
            ui.label("Struct types inferred for this function's arguments and return value.");
            if ui.button("Show types").clicked() {
                acts.push(Action::LoadTypes(rva));
            }
        }
    }
}

fn notes(ui: &mut Ui, rva: u64, st: &FnState, buf: &mut String, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    if let Slot::Ready(Some(a)) = &st.annot {
        if !a.note.is_empty() {
            ui.label(&a.note);
            ui.add_space(6.0);
        }
    }
    ui.label(RichText::new("Write what you learned. It is saved with the program's other names.").color(p.muted));
    ui.add(egui::TextEdit::multiline(buf).desired_rows(4).desired_width(f32::INFINITY));
    if ui.button("Save note").clicked() {
        acts.push(Action::Comment(rva, buf.clone()));
    }
}
