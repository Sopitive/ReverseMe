//! Labels, comments and bookmarks (x64dbg's `:` / `;` / Ctrl+D), kept in the ReverseMe store per module file -- the
//! same records `tag --name`, `comment` and the static GUI read and write -- plus the Bookmarks tab that lists them.
use super::app::{hexv, Live};
use crate::ui::theme::pal;
use egui::{Context, Key, RichText};
use serde_json::json;

#[derive(Clone, Default)]
pub struct NoteDlg { pub kind: String, pub addr: u64, pub text: String, pub error: String, pub focus: bool }

#[derive(Clone, Default)]
pub struct NoteRow { pub addr: u64, pub module: String, pub rva: u64, pub label: String, pub comment: String, pub bookmark: bool }

#[derive(Default)]
pub struct NotesState {
    pub dlg: Option<NoteDlg>,
    pub kind: String,            // the Bookmarks tab's list: "bookmark" | "comment" | "label"
    pub rows: Vec<NoteRow>,
    pub loaded: bool,
    pub filter: String,
}

impl Live {
    /// Open the label (`:`) or comment (`;`) editor on an instruction, with what the store has now.
    pub fn note_edit(&mut self, kind: &str, addr: u64) {
        let cur = self.dbg.insns.iter().find(|i| i.addr == addr).map(|i| if kind == "label" { i.label.clone() } else { i.comment.clone() }).unwrap_or_default();
        self.notes.dlg = Some(NoteDlg { kind: kind.into(), addr, text: cur, error: String::new(), focus: true });
    }

    /// Write one fact to the store; the disassembly and the C view show it at once.
    pub fn note_set(&mut self, kind: &str, addr: u64, text: &str) -> Result<(), String> {
        let r = self.call_any("store_set", json!({ "addr": format!("0x{addr:X}"), "kind": kind, "text": text }));
        match r {
            Some(v) if v["ok"].as_bool() == Some(true) => {
                if let Some(first) = self.dbg.insns.first().map(|i| i.addr) { self.disasm_at(first, 0); }
                if kind == "label" { self.dbg.dec = None; self.dbg.dec_fail = None; }   // decompiled again, with the name
                self.notes.loaded = false;
                Ok(())
            }
            Some(v) => Err(v["error"].as_str().unwrap_or("failed").to_string()),
            None => Err(std::mem::take(&mut self.error)),
        }
    }

    pub fn toggle_bookmark(&mut self, addr: u64) {
        let on = !self.dbg.insns.iter().find(|i| i.addr == addr).map(|i| i.bookmark).unwrap_or(false);
        match self.note_set("bookmark", addr, if on { "1" } else { "" }) {
            Ok(()) => self.toast(if on { "Bookmarked (the Bookmarks tab lists it)" } else { "Bookmark removed" }),
            Err(e) => self.error = e,
        }
    }

    pub fn load_notes(&mut self) {
        let kind = if self.notes.kind.is_empty() { "bookmark".to_string() } else { self.notes.kind.clone() };
        if let Some(v) = self.call("store_list", json!({ "kind": kind })) {
            self.notes.rows = v["items"].as_array().map(|a| a.iter().map(|x| NoteRow {
                addr: hexv(&x["addr"]), module: x["module"].as_str().unwrap_or("").into(), rva: hexv(&x["rva"]),
                label: x["label"].as_str().unwrap_or("").into(), comment: x["comment"].as_str().unwrap_or("").into(), bookmark: x["bookmark"].as_bool().unwrap_or(false),
            }).collect()).unwrap_or_default();
        }
        self.notes.loaded = true;
    }

    /// Go to an address in the CPU view.
    pub fn goto_cpu(&mut self, addr: u64) {
        self.tab = super::cpu::Tab::Cpu;
        self.dbg.follow = false;
        self.disasm_at(addr, 6);
        self.dbg.sel = Some(addr);
    }
}

/// The `:` / `;` editor: one line, Enter writes it, an empty text removes it.
pub fn note_window(ctx: &Context, l: &mut Live) {
    let Some(mut d) = l.notes.dlg.take() else { return };
    let p = pal(ctx);
    let mut keep = true; let mut commit = false;
    let at = l.pretty_addr(&format!("0x{:X}", d.addr));
    let title = if d.kind == "label" { format!("Label at {at}") } else { format!("Comment at {at}") };
    egui::Window::new(title).id(egui::Id::new("live-note")).collapsible(false).resizable(false).show(ctx, |ui| {
        let hint = if d.kind == "label" { "a name (one word); empty removes it" } else { "a comment; empty removes it" };
        let r = ui.add(egui::TextEdit::singleline(&mut d.text).hint_text(hint).desired_width(420.0).font(egui::TextStyle::Monospace));
        if d.focus { r.request_focus(); d.focus = false; }
        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) { commit = true; }
        ui.label(RichText::new("Kept in the ReverseMe store for this module's file: the static GUI and `reverseme` show it too.").color(p.muted).size(11.5));
        if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
        ui.horizontal(|ui| {
            if ui.add(crate::ui::widgets::primary(ui.ctx(), "OK")).clicked() { commit = true; }
            if ui.button("Cancel").clicked() { keep = false; }
        });
    });
    if ctx.input(|i| i.key_pressed(Key::Escape)) { keep = false; }
    if commit {
        let (k, a, t) = (d.kind.clone(), d.addr, d.text.clone());
        match l.note_set(&k, a, &t) { Ok(()) => keep = false, Err(e) => d.error = e }
    }
    if keep { l.notes.dlg = Some(d); }
}

/// The Bookmarks tab: bookmarks, comments or labels of every module of the process.
pub fn notes_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if l.notes.kind.is_empty() { l.notes.kind = "bookmark".into(); }
    if !l.notes.loaded { l.load_notes(); }
    ui.horizontal(|ui| {
        let before = l.notes.kind.clone();
        ui.selectable_value(&mut l.notes.kind, "bookmark".to_string(), "Bookmarks");
        ui.selectable_value(&mut l.notes.kind, "comment".to_string(), "Comments");
        ui.selectable_value(&mut l.notes.kind, "label".to_string(), "Labels");
        if before != l.notes.kind { l.load_notes(); }
        ui.add(egui::TextEdit::singleline(&mut l.notes.filter).hint_text("filter").desired_width(200.0));
        if ui.button("Refresh").clicked() { l.load_notes(); }
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("In the CPU view: Ctrl+D bookmarks the selected instruction, ':' gives it a label, ';' a comment. They are stored per module file in the ReverseMe store, so they are there next time, for the static GUI too. Labels here are the ones set in the store (by you, an import, Jev); the disassembly also shows exports and PDB names.");
    });
    let f = l.notes.filter.to_lowercase();
    let rows: Vec<NoteRow> = l.notes.rows.iter().filter(|r| f.is_empty() || r.label.to_lowercase().contains(&f) || r.comment.to_lowercase().contains(&f) || r.module.to_lowercase().contains(&f)).cloned().collect();
    if rows.is_empty() {
        ui.add_space(8.0);
        ui.label(RichText::new(match l.notes.kind.as_str() { "comment" => "No comments yet.", "label" => "No labels in the store yet.", _ => "No bookmarks yet: Ctrl+D on an instruction in the CPU view." }).color(p.muted));
        return;
    }
    let mono = egui::TextStyle::Monospace;
    let mut go: Option<u64> = None; let mut unmark: Option<u64> = None;
    egui_extras::TableBuilder::new(ui).id_salt("live-notes").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(230.0)).column(egui_extras::Column::initial(220.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Address", "Label", "Comment"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(20.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.col(|ui| { ui.label(RichText::new(l.show_addr(r.addr)).text_style(mono.clone()).color(p.addr)); });
                row.col(|ui| { ui.label(RichText::new(&r.label).text_style(mono.clone()).color(p.func)); });
                row.col(|ui| { ui.label(RichText::new(&r.comment).color(p.comment)); });
                let resp = row.response();
                if resp.double_clicked() { go = Some(r.addr); }
                let (a, marked) = (r.addr, r.bookmark);
                resp.context_menu(|ui| {
                    if ui.button("Show in the CPU view").clicked() { go = Some(a); ui.close_menu(); }
                    if marked && ui.button("Remove bookmark").clicked() { unmark = Some(a); ui.close_menu(); }
                    super::addr::copy_menu(ui, l, a);
                });
            });
        });
    if let Some(a) = go { l.goto_cpu(a); }
    if let Some(a) = unmark { if let Err(e) = l.note_set("bookmark", a, "") { l.error = e; } else { l.load_notes(); } }
}
