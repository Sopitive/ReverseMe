//! Auto-assembler script entries (Cheat Engine): the script editor, Check before anything is written, enable /
//! disable from the address list's checkbox, and the AOB / code injection templates (from the CPU view or the editor).
//! The engine is the server's (src/live/AutoAsm.h); this file only edits text and shows what it answered.
use super::app::{Entry, Live};
use crate::ui::theme::pal;
use egui::text::{LayoutJob, TextFormat};
use egui::{Color32, Context, FontId, RichText};
use serde_json::{json, Value};

pub const NEW_SCRIPT: &str = "[ENABLE]\n\n[DISABLE]\n";

#[derive(Default)]
pub struct ScriptDlg {
    /// The address-list row being edited; None = a new entry when saved.
    pub row: Option<usize>,
    pub description: String,
    pub text: String,
    /// The last Check (or failed enable): errors by 1-based line (0 = the script as a whole), notes, and the text
    /// they are about (an edit makes them stale).
    pub errors: Vec<(i64, String)>,
    pub notes: Vec<String>,
    pub report: String,
    pub checked: String,
    /// Where the template buttons put an injection.
    pub tpl_addr: String,
    /// OK found errors once: the next OK saves anyway.
    pub save_anyway: bool,
}

impl ScriptDlg {
    fn stale(&self) -> bool { self.checked != self.text }
}

fn errors_of(v: &Value) -> Vec<(i64, String)> {
    v["errors"].as_array().map(|a| a.iter().map(|e| (e["line"].as_i64().unwrap_or(0), e["msg"].as_str().unwrap_or("").to_string())).collect()).unwrap_or_default()
}
fn notes_of(v: &Value) -> Vec<String> {
    v["log"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default()
}
fn first_error(errs: &[(i64, String)]) -> String {
    errs.first().map(|(l, m)| if *l > 0 { format!("line {l}: {m}") } else { m.clone() }).unwrap_or_else(|| "the script failed".into())
}

impl Live {
    /// Open the editor on a row (None: a new, empty script).
    pub fn open_script(&mut self, row: Option<usize>) {
        let (description, text) = match row.and_then(|i| self.entries.get(i)) {
            Some(e) => (e.description.clone(), e.script.clone()),
            None => ("Auto assemble script".to_string(), NEW_SCRIPT.to_string()),
        };
        let tpl_addr = self.dbg.sel.map(|a| self.pretty_addr(&format!("0x{a:X}"))).unwrap_or_default();
        self.script_dlg = Some(ScriptDlg { row, description, text, tpl_addr, ..Default::default() });
    }

    /// A template from the server (kind "aob" or "code"); None with self.error on a failure.
    pub fn script_template(&mut self, addr: &str, kind: &str) -> Option<(String, String)> {
        let v = self.call("aa_template", json!({ "addr": addr, "kind": kind }))?;
        Some((v["script"].as_str().unwrap_or("").to_string(), v["note"].as_str().unwrap_or("").to_string()))
    }

    /// CPU view: "AOB injection here" / "Code injection here" -- a new script in the editor, not in the list until OK.
    pub fn script_from_template(&mut self, addr: u64, kind: &str) {
        let at = self.pretty_addr(&format!("0x{addr:X}"));
        let Some((text, note)) = self.script_template(&at, kind) else { return };
        let what = if kind == "aob" { "AOB injection" } else { "Code injection" };
        self.script_dlg = Some(ScriptDlg { row: None, description: format!("{what} at {at}"), text, tpl_addr: at, notes: if note.is_empty() { vec![] } else { vec![note] }, ..Default::default() });
    }

    /// Check the editor's script against the process: nothing is written or allocated.
    pub fn script_check(&mut self) -> bool {
        let Some(text) = self.script_dlg.as_ref().map(|d| d.text.clone()) else { return false };
        let v = self.call_any("aa_check", json!({ "script": text }));
        let Some(d) = self.script_dlg.as_mut() else { return false };
        d.checked = text;
        match v {
            Some(v) if v["ok"].as_bool() == Some(true) => {
                d.errors = errors_of(&v);
                d.notes = notes_of(&v);
                let valid = v["valid"].as_bool() == Some(true);
                if valid {
                    let blocks = v["blocks"].as_array().map(|a| a.len()).unwrap_or(0);
                    let bytes: u64 = v["blocks"].as_array().map(|a| a.iter().map(|b| b["size"].as_u64().unwrap_or(0)).sum()).unwrap_or(0);
                    let allocs: Vec<String> = v["allocs"].as_array().map(|a| a.iter().map(|x| format!("{} ({} bytes)", x["name"].as_str().unwrap_or(""), x["size"].as_u64().unwrap_or(0))).collect()).unwrap_or_default();
                    d.report = format!("OK: {bytes} byte(s) in {blocks} place(s){}", if allocs.is_empty() { String::new() } else { format!("; allocates {}", allocs.join(", ")) });
                } else { d.report.clear(); }
                valid
            }
            Some(v) => { d.errors = vec![(0, v["error"].as_str().unwrap_or("failed").to_string())]; d.report.clear(); false }
            None => { d.errors = vec![(0, std::mem::take(&mut self.error))]; d.report.clear(); false }
        }
    }

    /// Save the editor into the list (Check first when a process is open; errors keep the editor open once).
    pub fn script_save(&mut self) -> bool {
        let Some(d) = self.script_dlg.as_ref() else { return false };
        let force = d.save_anyway && !d.stale();
        if self.pid.is_some() && !force && !self.script_check() {
            if let Some(d) = self.script_dlg.as_mut() { d.save_anyway = true; }
            return false;
        }
        let d = self.script_dlg.take().unwrap();
        match d.row.filter(|&i| i < self.entries.len()) {
            Some(i) => {
                let e = &mut self.entries[i];
                let changed = e.script != d.text;
                e.description = d.description; e.script = d.text;
                if changed && e.active { self.toast("Saved: the change takes effect the next time the script is enabled"); }
            }
            None => {
                self.entries.push(Entry { description: d.description, ty: "script".into(), script: d.text, ..Default::default() });
                self.entry_sel = Some(self.entries.len() - 1);
            }
        }
        self.dirty = true;
        true
    }

    /// The address list's checkbox on a script row: [ENABLE] / [DISABLE] in the process.
    pub fn set_script(&mut self, i: usize, on: bool) {
        let Some(e) = self.entries.get(i).cloned() else { return };
        if on == e.active { return; }
        if on {
            let Some(v) = self.call_any("aa_enable", json!({ "script": e.script })) else { return };
            if v["ok"].as_bool() == Some(true) {
                // the far-memory note is for the editor's Check (under Wine it is always so): not a toast on every enable
                let notes: Vec<String> = notes_of(&v).into_iter().filter(|n| !n.contains("more than 2 GB")).collect();
                let x = &mut self.entries[i];
                x.active = true; x.script_id = v["script"].as_i64().unwrap_or(0);
                if !notes.is_empty() { self.toast(format!("{}: {}", e.description, notes.join("; "))); }
            } else {
                let errs = errors_of(&v);
                self.error = format!("{} was not enabled: {}", e.description, if errs.is_empty() { v["error"].as_str().unwrap_or("failed").to_string() } else { first_error(&errs) });
                if let Some(d) = self.script_dlg.as_mut().filter(|d| d.row == Some(i)) { d.errors = errs; d.checked = d.text.clone(); }
            }
        } else {
            let ok = e.script_id == 0 || match self.call_any("aa_disable", json!({ "script": e.script_id })) {
                Some(v) if v["ok"].as_bool() == Some(true) => { let n = notes_of(&v); if !n.is_empty() { self.toast(n.join("; ")); } true }
                // the server no longer knows it (the process went away): nothing to undo
                Some(v) if v["error"].as_str().unwrap_or("").starts_with("no enabled script") => true,
                Some(v) => { self.error = format!("{} was not disabled: {}", e.description, first_error(&errors_of(&v)).replace("the script failed", v["error"].as_str().unwrap_or("failed"))); false }
                None => false,
            };
            if ok { let x = &mut self.entries[i]; x.active = false; x.script_id = 0; }
        }
    }
}

/// Colors for the editor: section headers, directives, comments, the line of the first error.
fn highlight(ui: &egui::Ui, text: &str, err_lines: &[i64], font: FontId) -> LayoutJob {
    let p = pal(ui.ctx());
    let mut job = LayoutJob::default();
    job.wrap.max_width = f32::INFINITY;
    let directives = ["alloc", "globalalloc", "dealloc", "label", "define", "aobscan", "aobscanmodule", "aobscanregion", "registersymbol", "unregistersymbol", "assert", "readmem", "fullaccess"];
    for (n, line) in text.split_inclusive('\n').enumerate() {
        let no = n as i64 + 1;
        let bg = if err_lines.contains(&no) { Color32::from_rgba_unmultiplied(220, 60, 60, 60) } else { Color32::TRANSPARENT };
        let fmt = |c: Color32| TextFormat { font_id: font.clone(), color: c, background: bg, ..Default::default() };
        let t = line.trim_start().to_ascii_lowercase();
        let (code, comment) = match line.find("//") { Some(k) => (&line[..k], &line[k..]), None => (line, "") };
        let color = if t.starts_with("[enable]") || t.starts_with("[disable]") { p.accent }
            else if directives.iter().any(|d| t.starts_with(&format!("{d}("))) { p.good }
            else if code.trim_end().ends_with(':') { Color32::from_rgb(200, 160, 90) }
            else { p.text };
        job.append(code, 0.0, fmt(color));
        if !comment.is_empty() { job.append(comment, 0.0, fmt(p.hint)); }
    }
    if text.is_empty() || text.ends_with('\n') {
        let bg = if err_lines.contains(&(text.matches('\n').count() as i64 + 1)) { Color32::from_rgba_unmultiplied(220, 60, 60, 60) } else { Color32::TRANSPARENT };
        job.append("", 0.0, TextFormat { font_id: font, color: p.text, background: bg, ..Default::default() });
    }
    job
}

pub fn script_window(ctx: &Context, l: &mut Live) {
    let Some(mut d) = l.script_dlg.take() else { return };
    let p = pal(ctx);
    let mut keep = true;
    let (mut check, mut save, mut tpl): (bool, bool, Option<&'static str>) = (false, false, None);
    let title = match d.row { Some(_) => "Edit script", None => "New script" };
    egui::Window::new(title).id(egui::Id::new("live-script")).collapsible(false).resizable(true).default_size([720.0, 560.0]).show(ctx, |ui| {
        ui.horizontal(|ui| { ui.label("Description:"); ui.add(egui::TextEdit::singleline(&mut d.description).desired_width(420.0)); });
        ui.horizontal(|ui| {
            ui.label("Template at:");
            ui.add(egui::TextEdit::singleline(&mut d.tpl_addr).hint_text("game.exe+1234").desired_width(200.0).font(egui::TextStyle::Monospace));
            let can = l.pid.is_some() && !d.tpl_addr.trim().is_empty();
            if ui.add_enabled(can, egui::Button::new("AOB injection")).on_hover_text("Find the code by its bytes (survives a rebuild that moves it), jump to new memory, run the replaced instructions, jump back").clicked() { tpl = Some("aob"); }
            if ui.add_enabled(can, egui::Button::new("Code injection")).on_hover_text("The same at a fixed module+offset").clicked() { tpl = Some("code"); }
            ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("Cheat Engine auto-assembler syntax: [ENABLE] / [DISABLE], alloc(name,size,near), label, define, aobscanmodule, registersymbol, assert, readmem, dealloc. Numbers are hex ($1000 and 1000 alike, #100 decimal).");
        });
        let stale = d.stale();
        let err_lines: Vec<i64> = if stale { vec![] } else { d.errors.iter().map(|e| e.0).filter(|&x| x > 0).collect() };
        let font = egui::TextStyle::Monospace.resolve(ui.style());
        let avail = ui.available_height() - 110.0;
        egui::ScrollArea::both().id_salt("script-scroll").max_height(avail.max(160.0)).auto_shrink([false, false]).show(ui, |ui| {
            ui.horizontal_top(|ui| {
                let lines = d.text.matches('\n').count() + 1;
                let gw = font.size * 0.62 * (lines.to_string().len() as f32 + 1.0) + 6.0;
                let (gutter, _) = ui.allocate_exact_size(egui::vec2(gw, 1.0), egui::Sense::hover());
                let f2 = font.clone(); let el = err_lines.clone();
                let mut layouter = |ui: &egui::Ui, s: &str, _w: f32| { let job = highlight(ui, s, &el, f2.clone()); ui.fonts(|f| f.layout_job(job)) };
                let out = egui::TextEdit::multiline(&mut d.text).code_editor().desired_width(f32::INFINITY).desired_rows(20).lock_focus(true).layouter(&mut layouter).show(ui);
                // line numbers beside each row of the text (no wrapping: a row is a line)
                let painter = ui.painter();
                let mut no = 1;
                for row in &out.galley.rows {
                    let y = out.galley_pos.y + row.rect.center().y;
                    let c = if err_lines.contains(&no) { p.bad } else { p.hint };
                    painter.text(egui::pos2(gutter.right() - 4.0, y), egui::Align2::RIGHT_CENTER, no.to_string(), font.clone(), c);
                    if row.ends_with_newline { no += 1; }
                }
            });
        });
        if !d.errors.is_empty() {
            for (line, msg) in &d.errors {
                let t = if *line > 0 { format!("line {line}: {msg}") } else { msg.clone() };
                ui.colored_label(if stale { p.muted } else { p.bad }, t);
            }
        } else if !d.report.is_empty() && !stale {
            ui.colored_label(p.good, &d.report);
        }
        for n in &d.notes { ui.label(RichText::new(n).color(p.muted).size(11.5)); }
        ui.horizontal(|ui| {
            if ui.add_enabled(l.pid.is_some(), egui::Button::new("Check")).on_hover_text("Assemble both sections against the process: errors by line, nothing written or allocated").clicked() { check = true; }
            let ok_label = if d.save_anyway && !stale && !d.errors.is_empty() { "Save with errors" } else { "OK" };
            if ui.add(crate::ui::widgets::primary(ui.ctx(), ok_label)).clicked() { save = true; }
            if ui.button("Cancel").clicked() { keep = false; }
            if d.row.and_then(|i| l.entries.get(i)).map(|e| e.active).unwrap_or(false) { ui.label(RichText::new("enabled: a change applies at the next enable").color(p.muted)); }
        });
    });
    if let Some(kind) = tpl {
        let at = d.tpl_addr.trim().to_string();
        if let Some((text, note)) = l.script_template(&at, kind) {
            let blank = d.text.trim().is_empty() || d.text.trim() == NEW_SCRIPT.trim();
            if blank { d.text = text; } else { d.text = format!("{}\n\n{}", d.text.trim_end(), text); }
            if d.description == "Auto assemble script" { d.description = format!("{} at {at}", if kind == "aob" { "AOB injection" } else { "Code injection" }); }
            d.notes = if note.is_empty() { vec![] } else { vec![note] };
        } else { d.errors = vec![(0, std::mem::take(&mut l.error))]; d.checked = d.text.clone(); }
    }
    if !keep { return; }
    l.script_dlg = Some(d);
    if check { l.script_check(); }
    if save { l.script_save(); }
}
