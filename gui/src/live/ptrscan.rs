//! Pointer scan (Cheat Engine's): from an address, the ways to it that start at module + offset and read pointers, so it
//! is found again after a restart. The server does the work (src/live/PtrScan.h); the list outlives the process, which
//! is the point: start the program again, find the value again, keep the paths that still lead there.
use super::app::{hexv, Entry, Live, PAGE};
use crate::ui::theme::pal;
use egui::RichText;
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct PathRow { pub path: String, pub expr: String, pub steps: u64, pub now: u64 }

pub struct PtrState {
    pub addr: String,
    pub depth: u32,
    /// The largest offset, in hex.
    pub max_off: String,
    pub max_paths: u32,
    pub max_mb: u32,
    pub seconds: u32,
    pub running: bool,
    pub phase: String,
    pub progress: (u64, u64),
    pub found: u64,
    pub count: u64,
    /// The address of the last scan or check.
    pub target: u64,
    pub error: String,
    pub notes: Vec<String>,
    pub summary: String,
    pub rows: Vec<PathRow>,
    pub page: usize,
    pub sel: Option<usize>,
    /// The type a path's value is added to the address list with.
    pub ty: String,
    at: Option<Instant>,
}

impl Default for PtrState {
    fn default() -> Self {
        PtrState { addr: String::new(), depth: 5, max_off: "1000".into(), max_paths: 500_000, max_mb: 1024, seconds: 120, running: false, phase: String::new(), progress: (0, 0), found: 0, count: 0,
            target: 0, error: String::new(), notes: vec![], summary: String::new(), rows: vec![], page: 0, sel: None, ty: "4bytes".into(), at: None }
    }
}

impl Live {
    /// Calls the server; what goes wrong is shown in the panel, not in the window's error line.
    fn ptr_call(&mut self, cmd: &str, a: Value) -> Option<Value> {
        let r = self.call(cmd, a);
        if r.is_none() { self.ptrs.error = std::mem::take(&mut self.error); }
        r
    }

    /// The Pointers tab for an address, from the address list.
    pub fn ptr_for(&mut self, addr: u64, ty: &str) {
        self.ptrs.addr = format!("0x{addr:X}");
        self.ptrs.ty = ty.into();
        self.tab = super::cpu::Tab::Pointers;
    }

    /// `first`: look for paths. Else: keep those of the list that lead to the address now.
    pub fn ptr_start(&mut self, first: bool) {
        self.ptrs.error.clear();
        let addr = self.ptrs.addr.trim().to_string();
        if addr.is_empty() { self.ptrs.error = "Type the address of the value first (or select it in the address list: Find pointers to this)".into(); return; }
        let Ok(off) = u64::from_str_radix(self.ptrs.max_off.trim().trim_start_matches("0x"), 16) else { self.ptrs.error = format!("Largest offset: '{}' is not a hex number such as 1000", self.ptrs.max_off); return };
        let p = &self.ptrs;
        let a = if first { json!({ "addr": addr, "depth": p.depth, "max_offset": off, "max_paths": p.max_paths, "max_mb": p.max_mb, "seconds": p.seconds }) } else { json!({ "addr": addr }) };
        if self.ptr_call(if first { "ptr_scan" } else { "ptr_rescan" }, a).is_some() {
            self.ptrs.running = true;
            self.ptrs.notes.clear(); self.ptrs.summary.clear(); self.ptrs.rows.clear(); self.ptrs.page = 0; self.ptrs.sel = None;
        }
    }

    pub fn ptr_tick(&mut self) {
        let shown = self.tab == super::cpu::Tab::Pointers;
        if !self.ptrs.running && (!shown || self.ptrs.at.map(|t| t.elapsed() < Duration::from_millis(500)).unwrap_or(false)) { return; }
        self.ptrs.at = Some(Instant::now());
        if self.ptrs.running { self.ptr_poll(); } else if self.ptrs.count > 0 { self.ptr_load_page(); }
    }

    pub fn ptr_poll(&mut self) {
        let Some(v) = self.ptr_call("ptr_status", json!({})) else { self.ptrs.running = false; return };
        let n = |k: &str| v[k].as_u64().unwrap_or(0);
        let p = &mut self.ptrs;
        p.running = v["running"].as_bool().unwrap_or(false);
        p.phase = v["phase"].as_str().unwrap_or("").into();
        p.progress = (n("done"), n("total"));
        p.found = n("found"); p.count = n("count"); p.target = hexv(&v["target"]);
        if p.running { return; }
        p.error = v["error"].as_str().unwrap_or("").into();
        p.notes = v["notes"].as_array().map(|a| a.iter().filter_map(|x| x.as_str().map(String::from)).collect()).unwrap_or_default();
        p.summary = if n("pointers") > 0 { format!("{} pointers in {} MB, {:.1} s, {} MB used", n("pointers"), n("bytes") >> 20, v["secs"].as_f64().unwrap_or(0.0), (n("memory") >> 20).max(1)) } else { String::new() };
        self.ptr_load_page();
    }

    pub fn ptr_load_page(&mut self) {
        if self.pid.is_none() { return; }
        if let Some(v) = self.ptr_call("ptr_results", json!({ "offset": self.ptrs.page * PAGE, "limit": PAGE })) {
            self.ptrs.count = v["count"].as_u64().unwrap_or(0);
            self.ptrs.rows = v["items"].as_array().map(|a| a.iter().map(|r| PathRow { path: r["path"].as_str().unwrap_or("").into(), expr: r["expr"].as_str().unwrap_or("").into(), steps: r["steps"].as_u64().unwrap_or(0), now: hexv(&r["now"]) }).collect()).unwrap_or_default();
        }
    }

    pub fn ptr_save(&mut self, path: &str) {
        self.ptrs.error.clear();
        if let Some(v) = self.ptr_call("ptr_save", json!({ "path": path })) { self.toast(format!("Saved {} path(s)", v["count"])); }
    }
    pub fn ptr_open(&mut self, path: &str) {
        self.ptrs.error.clear();
        if self.ptr_call("ptr_load", json!({ "path": path })).is_some() { self.ptrs.page = 0; self.ptrs.sel = None; self.ptr_poll(); }
    }
    pub fn ptr_clear(&mut self) {
        if self.ptr_call("ptr_clear", json!({})).is_some() { self.ptrs.rows.clear(); self.ptrs.count = 0; self.ptrs.page = 0; self.ptrs.sel = None; self.ptrs.notes.clear(); self.ptrs.summary.clear(); self.ptrs.error.clear(); self.ptrs.target = 0; }
    }

    pub fn ptr_add(&mut self, i: usize) {
        let Some(r) = self.ptrs.rows.get(i).cloned() else { return };
        self.entries.push(Entry { description: r.path, addr: r.expr, ty: self.ptrs.ty.clone(), len: 16, ..Default::default() });
        self.dirty = true;
        self.toast("Added to the address list (Scanner tab)");
    }
}

pub fn pointers_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    let (live, run) = (l.pid.is_some(), l.ptrs.running);
    let (mut first, mut again) = (false, false);
    ui.horizontal(|ui| {
        ui.label("Address:");
        ui.add(egui::TextEdit::singleline(&mut l.ptrs.addr).hint_text("0x1F2C0A4").desired_width(190.0).font(egui::TextStyle::Monospace));
        if run {
            if ui.button("Cancel").clicked() { let _ = l.call("ptr_cancel", json!({})); }
            let (d, t) = l.ptrs.progress;
            ui.add(egui::ProgressBar::new(if t > 0 { (d as f32 / t as f32).min(1.0) } else { 0.0 }).desired_width(160.0));
            ui.label(RichText::new(format!("{}  -  {} path(s)", l.ptrs.phase, l.ptrs.found)).color(p.muted));
        } else {
            if ui.add_enabled(live, crate::ui::widgets::primary(ui.ctx(), "Find paths")).clicked() { first = true; }
            if ui.add_enabled(live && l.ptrs.count > 0, egui::Button::new("Keep paths that lead here")).clicked() { again = true; }
            ui.separator();
            if ui.button("Load list...").clicked() { if let Some(f) = rfd::FileDialog::new().add_filter("Pointer paths", &["txt"]).pick_file() { l.ptr_open(&f.to_string_lossy()); } }
            if ui.add_enabled(l.ptrs.count > 0, egui::Button::new("Save list...")).clicked() { if let Some(f) = rfd::FileDialog::new().add_filter("Pointer paths", &["txt"]).set_file_name("pointers.txt").save_file() { l.ptr_save(&f.to_string_lossy()); } }
            if ui.add_enabled(l.ptrs.count > 0, egui::Button::new("Clear")).clicked() { l.ptr_clear(); }
        }
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("A path starts at module + offset, reads a pointer, adds an offset, reads the next one... Many lead to the value by accident and only in this run. Restart the program, find the value again with the scanner, type its new address here and press Keep paths that lead here: the accidental ones go. The program runs on all the time.");
    });
    ui.add_enabled_ui(!run, |ui| ui.horizontal(|ui| {
        ui.label("Steps:"); ui.add(egui::DragValue::new(&mut l.ptrs.depth).range(1..=12)).on_hover_text("Pointers read on the way, at most");
        ui.label("Largest offset (hex):"); ui.add(egui::TextEdit::singleline(&mut l.ptrs.max_off).desired_width(60.0).font(egui::TextStyle::Monospace));
        ui.label("Most paths:"); ui.add(egui::DragValue::new(&mut l.ptrs.max_paths).range(1..=20_000_000).speed(1000));
        ui.label("Memory (MB):"); ui.add(egui::DragValue::new(&mut l.ptrs.max_mb).range(16..=65536).speed(16));
        ui.label("Time (s):"); ui.add(egui::DragValue::new(&mut l.ptrs.seconds).range(1..=86400));
    }));
    if first || again { l.ptr_start(first); }
    if !l.ptrs.error.is_empty() { ui.add(egui::Label::new(RichText::new(&l.ptrs.error).color(p.bad)).wrap()); }
    for n in &l.ptrs.notes { ui.add(egui::Label::new(RichText::new(n).color(if n.contains("limit") || n.contains("cancelled") || n.contains("version") { p.warn } else { p.muted })).wrap()); }
    let pages = (l.ptrs.count as usize).div_ceil(PAGE);
    ui.horizontal(|ui| {
        ui.label(RichText::new(format!("{} path(s)", l.ptrs.count)).strong());
        ui.label(RichText::new(&l.ptrs.summary).color(p.muted));
        if pages > 1 {
            if ui.add_enabled(l.ptrs.page > 0, egui::Button::new("<")).clicked() { l.ptrs.page -= 1; l.ptrs.sel = None; l.ptr_load_page(); }
            ui.label(format!("page {} of {}", l.ptrs.page + 1, pages));
            if ui.add_enabled(l.ptrs.page + 1 < pages, egui::Button::new(">")).clicked() { l.ptrs.page += 1; l.ptrs.sel = None; l.ptr_load_page(); }
        }
        let sel = l.ptrs.sel.and_then(|i| l.ptrs.rows.get(i).cloned().map(|r| (i, r)));
        ui.separator();
        if ui.add_enabled(sel.is_some(), egui::Button::new("Add to the address list")).clicked() { if let Some((i, _)) = &sel { l.ptr_add(*i); } }
        egui::ComboBox::from_id_salt("ptr-ty").selected_text(super::app::type_label(&l.ptrs.ty)).show_ui(ui, |ui| { for (k, n) in super::app::TYPES { ui.selectable_value(&mut l.ptrs.ty, k.to_string(), n); } });
        if ui.add_enabled(sel.is_some(), egui::Button::new("Copy")).clicked() { if let Some((_, r)) = &sel { ui.ctx().copy_text(r.expr.clone()); } }
    });
    let mono = egui::TextStyle::Monospace;
    let rows = l.ptrs.rows.clone();
    let mut add = None;
    egui_extras::TableBuilder::new(ui).id_salt("live-pointers").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::exact(50.0)).column(egui_extras::Column::initial(560.0).clip(true)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Steps", "Path", "Leads to now"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| body.rows(19.0, rows.len(), |mut row| {
            let i = row.index(); let r = &rows[i];
            row.set_selected(l.ptrs.sel == Some(i));
            row.col(|ui| { ui.label(RichText::new(r.steps.to_string()).color(p.muted)); });
            row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.path).text_style(mono.clone())).truncate()); });
            row.col(|ui| {
                let (t, c) = if r.now == 0 { ("nowhere: a pointer on the way cannot be read".to_string(), p.muted) } else if r.now == l.ptrs.target { (format!("{:X}", r.now), p.good) } else { (format!("{:X}", r.now), p.warn) };
                ui.label(RichText::new(t).text_style(mono.clone()).color(c));
            });
            let resp = row.response();
            if resp.clicked() { l.ptrs.sel = Some(i); }
            if resp.double_clicked() { add = Some(i); }
        }));
    if let Some(i) = add { l.ptr_add(i); }
}
