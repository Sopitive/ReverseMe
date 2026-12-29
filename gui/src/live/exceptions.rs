//! Exceptions: the bar the CPU view shows when the program stopped on one (what, where, first chance or unhandled;
//! run / skip the instruction / show where), and the per-code settings (break, log, ignore; break on unhandled),
//! kept in the app's settings and given to the debugger whenever it attaches.
use super::app::{hexv, Live};
use crate::ui::theme::pal;
use egui::{Color32, Context, RichText};
use serde_json::{json, Value};

#[derive(Clone, Default, Debug)]
pub struct ExcInfo { pub tid: i64, pub code: String, pub name: String, pub desc: String, pub addr: u64, pub chance: String, pub mode: String, pub hardware: bool }

impl ExcInfo {
    pub fn from(v: &Value) -> Option<ExcInfo> {
        if !v.is_object() { return None; }
        Some(ExcInfo {
            tid: v["tid"].as_i64().unwrap_or(0), code: v["code"].as_str().unwrap_or("").into(), name: v["name"].as_str().unwrap_or("").into(),
            desc: v["desc"].as_str().unwrap_or("").into(), addr: hexv(&v["addr"]), chance: v["chance"].as_str().unwrap_or("").into(),
            mode: v["mode"].as_str().unwrap_or("").into(), hardware: v["hardware"].as_bool().unwrap_or(false),
        })
    }
}

#[derive(Clone, Default)]
pub struct RuleRow { pub code: String, pub name: String, pub action: String }

#[derive(Clone, Default)]
pub struct ExcDlg { pub rows: Vec<RuleRow>, pub unhandled: bool, pub new_code: String, pub error: String, pub break_on_load: String }

impl Live {
    /// Give the saved rules to the debugger (after it attaches, or after the dialog changed them).
    pub fn apply_exception_rules(&mut self) {
        let rules: serde_json::Map<String, Value> = self.settings.exc_rules.iter().map(|(k, v)| (k.clone(), json!(v))).collect();
        let _ = self.call("dbg_exceptions", json!({ "rules": rules, "unhandled": !self.settings.exc_pass_unhandled, "break_on_load": self.settings.break_on_load }));
    }

    pub fn open_exception_settings(&mut self) {
        let Some(v) = self.call("dbg_exceptions", json!({})) else { return };
        let rows = v["rules"].as_array().map(|a| a.iter().map(|r| RuleRow {
            code: r["code"].as_str().unwrap_or("").trim_start_matches("0x").to_string(), name: r["name"].as_str().unwrap_or("").into(), action: r["action"].as_str().unwrap_or("break").into(),
        }).collect()).unwrap_or_default();
        self.dbg.exc_dlg = Some(ExcDlg { rows, unhandled: v["unhandled"].as_bool().unwrap_or(true), break_on_load: self.settings.break_on_load.clone(), ..Default::default() });
    }

    /// The dialog's OK: into the settings (kept for next time) and to the debugger now.
    pub fn save_exception_settings(&mut self, d: &ExcDlg) {
        self.settings.exc_rules = d.rows.iter().map(|r| (r.code.clone(), r.action.clone())).collect();
        self.settings.exc_pass_unhandled = !d.unhandled;
        self.settings.break_on_load = d.break_on_load.trim().to_string();
        self.save_settings();
        self.apply_exception_rules();
        self.toast("Exception settings saved");
    }

    /// Stopped on a fault: continue after the faulting instruction (the program never sees the exception).
    pub fn skip_exception(&mut self) {
        if let Some(v) = self.call("dbg_exc_skip", json!({})) {
            let rip = hexv(&v["rip"]);
            self.dbg.exception = None;
            self.dbg_poll(true);
            self.toast(format!("Skipped: the program goes on at {} (F9 runs it)", self.pretty_addr(&format!("0x{rip:X}"))));
        }
    }
}

/// The exception bar (under the toolbar) while the program is stopped on an exception.
pub fn exception_bar(ui: &mut egui::Ui, l: &mut Live) {
    let Some(e) = l.dbg.exception.clone() else { return };
    if l.dbg.state != "stopped" { return; }
    let p = pal(ui.ctx());
    let unhandled = e.chance == "unhandled";
    let bg = if unhandled { Color32::from_rgba_unmultiplied(200, 50, 50, 70) } else { Color32::from_rgba_unmultiplied(220, 150, 40, 55) };
    egui::Frame::new().fill(bg).inner_margin(egui::Margin::symmetric(8, 5)).corner_radius(4.0).show(ui, |ui| {
        ui.horizontal_wrapped(|ui| {
            let at = l.pretty_addr(&format!("0x{:X}", e.addr));
            let title = format!("{} {}{}{}", if unhandled { "UNHANDLED exception" } else { "Exception" }, e.code,
                if e.name.is_empty() { String::new() } else { format!(" {}", e.name) }, if e.desc.is_empty() { String::new() } else { format!(", {}", e.desc) });
            ui.label(RichText::new(title).strong().color(p.text_strong));
            ui.label(RichText::new(format!("at {at}  (thread {}{})", e.tid, if unhandled { "; the program crashes if it goes on" } else { ", first chance" })).color(p.text));
        });
        ui.horizontal_wrapped(|ui| {
            if ui.button("Run: pass it to the program  F9").clicked() { l.run_ctl("run"); }
            if e.hardware && ui.button("Skip the instruction").on_hover_text("Go on after the faulting instruction: the program never sees the exception (or edit a register first and run, to retry it)").clicked() { l.skip_exception(); }
            if e.mode != "at the instruction" && ui.button("Show where").clicked() { l.goto_cpu(e.addr); }
            if ui.button("Exceptions...").clicked() { l.open_exception_settings(); }
        });
        let how = match e.mode.as_str() {
            "at the instruction" => "The thread is back at the faulting instruction with the registers it had: F9 runs it again and the program's handlers get the exception.",
            "raised" => "Raised by the program (RaiseException / throw): the thread is in ntdll!RtlRaiseException; F9 lets the program's handlers run.",
            _ => "Shown from the exception's saved registers; the call stack starts where it happened.",
        };
        ui.label(RichText::new(how).color(p.muted).size(11.5));
    });
}

/// The Exceptions settings window.
pub fn exception_window(ctx: &Context, l: &mut Live) {
    let Some(mut d) = l.dbg.exc_dlg.take() else { return };
    let p = pal(ctx);
    let (mut keep, mut save) = (true, false);
    egui::Window::new("Exceptions and events").id(egui::Id::new("live-exc")).collapsible(false).resizable(true).default_width(560.0).show(ctx, |ui| {
        ui.label(RichText::new("What the debugger does when the program gets an exception (first chance: before the program's own handlers).").color(p.muted));
        egui::ScrollArea::vertical().max_height(360.0).show(ui, |ui| {
            egui::Grid::new("exc-rules").num_columns(3).striped(true).show(ui, |ui| {
                for r in d.rows.iter_mut() {
                    ui.label(RichText::new(&r.code).monospace());
                    ui.label(&r.name);
                    ui.horizontal(|ui| {
                        ui.selectable_value(&mut r.action, "break".to_string(), "Break");
                        ui.selectable_value(&mut r.action, "log".to_string(), "Log");
                        ui.selectable_value(&mut r.action, "ignore".to_string(), "Ignore");
                    });
                    ui.end_row();
                }
            });
        });
        ui.horizontal(|ui| {
            ui.add(egui::TextEdit::singleline(&mut d.new_code).hint_text("another code, e.g. E0000001").desired_width(180.0).font(egui::TextStyle::Monospace));
            if ui.button("Add").clicked() {
                let c = d.new_code.trim().trim_start_matches("0x").to_uppercase();
                if u32::from_str_radix(&c, 16).is_ok() && !d.rows.iter().any(|r| r.code == format!("{:0>8}", c)) { d.rows.push(RuleRow { code: format!("{:0>8}", c), name: String::new(), action: "break".into() }); d.new_code.clear(); d.error.clear(); }
                else { d.error = "a hex exception code (8 digits at most), not listed yet".into(); }
            }
        });
        ui.checkbox(&mut d.unhandled, "Break on an unhandled exception (the program is about to crash), whatever the rule says");
        ui.horizontal(|ui| {
            ui.label("Break when a module loads:");
            ui.add(egui::TextEdit::singleline(&mut d.break_on_load).hint_text("empty: never;  *: any;  else part of its name").desired_width(240.0).font(egui::TextStyle::Monospace));
        });
        ui.label(RichText::new("Codes not listed: faults and errors (C.......) break, the rest are logged. OutputDebugString text always goes to the Log tab; thread names (SetThreadName) show in Threads.").color(p.muted).size(11.5));
        if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
        ui.horizontal(|ui| {
            if ui.add(crate::ui::widgets::primary(ui.ctx(), "OK")).clicked() { save = true; }
            if ui.button("Cancel").clicked() { keep = false; }
        });
    });
    if save { l.save_exception_settings(&d); keep = false; }
    if keep { l.dbg.exc_dlg = Some(d); }
}
