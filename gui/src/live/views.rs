//! x64dbg's process views: the memory map (protection, module, PE section, whose stack; set page rights), the
//! modules (base, size, entry), the threads (state, where they are; suspend / resume with the debugger).
use super::app::{hexv, Live};
use crate::ui::theme::pal;
use egui::{Context, RichText};
use serde_json::json;
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct RegionRow { pub base: u64, pub size: u64, pub perm: String, pub path: String, pub module: String, pub section: String, pub info: String }
#[derive(Clone, Default)]
pub struct ModRow { pub name: String, pub base: u64, pub size: u64, pub entry: u64, pub path: String }
#[derive(Clone, Default)]
pub struct ThreadRow { pub tid: i64, pub name: String, pub state: String, pub pc: u64, pub sp: u64 }

#[derive(Clone, Default)]
pub struct FrameRow { pub pc: u64, pub sp: u64, pub func: u64, pub module: String, pub at: String, pub how: String }

#[derive(Clone, Default)]
pub struct RefRow { pub addr: u64, pub text: String, pub target: u64, pub value: String }

#[derive(Clone, Default, Debug)]
pub struct SymRow { pub addr: u64, pub kind: String, pub name: String, pub from: String, pub target: u64 }

/// "Set page rights": the region and the r / w / x boxes.
#[derive(Clone, Default)]
pub struct ProtDlg { pub base: u64, pub size: u64, pub r: bool, pub w: bool, pub x: bool, pub error: String }

#[derive(Default)]
pub struct ViewsState {
    pub regions: Vec<RegionRow>,
    pub mods: Vec<ModRow>,
    pub threads: Vec<ThreadRow>,
    pub threads_at: Option<Instant>,
    pub loaded_mem: bool,
    pub loaded_mods: bool,
    pub filter: String,
    pub prot: Option<ProtDlg>,
    pub frames: Vec<FrameRow>,
    /// The stop the call stack is for (tid, rip); empty error = fine.
    pub frames_for: (i64, u64),
    pub frames_err: String,
    // references (x64dbg's Search for)
    pub ref_module: String,
    pub ref_kind: String,
    pub ref_value: String,
    pub ref_running: bool,
    pub ref_progress: (u64, u64),
    pub ref_count: u64,
    pub ref_rows: Vec<RefRow>,
    pub ref_filter: String,
    pub ref_shown_filter: String,
    pub ref_error: String,
    // symbols
    pub sym_module: String,
    pub sym_rows: Vec<SymRow>,
    pub sym_filter: String,
    pub sym_kind: String,
}

fn perm_text(p: &str) -> String {
    let b = p.as_bytes();
    let f = |i: usize, c: char| if b.get(i).map(|x| *x as char == c).unwrap_or(false) { c } else { '-' };
    let mut s: String = [f(0, 'r'), f(1, 'w'), f(2, 'x')].iter().collect();
    if b.get(3) == Some(&b's') { s.push_str(" shared"); }
    s
}

impl Live {
    pub fn load_memmap(&mut self) {
        if let Some(v) = self.call("memmap", json!({})) {
            self.views.regions = v["regions"].as_array().map(|a| a.iter().map(|r| RegionRow {
                base: hexv(&r["base"]), size: r["size"].as_u64().unwrap_or(0), perm: r["perm"].as_str().unwrap_or("").into(), path: r["path"].as_str().unwrap_or("").into(),
                module: r["module"].as_str().unwrap_or("").into(), section: r["section"].as_str().unwrap_or("").into(), info: r["info"].as_str().unwrap_or("").into(),
            }).collect()).unwrap_or_default();
        }
        self.views.loaded_mem = true;
    }
    pub fn load_modlist(&mut self) {
        if let Some(v) = self.call("modlist", json!({})) {
            self.views.mods = v["modules"].as_array().map(|a| a.iter().map(|m| ModRow {
                name: m["name"].as_str().unwrap_or("").into(), base: hexv(&m["base"]), size: m["size"].as_u64().unwrap_or(0), entry: hexv(&m["entry"]), path: m["path"].as_str().unwrap_or("").into(),
            }).collect()).unwrap_or_default();
        }
        self.views.loaded_mods = true;
    }
    pub fn load_threads(&mut self) {
        if let Some(v) = self.call("threads", json!({})) {
            self.views.threads = v["threads"].as_array().map(|a| a.iter().map(|t| ThreadRow {
                tid: t["tid"].as_i64().unwrap_or(0), name: t["name"].as_str().unwrap_or("").into(), state: t["state"].as_str().unwrap_or("").into(), pc: hexv(&t["pc"]), sp: hexv(&t["sp"]),
            }).collect()).unwrap_or_default();
        }
        self.views.threads_at = Some(Instant::now());
    }
    pub fn load_callstack(&mut self) {
        self.views.frames_for = (self.dbg.tid, self.dbg.rip);
        match self.call_any("callstack", json!({ "tid": self.dbg.tid })) {
            Some(v) if v["ok"].as_bool() == Some(true) => {
                self.views.frames_err.clear();
                self.views.frames = v["frames"].as_array().map(|a| a.iter().map(|f| FrameRow {
                    pc: hexv(&f["pc"]), sp: hexv(&f["sp"]), func: hexv(&f["func"]), module: f["module"].as_str().unwrap_or("").into(),
                    at: f["where"].as_str().unwrap_or("").into(), how: f["how"].as_str().unwrap_or("").into(),
                }).collect()).unwrap_or_default();
            }
            Some(v) => { self.views.frames.clear(); self.views.frames_err = v["error"].as_str().unwrap_or("failed").to_string(); }
            None => { self.views.frames.clear(); self.views.frames_err = std::mem::take(&mut self.error); }
        }
    }
    /// Start a references search in a module: "strings", "calls" (into other modules), "constant" (a value / address).
    pub fn refs_start(&mut self, module: &str, kind: &str, value: &str) {
        self.views.ref_module = module.into(); self.views.ref_kind = kind.into(); self.views.ref_value = value.into();
        self.views.ref_rows.clear(); self.views.ref_error.clear(); self.views.ref_count = 0;
        match self.call_any("refs_start", json!({ "module": module, "kind": kind, "value": value })) {
            Some(v) if v["ok"].as_bool() == Some(true) => self.views.ref_running = true,
            Some(v) => self.views.ref_error = v["error"].as_str().unwrap_or("failed").to_string(),
            None => self.views.ref_error = std::mem::take(&mut self.error),
        }
    }
    pub fn refs_poll(&mut self) {
        if let Some(v) = self.call("refs_status", json!({})) {
            self.views.ref_progress = (v["done"].as_u64().unwrap_or(0), v["total"].as_u64().unwrap_or(0));
            self.views.ref_count = v["count"].as_u64().unwrap_or(0);
            let running = v["running"].as_bool().unwrap_or(false);
            if !running || self.views.ref_rows.len() < 500 { self.refs_load(); }
            self.views.ref_running = running;
        }
    }
    pub fn refs_load(&mut self) {
        let f = self.views.ref_filter.clone();
        if let Some(v) = self.call("refs_results", json!({ "from": 0, "count": 5000, "filter": f })) {
            self.views.ref_rows = v["rows"].as_array().map(|a| a.iter().map(|r| RefRow {
                addr: hexv(&r["addr"]), text: r["text"].as_str().unwrap_or("").into(), target: hexv(&r["target"]), value: r["value"].as_str().unwrap_or("").into(),
            }).collect()).unwrap_or_default();
        }
        self.views.ref_shown_filter = f;
    }
    /// The CPU view's "Find references to this address": every instruction in its module that uses it.
    pub fn refs_to(&mut self, addr: u64) {
        let m = self.modules.iter().find(|m| addr >= m.1 && addr < m.2).map(|m| m.0.clone());
        let Some(m) = m else { self.error = format!("{addr:X} is not inside a module"); return };
        self.tab = super::cpu::Tab::Refs;
        self.refs_start(&m, "constant", &format!("0x{addr:X}"));
    }
    pub fn load_symbols(&mut self, module: &str) {
        self.views.sym_module = module.to_string();
        self.views.sym_rows = self.call("symbols", json!({ "module": module })).and_then(|v| v["symbols"].as_array().cloned()).unwrap_or_default().iter().map(|x| SymRow {
            addr: hexv(&x["addr"]), kind: x["kind"].as_str().unwrap_or("").into(), name: x["name"].as_str().unwrap_or("").into(), from: x["from"].as_str().unwrap_or("").into(), target: hexv(&x["target"]),
        }).collect();
    }
    pub fn set_protection(&mut self, base: u64, size: u64, perm: &str) -> Result<(), String> {
        match self.call_any("protect", json!({ "addr": format!("0x{base:X}"), "size": size, "perm": perm })) {
            Some(v) if v["ok"].as_bool() == Some(true) => { self.load_memmap(); Ok(()) }
            Some(v) => Err(v["error"].as_str().unwrap_or("failed").to_string()),
            None => Err(std::mem::take(&mut self.error)),
        }
    }
    pub fn suspend_thread(&mut self, tid: i64, on: bool) {
        if self.call("dbg_suspend", json!({ "tid": tid, "on": on })).is_some() {
            self.dbg_poll(true);
            self.toast(format!("Thread {tid} {}", if on { "suspended: it stays stopped when the program runs" } else { "resumed" }));
        }
    }
    /// Show a thread in the CPU view: its registers when the debugger has it stopped, else where it is.
    pub fn show_thread(&mut self, tid: i64, pc: u64) {
        let stopped = self.dbg.threads.iter().find(|t| t.0 == tid).map(|t| (t.2, t.3));
        match stopped {
            Some((true, rip)) if rip != 0 => {
                let _ = self.call("dbg_select", json!({ "tid": tid }));
                self.dbg.tid = tid;
                self.goto_cpu(rip);
            }
            _ if pc != 0 => self.goto_cpu(pc),
            _ => self.error = format!("thread {tid}: where it is is not known (attach the debugger and pause to see its registers)"),
        }
    }
}

fn filter_bar(ui: &mut egui::Ui, l: &mut Live, refresh: impl FnOnce(&mut Live), help: &str) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut l.views.filter).hint_text("filter").desired_width(220.0));
        if ui.button("Refresh").clicked() { refresh(l); }
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text(help);
    });
}

pub fn memmap_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if !l.views.loaded_mem { l.load_memmap(); }
    filter_bar(ui, l, |l| l.load_memmap(), "Every mapping of the process: protection, the module and PE section it belongs to, whose stack it is. Double-click: code opens in the CPU view, data in the memory view. Right-click > Set protection changes a page's rights (mprotect inside the process; Wine does not know, so a later VirtualProtect of the program may set it back).");
    let f = l.views.filter.to_lowercase();
    let rows: Vec<RegionRow> = l.views.regions.iter().filter(|r| f.is_empty() || r.module.to_lowercase().contains(&f) || r.path.to_lowercase().contains(&f) || r.section.to_lowercase().contains(&f) || r.info.to_lowercase().contains(&f) || r.perm.contains(&f) || format!("{:x}", r.base).contains(&f)).cloned().collect();
    let mono = egui::TextStyle::Monospace;
    let (mut go, mut mem, mut prot): (Option<u64>, Option<u64>, Option<(u64, u64, String)>) = (None, None, None);
    egui_extras::TableBuilder::new(ui).id_salt("live-memmap").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(150.0)).column(egui_extras::Column::initial(90.0)).column(egui_extras::Column::initial(90.0))
        .column(egui_extras::Column::initial(160.0)).column(egui_extras::Column::initial(150.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Address", "Size", "Protection", "Module", "Section", "Contents"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(19.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                let exec = r.perm.as_bytes().get(2) == Some(&b'x');
                row.col(|ui| { ui.label(RichText::new(format!("{:X}", r.base)).text_style(mono.clone()).color(p.addr)); });
                row.col(|ui| { ui.label(RichText::new(format!("{:X}", r.size)).text_style(mono.clone())); });
                row.col(|ui| { ui.label(RichText::new(perm_text(&r.perm)).text_style(mono.clone()).color(if exec { p.func } else if r.perm.starts_with("---") { p.muted } else { p.text })); });
                row.col(|ui| { ui.label(RichText::new(&r.module).color(p.func)); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.section).text_style(mono.clone())).truncate()).on_hover_text(&r.section); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(if r.info.is_empty() { &r.path } else { &r.info }).color(p.muted)).truncate()); });
                let resp = row.response();
                if resp.double_clicked() { if exec { go = Some(r.base); } else { mem = Some(r.base); } }
                let (b, s, pm) = (r.base, r.size, r.perm.clone());
                resp.context_menu(|ui| {
                    if ui.button("Show in the CPU view").clicked() { go = Some(b); ui.close_menu(); }
                    if ui.button("Show in the memory view").clicked() { mem = Some(b); ui.close_menu(); }
                    if ui.button("Set protection...").clicked() { prot = Some((b, s, pm.clone())); ui.close_menu(); }
                    super::addr::copy_menu(ui, l, b);
                });
            });
        });
    if let Some(a) = go { l.goto_cpu(a); }
    if let Some(a) = mem { l.open_mem(&format!("0x{a:X}")); }
    if let Some((b, s, pm)) = prot {
        let has = |c: u8, i: usize| pm.as_bytes().get(i) == Some(&c);
        l.views.prot = Some(ProtDlg { base: b, size: s, r: has(b'r', 0), w: has(b'w', 1), x: has(b'x', 2), error: String::new() });
    }
}

pub fn modules_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if !l.views.loaded_mods { l.load_modlist(); }
    filter_bar(ui, l, |l| l.load_modlist(), "The PE images in the process (the program, its DLLs, Wine's own). Double-click: the entry point in the CPU view. Right-click: its regions in the memory map.");
    let f = l.views.filter.to_lowercase();
    let rows: Vec<ModRow> = l.views.mods.iter().filter(|m| f.is_empty() || m.name.to_lowercase().contains(&f) || m.path.to_lowercase().contains(&f)).cloned().collect();
    let mono = egui::TextStyle::Monospace;
    let (mut go, mut map, mut syms): (Option<u64>, Option<String>, Option<String>) = (None, None, None);
    egui_extras::TableBuilder::new(ui).id_salt("live-modules").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::initial(150.0)).column(egui_extras::Column::initial(90.0))
        .column(egui_extras::Column::initial(150.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Module", "Base", "Size", "Entry", "Path"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(19.0, rows.len(), |mut row| {
                let m = &rows[row.index()];
                row.col(|ui| { ui.label(RichText::new(&m.name).color(p.func)); });
                row.col(|ui| { ui.label(RichText::new(format!("{:X}", m.base)).text_style(mono.clone()).color(p.addr)).on_hover_text(format!("static (file image base): {:X}", l.module_pref.get(&m.name).copied().unwrap_or(0))); });
                row.col(|ui| { ui.label(RichText::new(format!("{:X}", m.size)).text_style(mono.clone())); });
                row.col(|ui| { ui.label(RichText::new(if m.entry != 0 { format!("{:X}", m.entry) } else { String::new() }).text_style(mono.clone())); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&m.path).color(p.muted)).truncate()); });
                let resp = row.response();
                let (e, b, n) = (m.entry, m.base, m.name.clone());
                if resp.double_clicked() { go = Some(if e != 0 { e } else { b }); }
                resp.context_menu(|ui| {
                    if e != 0 && ui.button("Entry point in the CPU view").clicked() { go = Some(e); ui.close_menu(); }
                    if ui.button("Its regions in the memory map").clicked() { map = Some(n.clone()); ui.close_menu(); }
                    if ui.button("Its symbols (exports, imports)").clicked() { syms = Some(n.clone()); ui.close_menu(); }
                    super::addr::copy_menu(ui, l, b);
                    if e != 0 { ui.menu_button("Copy entry point", |ui| { for (k, t) in l.addr_forms(e) { if ui.button(format!("{k}:  {t}")).clicked() { ui.ctx().copy_text(t); ui.close_menu(); } } }); }
                });
            });
        });
    if let Some(a) = go { l.goto_cpu(a); }
    if let Some(n) = map { l.views.filter = n; l.tab = super::cpu::Tab::Memory; l.load_memmap(); }
    if let Some(n) = syms { l.tab = super::cpu::Tab::Symbols; l.load_symbols(&n); }
}

pub fn threads_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if l.views.threads_at.map(|t| t.elapsed() > Duration::from_secs(1)).unwrap_or(true) { l.load_threads(); }
    let attached = l.dbg.attached;
    ui.horizontal(|ui| {
        ui.label(RichText::new(if attached { "Debugger attached: Suspend keeps a thread stopped while the others run." } else { "Suspend / resume needs the debugger (Attach debugger in the toolbar)." }).color(p.muted));
    });
    let mono = egui::TextStyle::Monospace;
    let rows = l.views.threads.clone();
    let (mut show, mut susp): (Option<(i64, u64)>, Option<(i64, bool)>) = (None, None);
    egui_extras::TableBuilder::new(ui).id_salt("live-threads").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(90.0)).column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::initial(170.0))
        .column(egui_extras::Column::initial(230.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Thread", "Name", "State", "Where", ""] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let t = &rows[row.index()];
                let dbgt = l.dbg.threads.iter().find(|x| x.0 == t.tid).cloned();
                let suspended = l.dbg.suspended.contains(&t.tid);
                let rip = dbgt.as_ref().filter(|x| x.2 && x.3 != 0).map(|x| x.3).unwrap_or(t.pc);
                let state = if suspended { "suspended".to_string() } else if dbgt.as_ref().map(|x| x.2).unwrap_or(false) { "stopped (debugger)".into() }
                    else { match t.state.as_str() { "R" => "running", "S" => "waiting", "D" => "waiting (disk)", "T" | "t" => "stopped", "Z" => "ended", s => s }.to_string() };
                row.col(|ui| { ui.label(RichText::new(t.tid.to_string()).text_style(mono.clone())); });
                // the name the program gave the thread (SetThreadName) when the debugger saw it
                let name = dbgt.as_ref().map(|x| x.1.clone()).filter(|n| !n.is_empty()).unwrap_or_else(|| t.name.clone());
                row.col(|ui| { ui.label(name); });
                row.col(|ui| { ui.label(RichText::new(&state).color(if suspended { p.warn } else { p.text })); });
                row.col(|ui| { ui.label(RichText::new(if rip != 0 { l.pretty_addr(&format!("0x{rip:X}")) } else { String::new() }).text_style(mono.clone()).color(p.addr)); });
                row.col(|ui| {
                    if attached {
                        if suspended { if ui.small_button("Resume").clicked() { susp = Some((t.tid, false)); } }
                        else if ui.small_button("Suspend").clicked() { susp = Some((t.tid, true)); }
                    }
                });
                if row.response().double_clicked() { show = Some((t.tid, rip)); }
            });
        });
    if let Some((tid, on)) = susp { l.suspend_thread(tid, on); }
    if let Some((tid, pc)) = show { l.show_thread(tid, pc); }
}

/// The Set protection dialog.
pub fn views_windows(ctx: &Context, l: &mut Live) {
    let Some(mut d) = l.views.prot.take() else { return };
    let p = pal(ctx);
    let mut keep = true; let mut apply = false;
    egui::Window::new(format!("Set protection: {:X} ({:X} bytes)", d.base, d.size)).id(egui::Id::new("live-prot")).collapsible(false).resizable(false).show(ctx, |ui| {
        ui.horizontal(|ui| { ui.checkbox(&mut d.r, "Read"); ui.checkbox(&mut d.w, "Write"); ui.checkbox(&mut d.x, "Execute"); });
        ui.label(RichText::new("mprotect inside the process. Wine keeps its own record of page rights: the program's own VirtualProtect may set them back.").color(p.muted).size(11.5));
        if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
        ui.horizontal(|ui| {
            if ui.add(crate::ui::widgets::primary(ui.ctx(), "Apply")).clicked() { apply = true; }
            if ui.button("Cancel").clicked() { keep = false; }
        });
    });
    if apply {
        let perm = format!("{}{}{}", if d.r { 'r' } else { '-' }, if d.w { 'w' } else { '-' }, if d.x { 'x' } else { '-' });
        match l.set_protection(d.base, d.size, &perm) { Ok(()) => { keep = false; l.toast(format!("{:X}: now {perm}", d.base)); } Err(e) => d.error = e }
    }
    if keep { l.views.prot = Some(d); }
}

/// x64dbg's call stack: the stopped thread's frames, unwound with the modules' .pdata / .xdata.
pub fn callstack_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    let stopped = l.dbg.attached && l.dbg.state == "stopped";
    if stopped && l.views.frames_for != (l.dbg.tid, l.dbg.rip) { l.load_callstack(); }
    ui.horizontal(|ui| {
        if ui.add_enabled(stopped, egui::Button::new("Refresh")).clicked() { l.load_callstack(); }
        ui.label(RichText::new(if !l.dbg.attached { "Attach the debugger and stop the program (F12, or a breakpoint) to see a thread's call stack.".to_string() }
            else if !stopped { "Running: the call stack shows when the program stops.".to_string() }
            else { format!("Thread {}", l.dbg.tid) }).color(p.muted));
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("Unwound the way Windows does it: each function's unwind codes (.pdata / .xdata, read from the process) undo its prolog and give the return address. A stop inside Wine's own Unix code (a system call) continues from the registers Wine saved for the program. 'scan' marks a frame found by looking for return addresses on the stack (a guess). Double-click a frame: the CPU view there.");
    });
    if !l.views.frames_err.is_empty() && stopped { ui.colored_label(p.bad, &l.views.frames_err); }
    if !stopped { return; }
    let mono = egui::TextStyle::Monospace;
    let rows = l.views.frames.clone();
    let mut go: Option<u64> = None;
    egui_extras::TableBuilder::new(ui).id_salt("live-callstack").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::exact(34.0)).column(egui_extras::Column::initial(380.0)).column(egui_extras::Column::initial(150.0))
        .column(egui_extras::Column::initial(150.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["#", "Function", "Address", "Stack", "Found by"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(19.0, rows.len(), |mut row| {
                let i = row.index(); let f = &rows[i];
                row.col(|ui| { ui.label(RichText::new(i.to_string()).text_style(mono.clone()).color(p.muted)); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&f.at).text_style(mono.clone()).color(if f.module.is_empty() { p.muted } else { p.func })).truncate()); });
                row.col(|ui| { ui.label(RichText::new(l.show_addr(f.pc)).text_style(mono.clone()).color(p.addr)); });
                row.col(|ui| { ui.label(RichText::new(format!("{:X}", f.sp)).text_style(mono.clone())); });
                row.col(|ui| { ui.label(RichText::new(&f.how).color(if f.how.starts_with("scan") { p.warn } else { p.muted })); });
                let resp = row.response();
                if resp.double_clicked() { go = Some(f.pc); }
                let pc = f.pc;
                resp.context_menu(|ui| {
                    if ui.button("Show in the CPU view").clicked() { go = Some(pc); ui.close_menu(); }
                    super::addr::copy_menu(ui, l, pc);
                });
            });
        });
    if let Some(a) = go { l.goto_cpu(a); }
}

/// References: string references, calls into other modules, or every use of a constant / address, in one module.
pub fn refs_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if l.views.ref_module.is_empty() { l.views.ref_module = l.main_module().map(|m| m.0).unwrap_or_else(|| l.proc_name.clone()); }
    if l.views.ref_kind.is_empty() { l.views.ref_kind = "strings".into(); }
    let mods: Vec<String> = l.modules.iter().map(|m| m.0.clone()).collect();
    let mut start = false;
    ui.horizontal(|ui| {
        ui.label("Module:");
        egui::ComboBox::from_id_salt("refs-mod").selected_text(&l.views.ref_module).width(200.0).show_ui(ui, |ui| { for m in &mods { ui.selectable_value(&mut l.views.ref_module, m.clone(), m); } });
        ui.selectable_value(&mut l.views.ref_kind, "strings".to_string(), "String references");
        ui.selectable_value(&mut l.views.ref_kind, "calls".to_string(), "Calls to other modules");
        ui.selectable_value(&mut l.views.ref_kind, "constant".to_string(), "Constant / address");
        if l.views.ref_kind == "constant" {
            let r = ui.add(egui::TextEdit::singleline(&mut l.views.ref_value).hint_text("1234, game.exe+80A0").desired_width(170.0).font(egui::TextStyle::Monospace));
            if r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)) { start = true; }
        }
        if l.views.ref_running {
            if ui.button("Stop").clicked() { let _ = l.call("refs_cancel", json!({})); }
            let (d, t) = l.views.ref_progress;
            ui.add(egui::ProgressBar::new(if t > 0 { d as f32 / t as f32 } else { 0.0 }).desired_width(160.0));
        } else if ui.add(crate::ui::widgets::primary(ui.ctx(), "Search")).clicked() { start = true; }
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("Decodes the module's code as it is in memory (patches included, breakpoints hidden). String references: operands that point at text. Calls to other modules: direct calls and calls through the import table, named by the target's exports. Constant / address: immediates, displacements, RIP-relative targets and branch targets equal to the value -- so an address finds every instruction that uses it. Also from the CPU view: right-click > Find references to this address.");
    });
    if start { let (m, k, v) = (l.views.ref_module.clone(), l.views.ref_kind.clone(), l.views.ref_value.clone()); l.refs_start(&m, &k, &v); }
    ui.horizontal(|ui| {
        let r = ui.add(egui::TextEdit::singleline(&mut l.views.ref_filter).hint_text("filter").desired_width(260.0));
        if r.changed() || (l.views.ref_filter != l.views.ref_shown_filter && !l.views.ref_running) { l.refs_load(); }
        let shown = l.views.ref_rows.len() as u64;
        ui.label(RichText::new(if l.views.ref_count > shown { format!("{} found (first {shown} shown)", l.views.ref_count) } else { format!("{} found", l.views.ref_count) }).color(p.muted));
    });
    if !l.views.ref_error.is_empty() { ui.colored_label(p.bad, &l.views.ref_error); }
    let mono = egui::TextStyle::Monospace;
    let rows = l.views.ref_rows.clone();
    let mut go: Option<u64> = None;
    egui_extras::TableBuilder::new(ui).id_salt("live-refs").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::initial(360.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Address", "Instruction", if l.views.ref_kind == "strings" { "String" } else { "Target" }] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(19.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.col(|ui| { ui.label(RichText::new(l.pretty_addr(&format!("0x{:X}", r.addr))).text_style(mono.clone()).color(p.addr)); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.text).text_style(mono.clone())).truncate()); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.value).text_style(mono.clone()).color(if r.value.starts_with('"') || r.value.starts_with("L\"") { p.string } else { p.func })).truncate()); });
                let resp = row.response();
                if resp.double_clicked() { go = Some(r.addr); }
                let (a, tg) = (r.addr, r.target);
                resp.context_menu(|ui| {
                    if ui.button("Show in the CPU view").clicked() { go = Some(a); ui.close_menu(); }
                    if tg != 0 && ui.button("Show the target in the CPU view").clicked() { go = Some(tg); ui.close_menu(); }
                    super::addr::copy_menu(ui, l, a);
                    if tg != 0 { ui.menu_button("Copy the target", |ui| { for (k, t) in l.addr_forms(tg) { if ui.button(format!("{k}:  {t}")).clicked() { ui.ctx().copy_text(t); ui.close_menu(); } } }); }
                });
            });
        });
    if let Some(a) = go { l.goto_cpu(a); }
}

/// x64dbg's Symbols: the modules, and for the one picked its exports, imports (the import table slot and where it
/// goes now) and the names the ReverseMe store has for it. Double-click: the code (an import: its target).
pub fn symbols_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if l.views.sym_module.is_empty() && !l.proc_name.is_empty() { let m = l.main_module().map(|m| m.0).unwrap_or_else(|| l.proc_name.clone()); l.load_symbols(&m); }
    if l.views.sym_kind.is_empty() { l.views.sym_kind = "all".into(); }
    let mono = egui::TextStyle::Monospace;
    let mut pick: Option<String> = None;
    egui::SidePanel::left("sym-mods").resizable(true).default_width(220.0).show_inside(ui, |ui| {
        ui.strong("Modules");
        egui::ScrollArea::vertical().id_salt("sym-mods-scroll").show(ui, |ui| {
            for (n, _, _) in l.modules.clone() {
                if ui.selectable_label(l.views.sym_module == n, &n).clicked() { pick = Some(n); }
            }
        });
    });
    if let Some(m) = pick { l.load_symbols(&m); }
    ui.horizontal(|ui| {
        for (k, t) in [("all", "All"), ("export", "Exports"), ("import", "Imports"), ("name", "Names (store)")] { ui.selectable_value(&mut l.views.sym_kind, k.to_string(), t); }
        ui.add(egui::TextEdit::singleline(&mut l.views.sym_filter).hint_text("filter").desired_width(240.0));
        if ui.button("Refresh").clicked() { let m = l.views.sym_module.clone(); l.load_symbols(&m); }
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("Exports and imports read from the module in memory (an import shows its address-table slot and where the loader pointed it); names: what the ReverseMe store knows (yours, imports from IDA / Ghidra, PDB, Jev). Double-click: the code (an import: the function it calls). Right-click: breakpoint, references, copy.");
    });
    let f = l.views.sym_filter.to_lowercase();
    let kind = l.views.sym_kind.clone();
    let rows: Vec<SymRow> = l.views.sym_rows.iter().filter(|r| (kind == "all" || r.kind == kind) && (f.is_empty() || r.name.to_lowercase().contains(&f) || r.from.to_lowercase().contains(&f))).cloned().collect();
    ui.label(RichText::new(format!("{} symbol(s)", rows.len())).color(p.muted));
    let (mut go, mut bp, mut refs): (Option<u64>, Option<u64>, Option<u64>) = (None, None, None);
    egui_extras::TableBuilder::new(ui).id_salt("live-symbols").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::initial(70.0)).column(egui_extras::Column::initial(330.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Address", "Type", "Name", "From / goes to"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(19.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                row.col(|ui| { ui.label(RichText::new(l.show_addr(r.addr)).text_style(mono.clone()).color(p.addr)); });
                row.col(|ui| { ui.label(RichText::new(&r.kind).color(p.muted)); });
                row.col(|ui| { ui.add(egui::Label::new(RichText::new(&r.name).text_style(mono.clone()).color(p.func)).truncate()); });
                row.col(|ui| {
                    let t = if r.kind == "import" { format!("{}  ->  {}", r.from, if r.target != 0 { l.show_addr(r.target) } else { "(not bound)".into() }) } else { String::new() };
                    ui.add(egui::Label::new(RichText::new(t).text_style(mono.clone()).color(p.muted)).truncate());
                });
                let code = if r.kind == "import" { r.target } else { r.addr };
                let resp = row.response();
                if resp.double_clicked() && code != 0 { go = Some(code); }
                let (slot, imp) = (r.addr, r.kind == "import");
                resp.context_menu(|ui| {
                    if code != 0 && ui.button(if imp { "Show the function in the CPU view" } else { "Show in the CPU view" }).clicked() { go = Some(code); ui.close_menu(); }
                    if code != 0 && ui.button("Toggle breakpoint  (F2)").clicked() { bp = Some(code); ui.close_menu(); }
                    if ui.button(if imp { "Find references to the import (calls through it)" } else { "Find references to it" }).clicked() { refs = Some(slot); ui.close_menu(); }
                    super::addr::copy_menu(ui, l, slot);
                    if imp && code != 0 { ui.menu_button("Copy the target", |ui| { for (k, t) in l.addr_forms(code) { if ui.button(format!("{k}:  {t}")).clicked() { ui.ctx().copy_text(t); ui.close_menu(); } } }); }
                });
            });
        });
    if let Some(a) = go { l.goto_cpu(a); }
    if let Some(a) = bp { l.toggle_bp(a); }   // toggle_bp prompts to attach if the debugger is detached
    if let Some(a) = refs { l.refs_to(a); }
}
