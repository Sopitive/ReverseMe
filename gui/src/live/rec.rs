//! Stepping backwards: the debugger keeps what every step of a thread did (src/live/DebugRec.cpp), and this shows an
//! earlier moment in the same panes. The bar under the toolbar has the recording and the moment shown; "Where did this
//! value come from" follows a register or a piece of memory back through the instructions that handed it on.
use super::app::{hexv, Live};
use super::cpu::DecPane;
use super::x64::{mono, xpal, ROW};
use crate::ui::theme::pal;
use egui::{Color32, Context, RichText};
use serde_json::{json, Value};

/// One link of a value's way: at `pos` the instruction at `rip` put `value` into `what`.
#[derive(Clone, Default)]
pub struct Link { pub pos: i64, pub rip: u64, pub text: String, pub what: String, pub value: String, pub kind: String, pub note: String, pub inputs: Vec<Input>, pub c: Option<String> }
#[derive(Clone, Default)]
pub struct Input { pub name: String, pub value: String, pub addr: String, pub size: u64 }
#[derive(Clone, Default)]
pub struct Origin { pub title: String, pub from: u64, pub chain: Vec<Link> }

/// A recorded step in the Trace tab.
#[derive(Clone, Default)]
pub struct Row { pub pos: u64, pub rip: u64, pub text: String, pub changes: String }

#[derive(Default)]
pub struct RecState {
    pub on: bool, pub tid: i64, pub size: u64, pub pos: u64, pub past: bool, pub dropped: u64,
    /// Some of the stack or the dump shown may have been different at this moment: something ran that was not recorded.
    pub unsure: bool,
    pub origin: Option<Origin>,
    pub rows: Vec<Row>,
    rows_for: (u64, u64, u64),            // first row, size, dropped
    scroll_to: Option<u64>,
    decs: Vec<DecPane>,                   // functions decompiled for the C column of the origin window
    no_dec: Vec<u64>,
}

impl RecState {
    pub fn read(&mut self, v: &Value) {
        let was = (self.pos, self.size);
        self.on = v["on"].as_bool().unwrap_or(false); self.tid = v["tid"].as_i64().unwrap_or(0); self.size = v["size"].as_u64().unwrap_or(0);
        self.pos = v["pos"].as_u64().unwrap_or(0); self.past = v["past"].as_bool().unwrap_or(false); self.dropped = v["dropped"].as_u64().unwrap_or(0);
        if was != (self.pos, self.size) { self.scroll_to = Some(self.pos); }
    }
}

fn thousands(n: u64) -> String { let s = n.to_string(); let mut o = String::new(); for (i, c) in s.chars().enumerate() { if i > 0 && (s.len() - i) % 3 == 0 { o.push(' '); } o.push(c); } o }

impl Live {
    /// A command of the recording; what it cannot do is said in passing, not as an error that stays.
    fn rec_call(&mut self, cmd: &str, a: Value) -> Option<Value> {
        let saved = std::mem::take(&mut self.error);
        let r = self.call(cmd, a);
        let e = std::mem::replace(&mut self.error, saved);
        if r.is_none() && !e.is_empty() { self.toast(e); }
        r
    }
    fn rec_moved(&mut self) { self.dbg.follow = true; self.dbg_poll_force_stop(); }

    /// into | over | out | run | to (the selected instruction)
    pub fn rec_back(&mut self, kind: &str) {
        let mut a = json!({ "kind": kind });
        if kind == "to" { match self.dbg.sel { Some(s) => a["addr"] = json!(format!("0x{s:X}")), None => return } }
        if self.rec_call("rec_back", a).is_some() { self.rec_moved(); }
    }
    pub fn rec_goto(&mut self, pos: Option<u64>) {
        let a = match pos { Some(p) => json!({ "pos": p }), None => json!({}) };
        if self.rec_call("rec_goto", a).is_some() { self.rec_moved(); }
    }
    /// Record: go on by itself until a breakpoint, Pause, the limit, or (until_return) the end of this function.
    pub fn rec_start(&mut self, until_return: bool) {
        if self.dbg.rec.past { self.rec_goto(None); }
        if self.rec_call("rec_start", if until_return { json!({ "until": "return" }) } else { json!({}) }).is_some() { self.dbg.follow = true; self.dbg.was_stopped = false; self.dbg_poll(true); }
    }
    /// The start of the C line that ran before the current one.
    pub fn rec_back_line(&mut self) {
        let rip = self.dbg.rip;
        self.ensure_dec(rip);
        // every address of the function but the instructions of other lines (what belongs to no line goes with this one)
        let ranges = |d: &DecPane, line: usize| -> Vec<Value> {
            let others: Vec<u64> = d.lm.keys.iter().copied().filter(|k| d.lm.rev.get(k).map(|e| e.primary != line).unwrap_or(false)).collect();
            let mut out = vec![];
            for &(lo, hi) in &d.lm.ranges {
                let mut from = lo;
                for &k in others.iter().filter(|k| **k >= lo && **k < hi) { if k > from { out.push(json!([format!("0x{:X}", d.live(from)), format!("0x{:X}", d.live(k))])); } from = k + 1; }
                if from < hi { out.push(json!([format!("0x{:X}", d.live(from)), format!("0x{:X}", d.live(hi))])); }
            }
            out
        };
        let Some((d, line)) = self.dbg.dec.clone().filter(|d| d.contains(rip)).and_then(|d| d.line_of(rip).map(|l| (d, l))) else {
            self.toast(if self.dbg.dec_pending.is_some() { "Still decompiling this function: the C line step works once the C view shows it" } else { "No C line here (step back by instruction with Shift+F7)" });
            return;
        };
        if self.rec_call("rec_back", json!({ "kind": "leave", "ranges": ranges(&d, line) })).is_none() { return; }
        let now = self.call("dbg_status", json!({})).map(|s| hexv(&s["rip"])).unwrap_or(0);
        if let Some(l2) = Some(now).filter(|a| d.contains(*a)).and_then(|a| d.line_of(a)).filter(|l2| *l2 != line) {
            // (nothing before it: it stays where it is)
            let saved = std::mem::take(&mut self.error);
            let _ = self.call("rec_back", json!({ "kind": "begin", "ranges": ranges(&d, l2) }));
            self.error = saved;
        }
        self.rec_moved();
    }
    /// Where the value in a register ("rax") or in memory (an address, `size` bytes) came from.
    pub fn origin_of(&mut self, reg: &str, addr: &str, size: u64) {
        let a = if reg.is_empty() { json!({ "addr": addr, "size": size }) } else { json!({ "reg": reg }) };
        let Some(v) = self.rec_call("rec_origin", a) else { return };
        let s = |v: &Value| v.as_str().unwrap_or("").to_string();
        let chain = v["chain"].as_array().map(|a| a.iter().map(|x| Link {
            pos: x["pos"].as_i64().unwrap_or(-1), rip: hexv(&x["rip"]), text: s(&x["text"]), what: s(&x["what"]), value: s(&x["value"]), kind: s(&x["kind"]), note: s(&x["note"]),
            inputs: x["inputs"].as_array().map(|i| i.iter().map(|y| Input { name: s(&y["name"]), value: s(&y["value"]), addr: s(&y["addr"]), size: y["size"].as_u64().unwrap_or(8) }).collect()).unwrap_or_default(), c: None,
        }).collect()).unwrap_or_default();
        self.dbg.rec.no_dec.clear();
        self.dbg.rec.origin = Some(Origin { title: if reg.is_empty() { format!("the {size} byte(s) at {}", self.pretty_addr(addr)) } else { reg.to_uppercase() }, from: v["pos"].as_u64().unwrap_or(0), chain });
    }

    /// The C line of one more link of the chain per frame (its function is decompiled if no pane has it yet).
    fn origin_c(&mut self) {
        if self.dbg.dec_pending.is_some() { return; }
        let Some(o) = &self.dbg.rec.origin else { return };
        let Some(i) = o.chain.iter().position(|l| l.c.is_none() && l.pos >= 0) else { return };
        let rip = o.chain[i].rip;
        let line = |d: &DecPane| d.line_of(rip).and_then(|l| d.lm.lines.get(l)).map(|l| l.text.trim().to_string()).unwrap_or_default();
        let have = self.dbg.dec.iter().chain(self.dbg.rec.decs.iter()).find(|d| d.contains(rip)).map(line);
        // only in the module the C view already works in: another module's first decompile takes long
        let same = self.dbg.dec.as_ref().map(|d| self.module_of(rip).map(|m| m.1) == Some(d.live_base)).unwrap_or(false);
        let text = match have {
            Some(t) => t,
            None if same && !self.dbg.rec.no_dec.contains(&rip) => {
                let saved = std::mem::take(&mut self.error);
                let v = self.call("decompile", json!({ "addr": format!("0x{rip:X}") }));
                self.error = saved;
                let d = v.and_then(|v| super::cpu::parse_dec(&v).ok());
                match d {
                    Some(d) if d.contains(rip) => { let t = line(&d); if self.dbg.rec.decs.len() >= 16 { self.dbg.rec.decs.remove(0); } self.dbg.rec.decs.push(d); t }
                    _ => { self.dbg.rec.no_dec.push(rip); String::new() }
                }
            }
            None => String::new(),
        };
        if let Some(o) = self.dbg.rec.origin.as_mut() { o.chain[i].c = Some(text); }
    }

    /// The parameters of the function in the C view with what this call passed: known at its first instruction, and
    /// anywhere in it when the way from there was recorded.
    pub fn read_params(&mut self) {
        self.dbg.params.clear();
        let rip = self.dbg.rip;
        let Some((start, sig)) = self.dbg.dec.as_ref().filter(|d| d.contains(rip)).and_then(|d| Some((d.start, signature_params(&d.lm.lines.first()?.text)?))) else { return };
        if sig.is_empty() || self.dbg.state != "stopped" { return; }
        let saved = std::mem::take(&mut self.error);
        let v = self.call("rec_entry", json!({ "addr": format!("0x{start:X}") }));
        self.error = saved;
        let Some(v) = v else { return };
        let list = |k: &str| v[k].as_array().map(|a| a.iter().map(hexv).collect::<Vec<_>>()).unwrap_or_default();
        // a stack slot that may have changed unseen is left out
        let stack = if v["unsure"].as_bool() == Some(true) { vec![] } else { list("stack") };
        let mut p = place_params(&sig, &list("regs"), &list("xmm"), &stack);
        for q in p.iter_mut().filter(|q| q.text.len() == 16) { q.note = self.annotate(q.value); }
        self.dbg.params = p;
    }

    fn rec_rows(&mut self, first: u64) {
        let key = (first, self.dbg.rec.size, self.dbg.rec.dropped);
        if self.dbg.rec.rows_for == key { return; }
        self.dbg.rec.rows_for = key;
        let Some(v) = self.call("rec_list", json!({ "from": first, "count": 200 })) else { return };
        let clean = |s: &Value| s.as_str().unwrap_or("").trim_start_matches("0x").to_string();
        self.dbg.rec.rows = v["steps"].as_array().map(|a| a.iter().map(|x| {
            let mut c: Vec<String> = x["regs"].as_object().map(|m| m.iter().filter(|(k, _)| k.as_str() != "rsp").map(|(k, v)| format!("{k}={}", clean(v))).collect()).unwrap_or_default();
            for m in x["mem"].as_array().into_iter().flatten() {
                let at = self.show_addr(hexv(&m["addr"]));
                c.push(if m["write"].as_bool() == Some(true) { format!("[{at}]: {} -> {}", clean(&m["before"]), clean(&m["after"])) } else { format!("[{at}] is {}", clean(&m["before"])) });
            }
            Row { pos: x["pos"].as_u64().unwrap_or(0), rip: hexv(&x["rip"]), text: x["text"].as_str().unwrap_or("").into(), changes: c.join("   ") }
        }).collect()).unwrap_or_default();
    }
}

/// A parameter of the decompiled function with the value of this call.
#[derive(Clone, Default, Debug, PartialEq)]
pub struct Param { pub name: String, pub ty: String, pub src: String, pub value: u64, pub text: String, pub note: String }

/// The parameters in a printed signature: (type, name), in order. None where it is not a plain list.
pub fn signature_params(sig: &str) -> Option<Vec<(String, String)>> {
    let open = sig.find('(')?;
    let close = sig.rfind(')')?;
    let inner = sig.get(open + 1..close)?.trim();
    if inner.is_empty() || inner == "void" { return Some(vec![]); }
    if inner.contains(['(', '[', '<']) || inner.contains("...") { return None; }
    inner.split(',').map(|p| {
        let p = p.trim();
        let at = p.rfind(|c: char| !(c.is_alphanumeric() || c == '_'))? + 1;
        let (ty, name) = (p[..at].trim(), &p[at..]);
        (!ty.is_empty() && !name.is_empty()).then(|| (ty.to_string(), name.to_string()))
    }).collect()
}

/// How many bytes a printed type has, where that is certain; everything else is shown as the whole register.
fn width(ty: &str) -> usize {
    let t = ty.trim_start_matches("const ").trim_start_matches("unsigned ").trim_start_matches("signed ").trim();
    match t { "int" | "__int32" | "_DWORD" | "DWORD" | "float" | "unsigned" => 4, "__int16" | "short" | "_WORD" | "WORD" => 2, "char" | "__int8" | "_BYTE" | "BYTE" | "bool" => 1, _ => 8 }
}

/// Values by the Windows x64 convention: the first four in rcx rdx r8 r9 or xmm0-3 by position, then the stack.
pub fn place_params(sig: &[(String, String)], regs: &[u64], xmm: &[u64], stack: &[u64]) -> Vec<Param> {
    sig.iter().enumerate().filter_map(|(i, (ty, name))| {
        let fp = ty == "float" || ty == "double";
        let (src, v) = if i < 4 { if fp { (format!("xmm{i}"), *xmm.get(i)?) } else { (["rcx", "rdx", "r8", "r9"][i].to_string(), *regs.get(i)?) } } else { (format!("[rsp+{:X}]", 0x28 + 8 * (i - 4)), *stack.get(i - 4)?) };
        let w = width(ty);
        let v = if w < 8 { v & ((1u64 << (8 * w)) - 1) } else { v };
        let text = match ty.as_str() { "float" => format!("{}", f32::from_bits(v as u32)), "double" => format!("{}", f64::from_bits(v)), _ => format!("{v:0w$X}", w = 2 * w) };
        Some(Param { name: name.clone(), ty: ty.clone(), src, value: v, text, note: String::new() })
    }).collect()
}

/// The arguments pane when the values this function was called with are known.
pub fn params(ui: &mut egui::Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    ui.label(RichText::new("This function was called with").size(11.5).color(xp.text));
    let mut follow = None;
    egui::ScrollArea::vertical().id_salt("x64-params").auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let cw = ui.fonts(|f| f.glyph_width(&mono(), '0'));
        let w = l.dbg.params.iter().map(|p| p.name.len()).max().unwrap_or(2).clamp(2, 16) as f32 + 2.0;
        for q in l.dbg.params.clone() {
            let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW), egui::Sense::click());
            let put = |x: f32, t: &str, c: Color32| { ui.painter().text(egui::pos2(r.left() + 4.0 + x * cw, r.center().y), egui::Align2::LEFT_CENTER, t, mono(), c); };
            put(0.0, &q.name, xp.arg_label);
            put(w, &q.text, xp.text);
            put(w + 18.0, &if q.note.is_empty() { q.ty.clone() } else { format!("{}  {}", q.ty, q.note) }, xp.auto_comment);
            resp.on_hover_text(format!("{} {} was in {} when the function was entered", q.ty, q.name, q.src)).context_menu(|ui| { if let Some(f) = super::addr::value_menu(ui, l, q.value) { follow = Some(f); } });
        }
    });
    if let Some(f) = follow { l.follow(f); }
}

/// The recording under the toolbar: Record / Stop, which moment is shown, the way back to now. There while the debugger
/// is attached, so nothing moves when a recording starts.
pub fn bar(ui: &mut egui::Ui, l: &mut Live) {
    if !l.dbg.attached { return; }
    let p = pal(ui.ctx());
    let (on, size, pos, past, dropped) = (l.dbg.rec.on, l.dbg.rec.size, l.dbg.rec.pos, l.dbg.rec.past, l.dbg.rec.dropped);
    let stopped = l.dbg.state == "stopped";
    let bg = if past { Color32::from_rgba_unmultiplied(230, 170, 60, 60) } else { Color32::TRANSPARENT };
    egui::Frame::NONE.fill(bg).inner_margin(egui::Margin::symmetric(4, 1)).show(ui, |ui| {
        ui.horizontal(|ui| {
            if on { if ui.button("Stop recording").clicked() { l.run_ctl("pause"); } }
            else {
                ui.menu_button("Record", |ui| {
                    if ui.add_enabled(stopped, egui::Button::new("Until this function returns     Ctrl+F7")).clicked() { l.rec_start(true); ui.close_menu(); }
                    if ui.add_enabled(stopped, egui::Button::new("Until a breakpoint or Pause     Ctrl+Shift+F7")).clicked() { l.rec_start(false); ui.close_menu(); }
                    ui.separator();
                    if ui.add_enabled(size > 0 && stopped, egui::Button::new("Show the steps (Trace)")).clicked() { l.tab = super::cpu::Tab::Trace; ui.close_menu(); }
                    if ui.add_enabled(size > 0 && stopped, egui::Button::new("Forget the recording")).clicked() { if l.rec_call("rec_clear", json!({})).is_some() { l.rec_moved(); } ui.close_menu(); }
                });
            }
            if on { ui.spinner(); ui.label(format!("{} steps", thousands(size))); return; }
            if size == 0 { ui.label(RichText::new("Steps are recorded as you make them: Shift+F7 steps back.").color(p.muted).size(11.5)); return; }
            ui.add_enabled_ui(stopped, |ui| {
                let mut at = pos;
                ui.spacing_mut().slider_width = (ui.available_width() - 640.0).clamp(120.0, 700.0);
                if ui.add(egui::Slider::new(&mut at, 0..=size).show_value(false)).changed() && at != pos { l.rec_goto(Some(at)); }
            });
            if past {
                ui.label(RichText::new(format!("{} steps before now", thousands(size - pos))).strong());
                if ui.button("Back to now").clicked() { l.rec_goto(None); }
                ui.label(RichText::new(if l.dbg.rec.unsure { "Stack or dump may have changed since: unrecorded code ran." } else { "The program has not moved." }).color(p.text).size(11.5));
            } else {
                ui.label(RichText::new(format!("now; {} steps recorded{}", thousands(size), if dropped > 0 { ", older ones dropped" } else { "" })).color(p.muted));
            }
        });
    });
}

/// Every recorded step with what it changed; a click shows that moment.
pub fn trace_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if !l.dbg.attached || l.dbg.rec.size == 0 || l.dbg.state != "stopped" {
        ui.label(RichText::new("Nothing recorded to show. Pause the program, then step (F7) or use Record in the bar above; each step appears here with what it changed.").color(p.muted));
        return;
    }
    let xp = xpal(ui.ctx());
    ui.painter().rect_filled(ui.available_rect_before_wrap(), 0.0, xp.bg);
    let (size, pos) = (l.dbg.rec.size, l.dbg.rec.pos);
    let mut go: Option<u64> = None;
    let mut area = egui::ScrollArea::both().auto_shrink([false, false]);
    if let Some(s) = l.dbg.rec.scroll_to.take() { area = area.vertical_scroll_offset((s as f32 - 12.0).max(0.0) * ROW); }
    ui.spacing_mut().item_spacing.y = 0.0;
    area.show_rows(ui, ROW, size as usize, |ui, range| {
        let first = (range.start as u64 / 100) * 100;
        l.rec_rows(first);
        let cw = ui.fonts(|f| f.glyph_width(&mono(), '0'));
        for i in range {
            let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width().max(1400.0), ROW), egui::Sense::click());
            let Some(row) = l.dbg.rec.rows.iter().find(|x| x.pos == i as u64) else { continue };
            if row.pos == pos { ui.painter().rect_filled(r, 0.0, xp.sel); }
            let y = r.center().y;
            let put = |x: f32, t: &str, c: Color32| { ui.painter().text(egui::pos2(r.left() + 4.0 + x * cw, y), egui::Align2::LEFT_CENTER, t, mono(), c); };
            put(0.0, &format!("{}", row.pos), xp.addr);
            put(9.0, &l.show_addr(row.rip), xp.text);
            put(38.0, &row.text, xp.text);
            put(86.0, &row.changes, xp.auto_comment);
            if resp.clicked() { go = Some(row.pos); }
            if resp.double_clicked() { l.tab = super::cpu::Tab::Cpu; }
        }
    });
    if let Some(g) = go { let t = if l.tab == super::cpu::Tab::Cpu { l.tab } else { super::cpu::Tab::Trace }; l.rec_goto(Some(g)); l.tab = t; }
}

/// "Where did this value come from".
pub fn windows(ctx: &Context, l: &mut Live) {
    if l.dbg.rec.origin.is_none() { return; }
    if !l.dbg.attached || l.dbg.state != "stopped" { l.dbg.rec.origin = None; return; }
    l.origin_c();
    let Some(o) = l.dbg.rec.origin.clone() else { return };
    let p = pal(ctx);
    let mut open = true;
    let mut go: Option<u64> = None;
    let mut next: Option<(u64, Input)> = None;
    egui::Window::new(format!("Where {} came from", o.title)).id(egui::Id::new("rec-origin")).open(&mut open).default_width(860.0).default_pos([180.0, 300.0]).show(ctx, |ui| {
        ui.label(RichText::new("Newest first. Click a row to see the program just before that instruction.").color(p.muted).size(11.5));
        egui::ScrollArea::both().max_height(320.0).show(ui, |ui| {
            egui::Grid::new("rec-origin-grid").num_columns(5).striped(true).spacing([14.0, 4.0]).show(ui, |ui| {
                for t in ["Value", "In", "At", "Instruction", "C line"] { ui.strong(t); }
                ui.end_row();
                for k in &o.chain {
                    ui.label(RichText::new(k.value.trim_start_matches("0x")).font(mono()));
                    ui.label(RichText::new(if k.what.starts_with('[') { format!("[{}]", l.pretty_addr(k.what.trim_matches(|c| c == '[' || c == ']'))) } else { k.what.clone() }).font(mono()));
                    if k.pos >= 0 { if ui.link(RichText::new(l.show_addr(k.rip)).font(mono())).clicked() { go = Some(k.pos as u64); } } else { ui.label("-"); }
                    ui.label(RichText::new(if k.text.is_empty() { "-" } else { &k.text }).font(mono()));
                    ui.label(RichText::new(k.c.as_deref().unwrap_or("")).font(mono()));
                    ui.end_row();
                }
            });
        });
        if let Some(k) = o.chain.last() {
            ui.separator();
            let end = match k.kind.as_str() { "constant" => "It starts here: the value is written in the instruction.".to_string(), "computed" => "Computed here, from:".to_string(), _ => { let mut s = k.note.clone(); if let Some(c) = s.get_mut(0..1) { c.make_ascii_uppercase(); } s + "." } };
            ui.label(end);
            if k.kind == "computed" {
                ui.horizontal_wrapped(|ui| {
                    for i in &k.inputs {
                        let name = if i.addr.is_empty() { i.name.clone() } else { format!("[{}]", l.pretty_addr(&i.addr)) };
                        if ui.button(RichText::new(format!("{name} = {}", i.value.trim_start_matches("0x"))).font(mono())).clicked() { next = Some((k.pos as u64, i.clone())); }
                    }
                });
                ui.label(RichText::new("Click one to go there and follow it further.").color(p.muted).size(11.5));
            }
            for k in o.chain.iter().filter(|k| k.kind == "copy" && !k.note.is_empty()).take(1) { ui.label(RichText::new(format!("Note: {}.", k.note)).color(p.muted).size(11.5)); }
        }
    });
    if let Some(g) = go { l.rec_goto(Some(g)); }
    if let Some((pos, i)) = next { l.rec_goto(Some(pos)); if i.addr.is_empty() { l.origin_of(&i.name, "", 8); } else { l.origin_of("", &i.addr, i.size); } }
    if !open { l.dbg.rec.origin = None; }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parameters_of_a_signature() {
        let p = signature_params("__int64 __fastcall sub_140001000(_QWORD *a1, unsigned int a2, float a3, const char *name, int a5)").unwrap();
        let names: Vec<(&str, &str)> = p.iter().map(|x| (x.0.as_str(), x.1.as_str())).collect();
        assert_eq!(names, [("_QWORD *", "a1"), ("unsigned int", "a2"), ("float", "a3"), ("const char *", "name"), ("int", "a5")]);
        assert_eq!(signature_params("void f(void)"), Some(vec![]));
        assert_eq!(signature_params("void f()"), Some(vec![]));
        assert_eq!(signature_params("void f(int (*cb)(int))"), None);
        assert_eq!(signature_params("int printf(const char *f, ...)"), None);
    }

    #[test]
    fn parameters_are_placed_by_position() {
        let sig = signature_params("void f(int a1, float a2, __int64 a3, double a4, unsigned int a5, char a6)").unwrap();
        let v = place_params(&sig, &[0xFFFF_FFFF_0000_0007, 1, 0x1_0000_0002, 3], &[9, 1.5f32.to_bits() as u64 | 0xDEAD << 32, 9, 0.25f64.to_bits()], &[0xAAAA_BBBB_0000_0005, 0x141]);
        let t: Vec<(&str, &str)> = v.iter().map(|p| (p.src.as_str(), p.text.as_str())).collect();
        assert_eq!(t, [("rcx", "00000007"), ("xmm1", "1.5"), ("r8", "0000000100000002"), ("xmm3", "0.25"), ("[rsp+28]", "00000005"), ("[rsp+30]", "41")]);
        // no stack values known: those parameters are left out, not guessed
        assert_eq!(place_params(&sig, &[0; 4], &[0; 4], &[]).len(), 4);
    }

    #[test]
    fn steps_read_in_groups() { assert_eq!((thousands(7), thousands(1234), thousands(1234567)), ("7".into(), "1 234".into(), "1 234 567".into())); }
}
