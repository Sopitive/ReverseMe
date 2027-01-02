//! The debugger side of reverseme-live (x64dbg's CPU view): run control, disassembly, registers, stack, dump,
//! breakpoints (written completely before they are armed), the log with an expression bar, and Cheat Engine's
//! "find out what writes / accesses this address". The engine is live-server's debugger (src/live/Debug.cpp).
use super::app::{hexv, Live};
use crate::ui::theme::pal;
use egui::{Color32, Context, Key, RichText};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

#[derive(Clone, Default)]
pub struct Insn {
    pub addr: u64, pub bytes: String, pub mnem: String, pub ops: String, pub size: u64, pub target: u64, pub kind: String,
    /// From the ReverseMe store: the name at this address, its comment, a bookmark, and the name of the target.
    pub label: String, pub comment: String, pub bookmark: bool, pub tname: String,
}

#[derive(Clone, Default)]
pub struct BpRow { pub id: i64, pub kind: String, pub addr: u64, pub expr: String, pub size: u64, pub cond: String, pub log: String, pub action: String, pub enabled: bool, pub oneshot: bool, pub hits: u64, pub armed: bool, pub note: String }

/// The breakpoint dialog: everything is set here, then armed in one step (an invalid condition is refused and the
/// dialog stays open with the reason).
#[derive(Clone)]
pub struct BpForm { pub editing: Option<i64>, pub kind: String, pub addr: String, pub size: String, pub cond: String, pub log: String, pub action: String, pub oneshot: bool, pub enabled: bool, pub error: String }

impl BpForm {
    pub fn new(addr: String, kind: &str) -> BpForm {
        let data = kind == "write" || kind == "access";
        BpForm { editing: None, kind: kind.into(), addr, size: if data { "4".into() } else { "1".into() }, cond: String::new(), log: String::new(),
                 action: if data { "count".into() } else { "break".into() }, oneshot: false, enabled: true, error: String::new() }
    }
}

/// A breakpoint the user asked for while the debugger was detached: held until they confirm attaching.
#[derive(Clone)]
pub enum PendingBp { Line(usize), Addr(u64) }

#[derive(Default)]
pub struct DbgState {
    pub attached: bool,
    /// Set when a breakpoint is requested while detached: the "Attach the debugger?" prompt is showing.
    pub attach_prompt: Option<PendingBp>,
    pub state: String,
    pub reason: String,
    pub tid: i64,
    pub rip: u64,
    pub threads: Vec<(i64, String, bool, u64)>,
    /// The exception the program is stopped on, and the Exceptions settings window.
    pub exception: Option<super::exceptions::ExcInfo>,
    pub exc_dlg: Option<super::exceptions::ExcDlg>,
    /// Threads suspended in the debugger (x64dbg's suspend thread).
    pub suspended: Vec<i64>,
    pub regs: Vec<(String, u64)>,
    pub prev_regs: Vec<(String, u64)>,
    pub flags: Vec<(String, u64)>,
    pub prev_flags: Vec<(String, u64)>,
    /// TEB LastErrorValue / LastStatusValue of the stopped thread.
    pub lasterr: Option<(u32, u32)>,
    pub xmm: Vec<String>,
    pub insns: Vec<Insn>,
    pub sel: Option<u64>,
    pub follow: bool,
    pub goto: String,
    /// (slot, value, comment, the comment is a "return to")
    pub stack: Vec<(u64, u64, String, bool)>,
    pub dump_addr: u64,
    /// Where the dump was put when the process was opened (0: nowhere yet); the first stop moves it to the stack.
    dump_open: u64,
    open_tried: Option<Instant>,
    /// The dump as read: from where, how many bytes asked for (it grows as the view is scrolled).
    dump_at: u64,
    dump_len: u64,
    /// The code list starts / ends where readable memory does.
    insns_start: bool,
    insns_end: bool,
    pub dump_text: String,
    pub dump: Vec<u8>,
    pub bps: Vec<BpRow>,
    pub log: Vec<String>,
    pub log_next: u64,
    pub cmd: String,
    pub form: Option<BpForm>,
    pub watch: Vec<(i64, String)>,           // "what writes / accesses" windows: (bp id, title)
    pub accessors: std::collections::HashMap<i64, Vec<(u64, u64, String, String)>>,
    pub reg_edit: Option<(String, String)>,
    /// What each register value points at, worked out once per stop (module+offset, a string).
    pub notes: std::collections::HashMap<u64, String>,
    pub asm: Option<AsmDlg>,
    pub patches: Vec<PatchRow>,
    pub dec: Option<DecPane>,
    /// The last address a decompile failed for (not asked again until the view moves elsewhere) and why.
    pub dec_fail: Option<(u64, String)>,
    /// A decompile running in the background: (address, module, seconds so far).
    pub dec_pending: Option<(u64, String, u64)>,
    /// The info line under the Go-to bar: for which (selection, rip, state), and its text (address forms, operand values).
    pub info_for: (u64, u64, String),
    pub info_text: (String, String),
    pub hide_c: bool,
    pub c_scroll: Option<usize>,
    /// Step line (Shift+F8): the line being stepped off, and how many steps so far.
    pub line_step: Option<(usize, u32)>,
    pub line_step_due: bool,
    /// What was recorded of the thread's steps, and the moment shown (rec.rs).
    pub rec: super::rec::RecState,
    /// The parameters of the function being executed, with the values of this call (empty: not known here).
    pub params: Vec<super::rec::Param>,
    /// The function's variables that have a value at the moment shown; how many have none; whose they are.
    pub locals: Vec<super::locals::Local>,
    pub locals_away: usize,
    pub locals_of: u64,
    last_poll: Option<Instant>,
    pub(crate) was_stopped: bool,
}

#[derive(Clone, Copy, PartialEq, Eq, Default)]
pub enum Tab { Scanner, #[default] Cpu, Breakpoints, Patches, Notes, Memory, Modules, Symbols, Threads, Stack, Refs, Profile, Log, Trace, Pointers, Structure }

/// x64dbg's Assemble dialog (Space): the text, a live preview of the bytes, fill-with-nops.
#[derive(Clone, Default)]
pub struct AsmDlg { pub addr: u64, pub text: String, pub nop_fill: bool, pub preview: String, pub error: String, pub previewed: String, pub covers: usize }

/// The decompiled function around the current address (the CPU view's C pane), with its line map: which instructions
/// each line came from and, within a line, the piece each instruction computes.
#[derive(Clone)]
pub struct DecPane { pub name: String, pub live_base: u64, pub image_base: u64, pub start: u64, pub lm: crate::model::linemap::LineMap }

impl DecPane {
    pub fn rva(&self, live: u64) -> u64 { live.wrapping_sub(self.live_base) }
    pub fn live(&self, rva: u64) -> u64 { rva.wrapping_add(self.live_base) }
    pub fn contains(&self, live: u64) -> bool { let r = self.rva(live); self.lm.ranges.iter().any(|(a, b)| r >= *a && r < *b) }
    /// The line an instruction belongs to (its primary line).
    pub fn line_of(&self, live: u64) -> Option<usize> { self.lm.rev.get(&self.rva(live)).map(|e| e.primary) }
}

#[derive(Clone, Default)]
pub struct PatchRow { pub id: i64, pub addr: u64, pub size: u64, pub orig: String, pub now: String, pub text: String }

impl Live {
    fn dbg_call(&mut self, cmd: &str, a: Value) -> Option<Value> { self.call(cmd, a) }

    pub fn dbg_attach(&mut self) {
        if let Some(v) = self.dbg_call("dbg_attach", json!({})) {
            self.dbg.attached = true; self.dbg.follow = true;
            self.error.clear();   // a successful attach clears any lingering "not attached" error from before
            self.dbg.attach_prompt = None;
            self.apply_exception_rules();
            if let Some(n) = v["exceptions"].as_str() { self.toast(format!("Exceptions: {n}")); }
            else if let Some(k) = v["restored"].as_i64().filter(|k| *k > 0) { self.toast(format!("Debugger attached; {k} saved breakpoint(s) restored")); }
            self.dbg_poll(true);
        }
    }
    pub fn dbg_detach(&mut self) {
        if self.dbg_call("dbg_detach", json!({})).is_some() {
            let (insns, sel, patches) = (std::mem::take(&mut self.dbg.insns), self.dbg.sel, std::mem::take(&mut self.dbg.patches));
            self.dbg = DbgState::default();
            self.dbg.insns = insns; self.dbg.sel = sel; self.dbg.patches = patches;   // the disassembly stays (no debugger needed for it)
            self.toast("Debugger detached; breakpoints removed, the program runs on");
        }
    }

    /// Status, the log, and (when it just stopped) the CPU view's panes.
    pub fn dbg_poll(&mut self, force: bool) {
        if !self.dbg.attached { return; }
        let due = force || self.dbg.last_poll.map(|t| t.elapsed() > Duration::from_millis(if self.dbg.state == "running" { 120 } else { 400 })).unwrap_or(true);
        if !due { return; }
        self.dbg.last_poll = Some(Instant::now());
        let Some(s) = self.dbg_call("dbg_status", json!({})) else { return };
        self.dbg.state = s["state"].as_str().unwrap_or("").to_string();
        self.dbg.reason = s["reason"].as_str().unwrap_or("").to_string();
        self.dbg.exception = super::exceptions::ExcInfo::from(&s["exception"]);
        self.dbg.tid = s["tid"].as_i64().unwrap_or(0);
        self.dbg.rip = hexv(&s["rip"]);
        self.dbg.rec.read(&s["rec"]);
        self.dbg.threads = s["threads"].as_array().map(|a| a.iter().map(|t| (t["tid"].as_i64().unwrap_or(0), t["name"].as_str().unwrap_or("").to_string(), t["stopped"].as_bool().unwrap_or(false), hexv(&t["rip"]))).collect()).unwrap_or_default();
        self.dbg.suspended = s["threads"].as_array().map(|a| a.iter().filter(|t| t["suspended"].as_bool() == Some(true)).filter_map(|t| t["tid"].as_i64()).collect()).unwrap_or_default();
        if let Some(l) = self.dbg_call("dbg_log", json!({ "since": self.dbg.log_next })) {
            if let Some(a) = l["lines"].as_array() { for x in a { self.dbg.log.push(x.as_str().unwrap_or("").to_string()); } }
            self.dbg.log_next = l["next"].as_u64().unwrap_or(self.dbg.log_next);
            if self.dbg.log.len() > 4000 { self.dbg.log.drain(0..1000); }
        }
        if let Some(b) = self.dbg_call("bp_list", json!({})) { self.dbg.bps = parse_bps(&b["bps"]); }
        self.load_patches();
        for (id, _) in self.dbg.watch.clone() {
            if let Some(a) = self.dbg_call("bp_accessors", json!({ "bp": id })) {
                let rows = a["accessors"].as_array().map(|v| v.iter().map(|x| (hexv(&x["insn"]), x["count"].as_u64().unwrap_or(0), x["text"].as_str().unwrap_or("").to_string(), x["regs"].as_str().unwrap_or("").to_string())).collect()).unwrap_or_default();
                self.dbg.accessors.insert(id, rows);
            }
        }
        let stopped = self.dbg.state == "stopped";
        if stopped && (!self.dbg.was_stopped || force) { self.on_stop(); }
        self.dbg.was_stopped = stopped;
        if self.dbg.state == "exited" { self.dbg.attached = false; }
    }

    fn on_stop(&mut self) {
        self.refresh_modules();   // (a program started under the debugger maps its modules as it goes)
        self.dbg.prev_regs = std::mem::take(&mut self.dbg.regs);
        self.dbg.prev_flags = std::mem::take(&mut self.dbg.flags);
        if let Some(r) = self.dbg_call("dbg_regs", json!({ "tid": self.dbg.tid })) {
            let order = ["rax","rbx","rcx","rdx","rbp","rsp","rsi","rdi","r8","r9","r10","r11","r12","r13","r14","r15","rip","rflags","gs_base","fs_base"];
            self.dbg.regs = order.iter().map(|n| (n.to_string(), hexv(&r["regs"][*n]))).collect();
            self.dbg.flags = ["zf","of","cf","pf","sf","tf","af","df","if"].iter().map(|n| (n.to_string(), r["flags"][*n].as_u64().unwrap_or(0))).collect();
            self.dbg.xmm = r["xmm"].as_array().map(|a| a.iter().map(|x| x.as_str().unwrap_or("").to_string()).collect()).unwrap_or_default();
        }
        self.dbg.notes.clear();
        for (_, v) in self.dbg.regs.clone() { let n = self.annotate(v); if !n.is_empty() { self.dbg.notes.insert(v, n); } }
        self.read_params();
        let exc = self.dbg.exception.clone().filter(|e| e.mode == "dispatcher" && e.addr != 0).map(|e| e.addr);
        // an exception shown from its saved registers (not where the thread is): the view goes to where it happened
        match exc.or(self.dbg.follow.then_some(self.dbg.rip)) {
            Some(a) => {
                let held = self.dbg.insns.iter().position(|i| i.addr == a).map(|k| k > 0 && k + 12 < self.dbg.insns.len()).unwrap_or(false);
                // a step inside the code on screen moves the marker, not the view
                if held { self.disasm_refresh(); self.x.disasm_show = Some(a); } else { self.disasm_at(a, 12); }
                self.dbg.sel = Some(a);
            }
            None => self.disasm_refresh(),
        }
        let rip = self.dbg.rip;
        self.ensure_dec(rip);
        self.read_locals();
        if let Some(l) = self.dbg.dec.as_ref().and_then(|d| d.line_of(rip)) { self.dbg.c_scroll = Some(l); }
        if let Some((start, n)) = self.dbg.line_step {
            let now = self.dbg.dec.as_ref().filter(|d| d.contains(rip)).and_then(|d| d.line_of(rip));
            if now == Some(start) && n < 2000 { self.dbg.line_step_due = true; } else { self.dbg.line_step = None; }
        }
        self.read_stack();
        // LastError / LastStatus from the thread's TEB (gs base): +0x68, +0x1250
        let teb = self.reg("gs_base");
        self.dbg.lasterr = if teb == 0 { None } else {
            let rd = |l: &mut Live, a: u64| l.call("read", json!({ "addr": format!("0x{a:X}"), "size": 4 })).map(|v| unhex(v["hex"].as_str().unwrap_or(""))).filter(|b| b.len() == 4).map(|b| u32::from_le_bytes([b[0], b[1], b[2], b[3]]));
            let saved = std::mem::take(&mut self.error);
            let r = rd(self, teb + 0x68).zip(rd(self, teb + 0x1250));
            self.error = saved; r
        };
        if !self.x.watches.is_empty() { self.eval_watches(); }
        if self.dbg.dump_addr == self.dbg.dump_open { self.dbg.dump_open = 0; self.dbg.dump_addr = self.reg("rsp"); self.dbg.dump_text = format!("0x{:X}", self.dbg.dump_addr); }
        self.read_dump();
        self.tab = Tab::Cpu;
    }

    /// Decompile the function around `addr` unless the pane already shows it.
    /// Decompile the function around `addr` in the background (a large module's first decompile builds its index,
    /// which takes a while): the C pane says so meanwhile, `dec_poll` picks the result up.
    pub fn ensure_dec(&mut self, addr: u64) {
        if addr == 0 || self.dbg.hide_c { return; }
        if self.dbg.dec.as_ref().map(|d| d.contains(addr)).unwrap_or(false) { return; }
        if self.dbg.dec_fail.as_ref().map(|f| f.0 == addr).unwrap_or(false) { return; }
        if self.dbg.dec_pending.as_ref().map(|p| p.0 == addr).unwrap_or(false) { return; }
        let saved = std::mem::take(&mut self.error);
        match self.call_any("decompile_start", json!({ "addr": format!("0x{addr:X}") })) {
            Some(v) if v["ok"].as_bool() == Some(true) => { self.dbg.dec_pending = Some((addr, String::new(), 0)); }
            Some(v) => { self.dbg.dec_fail = Some((addr, v["error"].as_str().unwrap_or("failed").to_string())); self.dbg.dec_pending = None; }
            None => self.dbg.dec_fail = Some((addr, std::mem::take(&mut self.error))),
        }
        self.error = saved;
    }

    /// The background decompile, once per frame while one is running.
    pub fn dec_poll(&mut self) {
        let Some((addr, _, _)) = self.dbg.dec_pending.clone() else { return };
        let Some(v) = self.call("decompile_result", json!({})) else { self.dbg.dec_pending = None; return };
        if hexv(&v["addr"]) != addr { return; }
        match v["state"].as_str().unwrap_or("") {
            "running" => { self.dbg.dec_pending = Some((addr, v["module"].as_str().unwrap_or("").to_string(), v["secs"].as_u64().unwrap_or(0))); }
            "done" => {
                self.dbg.dec_pending = None;
                match parse_dec(&v) {
                    Ok(d) => {
                        let focus = if d.contains(self.dbg.rip) && self.dbg.state == "stopped" { self.dbg.rip } else { self.dbg.sel.unwrap_or(addr) };
                        self.dbg.c_scroll = d.line_of(focus);
                        self.dbg.dec = Some(d); self.dbg.dec_fail = None;
                        self.read_params(); self.read_locals();
                    }
                    Err(e) => self.dbg.dec_fail = Some((addr, e)),
                }
            }
            "error" => { self.dbg.dec_pending = None; self.dbg.dec_fail = Some((addr, v["error"].as_str().unwrap_or("failed").to_string())); }
            _ => {}
        }
    }

    /// Step line: run instruction steps (over calls) until execution leaves the current C line.
    pub fn step_line(&mut self) {
        let rip = self.dbg.rip;
        self.ensure_dec(rip);
        match self.dbg.dec.as_ref().filter(|d| d.contains(rip)).and_then(|d| d.line_of(rip)) {
            Some(l) => { self.dbg.line_step = Some((l, 0)); self.run_ctl("over"); }
            None if self.dbg.dec_pending.is_some() => { self.toast("Still decompiling this function: Step line works once the C view shows it"); }
            None => { self.toast("No C line here (step instructions with F7 / F8)"); }
        }
    }

    /// One more step of a running Step line (one per frame, so the view keeps up and Pause works).
    pub fn line_step_tick(&mut self) {
        if !self.dbg.line_step_due || self.dbg.state != "stopped" { return; }
        self.dbg.line_step_due = false;
        if let Some((l, n)) = self.dbg.line_step { self.dbg.line_step = Some((l, n + 1)); self.run_ctl("over"); }
    }

    /// Toggle a breakpoint on a C line: on its primary instruction, or remove every breakpoint on its instructions.
    pub fn toggle_line_bp(&mut self, line: usize) {
        if !self.dbg.attached { self.dbg.attach_prompt = Some(PendingBp::Line(line)); return; }
        let Some(d) = self.dbg.dec.clone() else { return };
        let Some(ml) = d.lm.lines.get(line) else { return };
        let addrs: Vec<u64> = ml.insns.iter().map(|r| d.live(*r)).collect();
        let on: Vec<i64> = self.dbg.bps.iter().filter(|b| addrs.contains(&b.addr) && (b.kind == "sw" || b.kind == "hw")).map(|b| b.id).collect();
        if !on.is_empty() { for id in on { self.call("bp_remove", json!({ "bp": id })); } }
        else if let Some(p) = ml.primary.or_else(|| ml.insns.first().copied()) { self.call("bp_add", json!({ "kind": "sw", "addr": format!("0x{:X}", d.live(p)) })); }
        else { self.toast("This line has no code of its own"); }
        self.refresh_bps();
    }

    pub fn annotate_cached(&self, v: u64) -> String { self.dbg.notes.get(&v).cloned().unwrap_or_default() }

    /// A PE image's entry point, read from its headers in memory.
    pub fn entry_of(&mut self, base: u64) -> Option<u64> { self.pe_head(base).and_then(|h| (h.0 != 0).then_some(base + h.0)) }

    /// A PE image's headers in memory: (the entry point's offset, is it a DLL).
    fn pe_head(&mut self, base: u64) -> Option<(u64, bool)> {
        let v = self.call("read", json!({ "addr": format!("0x{base:X}"), "size": 0x200 }))?;
        let b = unhex(v["hex"].as_str().unwrap_or(""));
        if b.len() < 0x100 || &b[0..2] != b"MZ" { return None; }
        let lfa = u32::from_le_bytes(b[0x3C..0x40].try_into().ok()?) as usize;
        let ep = u32::from_le_bytes(b.get(lfa + 0x28..lfa + 0x2C)?.try_into().ok()?) as u64;
        let ch = u16::from_le_bytes(b.get(lfa + 0x16..lfa + 0x18)?.try_into().ok()?);
        Some((ep, ch & 0x2000 != 0))
    }

    /// The program's own module: the one with the process's name, else the first .exe that is not Windows' own, else the
    /// first image whose header says it is a program (Wine maps some programs without a file: they have no name here).
    pub fn main_module(&mut self) -> Option<(String, u64)> {
        let exe = |n: &str| n.to_lowercase().ends_with(".exe");
        let named = self.modules.iter().find(|m| m.0.eq_ignore_ascii_case(&self.proc_name))
            .or_else(|| self.modules.iter().find(|m| exe(&m.0) && !self.module_sys.contains(&m.0.to_lowercase())));
        if let Some(m) = named { return Some((m.0.clone(), m.1)); }
        for (n, b, _) in self.modules.clone() { if self.pe_head(b).map(|h| !h.1).unwrap_or(false) { return Some((n, b)); } }
        None
    }

    /// Nothing is shown yet: go to the program's entry point (reading code needs no debugger, and no stop). While the
    /// program is still being loaded this tries again twice a second.
    fn open_at_entry(&mut self) {
        if self.pid.is_none() || !self.dbg.insns.is_empty() || self.dbg.state == "stopped" { return; }
        if self.dbg.open_tried.map(|t| t.elapsed() < Duration::from_millis(500)).unwrap_or(false) { return; }
        let again = self.dbg.open_tried.replace(Instant::now()).is_some();
        let saved = std::mem::take(&mut self.error);
        if again || self.modules.is_empty() { self.refresh_modules(); }
        if let Some((_, base)) = self.main_module() {
            if let Some(e) = self.entry_of(base) {
                self.disasm_at(e, 0);
                self.dbg.sel = Some(e);
                if self.dbg.dump_addr == 0 {
                    self.dbg.dump_addr = base; self.dbg.dump_text = format!("0x{base:X}"); self.dbg.dump_open = base;
                    self.read_dump();
                }
            }
        }
        self.error = saved;
    }

    pub fn reg(&self, n: &str) -> u64 { self.dbg.regs.iter().find(|r| r.0 == n).map(|r| r.1).unwrap_or(0) }

    /// Show the code at an address (`before`: instructions to show above it). More is read as the view is scrolled.
    pub fn disasm_at(&mut self, addr: u64, before: u64) {
        if let Some(v) = self.read_insns(addr, 80 + before, before) {
            self.dbg.insns = v;
            self.dbg.insns_start = false; self.dbg.insns_end = false;
            self.x.disasm_scroll = Some(addr);
        }
    }

    fn read_insns(&mut self, addr: u64, count: u64, before: u64) -> Option<Vec<Insn>> {
        let d = self.dbg_call("disasm", json!({ "addr": format!("0x{addr:X}"), "count": count, "before": before }))?;
        Some(d["insns"].as_array().map(|a| a.iter().map(|x| Insn {
            addr: hexv(&x["addr"]), bytes: x["bytes"].as_str().unwrap_or("").into(), mnem: x["mnem"].as_str().unwrap_or("").into(), ops: x["ops"].as_str().unwrap_or("").into(),
            size: x["size"].as_u64().unwrap_or(1), target: hexv(&x["target"]), kind: x["kind"].as_str().unwrap_or("").into(),
            label: x["label"].as_str().unwrap_or("").into(), comment: x["comment"].as_str().unwrap_or("").into(),
            bookmark: x["bookmark"].as_bool().unwrap_or(false), tname: x["tname"].as_str().unwrap_or("").into() }).collect()).unwrap_or_default())
    }

    /// Read the shown code again (its bytes, names or comments changed); the view stays where it is.
    pub fn disasm_refresh(&mut self) {
        let Some(top) = self.dbg.insns.first().map(|i| i.addr) else { return };
        let n = self.dbg.insns.len().max(80) as u64;
        if let Some(v) = self.read_insns(top, n, 0) { self.dbg.insns = v; self.dbg.insns_end = false; }
    }

    /// The view was scrolled to an end of the code it holds: read on from there. Returns how many rows appeared above the
    /// first one shown before (negative: rows far above were dropped), for the scroll position.
    pub fn disasm_more(&mut self, down: bool) -> i64 {
        const STEP: u64 = 150;
        const KEEP: usize = 1200;
        let saved = std::mem::take(&mut self.error);
        let mut moved = 0i64;
        if down && !self.dbg.insns_end {
            if let Some(at) = self.dbg.insns.last().map(|i| i.addr + i.size) {
                let v = self.read_insns(at, STEP, 0).unwrap_or_default();
                self.dbg.insns_end = v.is_empty();
                self.dbg.insns.extend(v);
                let over = self.dbg.insns.len().saturating_sub(KEEP);
                if over > 0 { self.dbg.insns.drain(..over); self.dbg.insns_start = false; moved = -(over as i64); }
            }
        } else if !down && !self.dbg.insns_start {
            if let Some(first) = self.dbg.insns.first().map(|i| i.addr) {
                let mut v = self.read_insns(first, STEP, STEP).unwrap_or_default();
                v.retain(|i| i.addr < first);
                if v.last().map(|i| i.addr + i.size == first).unwrap_or(false) {
                    moved = v.len() as i64;
                    v.append(&mut self.dbg.insns);
                    if v.len() > KEEP { v.truncate(KEEP); self.dbg.insns_end = false; }
                    self.dbg.insns = v;
                }
                self.dbg.insns_start = moved == 0;
            }
        }
        self.error = saved;
        moved
    }

    fn read_stack(&mut self) {
        let rsp = self.reg("rsp");
        let Some(v) = self.call("read", json!({ "addr": format!("0x{rsp:X}"), "size": 8 * 40 })) else { return };
        self.dbg.rec.unsure = v["unsure"].as_u64().unwrap_or(0) > 0;
        let b = unhex(v["hex"].as_str().unwrap_or(""));
        self.dbg.stack = b.chunks(8).enumerate().filter(|(_, c)| c.len() == 8).map(|(i, c)| {
            let q = u64::from_le_bytes(c.try_into().unwrap());
            let (note, ret) = self.stack_note(q);
            (rsp + 8 * i as u64, q, note, ret)
        }).collect();
    }

    /// A stack slot's comment, x64dbg's way: "return to X from Y" when the value follows a call instruction.
    fn stack_note(&mut self, q: u64) -> (String, bool) {
        if self.module_of(q).is_some() && q > 8 {
            let saved = std::mem::take(&mut self.error);
            let b = self.call("read", json!({ "addr": format!("0x{:X}", q - 8), "size": 8 })).map(|v| unhex(v["hex"].as_str().unwrap_or(""))).unwrap_or_default();
            self.error = saved;
            if b.len() == 8 {
                let from = if b[3] == 0xE8 { Some(self.show_addr(q.wrapping_add(i32::from_le_bytes([b[4], b[5], b[6], b[7]]) as i64 as u64))) }   // call rel32
                    else if b[2] == 0xFF && b[3] == 0x15 { let t = q.wrapping_add(i32::from_le_bytes([b[4], b[5], b[6], b[7]]) as i64 as u64); let n = self.annotate(t); Some(if n.is_empty() { "???".to_string() } else { format!("[{n}]") }) }
                    else if (b[6] == 0xFF && (b[7] >> 3) & 7 == 2 && b[7] >= 0xC0) || (b[5] == 0xFF && (b[6] >> 3) & 7 == 2) || (b[5] & 0xF0 == 0x40 && b[6] == 0xFF && (b[7] >> 3) & 7 == 2) || (b[1] == 0xFF && (b[2] >> 3) & 7 == 2 && b[2] & 0xC7 == 0x90) { Some("???".to_string()) }
                    else { None };
                if let Some(f) = from { return (format!("return to {} from {f}", self.show_addr(q)), true); }
            }
        }
        (self.annotate(q), false)
    }

    /// What a value points at: module+offset (a return address into code), or a short string.
    pub fn annotate(&mut self, q: u64) -> String {
        for (n, b, e) in &self.modules { if q >= *b && q < *e { return format!("{n}+{:X}", q - b); } }
        if q > 0x10000 && q < 0x7FFF_FFFF_FFFF {
            if let Some(v) = self.call("read", json!({ "addr": format!("0x{q:X}"), "size": 32 })) {
                let b = unhex(v["hex"].as_str().unwrap_or(""));
                let s: String = b.iter().take_while(|&&c| (0x20..0x7F).contains(&c)).map(|&c| c as char).collect();
                if s.len() >= 4 { return format!("\"{s}\""); }
            }
        }
        String::new()
    }

    pub fn read_dump(&mut self) {
        let a = self.dbg.dump_addr;
        if self.dbg.dump_at != a || self.dbg.dump_len == 0 { self.dbg.dump_at = a; self.dbg.dump_len = 256; self.x.dump_offset = Some(0.0); }
        if let Some(v) = self.call("read", json!({ "addr": format!("0x{a:X}"), "size": self.dbg.dump_len })) { self.dbg.rec.unsure |= v["unsure"].as_u64().unwrap_or(0) > 0; self.dbg.dump = unhex(v["hex"].as_str().unwrap_or("")); }
    }

    /// The dump was scrolled to its end (or above its start): show 256 bytes more there. Returns the rows added above.
    pub fn dump_more(&mut self, down: bool) -> i64 {
        const STEP: u64 = 256;
        const KEEP: u64 = 0x4000;
        let (a, n) = (self.dbg.dump_addr, self.dbg.dump_len);
        let mut moved = 0;
        if down {
            if (self.dbg.dump.len() as u64) < n { return 0; }   // the readable memory ends here
            self.dbg.dump_len += STEP;
            if self.dbg.dump_len > KEEP { self.dbg.dump_len -= STEP; self.dbg.dump_addr += STEP; moved = -(STEP as i64 / 16); }
        } else {
            let saved = std::mem::take(&mut self.error);
            let ok = a >= STEP && self.call("read", json!({ "addr": format!("0x{:X}", a - STEP), "size": STEP })).map(|v| unhex(v["hex"].as_str().unwrap_or("")).len() as u64 == STEP).unwrap_or(false);
            self.error = saved;
            if !ok { return 0; }
            self.dbg.dump_addr -= STEP;
            self.dbg.dump_len = (n + STEP).min(KEEP);
            moved = STEP as i64 / 16;
        }
        self.dbg.dump_at = self.dbg.dump_addr;
        self.read_dump();
        moved
    }

    /// Read the registers (and the panes) again now, e.g. after a register was changed.
    pub fn dbg_poll_force_stop(&mut self) { self.dbg.was_stopped = false; self.dbg_poll(true); }

    pub fn run_ctl(&mut self, what: &str) {
        let ok = match what {
            "run" => self.dbg_call("dbg_continue", json!({})).is_some(),
            "pause" => self.dbg_call("dbg_pause", json!({})).is_some(),
            "into" | "over" | "out" => self.dbg_call("dbg_step", json!({ "kind": what, "tid": self.dbg.tid })).is_some(),
            "to" => match self.dbg.sel { Some(a) => self.dbg_call("dbg_run_to", json!({ "addr": format!("0x{a:X}") })).is_some(), None => { self.toast("Select an instruction first"); false } },
            _ => false,
        };
        if ok {
            self.dbg.follow = true;
            self.dbg.was_stopped = false;   // a step stays stopped: refresh the panes anyway
            self.dbg_poll(true);
        }
    }

    pub fn load_patches(&mut self) {
        if let Some(v) = self.call("patches", json!({})) {
            self.dbg.patches = v["patches"].as_array().map(|a| a.iter().map(|p| PatchRow { id: p["id"].as_i64().unwrap_or(0), addr: hexv(&p["addr"]), size: p["size"].as_u64().unwrap_or(0),
                orig: p["orig"].as_str().unwrap_or("").into(), now: p["now"].as_str().unwrap_or("").into(), text: p["text"].as_str().unwrap_or("").into() }).collect()).unwrap_or_default();
        }
    }

    /// The Assemble dialog's live preview: the bytes, and how much of the existing code they cover.
    pub fn asm_preview(&mut self) {
        let Some(d) = self.dbg.asm.clone() else { return };
        if d.previewed == d.text { return; }
        let saved = std::mem::take(&mut self.error);
        let r = self.call("assemble", json!({ "addr": format!("0x{:X}", d.addr), "text": d.text }));
        let err = std::mem::take(&mut self.error);
        self.error = saved;
        let n = r.as_ref().map(|v| v["bytes"].as_str().unwrap_or("").len() / 2).unwrap_or(0);
        // the whole instructions the new bytes overwrite (what fill-with-nops pads up to)
        let mut covers = 0usize;
        for i in self.dbg.insns.iter().filter(|i| i.addr >= d.addr) { if covers >= n { break; } covers += i.size as usize; }
        if let Some(dd) = self.dbg.asm.as_mut() {
            dd.previewed = d.text.clone();
            match r { Some(v) => { dd.preview = v["bytes"].as_str().unwrap_or("").to_string(); dd.error.clear(); dd.covers = covers.max(n); } None => { dd.preview.clear(); dd.error = err; } }
        }
    }

    pub fn asm_commit(&mut self) {
        let Some(d) = self.dbg.asm.clone() else { return };
        let saved = std::mem::take(&mut self.error);
        match self.call("patch", json!({ "addr": format!("0x{:X}", d.addr), "text": d.text, "nop_fill": d.nop_fill })) {
            Some(v) => {
                self.dbg.asm = None;
                self.toast(format!("Patched {} byte(s){}; Patches tab undoes it", v["patch"]["size"], if v["nops"].as_u64().unwrap_or(0) > 0 { format!(" ({} nop)", v["nops"]) } else { String::new() }));
                if self.dbg.insns.is_empty() { self.disasm_at(d.addr, 0); } else { self.disasm_refresh(); }
                self.load_patches();
                // the next instruction, like x64dbg (keep assembling down the function)
                let next = self.dbg.insns.iter().find(|i| i.addr >= d.addr + v["patch"]["size"].as_u64().unwrap_or(0)).map(|i| i.addr);
                self.dbg.sel = next.or(Some(d.addr));
            }
            None => { let e = std::mem::take(&mut self.error); if let Some(dd) = self.dbg.asm.as_mut() { dd.error = e; } }
        }
        if self.error.is_empty() { self.error = saved; }
    }

    /// Just the breakpoint list (a toggle must not move the views the way a stop refresh does).
    pub fn refresh_bps(&mut self) {
        if let Some(b) = self.call("bp_list", json!({})) { self.dbg.bps = parse_bps(&b["bps"]); }
    }

    pub fn toggle_bp(&mut self, a: u64) {
        if !self.dbg.attached { self.dbg.attach_prompt = Some(PendingBp::Addr(a)); return; }
        if let Some(b) = self.dbg.bps.iter().find(|b| b.addr == a && b.kind == "sw").cloned() {
            self.dbg_call("bp_remove", json!({ "bp": b.id }));
        } else { self.dbg_call("bp_add", json!({ "kind": "sw", "addr": format!("0x{a:X}") })); }
        self.refresh_bps();
    }

    pub fn submit_bp(&mut self) {
        let Some(f) = self.dbg.form.clone() else { return };
        let mut a = json!({ "kind": f.kind, "addr": f.addr.trim(), "cond": f.cond.trim(), "log": f.log, "action": f.action, "oneshot": f.oneshot, "enabled": f.enabled });
        if let Ok(sz) = f.size.trim().parse::<u64>() { a["size"] = json!(sz); }
        let cmd = if let Some(id) = f.editing { a["bp"] = json!(id); "bp_update" } else { "bp_add" };
        let saved = std::mem::take(&mut self.error);
        match self.dbg_call(cmd, a) {
            Some(v) => {
                let id = v["bp"]["id"].as_i64().unwrap_or(0);
                if (f.kind == "write" || f.kind == "access") && f.action != "break" && f.editing.is_none() {
                    self.dbg.watch.push((id, format!("What {} {}", if f.kind == "write" { "writes" } else { "accesses" }, f.addr.trim())));
                }
                self.dbg.form = None;
                self.dbg_poll(true);
            }
            None => { if let Some(fm) = self.dbg.form.as_mut() { fm.error = std::mem::take(&mut self.error); } }
        }
        if self.error.is_empty() { self.error = saved; }
    }

    /// Cheat Engine: find out what writes / accesses an address (a hardware data breakpoint that only counts).
    pub fn find_what(&mut self, addr: String, kind: &str, size: u64) {
        if !self.dbg.attached { self.dbg_attach(); }
        if !self.dbg.attached { return; }
        let mut f = BpForm::new(addr, kind);
        f.size = size.clamp(1, 8).next_power_of_two().min(8).to_string();
        self.dbg.form = Some(f);
        self.submit_bp();
        if let Some(fm) = self.dbg.form.clone() { self.error = fm.error; self.dbg.form = None; }
    }
}

/// The engine's answer to a decompile, as the C pane keeps it.
pub fn parse_dec(v: &Value) -> Result<DecPane, String> {
    let ib = hexv(&v["image_base"]);
    let lm = crate::model::linemap::parse(v["jsonl"].as_str().unwrap_or(""), ib)?;
    Ok(DecPane { name: v["name"].as_str().unwrap_or("").into(), live_base: hexv(&v["live_base"]), image_base: ib, start: hexv(&v["live_base"]) + hexv(&v["rva"]), lm })
}

fn parse_bps(v: &Value) -> Vec<BpRow> {
    v.as_array().map(|a| a.iter().map(|b| BpRow {
        id: b["id"].as_i64().unwrap_or(0), kind: b["kind"].as_str().unwrap_or("").into(), addr: hexv(&b["addr"]), expr: b["expr"].as_str().unwrap_or("").into(),
        size: b["size"].as_u64().unwrap_or(1), cond: b["cond"].as_str().unwrap_or("").into(), log: b["log"].as_str().unwrap_or("").into(), action: b["action"].as_str().unwrap_or("").into(),
        enabled: b["enabled"].as_bool().unwrap_or(false), oneshot: b["oneshot"].as_bool().unwrap_or(false), hits: b["hits"].as_u64().unwrap_or(0),
        armed: b["armed"].as_bool().unwrap_or(false), note: b["note"].as_str().unwrap_or("").into() }).collect()).unwrap_or_default()
}

pub fn unhex(h: &str) -> Vec<u8> { (0..h.len() / 2).filter_map(|i| u8::from_str_radix(&h[2 * i..2 * i + 2], 16).ok()).collect() }

// ---- drawing ---------------------------------------------------------------------------------------------------------

pub fn cpu_tab(ui: &mut egui::Ui, l: &mut Live) {
    l.open_at_entry();
    if l.dbg.state != "stopped" { if let Some(a) = l.dbg.sel { l.ensure_dec(a); } }
    // x64dbg's CPU tab: disassembly | registers (arguments below) over dump | stack; the info box under the disassembly
    egui::TopBottomPanel::bottom("cpu-bottom").resizable(true).default_height(250.0).frame(egui::Frame::NONE).show_inside(ui, |ui| {
        egui::SidePanel::right("cpu-stack").resizable(true).default_width(470.0).frame(egui::Frame::NONE).show_inside(ui, |ui| { ui.set_clip_rect(ui.max_rect()); super::x64::stack_pane(ui, l) });
        egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| { ui.set_clip_rect(ui.max_rect()); super::x64::dump_pane(ui, l) });
    });
    egui::SidePanel::right("cpu-regs").resizable(true).default_width(360.0).frame(egui::Frame::NONE).show_inside(ui, |ui| {
        egui::TopBottomPanel::bottom("cpu-args").resizable(true).default_height(170.0).frame(egui::Frame::NONE).show_inside(ui, |ui| { ui.set_clip_rect(ui.max_rect()); super::x64::args_pane(ui, l) });
        egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| { ui.set_clip_rect(ui.max_rect()); super::x64::regs_pane(ui, l) });
    });
    if !l.dbg.hide_c {
        egui::SidePanel::right("cpu-c").resizable(true).default_width(340.0).frame(egui::Frame::NONE).show_inside(ui, |ui| {
            let xp = super::x64::xpal(ui.ctx()); ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
            ui.set_clip_rect(ui.max_rect()); c_pane(ui, l)
        });
    }
    egui::TopBottomPanel::bottom("cpu-info").resizable(true).default_height(64.0).frame(egui::Frame::NONE).show_inside(ui, |ui| { ui.set_clip_rect(ui.max_rect()); super::x64::info_box(ui, l) });
    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| { ui.set_clip_rect(ui.max_rect()); super::x64::disasm_pane(ui, l) });
}

/// The C pane: the decompiled function with breakpoints on lines, the current line, and inside it the piece the current
/// instruction computes. Clicking a line selects its instruction in the disassembly (and the other way round).
fn c_pane(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    let Some(d) = l.dbg.dec.clone() else {
        ui.strong("C");
        if let Some((_, m, secs)) = &l.dbg.dec_pending {
            ui.horizontal(|ui| { ui.spinner(); ui.label(format!("Decompiling{}... {secs} s", if m.is_empty() { String::new() } else { format!(" in {m}") })); });
            ui.label(RichText::new("The first decompile in a module builds its index (a large game: a minute or more); after that it is quick.").color(p.muted).size(11.5));
        } else {
            match &l.dbg.dec_fail { Some((_, e)) => { ui.colored_label(p.bad, format!("No decompile here: {e}")); } None => { ui.label(RichText::new("Select an instruction to decompile its function.").color(p.muted)); } }
        }
        return;
    };
    ui.horizontal(|ui| {
        ui.strong(&d.name);
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("Click the gutter: a breakpoint on the line's instruction (a dot shows lines with one).\nThe arrow marks the current line; the box inside it, the piece the current instruction computes.\nF7 / F8 step one instruction (one piece), Shift+F8 the whole line. Click a line: its instruction in the disassembly.");
    });
    let mono = egui::FontId::monospace(13.0);
    let cw = ui.fonts(|f| f.glyph_width(&mono, 'M'));
    let rh = 18.0;
    let stopped = l.dbg.state == "stopped";
    let rip = l.dbg.rip;
    let rip_line = if stopped && d.contains(rip) { d.line_of(rip) } else { None };
    let rip_span = rip_line.and_then(|li| d.lm.lines.get(li)).and_then(|ml| ml.spans.iter().filter(|s| s.2 == d.rva(rip)).max_by_key(|s| s.1 - s.0).copied());
    let sel_line = l.dbg.sel.filter(|a| d.contains(*a)).and_then(|a| d.line_of(a));
    let bp_lines: std::collections::HashMap<usize, bool> = l.dbg.bps.iter().filter(|b| d.contains(b.addr) && (b.kind == "sw" || b.kind == "hw"))
        .filter_map(|b| d.lm.rev.get(&d.rva(b.addr)).map(|e| (e.primary, b.enabled))).collect();
    let mut click_gutter: Option<usize> = None;
    let mut click_line: Option<usize> = None;
    let mut ctx_act: Option<(usize, &'static str)> = None;
    let scroll = l.dbg.c_scroll.take();
    // Syntax highlighting reuses the static C view's lexer + palette (crate::model::lex + Pal::kind). An empty
    // Symbols is enough for colour (click-to-navigate targets are the only thing it adds, which this pane does
    // via the line click below instead).
    let empty_names = std::collections::HashMap::new();
    let sym = crate::model::lex::Symbols { image_base: 0, names: &empty_names, image_size: 0, lib_rvas: None };
    // vertical only: following the current line must never scroll the gutter (breakpoint dots) out of view
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        for (i, ml) in d.lm.lines.iter().enumerate() {
            // --- lay the line out, wrapping at the panel edge (D4) ---------------------------------------
            // The pseudo-C is ASCII, so a byte column, a char index and a visual column are the same width (`cw`).
            // Columns map 1:1 to `ml.text` bytes, which is what the rip-execution spans (c0,c1) are measured in.
            let lx = crate::model::lex::lex_line(&ml.text, &sym);
            let chars: Vec<char> = ml.text.chars().collect();
            let n = chars.len();
            // colour per source column: leading indent is blank, then each token paints its own run
            let mut kinds = vec![crate::model::lex::Kind::Space; n];
            { let mut col = lx.indent; for t in &lx.toks { let w = t.text.chars().count(); for k in col..(col + w).min(n) { kinds[k] = t.kind; } col += w; } }
            let avail_w = ui.available_width();
            let text_w = (avail_w - 34.0).max(cw * 8.0);
            let cols = (text_w / cw).floor() as usize;
            // honour "don't squeeze absurdly small panels": only wrap at a reasonable width, and only when the line
            // actually overflows. `hang` indents continuation rows under the statement so wrapped code stays readable.
            let do_wrap = cols >= 24 && n > cols;
            let hang = if do_wrap { (lx.indent + 2).min(cols.saturating_sub(8)) } else { 0 };
            // map[j] = (visual row, visual column) of source column j; `rows[r]` = (xindent cols, first src col, len)
            let mut map = vec![(0usize, 0usize); n];
            let mut rows: Vec<(usize, usize, usize)> = vec![];
            if !do_wrap {
                for j in 0..n { map[j] = (0, j); }
                rows.push((0, 0, n));
            } else {
                let mut j = 0usize;
                while j < n {
                    let xind = if rows.is_empty() { 0 } else { hang };
                    let avail = cols.saturating_sub(xind).max(1);
                    let mut take = avail.min(n - j);
                    if j + take < n {                                   // more to come: prefer a word (space) break
                        if let Some(sp) = (j..j + take).rev().find(|&k| chars[k] == ' ') { if sp > j { take = sp - j + 1; } }
                    }
                    for (vc, k) in (j..j + take).enumerate() { map[k] = (rows.len(), xind + vc); }
                    rows.push((xind, j, take));
                    j += take;
                }
            }
            let nrows = rows.len().max(1);
            let (rect, resp) = ui.allocate_exact_size(egui::vec2(avail_w, rh * nrows as f32), egui::Sense::click());
            if scroll == Some(i) { ui.scroll_to_rect(rect, Some(egui::Align::Center)); }
            if sel_line == Some(i) { ui.painter().rect_filled(rect, 0.0, p.sel_bg); }
            let x0 = rect.left() + 34.0;
            let row_y = |r: usize| rect.top() + rh * (r as f32 + 0.5);
            let y = row_y(0);
            if rip_line == Some(i) {
                ui.painter().rect_filled(rect, 0.0, Color32::from_rgba_unmultiplied(230, 170, 60, 40));
                let (c0, c1) = rip_span.map(|s| (s.0.min(n), s.1.min(n))).unwrap_or((n - ml.text.trim_start().len().min(n), n));
                // the executing piece may wrap across visual rows: box its slice on each row it touches
                for (r, &(_, start, len)) in rows.iter().enumerate() {
                    let lo = c0.max(start); let hi = c1.min(start + len);
                    if lo < hi {
                        let (lx0, lx1) = (x0 + map[lo].1 as f32 * cw, x0 + (map[hi - 1].1 + 1) as f32 * cw);
                        let rr = egui::Rect::from_min_max(egui::pos2(lx0 - 1.0, rect.top() + rh * r as f32 + 1.0), egui::pos2(lx1 + 1.0, rect.top() + rh * (r as f32 + 1.0) - 1.0));
                        ui.painter().rect_filled(rr, 2.0, Color32::from_rgba_unmultiplied(230, 170, 60, 110));
                        ui.painter().rect_stroke(rr, 2.0, egui::Stroke::new(1.0, Color32::from_rgb(230, 170, 60)), egui::StrokeKind::Inside);
                    }
                }
            }
            let dot = egui::Rect::from_center_size(egui::pos2(rect.left() + 9.0, y), egui::vec2(14.0, 14.0));
            if let Some(en) = bp_lines.get(&i) { ui.painter().circle_filled(dot.center(), 5.0, if *en { Color32::from_rgb(220, 60, 60) } else { p.muted }); }
            else if !ml.insns.is_empty() && resp.hovered() { ui.painter().circle_stroke(dot.center(), 4.5, egui::Stroke::new(1.0, p.muted)); }
            if rip_line == Some(i) { ui.painter().text(egui::pos2(rect.left() + 18.0, y), egui::Align2::LEFT_CENTER, ">", mono.clone(), Color32::from_rgb(230, 170, 60)); }
            // Syntax-highlighted tokens (a line with no instructions stays dimmed, as before), painted per visual row
            // in runs of one colour. Spaces paint nothing.
            let dim = ml.insns.is_empty();
            for &(xind, start, len) in &rows {
                if len == 0 { continue; }                   // a blank/structural line has nothing to paint (and no map entry)
                let ry = row_y(map[start].0);
                let mut k = start;
                while k < start + len {
                    let kind = kinds[k];
                    let mut e = k; while e < start + len && kinds[e] == kind { e += 1; }
                    if kind != crate::model::lex::Kind::Space {
                        let run: String = chars[k..e].iter().collect();
                        ui.painter().text(egui::pos2(x0 + (xind + (k - start)) as f32 * cw, ry), egui::Align2::LEFT_CENTER, &run, mono.clone(), if dim { p.muted } else { p.kind(kind) });
                    }
                    k = e;
                }
            }
            // the variable under the pointer, with its value now
            let resp = match resp.hover_pos().filter(|_| stopped && !l.dbg.locals.is_empty()).and_then(|pp| {
                let (xind, start, len) = *rows.get(((pp.y - rect.top()) / rh) as usize)?;
                let k = (((pp.x - x0) / cw).floor() as i64) - xind as i64;
                if k < 0 || k as usize >= len { return None; }
                let (long, word) = super::locals::name_at(&chars, start + k as usize)?;
                l.dbg.locals.iter().find(|v| v.name == long).or_else(|| l.dbg.locals.iter().find(|v| v.name == word)).map(super::locals::tip)
            }) { Some(t) => resp.on_hover_text_at_pointer(t), None => resp };
            if resp.clicked() {
                if resp.interact_pointer_pos().map(|pp| pp.x < rect.left() + 26.0 && pp.y < rect.top() + rh).unwrap_or(false) { click_gutter = Some(i); } else { click_line = Some(i); }
            }
            resp.context_menu(|ui| {
                if !ml.insns.is_empty() {
                    if ui.button("Toggle breakpoint on this line").clicked() { ctx_act = Some((i, "toggle")); ui.close_menu(); }
                    if ui.button("Breakpoint on this line...").clicked() { ctx_act = Some((i, "form")); ui.close_menu(); }
                    if stopped && ui.button("Run to this line").clicked() { ctx_act = Some((i, "run")); ui.close_menu(); }
                    if stopped && l.dbg.rec.pos > 0 && ui.button("Run back to this line").clicked() { ctx_act = Some((i, "back")); ui.close_menu(); }
                    if ui.button("Show in the disassembly").clicked() { ctx_act = Some((i, "show")); ui.close_menu(); }
                }
                if ui.button("Copy line").clicked() { ui.ctx().copy_text(ml.text.trim().to_string()); ui.close_menu(); }
            });
        }
    });
    let primary = |i: usize| d.lm.lines.get(i).and_then(|ml| ml.primary.or_else(|| ml.insns.first().copied())).map(|r| d.live(r));
    if let Some(i) = click_gutter { l.toggle_line_bp(i); }
    if let Some(i) = click_line { if let Some(a) = primary(i) { l.dbg.sel = Some(a); if !l.dbg.insns.iter().any(|x| x.addr == a) { l.dbg.follow = false; l.disasm_at(a, 8); } } }
    if let Some((i, what)) = ctx_act {
        if let Some(a) = primary(i) {
            match what {
                "toggle" => l.toggle_line_bp(i),
                "form" => l.dbg.form = Some(BpForm::new(format!("0x{a:X}"), "sw")),
                "run" => { l.dbg.sel = Some(a); l.run_ctl("to"); }
                "back" => { l.dbg.sel = Some(a); l.rec_back("to"); }
                _ => { l.dbg.sel = Some(a); l.dbg.follow = false; l.disasm_at(a, 8); }
            }
        }
    }
}

pub fn bps_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if !l.dbg.attached { ui.label(RichText::new("Attach the debugger (toolbar) to set breakpoints.").color(p.muted)); return; }
    ui.horizontal(|ui| {
        if ui.button("New breakpoint...").clicked() { l.dbg.form = Some(BpForm::new(l.dbg.sel.map(|a| format!("0x{a:X}")).unwrap_or_default(), "sw")); }
        ui.label(RichText::new("Everything (condition, log text, action) is set before a breakpoint is armed.").color(p.muted).size(11.5));
    });
    let rows = l.dbg.bps.clone();
    let mut act: Option<(String, BpRow)> = None;
    egui_extras::TableBuilder::new(ui).striped(true).resizable(true)
        .column(egui_extras::Column::exact(28.0)).column(egui_extras::Column::exact(36.0)).column(egui_extras::Column::initial(70.0)).column(egui_extras::Column::initial(220.0))
        .column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::initial(70.0)).column(egui_extras::Column::initial(60.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["", "#", "Kind", "Address", "Condition", "Log", "Action", "Hits", ""] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let b = &rows[row.index()];
                row.col(|ui| { let mut on = b.enabled; if ui.checkbox(&mut on, "").changed() { act = Some(("enable".into(), BpRow { enabled: on, ..b.clone() })); } });
                row.col(|ui| { ui.label(b.id.to_string()); });
                row.col(|ui| { ui.label(match b.kind.as_str() { "sw" => "software".to_string(), "hw" => "hw exec".to_string(), "write" => format!("write {}", b.size), "access" => format!("access {}", b.size), k => k.to_string() }); });
                row.col(|ui| { if ui.link(RichText::new(l.pretty_addr(&format!("0x{:X}", b.addr))).monospace()).clicked() { act = Some(("goto".into(), b.clone())); } });
                row.col(|ui| { ui.label(RichText::new(&b.cond).monospace()); });
                row.col(|ui| { ui.label(RichText::new(&b.log).monospace()); });
                row.col(|ui| { ui.label(format!("{}{}", b.action, if b.oneshot { ", once" } else { "" })); });
                row.col(|ui| { ui.label(b.hits.to_string()); });
                row.col(|ui| {
                    ui.horizontal(|ui| {
                        if ui.small_button("Edit").clicked() { act = Some(("edit".into(), b.clone())); }
                        if ui.small_button("Remove").clicked() { act = Some(("remove".into(), b.clone())); }
                        if (b.kind == "write" || b.kind == "access") && ui.small_button("Accessors").clicked() { act = Some(("watch".into(), b.clone())); }
                        if !b.note.is_empty() { ui.colored_label(p.bad, &b.note); } else if !b.armed && b.enabled { ui.colored_label(p.bad, "not armed"); }
                    });
                });
            });
        });
    if let Some((what, b)) = act {
        match what.as_str() {
            "enable" => { l.call("bp_enable", json!({ "bp": b.id, "on": b.enabled })); l.dbg_poll(true); }
            "remove" => { l.call("bp_remove", json!({ "bp": b.id })); l.dbg.watch.retain(|w| w.0 != b.id); l.dbg_poll(true); }
            "goto" => { l.dbg.follow = false; l.disasm_at(b.addr, 8); l.dbg.sel = Some(b.addr); l.tab = Tab::Cpu; }
            "watch" => { if !l.dbg.watch.iter().any(|w| w.0 == b.id) { l.dbg.watch.push((b.id, format!("Accessors of breakpoint {}", b.id))); } }
            _ => {
                l.dbg.form = Some(BpForm { editing: Some(b.id), kind: b.kind.clone(), addr: if b.expr.is_empty() { format!("0x{:X}", b.addr) } else { b.expr.clone() }, size: b.size.to_string(),
                                           cond: b.cond.clone(), log: b.log.clone(), action: b.action.clone(), oneshot: b.oneshot, enabled: b.enabled, error: String::new() });
            }
        }
    }
}

pub fn patches_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        if ui.add_enabled(!l.dbg.patches.is_empty(), egui::Button::new("Undo all")).clicked() {
            if l.call("patch_undo_all", json!({})).is_some() { l.toast("Every patch undone"); }
            l.load_patches(); l.disasm_refresh();
        }
        if ui.add_enabled(!l.dbg.patches.is_empty(), egui::Button::new("Save patched file...")).on_hover_text("A copy of a module's file with the patches inside it applied (the running program is not touched)").clicked() {
            let module = l.dbg.patches.first().map(|pt| l.pretty_addr(&format!("0x{:X}", pt.addr))).and_then(|s| s.split('+').next().map(String::from)).unwrap_or_default();
            if let Some(f) = rfd::FileDialog::new().set_file_name(format!("{}", module.replace(".exe", "-patched.exe").replace(".dll", "-patched.dll"))).save_file() {
                match l.call("save_patched", json!({ "module": module, "path": f.to_string_lossy() })) {
                    Some(v) => { let msg = format!("Wrote {} ({} patch(es) applied, {} outside the file's data)", f.display(), v["applied"], v["skipped"]); l.toast(msg); }
                    None => {}
                }
            }
        }
        ui.label(RichText::new("Every byte written with Assemble (Space). Undo puts the original bytes back.").color(p.muted).size(11.5));
    });
    let rows = l.dbg.patches.clone();
    let mut undo: Option<i64> = None;
    let mut go: Option<u64> = None;
    egui_extras::TableBuilder::new(ui).striped(true).resizable(true)
        .column(egui_extras::Column::initial(200.0)).column(egui_extras::Column::exact(50.0)).column(egui_extras::Column::initial(220.0)).column(egui_extras::Column::initial(220.0)).column(egui_extras::Column::initial(260.0)).column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Address", "Bytes", "Original", "Now", "Assembled from", ""] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(22.0, rows.len(), |mut row| {
                let pt = &rows[row.index()];
                row.col(|ui| { if ui.link(RichText::new(l.pretty_addr(&format!("0x{:X}", pt.addr))).monospace()).clicked() { go = Some(pt.addr); } });
                row.col(|ui| { ui.label(pt.size.to_string()); });
                row.col(|ui| { ui.label(RichText::new(&pt.orig).monospace().color(p.muted)); });
                row.col(|ui| { ui.label(RichText::new(&pt.now).monospace().color(Color32::from_rgb(230, 80, 80))); });
                row.col(|ui| { ui.label(RichText::new(&pt.text).monospace()); });
                row.col(|ui| { if ui.small_button("Undo").clicked() { undo = Some(pt.id); } });
            });
        });
    if let Some(id) = undo {
        let saved = std::mem::take(&mut l.error);
        if l.call("patch_undo", json!({ "patch": id })).is_none() { let e = std::mem::take(&mut l.error); l.error = e; } else { l.error = saved; }
        l.load_patches(); l.disasm_refresh();
    }
    if let Some(a) = go { l.dbg.follow = false; l.disasm_at(a, 8); l.dbg.sel = Some(a); l.tab = Tab::Cpu; }
}

pub fn log_tab(ui: &mut egui::Ui, l: &mut Live) {
    let xp = super::x64::xpal(ui.ctx());
    ui.horizontal(|ui| {
        if ui.button("Clear").clicked() { l.dbg.log.clear(); }
        if ui.button("Copy all").clicked() { ui.ctx().copy_text(l.dbg.log.join("\n")); }
        ui.label(RichText::new("Commands and expressions go in the command line at the bottom (Ctrl+Enter). Numbers are hex, .10 is decimal; [x] reads a qword, dword:[x] a dword.").size(11.5));
    });
    ui.painter().rect_filled(ui.available_rect_before_wrap(), 0.0, xp.bg);
    egui::ScrollArea::vertical().stick_to_bottom(true).auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for line in &l.dbg.log {
            let col = if line.starts_with("> ") { xp.addr } else if line.starts_with("Invalid") || line.starts_with("Error") { xp.label } else { xp.text };
            ui.label(RichText::new(line).font(super::x64::mono()).color(col));
        }
    });
}

/// The breakpoint dialog and the "what writes / accesses" windows (over every tab).
pub fn windows(ctx: &Context, l: &mut Live) {
    let p = pal(ctx);
    l.asm_preview();
    if let Some(mut d) = l.dbg.asm.take() {
        let mut keep = true;
        let mut commit = false;
        let addr_txt = l.pretty_addr(&format!("0x{:X}", d.addr));
        egui::Window::new(format!("Assemble at {addr_txt}")).collapsible(false).default_width(560.0).show(ctx, |ui| {
            ui.label(RichText::new("x64dbg / Cheat Engine syntax: numbers are hex (#100 is decimal), names work anywhere (jmp game.exe+1234), ';' separates instructions.").color(p.muted).size(11.5));
            let r = ui.add(egui::TextEdit::singleline(&mut d.text).desired_width(520.0).font(egui::TextStyle::Monospace));
            r.request_focus();
            if ui.input(|i| i.key_pressed(Key::Enter)) && d.error.is_empty() && !d.preview.is_empty() { commit = true; }
            if !d.error.is_empty() { ui.colored_label(p.bad, &d.error); }
            else if !d.preview.is_empty() {
                let n = d.preview.len() / 2;
                ui.label(RichText::new(format!("{}  ({n} byte(s); overwrites {} byte(s) of instructions{})", d.preview, d.covers,
                    if d.nop_fill && d.covers > n { format!(", {} nop", d.covers - n) } else { String::new() })).monospace());
            }
            ui.checkbox(&mut d.nop_fill, "Fill with NOPs (no half instruction left behind)");
            ui.horizontal(|ui| {
                if ui.add_enabled(d.error.is_empty() && !d.preview.is_empty(), crate::ui::widgets::primary(ui.ctx(), "Patch")).clicked() { commit = true; }
                if ui.button("Cancel").clicked() { keep = false; }
            });
        });
        if ctx.input(|i| i.key_pressed(Key::Escape)) { keep = false; }
        if keep { l.dbg.asm = Some(d); }
        if commit { l.asm_commit(); }
    }
    if let Some(pending) = l.dbg.attach_prompt.clone() {
        let mut act: Option<bool> = None;   // Some(true) = attach and set; Some(false) = cancel
        egui::Window::new("Attach the debugger?").collapsible(false).resizable(false).show(ctx, |ui| {
            ui.label("The debugger isn't attached to the target process.");
            ui.label("Attach it now and set this breakpoint?");
            ui.add_space(6.0);
            ui.horizontal(|ui| {
                if ui.button("Attach and set breakpoint").clicked() { act = Some(true); }
                if ui.button("Cancel").clicked() { act = Some(false); }
            });
        });
        if ctx.input(|i| i.key_pressed(Key::Escape)) { act = Some(false); }
        match act {
            Some(true) => {
                l.dbg.attach_prompt = None;
                l.dbg_attach();
                if l.dbg.attached {
                    match pending { PendingBp::Line(li) => l.toggle_line_bp(li), PendingBp::Addr(a) => l.toggle_bp(a) }
                }
            }
            Some(false) => l.dbg.attach_prompt = None,
            None => {}
        }
    }
    if let Some(mut f) = l.dbg.form.take() {
        let mut keep = true;
        let mut submit = false;
        egui::Window::new(if f.editing.is_some() { "Edit breakpoint" } else { "New breakpoint" }).collapsible(false).default_width(520.0).show(ctx, |ui| {
            egui::Grid::new("bpf").num_columns(2).spacing([8.0, 6.0]).show(ui, |ui| {
                ui.label("Kind:");
                ui.horizontal(|ui| {
                    for (k, n) in [("sw", "Software"), ("hw", "Hardware execute"), ("write", "On write"), ("access", "On access")] { ui.radio_value(&mut f.kind, k.to_string(), n); }
                });
                ui.end_row();
                ui.label("Address:");
                if ui.add(egui::TextEdit::singleline(&mut f.addr).desired_width(320.0).font(egui::TextStyle::Monospace).hint_text("game.exe+1234, 0x140001000, [rcx+8]")).changed() { f.error.clear(); }
                ui.end_row();
                if f.kind == "write" || f.kind == "access" {
                    ui.label("Size:");
                    ui.horizontal(|ui| { for s in ["1", "2", "4", "8"] { ui.radio_value(&mut f.size, s.to_string(), s); } });
                    ui.end_row();
                }
                ui.label("Condition:");
                ui.add(egui::TextEdit::singleline(&mut f.cond).desired_width(320.0).font(egui::TextStyle::Monospace).hint_text("empty = always;  rcx == 10 && dword:[rdx+8] > .5"));
                ui.end_row();
                ui.label("Log text:");
                if ui.add(egui::TextEdit::singleline(&mut f.log).desired_width(320.0).font(egui::TextStyle::Monospace).hint_text("hit: rcx={rcx} name={[rdx]}")).changed() { f.error.clear(); }
                ui.end_row();
                ui.label("When it hits:");
                ui.horizontal(|ui| {
                    ui.radio_value(&mut f.action, "break".to_string(), "Break (stop every thread)");
                    ui.radio_value(&mut f.action, "log".to_string(), "Log and go on");
                    ui.radio_value(&mut f.action, "count".to_string(), "Count and go on");
                });
                ui.end_row();
                ui.label("");
                ui.horizontal(|ui| { ui.checkbox(&mut f.oneshot, "Only once"); ui.checkbox(&mut f.enabled, "Enabled"); });
                ui.end_row();
            });
            ui.label(RichText::new("The condition and the log text are checked before anything is armed; numbers are hex, .10 is decimal.").color(p.muted).size(11.5));
            if !f.error.is_empty() { ui.colored_label(p.bad, &f.error); }
            ui.horizontal(|ui| {
                if ui.add(crate::ui::widgets::primary(ui.ctx(), if f.editing.is_some() { "Apply" } else { "Set breakpoint" })).clicked() { submit = true; }
                if ui.button("Cancel").clicked() { keep = false; }
            });
        });
        if keep { l.dbg.form = Some(f); }
        if submit { l.submit_bp(); }
    }
    for (id, title) in l.dbg.watch.clone() {
        let mut open = true;
        let rows = l.dbg.accessors.get(&id).cloned().unwrap_or_default();
        let mut go: Option<u64> = None;
        egui::Window::new(&title).id(egui::Id::new(("watch", id))).open(&mut open).default_width(620.0).show(ctx, |ui| {
            ui.label(RichText::new("Each instruction that touched the address, with how often (the registers of its last hit on hover). Double-click: show it in the CPU view.").color(p.muted).size(11.5));
            egui_extras::TableBuilder::new(ui).striped(true).sense(egui::Sense::click())
                .column(egui_extras::Column::exact(70.0)).column(egui_extras::Column::initial(220.0)).column(egui_extras::Column::remainder())
                .header(20.0, |mut h| { for t in ["Count", "Instruction at", "Instruction"] { h.col(|ui| { ui.strong(t); }); } })
                .body(|body| {
                    body.rows(20.0, rows.len(), |mut row| {
                        let (a, c, t, regs) = &rows[row.index()];
                        row.col(|ui| { ui.label(c.to_string()); });
                        row.col(|ui| { ui.label(RichText::new(l.pretty_addr(&format!("0x{a:X}"))).monospace()); });
                        row.col(|ui| { ui.label(RichText::new(t).monospace()).on_hover_text(regs); });
                        if row.response().double_clicked() { go = Some(*a); }
                    });
                });
        });
        if let Some(a) = go { l.dbg.follow = false; l.disasm_at(a, 8); l.dbg.sel = Some(a); l.tab = Tab::Cpu; }
        if !open {
            l.dbg.watch.retain(|w| w.0 != id);
            l.call("bp_remove", json!({ "bp": id }));
            l.dbg_poll(true);
        }
    }
}

/// x64dbg's info line for the selected instruction: its address in every form, and (stopped at it) what its memory
/// operands point at and hold.
/// The info box's text for the selected instruction: its address in every form, and (at RIP) each memory operand's
/// address and value. Worked out once per (selection, rip, state).
pub fn info_compute(l: &mut Live, a: u64, ins: &Insn) {
    let key = (a, l.dbg.rip, l.dbg.state.clone());
    if l.dbg.info_for == key { return; }
    l.dbg.info_for = key;
    let mut parts: Vec<String> = vec![];
    if l.dbg.attached && l.dbg.state == "stopped" && a == l.dbg.rip {
        for op in ins.ops.split(", ") {
            let (Some(lb), Some(rb)) = (op.find('['), op.rfind(']')) else { continue };
            let inner = &op[lb + 1..rb];
            let size = if op.starts_with("byte") { "byte" } else if op.starts_with("word") { "word" } else if op.starts_with("dword") { "dword" } else { "qword" };
            let ea = if inner.contains("rip") { if ins.target != 0 { Some(ins.target) } else { None } }
                     else { let saved = std::mem::take(&mut l.error); let r = l.call("dbg_eval", json!({ "expr": inner })).map(|v| hexv(&v["value"])); l.error = saved; r };
            let Some(ea) = ea else { continue };
            let saved = std::mem::take(&mut l.error);
            let val = l.call("dbg_eval", json!({ "expr": format!("{size}:[0x{ea:X}]") })).and_then(|v| v["value"].as_str().map(String::from));
            l.error = saved;
            parts.push(format!("{op}=[{}]={}", l.show_addr(ea), val.unwrap_or_else(|| "???".into()).trim_start_matches("0x")));
        }
    }
    let forms = l.addr_forms(a).into_iter().map(|(k, t)| format!("{}: {t}", match k { "Module+offset" => "", "Live address" => "live", "Static VA (IDA / ReverseMe)" => "static", _ => "rva" })).map(|s| s.trim_start_matches(": ").to_string()).collect::<Vec<_>>().join("   ");
    l.dbg.info_text = (forms, parts.join("   "));
}
