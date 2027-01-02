//! reverseme-live's state and the operations behind its panels (drawn in live/view.rs). Everything that touches the
//! target goes through `Client` (the live server); this keeps what the user sees: the process, the scan form, the
//! current page of results, the address list (Cheat Engine's "cheat table") and the memory view.
use super::client::Client;
use serde::{Deserialize, Serialize};
use serde_json::{json, Value};
use std::time::{Duration, Instant};

pub const TYPES: [(&str, &str); 9] = [("byte", "Byte"), ("2bytes", "2 Bytes"), ("4bytes", "4 Bytes"), ("8bytes", "8 Bytes"), ("float", "Float"),
    ("double", "Double"), ("string", "String"), ("wstring", "String (UTF-16)"), ("aob", "Array of bytes")];
pub const FIRST_MODES: [(&str, &str); 5] = [("exact", "Exact value"), ("bigger", "Bigger than..."), ("smaller", "Smaller than..."), ("between", "Value between..."), ("unknown", "Unknown initial value")];
pub const NEXT_MODES: [(&str, &str); 10] = [("exact", "Exact value"), ("bigger", "Bigger than..."), ("smaller", "Smaller than..."), ("between", "Value between..."),
    ("increased", "Increased value"), ("increased_by", "Increased value by..."), ("decreased", "Decreased value"), ("decreased_by", "Decreased value by..."),
    ("changed", "Changed value"), ("unchanged", "Unchanged value")];

pub fn type_label(k: &str) -> &'static str { TYPES.iter().find(|t| t.0 == k).map(|t| t.1).unwrap_or("4 Bytes") }
pub fn needs_value(mode: &str) -> bool { !matches!(mode, "unknown" | "increased" | "decreased" | "changed" | "unchanged") }

/// One row of the address list: what Cheat Engine calls a memory record.
#[derive(Clone, Debug, Default, Serialize, Deserialize)]
pub struct Entry {
    pub description: String,
    /// An address expression the server resolves: 0x1400080A0, game.exe+80A0, [[game.exe+10]+8]+4.
    pub addr: String,
    #[serde(rename = "type")]
    pub ty: String,
    /// Bytes for string / array-of-bytes entries.
    #[serde(default)]
    pub len: u32,
    /// Frozen: the server keeps writing `freeze_value`.
    #[serde(default)]
    pub active: bool,
    #[serde(default)]
    pub freeze_value: String,
    #[serde(skip)]
    pub value: String,
    #[serde(skip)]
    pub resolved: String,
    #[serde(skip)]
    pub id: u64,
    /// A Cheat Engine auto-assembler script ([ENABLE] / [DISABLE]); non-empty makes this a script entry, and
    /// `active` means enabled. Never enabled again by loading a table: running code is the user's call.
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub script: String,
    /// The server's id for this script while it is enabled (0 = off).
    #[serde(skip)]
    pub script_id: i64,
    /// A group header (no address): the entries after it with a larger depth are its children.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub group: bool,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub depth: u8,
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub collapsed: bool,
    /// Show the value in hex.
    #[serde(default, skip_serializing_if = "std::ops::Not::not")]
    pub hex: bool,
}
fn is_zero(v: &u8) -> bool { *v == 0 }

impl Entry {
    pub fn is_script(&self) -> bool { !self.script.is_empty() }
    /// Has a value to read (not a script, not a group header).
    pub fn is_value(&self) -> bool { !self.is_script() && !self.group }
}

#[derive(Default, Serialize, Deserialize)]
#[serde(default)]
pub struct LiveSettings {
    pub reverseme_path: String,
    /// The last "Launch" form: the program, its arguments, WINEPREFIX (empty: none), whether to start it with wine.
    pub launch_exe: String,
    pub launch_args: String,
    pub launch_prefix: String,
    pub launch_wine: bool,
    /// Launch under the debugger from the first instruction; and stop at the program's entry point.
    pub launch_debug: bool,
    pub launch_break_entry: bool,
    /// Break when a module loads: "" never, "*" any, else a part of its name.
    pub break_on_load: String,
    /// How address columns read: "module" (default), "live", "static" (live/addr.rs).
    pub addr_style: String,
    pub last_table: String,
    pub font_size: f32,
    /// Exception code (8 hex digits) -> "break" | "log" | "ignore" (live/exceptions.rs); applied when the debugger attaches.
    pub exc_rules: std::collections::BTreeMap<String, String>,
    /// Let an unhandled exception through without stopping (default: stop).
    pub exc_pass_unhandled: bool,
    /// "light" (x64dbg's default colours; also when empty) or "dark".
    pub theme: String,
}

impl LiveSettings {
    fn path() -> std::path::PathBuf { crate::settings::config_dir_default().join("live.json") }
    pub fn load() -> LiveSettings {
        let mut s: LiveSettings = std::fs::read_to_string(Self::path()).ok().and_then(|t| serde_json::from_str(&t).ok()).unwrap_or_default();
        if s.font_size < 8.0 { s.font_size = 13.0; }
        if s.launch_prefix.is_empty() && s.launch_exe.is_empty() { s.launch_wine = !cfg!(windows); }
        s
    }
    pub fn save(&self) {
        let _ = std::fs::create_dir_all(Self::path().parent().unwrap());
        if let Ok(t) = serde_json::to_string_pretty(self) { let _ = std::fs::write(Self::path(), t); }
    }
}

#[derive(Default)]
pub struct ScanForm {
    pub value: String,
    pub value2: String,
    pub hex: bool,
    pub ty: String,
    pub mode: String,
    pub writable_only: bool,
    pub fast: bool,
}

#[derive(Clone, Default)]
pub struct ResultRow { pub addr: String, pub value: String, pub prev: String }

#[derive(Default)]
pub struct ScanState {
    /// A scan is running on the server.
    pub running: bool,
    pub done: u64,
    pub total: u64,
    pub count: u64,
    /// The first scan has been made (the buttons switch to Next scan / New scan).
    pub started: bool,
    pub can_undo: bool,
    pub ty: String,
    pub error: String,
    pub rows: Vec<ResultRow>,
    pub page: usize,
    pub selected: Option<usize>,
}

pub struct MemView {
    pub open: bool,
    pub addr_text: String,
    pub addr: u64,
    pub bytes: Vec<u8>,
    pub prev: Vec<u8>,
    pub changed_at: Vec<Option<Instant>>,
    pub edit: Option<(usize, String)>,
    pub error: String,
}

pub struct Live {
    pub settings: LiveSettings,
    pub client: Option<Client>,
    pub error: String,
    pub toast: Option<(String, Instant)>,
    pub pid: Option<i64>,
    pub proc_name: String,
    pub modules: Vec<(String, u64, u64)>,
    pub show_procs: bool,
    pub procs: Vec<(i64, String, String)>,
    pub proc_filter: String,
    pub show_launch: bool,
    pub form: ScanForm,
    pub scan: ScanState,
    pub entries: Vec<Entry>,
    pub next_id: u64,
    pub entry_sel: Option<usize>,
    /// Entry indices of the value rows currently drawn on screen — the only ones whose values are re-read each
    /// tick. A big Cheat Engine table (MCC_COMBINED: ~2500 pointer-chain entries) froze the UI when every tick
    /// read them all synchronously; Cheat Engine itself only refreshes visible rows.
    pub onscreen_value: Vec<usize>,
    pub editing: Option<(usize, String, String)>,   // (row, column, text)
    pub add_dialog: Option<Entry>,
    pub mem: MemView,
    last_refresh: Instant,
    pub table_path: String,
    pub dirty: bool,
    /// Launched, waiting for the process: (name, launcher pid, when).
    pub pending: Option<(String, i64, Instant)>,
    pub test: bool,
    /// The debugger (live/cpu.rs) and which main tab shows.
    pub dbg: super::cpu::DbgState,
    pub tab: super::cpu::Tab,
    /// The auto-assembler script editor (live/script.rs).
    pub script_dlg: Option<super::script::ScriptDlg>,
    /// Labels / comments / bookmarks (live/notes.rs).
    pub notes: super::notes::NotesState,
    /// Memory map / modules / threads (live/views.rs).
    pub views: super::views::ViewsState,
    /// Each module's preferred image base, from its file (static VAs).
    pub module_pref: std::collections::HashMap<String, u64>,
    /// Modules of the system (Windows / Wine DLLs), lowercase: "run to user code" runs out of them.
    pub module_sys: std::collections::HashSet<String>,
    /// x64dbg's chrome and CPU panes (live/x64.rs).
    pub x: super::x64::XState,
    /// A Cheat Engine table's Lua script, kept to be exported again (not run).
    pub table_lua: String,
    /// The sampling profiler (live/profile.rs): controls, running state, and the folded call tree.
    pub prof: super::profile::ProfileState,
    /// Pointer scan (live/ptrscan.rs) and structure view (live/structs.rs).
    pub ptrs: super::ptrscan::PtrState,
    pub st: super::structs::StructState,
}

pub const PAGE: usize = 200;

impl Live {
    pub fn new() -> Live { Live::new_with(String::new(), false) }

    /// `test`: a self-test run -- the user's saved settings are neither read nor written.
    pub fn new_with(reverseme: String, test: bool) -> Live {
        let mut settings = if test { LiveSettings { font_size: 13.0, ..Default::default() } } else { LiveSettings::load() };
        if !reverseme.is_empty() { settings.reverseme_path = reverseme; }
        let mut l = Live {
            client: None, error: String::new(), toast: None, pid: None, proc_name: String::new(), modules: vec![], show_procs: false, procs: vec![],
            proc_filter: String::new(), show_launch: false,
            form: ScanForm { ty: "4bytes".into(), mode: "exact".into(), writable_only: true, fast: true, ..Default::default() },
            scan: ScanState { ty: "4bytes".into(), ..Default::default() },
            entries: vec![], next_id: 1, entry_sel: None, onscreen_value: vec![], editing: None, add_dialog: None,
            mem: MemView { open: false, addr_text: String::new(), addr: 0, bytes: vec![], prev: vec![], changed_at: vec![], edit: None, error: String::new() },
            last_refresh: Instant::now(), table_path: String::new(), dirty: false, pending: None, test, dbg: Default::default(), tab: Default::default(), settings,
            script_dlg: None, notes: Default::default(), views: Default::default(), module_pref: Default::default(), module_sys: Default::default(), x: Default::default(), table_lua: String::new(),
            prof: Default::default(), ptrs: Default::default(), st: Default::default(),
        };
        l.connect();
        l
    }

    pub fn connect(&mut self) {
        match crate::rm::locate::find(&self.settings.reverseme_path) {
            Some((exe, _)) => match Client::start(exe) {
                Ok(c) => { self.client = Some(c); self.error.clear(); }
                Err(e) => self.error = e,
            },
            None => self.error = "Cannot find the reverseme command line. Set its path (File > Command line...).".into(),
        }
    }

    pub fn save_settings(&self) { if !self.test { self.settings.save(); } }

    pub fn toast(&mut self, t: impl Into<String>) { self.toast = Some((t.into(), Instant::now())); }

    /// The whole answer, failed or not (None: no server; self.error says why).
    pub fn call_any(&mut self, cmd: &str, args: Value) -> Option<Value> {
        let Some(c) = self.client.as_mut() else { self.error = "not connected to the live server".into(); return None };
        match c.call_any(cmd, args) {
            Ok(v) => Some(v),
            Err(e) => { if e == "the live server stopped" { self.client = None; } self.error = e; None }
        }
    }

    pub fn call(&mut self, cmd: &str, args: Value) -> Option<Value> {
        let Some(c) = self.client.as_mut() else { self.error = "not connected to the live server".into(); return None };
        match c.call(cmd, args) {
            Ok(v) => Some(v),
            Err(e) => {
                if e == "the live server stopped" { self.client = None; }   // the transport, not a command that says "stopped"
                self.error = e;
                None
            }
        }
    }

    // ---- processes ---------------------------------------------------------------------------------------------
    pub fn refresh_procs(&mut self) {
        if let Some(v) = self.call("procs", json!({})) {
            self.procs = v["procs"].as_array().map(|a| a.iter().map(|p| (p["pid"].as_i64().unwrap_or(0), p["name"].as_str().unwrap_or("").to_string(), p["cmd"].as_str().unwrap_or("").trim().to_string())).collect()).unwrap_or_default();
        }
    }

    pub fn attach(&mut self, pid: i64, name: String) {
        if self.call("attach", json!({ "pid": pid })).is_some() {
            self.pid = Some(pid);
            self.proc_name = name;
            self.error.clear();
            self.scan = ScanState { ty: self.form.ty.clone(), ..Default::default() };
            self.dbg = Default::default();
            self.notes = Default::default();
            self.views = Default::default();
            self.refresh_modules();
            // a new process: no script of the table is enabled in it (enabling runs code: the user does it)
            for e in self.entries.iter_mut() { e.id = 0; if e.is_script() { e.active = false; e.script_id = 0; } }
            self.reapply_freezes();
            self.toast(format!("Attached to {} ({pid})", self.proc_name));
        }
    }

    pub fn launch(&mut self) {
        let s = &self.settings;
        let mut argv: Vec<String> = vec![];
        let wine = s.launch_wine && !cfg!(windows);
        if wine { argv.push("wine".into()); }
        argv.push(s.launch_exe.clone());
        argv.extend(s.launch_args.split_whitespace().map(String::from));
        let mut env = serde_json::Map::new();
        if !cfg!(windows) {
            if !s.launch_prefix.trim().is_empty() { env.insert("WINEPREFIX".into(), json!(s.launch_prefix.trim())); }
            env.insert("WINEDEBUG".into(), json!("-all"));
        }
        let cwd = std::path::Path::new(&s.launch_exe).parent().map(|p| p.to_string_lossy().into_owned()).unwrap_or_default();
        let name = crate::util::file_name(&s.launch_exe);
        self.save_settings();
        let (debug, at_entry, exe) = (s.launch_debug, s.launch_break_entry, s.launch_exe.clone());
        let Some(v) = self.call("launch", json!({ "argv": argv, "env": Value::Object(env), "cwd": cwd, "debug": debug, "break_at_entry": at_entry, "exe": exe })) else { return };
        let child = v["pid"].as_i64().unwrap_or(0);
        if v["debug"].as_bool() == Some(true) { self.adopt_debugged(child, name, at_entry); return; }
        self.toast(format!("Started {name}; attaching when it is up..."));
        self.pending = Some((name, child, Instant::now()));
    }

    /// After Launch: wine execs into the program (same pid) or starts it as a child -- attach to the first process
    /// with that name started after it (on Windows the process itself: ids there are in no order), once its image is mapped.
    fn poll_pending(&mut self) {
        let Some((name, child, since)) = self.pending.clone() else { return };
        if since.elapsed() > Duration::from_secs(30) { self.pending = None; self.error = format!("{name} did not show up within 30 s (started as pid {child})"); return; }
        if self.last_refresh.elapsed() < Duration::from_millis(400) { return; }
        self.last_refresh = Instant::now();
        self.refresh_procs();
        let lname = name.to_lowercase();
        if let Some((pid, n, _)) = self.procs.iter().find(|(p, n, _)| n.to_lowercase() == lname && if cfg!(windows) { *p == child } else { *p >= child }).cloned() {
            if since.elapsed() < Duration::from_millis(1500) { return; }   // let the loader map the image
            self.pending = None;
            self.attach(pid, n);
        }
    }

    pub fn refresh_modules(&mut self) {
        let list = self.call("modules", json!({})).and_then(|v| v["modules"].as_array().cloned()).unwrap_or_default();
        self.modules = list.iter().map(|m| (m["name"].as_str().unwrap_or("").to_string(), hexv(&m["base"]), hexv(&m["end"]))).collect();
        self.module_pref = list.iter().map(|m| (m["name"].as_str().unwrap_or("").to_string(), hexv(&m["pref"]))).collect();
        self.module_sys = list.iter().filter(|m| {
            let p = m["path"].as_str().unwrap_or("").to_lowercase().replace('\\', "/");
            p.contains("/windows/system32/") || p.contains("/windows/syswow64/") || p.contains("/lib/wine/") || p.contains("/lib64/wine/") || p.contains("/wine/x86_64-windows/")
        }).map(|m| m["name"].as_str().unwrap_or("").to_lowercase()).collect();
    }

    /// Launched under the debugger (the server attached it before its first instruction): the app's state for it.
    fn adopt_debugged(&mut self, pid: i64, name: String, at_entry: bool) {
        self.pid = Some(pid);
        self.proc_name = name.clone();
        self.error.clear();
        self.scan = ScanState { ty: self.form.ty.clone(), ..Default::default() };
        self.dbg = Default::default();
        self.notes = Default::default();
        self.views = Default::default();
        for e in self.entries.iter_mut() { e.id = 0; if e.is_script() { e.active = false; e.script_id = 0; } }
        self.dbg.attached = true; self.dbg.follow = true;
        self.apply_exception_rules();
        self.toast(if at_entry { format!("Started {name} under the debugger: it stops at its entry point") } else { format!("Started {name} under the debugger (saved breakpoints are restored as its modules load)") });
        self.dbg_poll(true);
    }

    // ---- scans --------------------------------------------------------------------------------------------------
    pub fn scan(&mut self, first: bool) {
        let f = &self.form;
        let mut a = json!({ "type": f.ty, "mode": f.mode, "value": f.value.trim(), "value2": f.value2.trim(), "hex": f.hex, "writable": f.writable_only });
        if !f.fast { a["align"] = json!(1); }
        let cmd = if first { "scan_first" } else { "scan_next" };
        if first { self.scan.ty = f.ty.clone(); }
        if self.call(cmd, a).is_some() {
            self.scan.running = true;
            self.scan.started = true;
            self.scan.error.clear();
            self.scan.rows.clear();
            self.scan.page = 0;
            self.scan.selected = None;
        }
    }

    pub fn new_scan(&mut self) {
        let _ = self.call("scan_reset", json!({}));
        self.scan = ScanState { ty: self.form.ty.clone(), ..Default::default() };
        self.form.mode = "exact".into();
    }

    pub fn undo_scan(&mut self) {
        if self.call("scan_undo", json!({})).is_some() { self.poll_scan(); self.load_page(); }
    }

    /// While a scan runs: progress; when it ends: the first page.
    pub fn poll_scan(&mut self) {
        let Some(v) = self.call("scan_status", json!({})) else { return };
        let was = self.scan.running;
        self.scan.running = v["running"].as_bool().unwrap_or(false);
        self.scan.done = v["done"].as_u64().unwrap_or(0);
        self.scan.total = v["total"].as_u64().unwrap_or(0);
        self.scan.count = v["count"].as_u64().unwrap_or(0);
        self.scan.can_undo = v["can_undo"].as_bool().unwrap_or(false);
        self.scan.error = v["error"].as_str().unwrap_or("").to_string();
        if v["snapshot"].as_bool() == Some(true) { self.scan.rows.clear(); }
        if was && !self.scan.running { self.load_page(); }
    }

    pub fn load_page(&mut self) {
        let off = self.scan.page * PAGE;
        if let Some(v) = self.call("results", json!({ "offset": off, "limit": PAGE })) {
            self.scan.rows = v["items"].as_array().map(|a| a.iter().map(|r| ResultRow {
                addr: r["addr"].as_str().unwrap_or("").into(), value: r["value"].as_str().unwrap_or("").into(), prev: r["prev"].as_str().unwrap_or("").into() }).collect()).unwrap_or_default();
        }
    }

    pub fn add_result(&mut self, i: usize) {
        let Some(r) = self.scan.rows.get(i).cloned() else { return };
        let len = if matches!(self.scan.ty.as_str(), "string" | "wstring" | "aob") { (self.form.value.len().max(1) as u32) * if self.scan.ty == "wstring" { 2 } else { 1 } } else { 0 };
        let addr = self.pretty_addr(&r.addr);
        self.entries.push(Entry { description: "No description".into(), addr, ty: self.scan.ty.clone(), len, active: false, freeze_value: String::new(), value: r.value, resolved: r.addr, id: 0, ..Default::default() });
        self.dirty = true;
    }

    /// module+offset when the address is inside a module image (stable across runs), else the absolute address.
    /// An address as the address columns show it (module+offset, live or static VA: the user's choice).
    pub fn pretty_addr(&self, hex: &str) -> String {
        let a = hexv(&json!(hex));
        if a == 0 { return hex.to_string(); }
        self.show_addr(a)
    }

    // ---- the address list ---------------------------------------------------------------------------------------
    /// Re-read every entry's value (and the results page) a few times a second.
    pub fn tick(&mut self) {
        if self.pending.is_some() { self.poll_pending(); }
        if self.client.is_none() || self.pid.is_none() { return; }
        self.dbg_poll(false);
        self.line_step_tick();
        self.dec_poll();
        if self.prof.running { self.profile_tick(); }
        self.ptr_tick();
        self.struct_tick();
        if self.scan.running { self.poll_scan(); }
        if self.views.ref_running { self.refs_poll(); }   // a references search goes on whichever tab is shown
        if self.last_refresh.elapsed() < Duration::from_millis(250) { return; }
        self.last_refresh = Instant::now();
        // Only the value rows currently on screen (recorded by the address-list render). Reading every value
        // entry each tick froze the UI on a big table (MCC_COMBINED: ~2500 pointer-chain entries).
        let rows: Vec<usize> = self.onscreen_value.iter().copied().filter(|&i| i < self.entries.len() && self.entries[i].is_value()).collect();
        if !rows.is_empty() {
            let items: Vec<Value> = rows.iter().map(|&i| { let e = &self.entries[i]; json!({ "addr": e.addr, "type": e.ty, "len": e.len.max(1) }) }).collect();
            if let Some(v) = self.call("values", json!({ "items": items })) {
                if let Some(a) = v["values"].as_array() {
                    for (&i, r) in rows.iter().zip(a.iter()) {
                        let e = &mut self.entries[i];
                        e.value = r["value"].as_str().unwrap_or("??").to_string();
                        e.resolved = r["addr"].as_str().unwrap_or("").to_string();
                    }
                }
            }
        }
        if !self.scan.running && !self.scan.rows.is_empty() { self.load_page(); }
        if self.tab == super::cpu::Tab::Patches || !self.dbg.patches.is_empty() { self.load_patches(); }
        if self.mem.open { self.read_mem(); }
    }

    pub fn set_entry_value(&mut self, i: usize, text: String) {
        let Some(e) = self.entries.get(i).cloned() else { return };
        if !e.is_value() { return; }
        if self.call("set_value", json!({ "addr": e.addr, "type": e.ty, "value": text })).is_some() {
            if e.active { self.entries[i].freeze_value = text; self.freeze(i, true); }
        }
    }

    pub fn freeze(&mut self, i: usize, on: bool) {
        if self.entries[i].is_script() { self.set_script(i, on); return; }
        if self.entries[i].group {   // a group's box: every entry in it
            let kids: Vec<usize> = self.children_of(i);
            for k in kids { if self.entries[k].active != on && !self.entries[k].group { self.freeze(k, on); } }
            self.entries[i].active = on;
            return;
        }
        if self.entries[i].id == 0 { self.entries[i].id = self.next_id; self.next_id += 1; }
        let e = self.entries[i].clone();
        let id = format!("e{}", e.id);
        let ok = if on {
            let mut a = json!({ "key": id, "addr": e.addr, "type": e.ty, "len": e.len.max(1) });
            if !e.freeze_value.is_empty() { a["value"] = json!(e.freeze_value); }
            self.call("freeze", a).is_some()
        } else { self.call("unfreeze", json!({ "key": id })).is_some() };
        if ok {
            self.entries[i].active = on;
            if on && self.entries[i].freeze_value.is_empty() { self.entries[i].freeze_value = self.entries[i].value.clone(); }
            if !on { self.entries[i].freeze_value.clear(); }
        }
    }

    fn reapply_freezes(&mut self) {
        for i in 0..self.entries.len() { if self.entries[i].active && self.entries[i].is_value() { self.freeze(i, true); } }
    }

    /// The entries inside group `i` (all depths).
    pub fn children_of(&self, i: usize) -> Vec<usize> {
        let d = self.entries.get(i).map(|e| e.depth).unwrap_or(0);
        (i + 1..self.entries.len()).take_while(|&k| self.entries[k].depth > d).collect()
    }
    /// Is entry `i` hidden by a collapsed group above it?
    pub fn hidden(&self, i: usize) -> bool {
        let mut d = self.entries[i].depth;
        for k in (0..i).rev() {
            let e = &self.entries[k];
            if e.depth < d { if e.group && e.collapsed { return true; } d = e.depth; if d == 0 { break; } }
        }
        false
    }
    pub fn add_group(&mut self, name: &str) {
        self.entries.push(Entry { description: name.into(), ty: "group".into(), group: true, ..Default::default() });
        self.entry_sel = Some(self.entries.len() - 1); self.dirty = true;
    }
    /// Into the group above (Tab) / out of its group (Shift+Tab), with its own children.
    pub fn indent(&mut self, i: usize, deeper: bool) {
        if i >= self.entries.len() { return; }
        let mut span = vec![i]; span.extend(self.children_of(i));
        if deeper {
            let Some(above) = (0..i).rev().find(|&k| self.entries[k].depth <= self.entries[i].depth) else { return };
            if !self.entries[above].group && self.entries[above].depth == self.entries[i].depth { return; }   // only into a group
            if self.entries[above].depth < self.entries[i].depth { return; }
            for k in span { self.entries[k].depth += 1; }
        } else {
            if self.entries[i].depth == 0 { return; }
            for k in span { self.entries[k].depth -= 1; }
        }
        self.dirty = true;
    }

    pub fn remove_entry(&mut self, i: usize) {
        if self.entries.get(i).map(|e| e.group).unwrap_or(false) {   // a group goes with its entries
            for k in self.children_of(i).into_iter().rev() { if self.entries[k].active && !self.entries[k].group { self.freeze(k, false); } self.entries.remove(k); }
        }
        if self.entries.get(i).map(|e| e.active).unwrap_or(false) { self.freeze(i, false); }
        if i < self.entries.len() { self.entries.remove(i); self.dirty = true; }
        self.entry_sel = None;
    }

    // ---- memory view -------------------------------------------------------------------------------------------
    pub fn open_mem(&mut self, addr: &str) {
        self.mem.open = true;
        self.mem.addr_text = addr.to_string();
        self.goto_mem();
    }
    pub fn goto_mem(&mut self) {
        let t = self.mem.addr_text.trim().to_string();
        match self.call("resolve", json!({ "expr": t })) {
            Some(v) => { self.mem.addr = hexv(&v["addr"]) & !0xF; self.mem.prev.clear(); self.mem.changed_at.clear(); self.mem.error.clear(); self.read_mem(); }
            None => self.mem.error = std::mem::take(&mut self.error),
        }
    }
    pub fn read_mem(&mut self) {
        let a = self.mem.addr;
        if let Some(v) = self.call("read", json!({ "addr": a as f64, "size": 512 })) {
            let hex = v["hex"].as_str().unwrap_or("");
            let b: Vec<u8> = (0..hex.len() / 2).filter_map(|i| u8::from_str_radix(&hex[2 * i..2 * i + 2], 16).ok()).collect();
            let now = Instant::now();
            if self.mem.changed_at.len() != b.len() { self.mem.changed_at = vec![None; b.len()]; }
            if self.mem.prev.len() == b.len() { for i in 0..b.len() { if b[i] != self.mem.prev[i] { self.mem.changed_at[i] = Some(now); } } }
            self.mem.prev = b.clone();
            self.mem.bytes = b;
        }
    }
    pub fn write_mem_byte(&mut self, off: usize, text: &str) {
        let Ok(v) = u8::from_str_radix(text.trim(), 16) else { self.mem.error = format!("'{text}' is not a hex byte"); return };
        let a = self.mem.addr + off as u64;
        if self.call("write", json!({ "addr": format!("0x{a:X}"), "hex": format!("{v:02X}") })).is_some() { self.read_mem(); }
    }

    // ---- table files (our own JSON; Cheat Engine .CT import comes later) ----------------------------------------
    pub fn save_table(&mut self, path: &str) {
        let doc = json!({ "format": "reverseme-live-table-1", "entries": self.entries });
        match std::fs::write(path, serde_json::to_string_pretty(&doc).unwrap_or_default()) {
            Ok(_) => { self.table_path = path.into(); self.settings.last_table = path.into(); self.save_settings(); self.dirty = false; self.toast("Table saved"); }
            Err(e) => self.error = format!("cannot write {path}: {e}"),
        }
    }
    /// A Cheat Engine table: replace the list, or add to it. Nothing is enabled or frozen (running scripts / writing
    /// values is the user's call).
    pub fn import_ct(&mut self, path: &str, replace: bool) {
        let text = match std::fs::read(path) { Ok(b) => String::from_utf8_lossy(&b).into_owned(), Err(e) => { self.error = format!("cannot read {path}: {e}"); return; } };
        match super::ct::parse(&text) {
            Ok(t) => {
                if replace {
                    for i in 0..self.entries.len() { if self.entries[i].active && !self.entries[i].group { self.freeze(i, false); } }
                    self.entries.clear(); self.table_path.clear();
                }
                let (n, scripts) = (t.entries.len(), t.entries.iter().filter(|e| e.is_script()).count());
                self.entries.extend(t.entries);
                if !t.lua.is_empty() { self.table_lua = t.lua; }
                self.dirty = true;
                let mut msg = format!("Imported {n} entr(ies) ({scripts} script(s)) from {}", crate::util::file_name(path));
                for x in &t.notes { msg += &format!("; {x}"); }
                self.toast(msg);
            }
            Err(e) => self.error = format!("{}: {e}", crate::util::file_name(path)),
        }
    }
    pub fn export_ct(&mut self, path: &str) {
        let xml = super::ct::export(&self.entries, &self.table_lua);
        match std::fs::write(path, xml) {
            Ok(_) => self.toast(format!("Exported {} entr(ies) to {}", self.entries.len(), crate::util::file_name(path))),
            Err(e) => self.error = format!("cannot write {path}: {e}"),
        }
    }

    pub fn load_table(&mut self, path: &str) {
        if path.to_lowercase().ends_with(".ct") { self.import_ct(path, true); return; }
        let parsed = std::fs::read_to_string(path).map_err(|e| e.to_string()).and_then(|t| serde_json::from_str::<Value>(&t).map_err(|e| e.to_string()));
        match parsed {
            Ok(v) => {
                for i in 0..self.entries.len() { if self.entries[i].active { self.freeze(i, false); } }
                self.entries = serde_json::from_value(v["entries"].clone()).unwrap_or_default();
                let actives: Vec<usize> = self.entries.iter().enumerate().filter(|(_, e)| e.active && e.is_value()).map(|(i, _)| i).collect();
                for e in self.entries.iter_mut() { e.active = false; }
                if self.pid.is_some() { for i in actives { self.freeze(i, true); } }
                self.table_path = path.into(); self.settings.last_table = path.into(); self.save_settings(); self.dirty = false;
            }
            Err(e) => self.error = format!("cannot read {path}: {e}"),
        }
    }
}

pub fn hexv(v: &Value) -> u64 {
    match v {
        Value::Number(n) => n.as_u64().unwrap_or(0),
        Value::String(s) => { let t = s.trim_start_matches("0x").trim_start_matches("0X"); u64::from_str_radix(t, 16).unwrap_or(0) }
        _ => 0,
    }
}
