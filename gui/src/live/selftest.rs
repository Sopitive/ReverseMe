//! `reverseme-live --self-test --target <exe> [--prefix <WINEPREFIX>] [--reverseme <path>] [--shots <dir>]`: the app's
//! real code driven offscreen against a real process it launches (the repo's tests/live_target/rmtarget.exe, under a
//! scratch Wine prefix). The classic Cheat Engine workflow: unknown initial value, increased x5 until the counter is
//! among the results, add it to the address list, freeze / unfreeze it, the memory view, table save / load.
use super::app::Live;
use crate::headless::soft::Raster;
use std::time::{Duration, Instant};

pub(super) struct H { pub(super) ctx: egui::Context, pub(super) live: Live, raster: Raster, t0: Instant, size: (usize, usize), events: Vec<egui::Event> }

impl H {
    pub(super) fn frame(&mut self) {
        let mut raw = egui::RawInput::default();
        raw.screen_rect = Some(egui::Rect::from_min_size(egui::Pos2::ZERO, egui::vec2(self.size.0 as f32, self.size.1 as f32)));
        raw.time = Some(self.t0.elapsed().as_secs_f64());
        raw.events = std::mem::take(&mut self.events);
        let live = &mut self.live;
        let out = self.ctx.run(raw, |ctx| {
            let mut s = crate::settings::Settings::default();
            s.font_size = 13.0;
            s.theme = if live.settings.theme == "dark" { crate::settings::ThemeChoice::Dark } else { crate::settings::ThemeChoice::Light };
            crate::ui::theme::apply(ctx, &s);
            super::view::draw(ctx, live);
        });
        self.raster.apply_textures(&out.textures_delta);
        let prims = self.ctx.tessellate(out.shapes, 1.0);
        let bg = self.ctx.style().visuals.panel_fill;
        self.raster.clear(bg);
        self.raster.paint(&prims, 1.0);
    }
    pub(super) fn settle(&mut self, secs: f32, done: impl Fn(&Live) -> bool) -> bool {
        let end = Instant::now() + Duration::from_secs_f32(secs);
        loop {
            self.frame();
            if done(&self.live) { self.frame(); return true; }
            if Instant::now() > end { return false; }
            std::thread::sleep(Duration::from_millis(30));
        }
    }
    /// Click at a point.
    pub(super) fn click(&mut self, at: egui::Pos2) {
        for pressed in [true, false] { self.events = vec![egui::Event::PointerMoved(at), egui::Event::PointerButton { pos: at, button: egui::PointerButton::Primary, pressed, modifiers: Default::default() }]; self.frame(); }
    }
    /// Turn the wheel over a point.
    fn wheel(&mut self, at: egui::Pos2, y: f32) {
        self.events = vec![egui::Event::PointerMoved(at), egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: egui::vec2(0.0, y), modifiers: Default::default() }];
        for _ in 0..4 { self.frame(); std::thread::sleep(Duration::from_millis(12)); }
    }
    pub(super) fn wait(&mut self, secs: f32) { let end = Instant::now() + Duration::from_secs_f32(secs); while Instant::now() < end { self.frame(); std::thread::sleep(Duration::from_millis(30)); } }
    pub(super) fn shot(&mut self, dir: &Option<std::path::PathBuf>, name: &str) {
        let Some(d) = dir else { return };
        for _ in 0..3 { self.frame(); }
        let p = d.join(format!("{name}.png"));
        match self.raster.save_png(&p) { Ok(()) => println!("screenshot {}", p.display()), Err(e) => println!("screenshot FAILED {e}") }
    }
}

pub fn run(args: &[String]) -> i32 {
    let arg = |k: &str| args.iter().position(|a| a == k).and_then(|i| args.get(i + 1)).cloned();
    let (data, data_prefix, only) = (arg("--data-target"), arg("--prefix").unwrap_or_default(), args.iter().any(|a| a == "--only-data"));
    let Some(target) = arg("--target").or(data.clone().filter(|_| only)) else { eprintln!("--self-test needs --target <rmtarget.exe>"); return 2 };
    let shots = arg("--shots").map(std::path::PathBuf::from);
    if let Some(d) = &shots { let _ = std::fs::create_dir_all(d); }
    let mut fails = 0;
    let mut check = |name: &str, ok: bool, info: String| { if ok { println!("PASS  {name}"); } else { println!("FAIL  {name}: {info}"); fails += 1; } };

    // labels / comments / bookmarks go to a scratch annotation store, never the user's (the server inherits this)
    let annot = std::env::temp_dir().join(format!("rm-live-selftest-annot-{}", std::process::id()));
    let _ = std::fs::remove_dir_all(&annot);
    let _ = std::fs::create_dir_all(&annot);
    std::env::set_var("REVERSEME_ANNOT_DIR", &annot);
    let mut live = Live::new_with(arg("--reverseme").unwrap_or_default(), true);
    live.settings.launch_exe = target.clone();
    live.settings.launch_args.clear();
    live.settings.launch_wine = true;
    live.settings.launch_prefix = arg("--prefix").unwrap_or_default();
    let ctx = egui::Context::default();
    crate::ui::theme::install_fonts(&ctx);
    let size = (1300, 860);
    let mut h = H { ctx, live, raster: Raster::new(size.0, size.1, egui::Color32::BLACK), t0: Instant::now(), size, events: vec![] };
    check("connected to the live server", h.live.client.is_some(), h.live.error.clone());
    if only {
        if let Some(d) = &data { super::selftest_data::run(&mut h, &mut check, &shots, d, &data_prefix); }
        let _ = std::fs::remove_dir_all(&annot);
        println!("\n{fails} failed");
        return (fails > 0) as i32;
    }
    h.live.launch();
    let up = h.settle(40.0, |l| l.pid.is_some());
    check("Launch starts the target and attaches to it", up, h.live.error.clone());
    if !up { return 1; }
    let pid = h.live.pid.unwrap_or(0);
    let counter = "rmtarget.exe+80A0";
    // the CPU view shows the program's own code right away, without the debugger
    h.live.tab = super::cpu::Tab::Cpu;
    let open = h.settle(5.0, |l| !l.dbg.insns.is_empty());
    let entry = h.live.modules.iter().find(|m| m.0 == "rmtarget.exe").map(|m| m.1).and_then(|b| h.live.entry_of(b)).unwrap_or(0);
    check("opening a process: the CPU view is at the program's entry point", open && entry != 0 && h.live.dbg.sel == Some(entry) && h.live.dbg.insns.iter().any(|i| i.addr == entry) && !h.live.dbg.dump.is_empty(), format!("{entry:X} {:?} {}", h.live.dbg.sel, h.live.error));
    h.wait(0.3);
    h.shot(&shots, "live-0-opened");
    // a process whose name is no module's: the program is still found
    let pname = std::mem::replace(&mut h.live.proc_name, "something else".into());
    let mm = h.live.main_module().map(|m| m.0);
    check("the program is found when the process has another name", mm.as_deref() == Some("rmtarget.exe"), format!("{mm:?}"));
    h.live.proc_name = pname;
    // scrolling does not end: 2000 instructions down and back, without a gap or a repeat
    let sound = |v: &[super::cpu::Insn]| v.windows(2).all(|w| w[0].addr + w[0].size == w[1].addr);
    let kernel = h.live.modules.iter().find(|m| m.0.eq_ignore_ascii_case("kernelbase.dll")).cloned().unwrap_or_default();
    let ke = h.live.entry_of(kernel.1).unwrap_or(0);
    h.live.goto_disasm(ke);
    h.wait(0.2);
    let mut down = 0; let mut ok = true;
    for _ in 0..80 { h.wheel(egui::pos2(300.0, 250.0), -600.0); ok &= sound(&h.live.dbg.insns); down = h.live.dbg.insns.last().map(|i| i.addr).unwrap_or(0); }
    check("the disassembly scrolls on past what a jump read", ok && down > ke + 4000 && h.live.dbg.insns.len() <= 1400, format!("{ke:X} to {down:X}, {} rows, sound {ok}", h.live.dbg.insns.len()));
    for _ in 0..160 { h.wheel(egui::pos2(300.0, 250.0), 600.0); ok &= sound(&h.live.dbg.insns); }
    let top = h.live.dbg.insns.first().map(|i| i.addr).unwrap_or(0);
    check("and back up, above where the jump went", ok && top < ke - 2000, format!("{ke:X} to {top:X}, sound {ok}"));
    let (d0, n0) = (h.live.dbg.dump_addr, h.live.dbg.dump.len());
    for _ in 0..10 { h.wheel(egui::pos2(300.0, 740.0), -600.0); }
    check("the dump scrolls on too", h.live.dbg.dump.len() > n0 + 512, format!("{d0:X} {} bytes", h.live.dbg.dump.len()));
    // a module that is not there says so
    let e = h.live.call("resolve", serde_json::json!({ "expr": "haloreach.dll+10" })).is_none();
    check("an address in a module that is not loaded: the message says that", e && h.live.error.contains("module not loaded: haloreach.dll"), h.live.error.clone());
    h.live.error.clear();
    // unknown initial value, then increased until the counter is among few results
    h.live.tab = super::cpu::Tab::Scanner;
    h.live.form.ty = "8bytes".into();
    h.live.form.mode = "unknown".into();
    h.live.scan(true);
    h.settle(20.0, |l| !l.scan.running);
    check("unknown initial value snapshot", h.live.scan.count > 1000 && h.live.scan.error.is_empty(), format!("{} {}", h.live.scan.count, h.live.scan.error));
    for _ in 0..5 {
        h.wait(0.45);
        h.live.form.mode = "increased".into();
        h.live.scan(false);
        h.settle(20.0, |l| !l.scan.running);
    }
    let idx = h.live.scan.rows.iter().position(|r| h.live.pretty_addr(&r.addr).eq_ignore_ascii_case(counter));
    check("five 'increased' scans leave the counter among the results (shown as module+offset)", idx.is_some() && h.live.scan.count < 100,
          format!("{} results: {:?}", h.live.scan.count, h.live.scan.rows.iter().take(5).map(|r| h.live.pretty_addr(&r.addr)).collect::<Vec<_>>()));
    h.shot(&shots, "live-1-scan");
    let Some(i) = idx else { kill(pid); return 1 };
    // the address list
    h.live.add_result(i);
    h.wait(0.6);
    let n = h.live.entries.len() - 1;
    check("double-click adds it to the address list as module+offset", h.live.entries[n].addr.eq_ignore_ascii_case(counter), h.live.entries[n].addr.clone());
    let v1: i64 = h.live.entries[n].value.parse().unwrap_or(-1);
    h.wait(0.6);
    let v2: i64 = h.live.entries[n].value.parse().unwrap_or(-1);
    check("its value refreshes live", v2 > v1 && v1 >= 0, format!("{v1} -> {v2}"));
    h.live.entries[n].description = "loop counter".into();
    h.live.entries[n].freeze_value = "777".into();
    h.live.freeze(n, true);
    // the program rewrites its counter every 200 ms while the freeze writes every 100 ms: the frozen value has to be
    // the one seen most of the time (the hard check, on a variable the program never writes, is g_root below)
    let (mut seen, mut total) = (0, 0);
    let end = Instant::now() + Duration::from_millis(1500);
    while Instant::now() < end { h.frame(); std::thread::sleep(Duration::from_millis(30)); if h.live.entries[n].value == "777" { seen += 1; } total += 1; }
    check("Active keeps writing the value (the program fights it on this variable)", seen > 0, format!("{seen} of {total} frames"));
    h.shot(&shots, "live-2-frozen");
    h.live.freeze(n, false);
    h.wait(0.8);
    check("unticking lets it run again", h.live.entries[n].value != "777", h.live.entries[n].value.clone());
    // the same on a variable the program never writes (g_root): after unticking, a written value must stay
    h.live.entries.push(super::app::Entry { description: "root".into(), addr: "rmtarget.exe+3010".into(), ty: "4bytes".into(), len: 0, active: false,
        freeze_value: "4321".into(), value: String::new(), resolved: String::new(), id: 0, ..Default::default() });
    let rn = h.live.entries.len() - 1;
    h.live.freeze(rn, true);
    h.wait(0.5);
    let held = h.live.entries[rn].value.clone();
    h.live.freeze(rn, false);
    h.live.set_entry_value(rn, "77".into());
    h.wait(0.6);
    check("a frozen value holds, and unfreezing really stops it (a later write stays)", held == "4321" && h.live.entries[rn].value == "77", format!("{held} then {}", h.live.entries[rn].value));
    h.live.remove_entry(rn);
    h.live.set_entry_value(n, "5000".into());
    h.wait(0.3);
    let v3: i64 = h.live.entries[n].value.parse().unwrap_or(-1);
    check("editing the value writes it (the counter carries on from there)", (5000..6000).contains(&v3) || v3 < 5000 && v3 > v2, format!("{v3}"));
    // memory view
    h.live.open_mem(counter);
    h.wait(0.6);
    check("memory view opens at the address", h.live.mem.bytes.len() == 512 && h.live.mem.error.is_empty(), h.live.mem.error.clone());
    h.shot(&shots, "live-3-memory");
    h.live.mem.open = false;
    // tables
    let tp = crate::headless::scratch_base().join("live-selftest.rmlt");
    let _ = std::fs::create_dir_all(crate::headless::scratch_base());
    let tps = tp.to_string_lossy().into_owned();
    h.live.save_table(&tps);
    h.live.entries.clear();
    h.live.load_table(&tps);
    check("a saved table loads back", h.live.entries.len() == 1 && h.live.entries[0].description == "loop counter", format!("{}", h.live.entries.len()));
    // ---- phase 2: the debugger -----------------------------------------------------------------------------
    let add4 = h.live.call("resolve", serde_json::json!({ "expr": "rmtarget.exe+158d" })).map(|v| super::app::hexv(&v["addr"])).unwrap_or(0);
    h.live.find_what(counter.to_string(), "write", 8);
    h.wait(1.5);
    let wid = h.live.dbg.watch.first().map(|w| w.0);
    let acc = wid.and_then(|id| h.live.dbg.accessors.get(&id).cloned()).unwrap_or_default();
    check("find out what writes this: the instruction storing the counter, counted", h.live.dbg.attached && acc.first().map(|a| a.1 >= 3 && a.2.starts_with("mov")).unwrap_or(false), format!("{:?} {}", acc, h.live.error));
    h.shot(&shots, "live-4-what-writes");
    if let Some(id) = wid { h.live.call("bp_remove", serde_json::json!({ "bp": id })); h.live.dbg.watch.clear(); }
    h.live.dbg_poll(true);
    // a broken condition never arms
    h.live.dbg.form = Some(super::cpu::BpForm::new("rmtarget.exe+158d".into(), "sw"));
    h.live.dbg.form.as_mut().unwrap().cond = "rcx == (".into();
    h.live.submit_bp();
    h.frame();
    h.live.dbg_poll(true);
    check("a broken condition is refused and the dialog stays with the reason", h.live.dbg.form.as_ref().map(|f| f.error.contains("condition")).unwrap_or(false) && h.live.dbg.bps.is_empty(), format!("{:?}", h.live.dbg.form.as_ref().map(|f| f.error.clone())));
    h.live.dbg.form.as_mut().unwrap().cond = "(rcx & 3) == 0 && r9 == 30".into();
    h.live.dbg.form.as_mut().unwrap().log = "add4({rcx}, {rdx}, {r8}, {r9})".into();
    h.shot(&shots, "live-5-breakpoint-dialog");
    h.live.submit_bp();
    let stopped = h.settle(10.0, |l| l.dbg.state == "stopped");
    check("the conditional breakpoint stops the program; the CPU view shows add4", stopped && h.live.dbg.rip == add4 && h.live.tab == super::cpu::Tab::Cpu, format!("{} {:X}", h.live.dbg.reason, h.live.dbg.rip));
    check("registers: add4(i, 10, 20, 30), i a multiple of 4", h.live.reg("rdx") == 0x10 && h.live.reg("r9") == 0x30 && h.live.reg("rcx") % 4 == 0, format!("{:?}", h.live.dbg.regs.iter().take(4).collect::<Vec<_>>()));
    check("the disassembly starts at the stop and shows real code, not int3", h.live.dbg.insns.iter().any(|i| i.addr == add4 && i.mnem != "int3"), String::new());
    check("the log text was written", h.live.dbg.log.iter().any(|x| x.starts_with("add4(") && x.ends_with(", 10, 20, 30)")), format!("{:?}", h.live.dbg.log.iter().rev().take(3).collect::<Vec<_>>()));
    h.settle(30.0, |l| l.dbg.dec.as_ref().map(|d| d.contains(l.dbg.rip)).unwrap_or(false) || l.dbg.dec_fail.is_some());
    let (has_c, rip_line) = h.live.dbg.dec.as_ref().map(|d| (true, d.line_of(h.live.dbg.rip))).unwrap_or((false, None));
    check("the C pane decompiles the function and finds the current line", has_c && rip_line.is_some(), format!("{:?} {:?}", h.live.dbg.dec_fail, rip_line));
    let piece = |l: &Live| -> Option<String> {
        let d = l.dbg.dec.as_ref()?; let li = d.line_of(l.dbg.rip)?; let ml = d.lm.lines.get(li)?;
        let sp = ml.spans.iter().filter(|s| s.2 == d.rva(l.dbg.rip)).max_by_key(|s| s.1 - s.0)?;
        Some(ml.text[sp.0..sp.1].to_string())
    };
    let vals: Vec<(String, u64, String)> = h.live.dbg.locals.iter().map(|v| (v.name.clone(), v.value, v.place.clone())).collect();
    let arg = |n: &str| vals.iter().find(|v| v.0 == n).map(|v| v.1);
    check("the function's variables have this call's values: add4(i, 10, 20, 30)", arg("a1").map(|v| v & 0xFFFF_FFFF) == Some(h.live.reg("rcx") & 0xFFFF_FFFF) && arg("a2") == Some(0x10) && arg("a4") == Some(0x30), format!("{vals:?}"));
    let p0 = piece(&h.live);
    check("the piece of the line the current instruction computes is known", p0.is_some(), format!("{:?}", h.live.dbg.dec.as_ref().and_then(|d| d.line_of(h.live.dbg.rip).and_then(|li| d.lm.lines.get(li).map(|m| (m.text.clone(), m.spans.clone()))))));
    let dbg_line = h.live.dbg.dec.as_ref().map(|d| (d.contains(add4), d.lm.rev.get(&d.rva(add4)).map(|e| e.primary), d.line_of(add4), h.live.dbg.bps.iter().map(|b| (b.addr, b.kind.clone())).collect::<Vec<_>>()));
    check("the breakpoint's line is known to the C pane (its dot)", dbg_line.as_ref().map(|x| x.0 && x.1.is_some()).unwrap_or(false), format!("{dbg_line:?}"));
    h.shot(&shots, "live-6-cpu");
    let r0 = h.live.dbg.rip;
    h.live.run_ctl("into"); h.wait(0.3);
    check("F7 steps one instruction", h.live.dbg.rip > r0 && h.live.dbg.rip < r0 + 16, format!("{:X}", h.live.dbg.rip));
    let p1 = piece(&h.live);
    check("stepping moves the highlight to the next piece of the line", p1.is_some() && p1 != p0, format!("{p0:?} -> {p1:?}"));
    h.shot(&shots, "live-6b-cpu-step");
    // a breakpoint from the C pane lands on the line's instruction, and the line shows it
    // the caller (main) has several lines and none carries a breakpoint: a gutter click there
    let ret = h.live.call("dbg_eval", serde_json::json!({ "expr": "[rsp]" })).map(|v| super::app::hexv(&v["value"])).unwrap_or(0);
    // select the call's return in main (the C pane shows the selection's function; decompiles run in the background)
    h.live.disasm_at(ret, 4);
    h.live.dbg.sel = Some(ret);
    h.settle(30.0, |l| l.dbg.dec.as_ref().map(|d| d.contains(ret)).unwrap_or(false) || l.dbg.dec_fail.as_ref().map(|f| f.0 == ret).unwrap_or(false));
    let ret_line = h.live.dbg.dec.as_ref().filter(|d| d.contains(ret)).and_then(|d| d.line_of(ret));
    if let Some(li) = ret_line {
        let before = h.live.dbg.bps.len();
        h.live.toggle_line_bp(li);
        let addr = h.live.dbg.dec.as_ref().and_then(|d| d.lm.lines[li].primary.map(|r| d.live(r)));
        check("a gutter click on a C line sets a breakpoint on its instruction", h.live.dbg.bps.len() == before + 1 && h.live.dbg.bps.iter().any(|b| Some(b.addr) == addr), format!("{:?}", h.live.dbg.bps.iter().map(|b| b.addr).collect::<Vec<_>>()));
        h.live.toggle_line_bp(li);
        check("... and a second click removes it", h.live.dbg.bps.len() == before, String::new());
    } else { check("the caller's line is found", false, format!("{ret:X}")); }
    h.live.ensure_dec(h.live.dbg.rip);
    h.settle(30.0, |l| l.dbg.dec.as_ref().map(|d| d.contains(l.dbg.rip)).unwrap_or(false) || l.dbg.dec_fail.is_some());
    h.live.run_ctl("out"); h.settle(10.0, |l| l.dbg.state == "stopped" && l.dbg.reason.contains("step out"));
    check("Ctrl+F9 runs to the return into the caller", !(add4..add4 + 0x20).contains(&h.live.dbg.rip) && h.live.dbg.reason.contains("step out"), format!("{:X} {}", h.live.dbg.rip, h.live.dbg.reason));
    h.live.tab = super::cpu::Tab::Breakpoints;
    h.shot(&shots, "live-7-breakpoints");
    let bid = h.live.dbg.bps.iter().find(|b| b.addr == add4).map(|b| b.id).unwrap_or(0);
    h.live.call("bp_remove", serde_json::json!({ "bp": bid }));
    h.live.run_ctl("run"); h.wait(0.5);
    check("F9 runs on", h.live.dbg.state == "running", h.live.dbg.state.clone());
    h.live.run_ctl("pause"); h.wait(0.3);
    h.settle(5.0, |l| l.dbg.state == "stopped");
    let was = h.live.module_of(h.live.dbg.rip).map(|m| m.0).unwrap_or_default();
    println!("info  paused in {was} at {:X}", h.live.dbg.rip);
    h.live.run_to_user();
    let user = h.settle(10.0, |l| l.dbg.state == "stopped" && l.module_of(l.dbg.rip).map(|m| m.0 == "rmtarget.exe").unwrap_or(false));
    check("Run to user code (Alt+F9) comes back out of the system DLLs into rmtarget.exe", user, format!("paused in {was}; now {:X} {} {}", h.live.dbg.rip, h.live.dbg.reason, h.live.error));
    h.live.dbg.sel = Some(add4);
    h.live.run_ctl("to"); h.settle(10.0, |l| l.dbg.state == "stopped" && l.dbg.reason.contains("run to"));
    check("pause, then run to cursor (F4) at add4", h.live.dbg.rip == add4, format!("{:X} {}", h.live.dbg.rip, h.live.dbg.reason));
    // x64dbg's pieces of the CPU view
    let top = h.live.dbg.stack.first().cloned();
    check("the stack says where the call returns to (x64dbg's \"return to X from Y\")", top.as_ref().map(|t| t.3 && t.2.starts_with("return to rmtarget.exe+") && t.2.contains(" from rmtarget.exe+158D")).unwrap_or(false), format!("{top:?}"));
    check("LastError / LastStatus are read from the thread's TEB", h.live.dbg.lasterr.is_some(), String::new());
    let a1 = add4 + 3;
    h.live.run_command(&format!("bp rmtarget.exe+{:X}", a1 - h.live.module_of(add4).map(|m| m.1).unwrap_or(0)));
    let has = h.live.dbg.bps.iter().any(|b| b.addr == a1 && b.kind == "sw");
    h.live.run_command(&format!("bc 0x{a1:X}"));
    let gone = !h.live.dbg.bps.iter().any(|b| b.addr == a1);
    check("the command line sets (bp) and deletes (bc) a breakpoint", has && gone, format!("{has} {gone} {:?}", h.live.dbg.log.iter().rev().take(4).collect::<Vec<_>>()));
    h.live.run_command("dword:[rmtarget.exe+80a0]");
    let last = h.live.dbg.log.last().cloned().unwrap_or_default();
    check("an expression in the command line logs its value", last.split_whitespace().next().map(|v| u64::from_str_radix(v, 16).is_ok()).unwrap_or(false), last);
    h.live.x.watches.push(super::x64::WatchRow { expr: "dword:[rmtarget.exe+80a0]".into(), ty: "int".into(), ..Default::default() });
    h.live.eval_watches();
    check("Watch 1 evaluates an expression", h.live.x.watches[0].value.parse::<i64>().is_ok(), h.live.x.watches[0].value.clone());
    h.live.switch_dump(3);
    h.shot(&shots, "live-6c-x64-watch");
    h.live.switch_dump(0);
    let line_before = h.live.dbg.dec.as_ref().and_then(|d| d.line_of(h.live.dbg.rip));
    h.live.step_line();
    h.settle(10.0, |l| l.dbg.line_step.is_none() && l.dbg.state == "stopped");
    let line_after = h.live.dbg.dec.as_ref().filter(|d| d.contains(h.live.dbg.rip)).and_then(|d| d.line_of(h.live.dbg.rip));
    check("Step line runs until execution leaves the C line", line_before.is_some() && line_after != line_before, format!("{line_before:?} -> {line_after:?} at {:X}", h.live.dbg.rip));
    // ---- recording: backwards, and where a value came from ----
    h.live.dbg.sel = Some(add4);
    h.live.run_ctl("to");
    h.settle(10.0, |l| l.dbg.state == "stopped" && l.dbg.rip == add4);
    let args: Vec<u64> = ["rcx", "rdx", "r8", "r9"].iter().map(|r| h.live.reg(r)).collect();
    h.live.rec_start(true);
    let done = h.settle(20.0, |l| l.dbg.state == "stopped" && !l.dbg.rec.on && l.dbg.rip != add4);
    let (now, sum) = (h.live.dbg.rip, h.live.reg("rax"));
    check("Record until the function returns: add4 ran, its result is in rax", done && sum == args.iter().sum::<u64>() && h.live.dbg.rec.size > 3, format!("{now:X} rax={sum:X} {args:X?} {:?} {}", h.live.dbg.rec.size, h.live.dbg.reason));
    h.live.origin_of("rax", "", 8);
    h.settle(20.0, |l| l.dbg.rec.origin.as_ref().map(|o| o.chain.iter().all(|k| k.c.is_some() || k.pos < 0)).unwrap_or(false) && l.dbg.dec_pending.is_none());
    let end = h.live.dbg.rec.origin.as_ref().and_then(|o| o.chain.last().cloned()).unwrap_or_default();
    check("where rax came from: computed in add4, with its C line", end.kind == "computed" && end.rip > add4 && end.rip < add4 + 0x20 && end.c.as_deref().map(|c| c.contains("return")).unwrap_or(false), format!("{:X} {} {} {:?}", end.rip, end.kind, end.text, end.c));
    h.shot(&shots, "live-30-origin");
    h.live.rec_goto(Some(end.pos as u64));
    h.wait(0.3);
    check("going there shows that moment: the instruction, and rax not yet the sum", h.live.dbg.rec.past && h.live.dbg.rip == end.rip && h.live.reg("rax") != sum, format!("{:X} {:X}", h.live.dbg.rip, h.live.reg("rax")));
    h.live.dbg.rec.origin = None;
    h.shot(&shots, "live-31-looking-back");
    let sig: Vec<(String, u64)> = h.live.dbg.params.iter().map(|p| (p.name.clone(), p.value)).collect();
    check("inside the function: its parameters with what it was called with", sig.len() == 4 && sig.iter().map(|p| p.1).collect::<Vec<_>>() == args && sig[0].0 == "a1", format!("{sig:X?} {args:X?}"));
    h.live.rec_goto(Some(h.live.dbg.rec.size - 1));
    h.live.rec_back("run");
    h.live.rec_goto(None);
    h.wait(0.2);
    check("Back to now", !h.live.dbg.rec.past && h.live.dbg.rip == now && h.live.reg("rax") == sum, format!("{:X}", h.live.dbg.rip));
    // two C lines forwards, one back: the line in between
    h.settle(10.0, |l| l.dbg.dec_pending.is_none() && l.dbg.dec.as_ref().map(|d| d.contains(now)).unwrap_or(false));
    let line = |l: &Live| l.dbg.dec.as_ref().filter(|d| d.contains(l.dbg.rip)).and_then(|d| d.line_of(l.dbg.rip));
    let mut seen = vec![line(&h.live)];
    for _ in 0..2 { h.live.step_line(); h.settle(10.0, |l| l.dbg.line_step.is_none() && l.dbg.state == "stopped"); seen.push(line(&h.live)); }
    h.live.rec_back_line();
    h.wait(0.2);
    check("a C line back is the line before", seen[1].is_some() && line(&h.live) == seen[1] && seen[1] != seen[2] && h.live.dbg.rec.past, format!("{seen:?} -> {:?} at {:X} {:?}", line(&h.live), h.live.dbg.rip, h.live.toast.as_ref().map(|t| &t.0)));
    h.live.tab = super::cpu::Tab::Trace;
    h.wait(0.3);
    let add = h.live.dbg.rec.rows.iter().find(|r| r.rip == end.rip).cloned().unwrap_or_default();
    check("the Trace tab lists the steps with what they changed", add.text == end.text && add.changes.contains("rax="), format!("{} rows, {:?} {:?}", h.live.dbg.rec.rows.len(), add.text, add.changes));
    h.shot(&shots, "live-32-trace");
    h.live.rec_goto(None);
    h.live.tab = super::cpu::Tab::Cpu;
    h.live.dbg.cmd = "rmtarget.exe+80a0".into();
    let v = h.live.call("dbg_eval", serde_json::json!({ "expr": "dword:[rmtarget.exe+80a0] > 0" }));
    check("the expression bar evaluates memory reads", v.map(|v| v["value"] == "0x1").unwrap_or(false), String::new());
    h.live.tab = super::cpu::Tab::Log;
    h.shot(&shots, "live-8-log");
    h.live.dbg_detach();
    h.wait(0.6);
    let a = h.live.entries.iter().position(|e| e.description == "loop counter").map(|i| h.live.entries[i].value.clone()).unwrap_or_default();
    h.wait(0.6);
    let b = h.live.entries.iter().position(|e| e.description == "loop counter").map(|i| h.live.entries[i].value.clone()).unwrap_or_default();
    check("after detaching the debugger the program runs on", a != b && !h.live.dbg.attached, format!("{a} {b}"));
    // ---- phase 3: assemble and patch (no debugger needed) ------------------------------------------------------
    h.live.tab = super::cpu::Tab::Cpu;
    h.live.disasm_at(add4, 4);
    h.live.dbg.sel = Some(add4);
    h.wait(0.2);
    check("without the debugger the CPU tab still disassembles", h.live.dbg.insns.iter().any(|i| i.addr == add4), String::new());
    h.live.dbg.asm = Some(super::cpu::AsmDlg { addr: add4, text: "mov eax, 2A; ret".into(), nop_fill: true, ..Default::default() });
    h.wait(0.3);
    let preview = h.live.dbg.asm.as_ref().map(|d| d.preview.clone()).unwrap_or_default();
    check("the Assemble dialog previews the bytes as you type", preview == "B82A000000C3", preview.clone());
    h.live.tab = super::cpu::Tab::Cpu;
    h.shot(&shots, "live-9-assemble");
    h.live.asm_commit();
    h.wait(1.0);
    let ctr = h.live.entries.iter().find(|e| e.description == "loop counter").map(|e| e.value.clone()).unwrap_or_default();
    check("Patch writes it: add4 now returns 42, so the counter is 42", ctr == "42" && h.live.dbg.patches.len() == 1, format!("{ctr} / {} patch(es) {}", h.live.dbg.patches.len(), h.live.error));
    h.live.tab = super::cpu::Tab::Patches;
    h.shot(&shots, "live-10-patches");
    let pid2 = h.live.dbg.patches.first().map(|p| p.id).unwrap_or(0);
    h.live.call("patch_undo", serde_json::json!({ "patch": pid2 }));
    h.wait(1.0);
    let ctr2 = h.live.entries.iter().find(|e| e.description == "loop counter").map(|e| e.value.clone()).unwrap_or_default();
    check("undoing the patch: the counter moves again", ctr2 != "42" && h.live.dbg.patches.is_empty(), format!("{ctr2} / {}", h.live.dbg.patches.len()));

    // ---- auto-assembler scripts ----
    // find scaled() by its bytes with a script that only registers a symbol (no sections, nothing written)
    let found = h.live.call("aa_enable", serde_json::json!({ "script": "aobscanmodule(SCALED,rmtarget.exe,48 89 C8 48 0F AF 05 ?? ?? ?? ?? 48 03 05)\nregistersymbol(SCALED)\n" }));
    let sc = h.live.call("resolve", serde_json::json!({ "expr": "SCALED" })).map(|v| super::app::hexv(&v["addr"])).unwrap_or(0);
    check("a script's aobscanmodule + registersymbol: the name resolves", found.is_some() && sc != 0, h.live.error.clone());
    h.live.entries.push(super::app::Entry { description: "scaled counter".into(), addr: "rmtarget.exe+3060".into(), ty: "8bytes".into(), ..Default::default() });
    h.live.tab = super::cpu::Tab::Cpu;
    h.live.disasm_at(sc, 4);
    h.live.dbg.sel = Some(sc);
    h.wait(0.3);
    h.live.script_from_template(sc, "aob");
    let tpl = h.live.script_dlg.as_ref().map(|d| d.text.clone()).unwrap_or_default();
    check("CPU view: AOB injection here opens the editor with the template", tpl.contains("aobscanmodule(") && tpl.contains("[DISABLE]"), format!("{} {}", tpl.chars().take(120).collect::<String>(), h.live.error));
    if let Some(d) = h.live.script_dlg.as_mut() { d.text = d.text.replace("// your code here", "xor ecx,ecx"); }
    let valid = h.live.script_check();
    let report = h.live.script_dlg.as_ref().map(|d| format!("{} {:?}", d.report, d.errors)).unwrap_or_default();
    check("Check assembles it against the process and writes nothing", valid && report.starts_with("OK") && h.live.dbg.insns.iter().any(|i| i.addr == sc && i.mnem == "mov"), report.clone());
    h.wait(0.2);
    h.shot(&shots, "live-11-script-editor");
    let saved = h.live.script_save();
    let row = h.live.entries.iter().position(|e| e.is_script());
    check("OK puts the script in the address list (off)", saved && h.live.script_dlg.is_none() && row.map(|r| !h.live.entries[r].active).unwrap_or(false), format!("{saved} {row:?}"));
    let row = row.unwrap_or(0);
    let cn = h.live.entries.iter().position(|e| e.description == "scaled counter").unwrap_or(0);
    h.live.tab = super::cpu::Tab::Scanner;
    h.live.set_script(row, true);
    h.wait(1.2);
    check("ticking it enables the script: scaled() now returns g_bias (0x77 = 119)", h.live.entries[row].active && h.live.entries[cn].value == "119", format!("{} {} {}", h.live.entries[row].active, h.live.entries[cn].value, h.live.error));
    h.shot(&shots, "live-12-script-enabled");
    h.live.set_script(row, false);
    h.wait(1.2);
    check("unticking runs [DISABLE]: scaled() computes again", !h.live.entries[row].active && h.live.entries[cn].value != "119", format!("{} {}", h.live.entries[cn].value, h.live.error));
    // a broken script: OK checks it, keeps the editor open with the line, and offers to save anyway
    h.live.open_script(None);
    if let Some(d) = h.live.script_dlg.as_mut() { d.text = "[ENABLE]\nalloc(m,100)\nm:\n  jmp nowhere\n[DISABLE]\ndealloc(m)\n".into(); }
    let saved_bad = h.live.script_save();
    let errs = h.live.script_dlg.as_ref().map(|d| (d.errors.clone(), d.save_anyway)).unwrap_or_default();
    check("OK on a broken script: the error and its line, the editor stays", !saved_bad && errs.0.first().map(|e| e.0 == 4 && e.1.contains("nowhere")).unwrap_or(false) && errs.1, format!("{errs:?}"));
    h.wait(0.2);
    h.shot(&shots, "live-13-script-error");
    h.live.script_dlg = None;
    // tables keep scripts, and loading one never enables them
    let tp = std::env::temp_dir().join(format!("rm-live-selftest-{}.rmlt", std::process::id()));
    h.live.set_script(row, true);
    h.live.save_table(&tp.to_string_lossy());
    h.live.load_table(&tp.to_string_lossy());
    let back = h.live.entries.iter().find(|e| e.is_script()).map(|e| (e.script.contains("xor ecx,ecx"), e.active)).unwrap_or((false, true));
    check("a table keeps the script, and loading it leaves it off", back == (true, false), format!("{back:?}"));
    h.wait(1.0);
    let c3 = h.live.entries.iter().find(|e| e.description == "scaled counter").map(|e| e.value.clone()).unwrap_or_default();
    check("... and loading the table disabled the one that was on (the program computes again)", c3 != "119" && !c3.is_empty(), c3);
    let _ = std::fs::remove_file(&tp);

    // ---- labels, comments, bookmarks (the store) ----
    h.live.goto_cpu(add4);
    h.wait(0.2);
    let r1 = h.live.note_set("label", add4, "add_four");
    let r2 = h.live.note_set("comment", add4, "returns a+b+c+d");
    h.live.toggle_bookmark(add4);
    h.wait(0.2);
    let at = h.live.dbg.insns.iter().find(|i| i.addr == add4).cloned().unwrap_or_default();
    check("a label, a comment and a bookmark show on the instruction", r1.is_ok() && r2.is_ok() && at.label == "add_four" && at.comment == "returns a+b+c+d" && at.bookmark, format!("{r1:?} {r2:?} {:?} {:?} {}", at.label, at.comment, at.bookmark));
    let bad = h.live.note_set("label", add4, "two words");
    check("a label with a space is refused", bad.as_ref().err().map(|e| e.contains("one word")).unwrap_or(false), format!("{bad:?}"));
    // the call in main names its target
    // (the call site from a references search: main's offset moves whenever rmtarget.c grows)
    h.live.refs_start("rmtarget.exe", "constant", &format!("0x{add4:X}"));
    h.settle(20.0, |l| !l.views.ref_running);
    let site = h.live.views.ref_rows.iter().find(|r| r.text.starts_with("call")).map(|r| r.addr).unwrap_or(0);
    let callers = h.live.call("disasm", serde_json::json!({ "addr": format!("0x{site:X}"), "count": 1 }));
    let named = site != 0 && callers.and_then(|v| v["insns"].as_array().cloned()).unwrap_or_default().iter().any(|i| i["mnem"] == "call" && i["tname"] == "add_four");
    check("a call to it shows the name (call <add_four>)", named, String::new());
    h.live.tab = super::cpu::Tab::Cpu;
    h.live.dbg.sel = Some(add4);
    h.live.disasm_at(add4 - 0x10, 0);
    h.wait(0.3);
    h.shot(&shots, "live-14-label-comment");
    h.live.tab = super::cpu::Tab::Notes;
    h.wait(0.3);
    check("the Bookmarks tab lists it with its label and comment", h.live.notes.rows.iter().any(|r| r.addr == add4 && r.label == "add_four" && r.comment.starts_with("returns")), format!("{}", h.live.notes.rows.len()));
    h.shot(&shots, "live-15-bookmarks");
    // the static side reads the same store
    let rm = h.live.settings.reverseme_path.clone();
    let out = std::process::Command::new(if rm.is_empty() { "reverseme".to_string() } else { rm }).args(["comments", "rmtarget.exe", "--dll", &target, "--json"]).output();
    let txt = out.map(|o| String::from_utf8_lossy(&o.stdout).to_string()).unwrap_or_default();
    check("`reverseme comments` (the static side) sees the comment", txt.contains("returns a+b+c+d"), txt.chars().take(200).collect());
    let r3 = h.live.note_set("label", add4, "");
    h.live.toggle_bookmark(add4);
    let at = h.live.dbg.insns.iter().find(|i| i.addr == add4).cloned().unwrap_or_default();
    check("an empty label removes it; Ctrl+D again removes the bookmark", r3.is_ok() && at.label.is_empty() && !at.bookmark, format!("{:?} {}", at.label, at.bookmark));

    // ---- memory map, modules, threads ----
    h.live.views.filter.clear();
    h.live.tab = super::cpu::Tab::Memory;
    h.wait(0.3);
    let text = h.live.views.regions.iter().find(|r| r.module == "rmtarget.exe" && r.section.contains(".text")).cloned().unwrap_or_default();
    check("memory map: the program's .text, with its protection", text.base != 0 && text.perm.starts_with("r-x"), format!("{} regions", h.live.views.regions.len()));
    check("memory map: a thread's stack is named", h.live.views.regions.iter().any(|r| r.info.starts_with("stack of thread")), String::new());
    h.shot(&shots, "live-16-memory-map");
    let rd = h.live.views.regions.iter().find(|r| r.module == "rmtarget.exe" && r.section.starts_with(".rdata")).map(|r| (r.base, r.size)).unwrap_or((0, 0));
    let pr = h.live.set_protection(rd.0, rd.1, "rw-");
    // (the kernel merges it with a neighbour that has the same rights: the region that contains it)
    let now = h.live.views.regions.iter().find(|r| r.base <= rd.0 && rd.0 < r.base + r.size).map(|r| r.perm.clone()).unwrap_or_default();
    let back = h.live.set_protection(rd.0, rd.1, "r--");
    let after = h.live.views.regions.iter().find(|r| r.base <= rd.0 && rd.0 < r.base + r.size).map(|r| r.perm.clone()).unwrap_or_default();
    check("Set protection changes a page's rights (and back)", rd.0 != 0 && pr.is_ok() && now.starts_with("rw-") && back.is_ok() && after.starts_with("r--"), format!("{pr:?} {now} {after}"));
    h.live.tab = super::cpu::Tab::Modules;
    h.wait(0.3);
    let m = h.live.views.mods.iter().find(|m| m.name == "rmtarget.exe").cloned().unwrap_or_default();
    check("modules: the program with its base and entry point", m.base != 0 && m.entry > m.base && m.entry < m.base + m.size, format!("{:X} {:X}", m.base, m.entry));
    h.shot(&shots, "live-17-modules");
    h.live.dbg_attach();
    h.live.tab = super::cpu::Tab::Threads;
    h.wait(1.2);
    let main_tid = if cfg!(windows) { h.live.call("threads", serde_json::json!({})).and_then(|v| v["threads"][0]["tid"].as_i64()).unwrap_or(0) } else { pid };
    let c0 = h.live.entries.iter().find(|e| e.description == "scaled counter").map(|e| e.value.clone()).unwrap_or_default();
    h.live.suspend_thread(main_tid, true);
    h.wait(0.3);
    let c1 = h.live.entries.iter().find(|e| e.description == "scaled counter").map(|e| e.value.clone()).unwrap_or_default();
    h.wait(1.0);
    let c2 = h.live.entries.iter().find(|e| e.description == "scaled counter").map(|e| e.value.clone()).unwrap_or_default();
    check("Suspend: the thread stops while the program runs (its counter holds)", h.live.dbg.suspended.contains(&main_tid) && h.live.dbg.state == "running" && c1 == c2, format!("{c0} {c1} {c2} {:?} {}", h.live.dbg.suspended, h.live.dbg.state));
    h.shot(&shots, "live-18-threads");
    h.live.suspend_thread(main_tid, false);
    h.wait(1.0);
    let c3 = h.live.entries.iter().find(|e| e.description == "scaled counter").map(|e| e.value.clone()).unwrap_or_default();
    check("Resume: it runs again", !h.live.dbg.suspended.contains(&main_tid) && c3 != c2, format!("{c2} {c3}"));
    // the call stack, paused inside Sleep (Wine's Unix side): through Wine's syscall frame down to the thread start
    h.live.run_ctl("pause");
    h.settle(5.0, |l| l.dbg.state == "stopped");
    h.live.tab = super::cpu::Tab::Stack;
    h.wait(0.5);
    let fr: Vec<String> = h.live.views.frames.iter().map(|f| f.at.clone()).collect();
    let main_frame = fr.iter().position(|x| x.starts_with("rmtarget.exe!"));
    let sleep = fr.iter().position(|x| x.contains("Sleep"));
    check("call stack: from Sleep (through Wine's syscall frame) to main to the thread start", sleep.is_some() && main_frame > sleep && fr.last().map(|x| x.contains("RtlUserThreadStart")).unwrap_or(false), format!("{fr:?} {}", h.live.views.frames_err));
    h.shot(&shots, "live-19-callstack");
    h.live.run_ctl("run");
    h.live.call("dbg_detach", serde_json::json!({}));
    h.live.dbg.attached = false;

    // ---- references ----
    h.live.tab = super::cpu::Tab::Refs;
    h.live.refs_start("rmtarget.exe", "strings", "");
    h.settle(20.0, |l| !l.views.ref_running);
    h.wait(0.2);
    check("string references: the printf format string, at the lea that loads it", h.live.views.ref_rows.iter().any(|r| r.text.starts_with("lea") && r.value.contains("base=%llx")), format!("{} rows {}", h.live.views.ref_rows.len(), h.live.views.ref_error));
    h.live.refs_start("rmtarget.exe", "calls", "");
    h.settle(20.0, |l| !l.views.ref_running);
    h.wait(0.2);
    check("calls to other modules: Sleep through the import table, by its export name", h.live.views.ref_rows.iter().any(|r| r.value == "kernel32.dll!Sleep"), format!("{:?}", h.live.views.ref_rows.iter().take(5).map(|r| r.value.clone()).collect::<Vec<_>>()));
    h.shot(&shots, "live-20-references");
    h.live.refs_to(add4);
    h.settle(20.0, |l| !l.views.ref_running);
    h.wait(0.2);
    check("Find references to add4: the call in main (and the function-pointer lea)", h.live.tab == super::cpu::Tab::Refs && h.live.views.ref_rows.iter().any(|r| r.text.starts_with("call")) && h.live.views.ref_rows.len() >= 2, format!("{:?}", h.live.views.ref_rows.iter().map(|r| r.text.clone()).collect::<Vec<_>>()));
    // ---- symbols ----
    h.live.tab = super::cpu::Tab::Symbols;
    h.live.load_symbols("rmtarget.exe");
    h.wait(0.3);
    let imp = h.live.views.sym_rows.iter().find(|r| r.kind == "import" && r.name == "Sleep").cloned().unwrap_or_default();
    h.shot(&shots, "live-26-symbols");
    h.live.load_symbols("kernel32.dll");
    let exp = h.live.views.sym_rows.iter().find(|r| r.kind == "export" && r.name == "Sleep").map(|r| r.addr).unwrap_or(0);
    check("symbols: the program's import of Sleep (from kernel32) goes where kernel32 exports Sleep", imp.from.eq_ignore_ascii_case("KERNEL32.dll") && imp.target != 0 && imp.target == exp, format!("{imp:?} {exp:X}"));

    // ---- Cheat Engine tables ----
    let ct = std::env::temp_dir().join(format!("rm-live-selftest-{}.CT", std::process::id()));
    let _ = std::fs::write(&ct, r#"<?xml version="1.0" encoding="utf-8"?>
<CheatTable CheatEngineTableVersion="45"><CheatEntries>
  <CheatEntry><ID>0</ID><Description>"Globals"</Description><GroupHeader>1</GroupHeader><CheatEntries>
    <CheatEntry><ID>1</ID><Description>"inner magic (pointer)"</Description><VariableType>4 Bytes</VariableType><Address>rmtarget.exe+3010</Address><Offsets><Offset>10</Offset><Offset>8</Offset></Offsets></CheatEntry>
    <CheatEntry><ID>2</ID><Description>"loop counter"</Description><ShowAsHex>1</ShowAsHex><VariableType>8 Bytes</VariableType><Address>"rmtarget.exe"+80A0</Address></CheatEntry>
  </CheatEntries></CheatEntry>
  <CheatEntry><ID>3</ID><Description>"write 7 to inner magic"</Description><VariableType>Auto Assembler Script</VariableType><AssemblerScript>rmtarget.exe+3040:
  dd 7
</AssemblerScript></CheatEntry>
</CheatEntries><LuaScript>-- kept, not run</LuaScript></CheatTable>"#);
    // (the freeze checks above wrote into g_root: point it at g_mid again so the chain is whole)
    let mid = h.live.call("resolve", serde_json::json!({ "expr": "rmtarget.exe+3020" })).map(|v| super::app::hexv(&v["addr"])).unwrap_or(0);
    let _ = h.live.call("set_value", serde_json::json!({ "addr": "rmtarget.exe+3010", "type": "8bytes", "value": mid.to_string() }));
    h.live.tab = super::cpu::Tab::Scanner;
    let before = h.live.entries.len();
    h.live.import_ct(&ct.to_string_lossy(), false);
    h.wait(0.8);
    let added: Vec<super::app::Entry> = h.live.entries[before..].to_vec();
    let magic = added.iter().find(|e| e.description.starts_with("inner magic")).cloned().unwrap_or_default();
    check("import a CE table: a group, its entries nested, the pointer read through its offsets (0xC0FFEE)", added.len() == 4 && added[0].group && added[1].depth == 1 && magic.addr == "[[rmtarget.exe+3010]+8]+10" && magic.value == "12648430" && added[2].hex && added[3].is_script() && h.live.table_lua.contains("kept"), format!("{:?}", added.iter().map(|e| (e.description.clone(), e.addr.clone(), e.value.clone(), e.depth)).collect::<Vec<_>>()));
    h.shot(&shots, "live-25-ct-import");
    let si = h.live.entries.iter().position(|e| e.description == "write 7 to inner magic").unwrap_or(0);
    h.live.set_script(si, true);
    h.wait(0.6);
    let mi = h.live.entries.iter().position(|e| e.description.starts_with("inner magic")).unwrap_or(0);
    check("its auto-assembler script runs from its checkbox (the value it writes reads back)", h.live.entries[si].active && h.live.entries[mi].value == "7", format!("{} {}", h.live.entries[si].active, h.live.entries[mi].value));
    h.live.set_script(si, false);
    h.wait(0.6);
    check("... and disabling puts the value back", h.live.entries[mi].value == "12648430", h.live.entries[mi].value.clone());
    let out = std::env::temp_dir().join(format!("rm-live-selftest-out-{}.CT", std::process::id()));
    h.live.export_ct(&out.to_string_lossy());
    let back = std::fs::read_to_string(&out).ok().and_then(|x| super::ct::parse(&x).ok());
    check("export as .CT and read it back: same entries, nesting, pointer, script, Lua kept", back.as_ref().map(|b| b.entries.len() == h.live.entries.len() && b.entries.iter().any(|e| e.addr == "[[rmtarget.exe+3010]+8]+10" && e.depth == 1) && b.entries.iter().any(|e| e.is_script()) && b.lua.contains("kept")).unwrap_or(false), String::new());
    // collapse the group: its entries are hidden
    let gi = h.live.entries.iter().position(|e| e.group).unwrap_or(0);
    h.live.entries[gi].collapsed = true;
    check("a collapsed group hides its entries", h.live.hidden(gi + 1) && h.live.hidden(gi + 2) && !h.live.hidden(gi), String::new());
    h.live.entries[gi].collapsed = false;
    let _ = std::fs::remove_file(&ct); let _ = std::fs::remove_file(&out);

    // ---- exceptions ----
    // the target's control block, found by its tag with a script that only registers a symbol
    let _ = h.live.call("aa_enable", serde_json::json!({ "script": "aobscanmodule(CTL,rmtarget.exe,52 4D 43 54 4C 30 31 00)\nregistersymbol(CTL)\n" }));
    let set_mode = |h: &mut H, m: u32| { let _ = h.live.call("set_value", serde_json::json!({ "addr": "CTL+8", "type": "4bytes", "value": m.to_string() })); };
    let handled = |h: &mut H| h.live.call("values", serde_json::json!({ "items": [{ "addr": "CTL+10", "type": "8bytes" }] })).and_then(|v| v["values"][0]["value"].as_str().map(String::from)).unwrap_or_default();
    h.live.dbg_attach();
    h.wait(0.3);
    set_mode(&mut h, 1);
    h.settle(8.0, |l| l.dbg.state == "stopped");
    h.wait(0.3);
    let e = h.live.dbg.exception.clone().unwrap_or_default();
    check("an access violation stops the program at the faulting instruction, the bar says what and where", e.code == "0xC0000005" && e.desc == "reading 0x0" && e.mode == "at the instruction" && h.live.dbg.rip == e.addr && h.live.tab == super::cpu::Tab::Cpu && h.live.dbg.sel == Some(e.addr), format!("{e:?} rip {:X} {}", h.live.dbg.rip, h.live.error));
    h.shot(&shots, "live-21-exception");
    let h0 = handled(&mut h);
    h.live.skip_exception();
    h.live.run_ctl("run");
    h.wait(0.8);
    let hn = handled(&mut h);
    check("Skip the instruction: the program runs on and its handler never sees it", h.live.dbg.state == "running" && h.live.dbg.exception.is_none() && hn == h0, format!("{} {} {}", h.live.dbg.state, h0, hn));
    set_mode(&mut h, 2);
    h.settle(8.0, |l| l.dbg.state == "stopped");
    let e2 = h.live.dbg.exception.clone().unwrap_or_default();
    check("RaiseException stops where it was raised", e2.code == "0xE0000001" && e2.mode == "raised", format!("{e2:?}"));
    h.live.run_ctl("run");
    h.wait(0.8);
    let hn = handled(&mut h);
    check("Run passes it: the program's handler gets it", h.live.dbg.state == "running" && hn != h0, format!("{} {}", h0, hn));
    // settings: access violations only logged now
    h.live.open_exception_settings();
    let mut d = h.live.dbg.exc_dlg.take().unwrap_or_default();
    for r in d.rows.iter_mut() { if r.code == "C0000005" { r.action = "log".into(); } }
    h.live.dbg.exc_dlg = Some(d.clone());
    h.wait(0.2);
    h.shot(&shots, "live-22-exception-settings");
    h.live.dbg.exc_dlg = None;
    h.live.save_exception_settings(&d);
    let h1 = handled(&mut h);
    set_mode(&mut h, 1);
    h.wait(1.0);
    let hn = handled(&mut h);
    check("Exceptions: access violation set to Log -- logged, no stop, the program handles it", h.live.dbg.state == "running" && hn != h1 && h.live.dbg.log.iter().any(|x| x.contains("C0000005") && x.contains("passed")), format!("{} {}", h.live.dbg.state, h.live.dbg.log.len()));
    // a crash nobody handles
    set_mode(&mut h, 4);
    h.settle(8.0, |l| l.dbg.state == "stopped");
    h.wait(0.3);
    let e4 = h.live.dbg.exception.clone().unwrap_or_default();
    check("a crash: UNHANDLED exception, the view at the faulting instruction", e4.chance == "unhandled" && e4.desc == "reading 0x10" && h.live.dbg.sel == Some(e4.addr), format!("{e4:?} sel {:?}", h.live.dbg.sel));
    h.shot(&shots, "live-23-crash");
    h.live.tab = super::cpu::Tab::Stack;
    h.wait(0.5);
    check("the crash's call stack starts where it happened and reaches the program", h.live.views.frames.first().map(|f| f.pc == e4.addr && (f.how == "exception" || cfg!(windows) && f.how == "rip")).unwrap_or(false) && h.live.views.frames.iter().any(|f| f.at.starts_with("rmtarget.exe!")), format!("{:?}", h.live.views.frames.iter().map(|f| (f.at.clone(), f.how.clone())).collect::<Vec<_>>()));
    kill(pid);

    // ---- startup and sessions: Launch under the debugger ----
    h.wait(0.5);
    h.live.settings.launch_debug = true;
    h.live.settings.launch_break_entry = true;
    h.live.launch();
    h.settle(25.0, |l| l.dbg.state == "stopped");
    h.wait(0.3);
    let entry_ok = h.live.dbg.reason == "entry point" && h.live.tab == super::cpu::Tab::Cpu && h.live.dbg.sel == Some(h.live.dbg.rip) && h.live.modules.iter().any(|m| m.0 == "rmtarget.exe" && h.live.dbg.rip >= m.1 && h.live.dbg.rip < m.2);
    check("Launch under the debugger, stop at the entry point: the CPU view is on the program's first instruction", entry_ok, format!("{} {:X} {:?}", h.live.dbg.reason, h.live.dbg.rip, h.live.modules.iter().map(|m| m.0.clone()).collect::<Vec<_>>()));
    h.shot(&shots, "live-24-entry-point");
    let pid3 = h.live.pid.unwrap_or(0);
    let add4 = h.live.call("resolve", serde_json::json!({ "expr": "rmtarget.exe+158d" })).map(|v| super::app::hexv(&v["addr"])).unwrap_or(0);   // each run is loaded somewhere else (ASLR)
    h.live.toggle_bp(add4);
    h.live.run_ctl("run");
    h.settle(10.0, |l| l.dbg.state == "stopped");
    check("a breakpoint set at the entry stop hits", h.live.dbg.rip == add4, format!("{:X} {}", h.live.dbg.rip, h.live.dbg.reason));
    kill(pid3);
    h.wait(0.5);
    h.live.settings.launch_break_entry = false;
    h.live.launch();
    h.settle(25.0, |l| l.dbg.state == "stopped");
    let add4 = h.live.call("resolve", serde_json::json!({ "expr": "rmtarget.exe+158d" })).map(|v| super::app::hexv(&v["addr"])).unwrap_or(0);   // each run is loaded somewhere else (ASLR)
    check("relaunched (no stop at the entry): the saved breakpoint is restored before the code runs and stops at add4", h.live.dbg.rip == add4 && h.live.dbg.bps.len() == 1, format!("{:X} {} {} bp(s)", h.live.dbg.rip, h.live.dbg.reason, h.live.dbg.bps.len()));
    h.live.toggle_bp(add4);
    let pid4 = h.live.pid.unwrap_or(0);
    h.live.call("dbg_detach", serde_json::json!({}));
    kill(pid4);

    // ---- profiler (live/profile.rs): fold the server's collapsed stacks into the flame + top-N -------------------
    // (a) the parser, deterministically, with no target: a canned folded-stack string in, the tree/flat/totals out.
    let canned = "main;work;hot 100\nmain;work;cold 40\nmain;wait (off) 30\n";
    let pp = super::profile::parse_collapsed(canned);
    let hot = pp.arena.iter().find(|n| n.label == "hot").cloned().unwrap_or_default();
    let work = pp.arena.iter().find(|n| n.label == "work").cloned().unwrap_or_default();
    let top_self = pp.flat.first().cloned().unwrap_or_default();
    check("profiler: collapsed stacks fold into the call tree (on/off split, subtree counts, flat self-time order)",
        pp.arena[0].label == "all" && pp.arena[0].on == 140 && pp.arena[0].off == 30 && pp.tot_on == 140 && pp.tot_off == 30
            && hot.on == 100 && work.on == 140 && top_self.label == "hot" && top_self.self_n() == 100,
        format!("root({},{}) tot({},{}) hot={} work={} top={}:{}", pp.arena[0].on, pp.arena[0].off, pp.tot_on, pp.tot_off, hot.on, work.on, top_self.label, top_self.self_n()));
    // (b) render the panel offscreen with that data: the flame tab, then a zoom into "work", then the top-N tab.
    h.live.prof.arena = pp.arena; h.live.prof.flat = pp.flat; h.live.prof.tot_on = pp.tot_on; h.live.prof.tot_off = pp.tot_off;
    h.live.prof.samples = 170; h.live.prof.active_event = "cpu-clock".into();
    h.live.tab = super::cpu::Tab::Profile;
    h.live.prof.view = super::profile::View::Flame;
    for _ in 0..3 { h.frame(); }
    check("profiler: the Profile tab draws the flame graph from the folded tree", h.live.tab == super::cpu::Tab::Profile && h.live.prof.has_data(), String::new());
    h.shot(&shots, "live-27-profile-flame");
    let wi = h.live.prof.arena.iter().position(|n| n.label == "work").unwrap_or(0);
    h.live.prof.focus = wi; for _ in 0..2 { h.frame(); }
    h.shot(&shots, "live-28-profile-zoom");
    h.live.prof.focus = 0;
    h.live.prof.view = super::profile::View::Top;
    for _ in 0..2 { h.frame(); }
    h.shot(&shots, "live-29-profile-top");

    // (c) the live path, end to end: launch a CPU-bound target (spin.exe: inner<-middle<-main) and sample where its
    // time goes. Needs perf_event_open on the child (works under ptrace_scope=1: perf reads via the server, no ptrace).
    // rmtarget.exe Sleeps every iteration, so cpu-clock would never catch it on-CPU -- spin.exe stays on-CPU.
    h.wait(0.3);
    // a fresh server: the long-lived one has been through many attach/detach/debugger cycles above; perf wants a
    // clean launch where the target is the server's own direct child (ptrace_scope=1 only traces descendants).
    h.live.pid = None; h.live.client = None; h.live.connect(); h.wait(0.2);
    let spin = std::path::Path::new(&target).parent().map(|p| p.join("spin.exe")).unwrap_or_default();
    h.live.settings.launch_exe = spin.to_string_lossy().into_owned();
    h.live.settings.launch_debug = false; h.live.settings.launch_break_entry = false;
    h.live.launch();
    let up5 = h.settle(40.0, |l| l.pid.is_some());
    let pid5 = h.live.pid.unwrap_or(0);
    if up5 {
        h.live.tab = super::cpu::Tab::Profile;
        h.live.prof = Default::default();
        h.live.prof.hz = 1000;
        h.live.profile_start();
        let got = h.settle(10.0, |l| l.prof.samples > 20 && l.prof.arena.len() > 3);
        h.live.profile_stop();
        for _ in 0..3 { h.frame(); }
        let max_depth = h.live.prof.arena.iter().map(|n| n.depth).max().unwrap_or(0);
        check("profiler: a live capture of the spinning target samples it, unwinds + names a call chain, builds a flame (spin.exe appears, >=3 deep)",
            got && h.live.prof.has_data() && h.live.prof.arena.iter().any(|n| n.label.contains("spin")) && max_depth >= 3,
            format!("samples={} depth={} err='{}' labels={:?}", h.live.prof.samples, max_depth, h.live.prof.error, h.live.prof.arena.iter().take(8).map(|n| n.label.clone()).collect::<Vec<_>>()));
        h.shot(&shots, "live-30-profile-live");
    } else {
        check("profiler: launched a target to profile", false, h.live.error.clone());
    }
    kill(pid5);
    if let Some(d) = &data { super::selftest_data::run(&mut h, &mut check, &shots, d, &data_prefix); }

    let _ = std::fs::remove_dir_all(&annot);
    println!("\n{fails} failed");
    (fails > 0) as i32
}

pub(super) fn kill(pid: i64) {
    let mut c = if cfg!(windows) { let mut c = std::process::Command::new("taskkill"); c.args(["/F", "/PID"]); c } else { std::process::Command::new("kill") };
    let _ = c.arg(pid.to_string()).stdout(std::process::Stdio::null()).status();
}
