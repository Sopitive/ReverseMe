//! x64dbg's look and feel for reverseme-live: its default colours (src/gui/Src/Utils/Configuration.cpp, the light
//! scheme exactly, plus a dark scheme with the same meanings), the CPU view's panes drawn the way x64dbg draws them
//! (sidebar with breakpoint bullets, the RIP label and jump lines; address / bytes / disassembly / comments; the
//! registers with flags, LastError / LastStatus and the arguments; Dump 1-3 and Watch 1; the stack with "return to"),
//! and the window chrome: menus, the icon toolbar, the tab strip, the command line and the status bar.
use super::app::{hexv, Live};
use super::cpu::{AsmDlg, BpForm, Tab};
use egui::{pos2, vec2, Align2, Color32, Context, FontId, Key, Modifiers, Rect, RichText, Sense, Stroke, Ui};
use serde_json::json;
use std::time::{Duration, Instant};

const fn rgb(v: u32) -> Color32 { Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8) }
const T: Color32 = Color32::TRANSPARENT;

#[derive(Clone, Copy)]
pub struct XPal {
    pub dark: bool,
    pub bg: Color32, pub text: Color32, pub sel: Color32, pub sep: Color32, pub header_bg: Color32, pub header_fg: Color32,
    pub addr: Color32, pub cip_fg: Color32, pub cip_bg: Color32, pub bp_fg: Color32, pub bp_bg: Color32, pub hwbp_bg: Color32,
    pub bm_bg: Color32, pub label: Color32, pub bytes: Color32, pub mod_bytes: Color32, pub comment: Color32, pub auto_comment: Color32,
    pub call_fg: Color32, pub call_bg: Color32, pub jcc_fg: Color32, pub jcc_bg: Color32, pub jmp_fg: Color32, pub jmp_bg: Color32,
    pub pushpop: Color32, pub nop: Color32, pub value: Color32, pub reg: Color32, pub xreg: Color32, pub mem_size: Color32, pub seg: Color32,
    pub op_addr_fg: Color32, pub op_addr_bg: Color32,
    pub side_cip_fg: Color32, pub side_cip_bg: Color32, pub bullet: Color32, pub bullet_bp: Color32, pub bullet_dis: Color32,
    pub line_true: Color32, pub line_false: Color32, pub line_back: Color32, pub line_idle: Color32,
    pub regs_mod: Color32, pub arg_label: Color32, pub csp_fg: Color32, pub csp_bg: Color32, pub return_to: Color32,
    pub d00: Color32, pub d7f: Color32, pub dff: Color32, pub dprint: Color32,
}

pub fn xpal(ctx: &Context) -> XPal {
    if !ctx.style().visuals.dark_mode {
        // x64dbg's defaults, value for value
        XPal { dark: false,
            bg: rgb(0xFFF8F0), text: rgb(0x000000), sel: rgb(0xC0C0C0), sep: rgb(0x808080), header_bg: rgb(0xE6E6E6), header_fg: rgb(0x000000),
            addr: rgb(0x808080), cip_fg: rgb(0xFFFFFF), cip_bg: rgb(0x000000), bp_fg: rgb(0x000000), bp_bg: rgb(0xFF0000), hwbp_bg: rgb(0xFF8080),
            bm_bg: rgb(0xFEE970), label: rgb(0xFF0000), bytes: rgb(0x000000), mod_bytes: rgb(0xFF0000), comment: rgb(0x000000), auto_comment: rgb(0xAA5500),
            call_fg: rgb(0x000000), call_bg: rgb(0x00FFFF), jcc_fg: rgb(0xFF0000), jcc_bg: rgb(0xFFFF00), jmp_fg: rgb(0x000000), jmp_bg: rgb(0xFFFF00),
            pushpop: rgb(0x0000FF), nop: rgb(0x808080), value: rgb(0x828200), reg: rgb(0x008300), xreg: rgb(0x000080), mem_size: rgb(0x000080), seg: rgb(0xFF00FF),
            op_addr_fg: rgb(0x000000), op_addr_bg: rgb(0xFFFF00),
            side_cip_fg: rgb(0xFFFFFF), side_cip_bg: rgb(0x4040FF), bullet: rgb(0x808080), bullet_bp: rgb(0xFF0000), bullet_dis: rgb(0x00AA00),
            line_true: rgb(0xFF0000), line_false: rgb(0x00BBFF), line_back: rgb(0xFFA500), line_idle: rgb(0x808080),
            regs_mod: rgb(0xFF0000), arg_label: rgb(0x006400), csp_fg: rgb(0xFFFFFF), csp_bg: rgb(0x000000), return_to: rgb(0xFF0000),
            d00: rgb(0x008000), d7f: rgb(0x808000), dff: rgb(0x800000), dprint: rgb(0x800080) }
    } else {
        // the same meanings on a dark background
        XPal { dark: true,
            bg: rgb(0x1E1F22), text: rgb(0xD4D4D4), sel: rgb(0x3D4250), sep: rgb(0x4A4D55), header_bg: rgb(0x2B2D31), header_fg: rgb(0xC8C8C8),
            addr: rgb(0x8C8C8C), cip_fg: rgb(0x000000), cip_bg: rgb(0xE0E0E0), bp_fg: rgb(0xFFFFFF), bp_bg: rgb(0xC02020), hwbp_bg: rgb(0x9A4A4A),
            bm_bg: rgb(0x7A6A10), label: rgb(0xFF6B6B), bytes: rgb(0xA8A8A8), mod_bytes: rgb(0xFF5555), comment: rgb(0xD4D4D4), auto_comment: rgb(0xE09050),
            call_fg: rgb(0xE6FFFF), call_bg: rgb(0x00585E), jcc_fg: rgb(0xFF7070), jcc_bg: rgb(0x55520A), jmp_fg: rgb(0xFFFFC8), jmp_bg: rgb(0x55520A),
            pushpop: rgb(0x7AA2FF), nop: rgb(0x7A7A7A), value: rgb(0xCFCF62), reg: rgb(0x6CD46C), xreg: rgb(0x9AA8FF), mem_size: rgb(0x9AA8FF), seg: rgb(0xF070F0),
            op_addr_fg: rgb(0xFFFFC8), op_addr_bg: rgb(0x55520A),
            side_cip_fg: rgb(0xFFFFFF), side_cip_bg: rgb(0x4040FF), bullet: rgb(0x6A6A6A), bullet_bp: rgb(0xFF4040), bullet_dis: rgb(0x30B030),
            line_true: rgb(0xFF4040), line_false: rgb(0x00BBFF), line_back: rgb(0xFFA500), line_idle: rgb(0x5E6068),
            regs_mod: rgb(0xFF5555), arg_label: rgb(0x6CD46C), csp_fg: rgb(0x000000), csp_bg: rgb(0xE0E0E0), return_to: rgb(0xFF6B6B),
            d00: rgb(0x55B055), d7f: rgb(0xB0B050), dff: rgb(0xC06060), dprint: rgb(0xC080C0) }
    }
}

pub const ROW: f32 = 16.0;
pub fn mono() -> FontId { FontId::monospace(12.0) }

/// A background box behind text drawn at (x, y-centre).
fn boxed(ui: &Ui, x: f32, y: f32, s: &str, cw: f32, fg: Color32, bg: Color32) -> f32 {
    let w = s.chars().count() as f32 * cw;
    if bg != T { ui.painter().rect_filled(Rect::from_min_size(pos2(x - 1.0, y - ROW / 2.0 + 1.0), vec2(w + 2.0, ROW - 2.0)), 0.0, bg); }
    ui.painter().text(pos2(x, y), Align2::LEFT_CENTER, s, mono(), fg);
    x + w
}

const GPR: &[&str] = &["rax","rbx","rcx","rdx","rsi","rdi","rbp","rsp","r8","r9","r10","r11","r12","r13","r14","r15","rip",
    "eax","ebx","ecx","edx","esi","edi","ebp","esp","r8d","r9d","r10d","r11d","r12d","r13d","r14d","r15d",
    "ax","bx","cx","dx","si","di","bp","sp","r8w","r9w","r10w","r11w","r12w","r13w","r14w","r15w",
    "al","bl","cl","dl","sil","dil","bpl","spl","ah","bh","ch","dh","r8b","r9b","r10b","r11b","r12b","r13b","r14b","r15b"];

/// The operands, coloured token by token the way x64dbg colours them.
fn paint_ops(ui: &Ui, x0: f32, y: f32, ops: &str, cw: f32, xp: &XPal) -> f32 {
    let ch: Vec<char> = ops.chars().collect();
    let mut i = 0;
    while i < ch.len() {
        let x = x0 + i as f32 * cw;
        let c = ch[i];
        if c == '<' {   // a named target: <module.name>
            let j = ch[i..].iter().position(|&c| c == '>').map(|k| i + k + 1).unwrap_or(ch.len());
            boxed(ui, x, y, &ch[i..j].iter().collect::<String>(), cw, xp.op_addr_fg, xp.op_addr_bg);
            i = j; continue;
        }
        if c.is_ascii_alphanumeric() || c == '_' {
            let j = ch[i..].iter().position(|c| !(c.is_ascii_alphanumeric() || *c == '_' || *c == '.')).map(|k| i + k).unwrap_or(ch.len());
            let w: String = ch[i..j].iter().collect();
            let lw = w.to_ascii_lowercase();
            let col = if GPR.contains(&lw.as_str()) { xp.reg }
                else if lw.starts_with("xmm") || lw.starts_with("ymm") || lw.starts_with("zmm") || lw.starts_with("st") && lw.len() <= 5 || lw.starts_with("mm") { xp.xreg }
                else if ["byte","word","dword","qword","xmmword","ymmword","zmmword","tbyte","ptr","fword","oword"].contains(&lw.as_str()) { xp.mem_size }
                else if ["fs","gs","ss","ds","es","cs"].contains(&lw.as_str()) && ch.get(j) == Some(&':') { xp.seg }
                else if lw.starts_with("0x") || lw.chars().all(|c| c.is_ascii_hexdigit()) { xp.value }
                else { xp.text };
            ui.painter().text(pos2(x, y), Align2::LEFT_CENTER, &w, mono(), col);
            i = j; continue;
        }
        if c != ' ' { ui.painter().text(pos2(x, y), Align2::LEFT_CENTER, c.to_string(), mono(), xp.text); }
        i += 1;
    }
    x0 + ch.len() as f32 * cw
}

/// A conditional jump at RIP: taken with these flags? (None: not a flag-tested jump.)
pub fn jcc_taken(m: &str, l: &Live) -> Option<bool> {
    let f = |n: &str| l.dbg.flags.iter().find(|x| x.0 == n).map(|x| x.1 != 0).unwrap_or(false);
    let (zf, cf, sf, of, pf) = (f("zf"), f("cf"), f("sf"), f("of"), f("pf"));
    Some(match m {
        "jo" => of, "jno" => !of, "jb" | "jc" | "jnae" => cf, "jae" | "jnb" | "jnc" => !cf, "je" | "jz" => zf, "jne" | "jnz" => !zf,
        "jbe" | "jna" => cf || zf, "ja" | "jnbe" => !cf && !zf, "js" => sf, "jns" => !sf, "jp" | "jpe" => pf, "jnp" | "jpo" => !pf,
        "jl" | "jnge" => sf != of, "jge" | "jnl" => sf == of, "jle" | "jng" => zf || sf != of, "jg" | "jnle" => !zf && sf == of,
        "jrcxz" => l.reg("rcx") == 0, "jecxz" => l.reg("rcx") as u32 == 0,
        _ => return None,
    })
}

fn bytes_text(b: &str) -> String {
    let pairs: Vec<String> = (0..b.len() / 2).map(|i| b[2 * i..2 * i + 2].to_uppercase()).collect();
    let mut s = pairs.iter().take(8).cloned().collect::<Vec<_>>().join(" ");
    if pairs.len() > 8 { s.push_str(" .."); }
    s
}

// ---- the CPU view's panes ---------------------------------------------------------------------------------------------

#[derive(Default)]
struct RowAct { toggle: Option<u64>, form: Option<u64>, follow: Option<u64>, inject: Option<(u64, &'static str)>, note: Option<(u64, &'static str)>, refs: Option<u64> }

pub fn disasm_pane(ui: &mut Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    let cw = ui.fonts(|f| f.glyph_width(&mono(), '0'));
    let insns = l.dbg.insns.clone();
    let stopped = l.dbg.attached && l.dbg.state == "stopped";
    let rip = l.dbg.rip;
    ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
    // column x positions: sidebar | address | bytes | disassembly | comments
    let side = 56.0;
    let addr_txt: Vec<String> = insns.iter().map(|i| if i.label.is_empty() { l.show_addr(i.addr) } else { i.label.clone() }).collect();
    let addr_w = (addr_txt.iter().map(|s| s.chars().count()).max().unwrap_or(16).clamp(12, 30) as f32 + 1.5) * cw;
    let bytes_w = 27.5 * cw;
    let ops_txt: Vec<String> = insns.iter().map(|i| if i.tname.is_empty() || i.target == 0 { i.ops.clone() } else { i.ops.replace(&format!("0x{:x}", i.target), &format!("<{}>", i.tname)) }).collect();
    let dis_w = (insns.iter().zip(&ops_txt).map(|(i, o)| i.mnem.len() + 1 + o.len()).max().unwrap_or(30).clamp(30, 64) as f32 + 2.0) * cw;
    let mut act = RowAct::default();
    let scroll_to = l.x.disasm_scroll.take();
    let show_row = l.x.disasm_show.take();
    let mut area = egui::ScrollArea::vertical().id_salt("x64-disasm").auto_shrink([false, false]).animated(false);
    if let Some(o) = l.x.disasm_offset.take() { area = area.vertical_scroll_offset(o); }
    let shown = area.show(ui, |ui| {
        let w = ui.available_width().max(side + addr_w + bytes_w + dis_w + 120.0);
        let (all, _) = ui.allocate_exact_size(vec2(w, ROW * insns.len() as f32), Sense::hover());
        let x_addr = all.left() + side + 2.0;
        let x_bytes = x_addr + addr_w;
        let x_dis = x_bytes + bytes_w;
        let x_cmt = x_dis + dis_w;
        let row_y = |k: usize| all.top() + ROW * k as f32;
        // column separators
        for x in [all.left() + side, x_bytes - 4.0, x_dis - 4.0, x_cmt - 4.0] { ui.painter().vline(x, all.y_range(), Stroke::new(1.0, xp.sep.gamma_multiply(0.45))); }
        for (k, ins) in insns.iter().enumerate() {
            let r = Rect::from_min_size(pos2(all.left(), row_y(k)), vec2(w, ROW));
            if scroll_to == Some(ins.addr) { ui.scroll_to_rect(r, Some(egui::Align::Center)); }
            else if show_row == Some(ins.addr) { ui.scroll_to_rect(r.expand2(vec2(0.0, 3.0 * ROW)), None); }
            if !ui.is_rect_visible(r) { continue; }
            let y = r.center().y;
            let sel = l.dbg.sel == Some(ins.addr);
            if sel { ui.painter().rect_filled(Rect::from_min_max(pos2(all.left() + side, r.top()), r.max), 0.0, xp.sel); }
            let is_rip = stopped && ins.addr == rip;
            let bp = l.dbg.bps.iter().find(|b| b.addr == ins.addr && (b.kind == "sw" || b.kind == "hw"));
            // sidebar: the RIP label, the breakpoint / bookmark bullet
            let bullet = pos2(all.left() + side - 8.0, y);
            if is_rip {
                let lr = Rect::from_min_size(pos2(all.left() + 2.0, r.top() + 1.0), vec2(3.0 * cw + 6.0, ROW - 2.0));
                ui.painter().rect_filled(lr, 1.0, xp.side_cip_bg);
                ui.painter().text(pos2(lr.left() + 3.0, y), Align2::LEFT_CENTER, "RIP", mono(), xp.side_cip_fg);
            }
            match bp {
                Some(b) => { ui.painter().circle_filled(bullet, 4.0, if b.enabled { xp.bullet_bp } else { xp.bullet_dis }); }
                None if ins.bookmark => { ui.painter().circle_filled(bullet, 4.0, xp.bm_bg); }
                None => { ui.painter().circle_stroke(bullet, 3.0, Stroke::new(1.0, xp.bullet.gamma_multiply(0.5))); }
            }
            // address cell: CIP white on black, a breakpoint red, a bookmark yellow; a label replaces the address
            let (afg, abg) = if is_rip { (xp.cip_fg, xp.cip_bg) }
                else if let Some(b) = bp { (xp.bp_fg, if b.kind == "hw" { xp.hwbp_bg } else if b.enabled { xp.bp_bg } else { T }) }
                else if ins.bookmark { (xp.text, xp.bm_bg) }
                else if !ins.label.is_empty() { (xp.label, T) }
                else { (if sel { xp.text } else { xp.addr }, T) };
            if abg != T { ui.painter().rect_filled(Rect::from_min_max(pos2(x_addr - 2.0, r.top()), pos2(x_bytes - 4.0, r.bottom())), 0.0, abg); }
            ui.painter().text(pos2(x_addr, y), Align2::LEFT_CENTER, &addr_txt[k], mono(), afg);
            let patched = l.dbg.patches.iter().any(|pt| ins.addr < pt.addr + pt.size && pt.addr < ins.addr + ins.size);
            ui.painter().text(pos2(x_bytes, y), Align2::LEFT_CENTER, bytes_text(&ins.bytes), mono(), if patched { xp.mod_bytes } else { xp.bytes });
            // mnemonic with x64dbg's instruction-class colours, then the operands
            let m = ins.mnem.as_str();
            let (mfg, mbg) = match ins.kind.as_str() {
                "call" => (xp.call_fg, xp.call_bg), "ret" => (xp.call_fg, xp.call_bg),
                "jcc" => (xp.jcc_fg, xp.jcc_bg), "jmp" => (xp.jmp_fg, xp.jmp_bg),
                _ if m == "push" || m == "pop" => (xp.pushpop, T),
                _ if m.starts_with("nop") || m == "int3" => (xp.nop, T),
                _ => (xp.text, T),
            };
            let mx = boxed(ui, x_dis, y, m, cw, mfg, mbg);
            paint_ops(ui, mx + cw, y, &ops_txt[k], cw, &xp);
            // comments: the user's, else an automatic one (where a jump / call goes; a string)
            if !ins.comment.is_empty() { ui.painter().text(pos2(x_cmt, y), Align2::LEFT_CENTER, ins.comment.lines().next().unwrap_or(""), mono(), xp.comment); }
            else if ins.target != 0 && ins.tname.is_empty() && l.module_of(ins.target).is_some() {
                ui.painter().text(pos2(x_cmt, y), Align2::LEFT_CENTER, l.show_addr(ins.target), mono(), xp.auto_comment);
            }
            // input: the sidebar toggles a breakpoint, the row selects; double-click follows a branch
            let resp = ui.interact(r, ui.id().with(("x64-row", ins.addr)), Sense::click());
            if resp.clicked() {
                if resp.interact_pointer_pos().map(|pp| pp.x < all.left() + side).unwrap_or(false) { act.toggle = Some(ins.addr); } else { l.dbg.sel = Some(ins.addr); }
            }
            if resp.double_clicked() && ins.target != 0 && (ins.kind == "call" || ins.kind == "jmp" || ins.kind == "jcc") { act.follow = Some(ins.target); }
            if resp.secondary_clicked() { l.dbg.sel = Some(ins.addr); }
            resp.context_menu(|ui| row_menu(ui, l, ins, &mut act));
        }
        // jump lines in the sidebar: every branch in view; the selected one and the one at RIP in colour
        let idx: std::collections::HashMap<u64, usize> = insns.iter().enumerate().map(|(k, i)| (i.addr, k)).collect();
        let mut jumps: Vec<(usize, f32, f32, bool, Color32, f32)> = vec![];   // (src row, y from, y to, ends in view, colour, width)
        for (k, ins) in insns.iter().enumerate() {
            if !(ins.kind == "jmp" || ins.kind == "jcc") || ins.target == 0 { continue; }
            let ys = row_y(k) + ROW / 2.0;
            let (yd, inview) = match idx.get(&ins.target) { Some(&d) => (row_y(d) + ROW / 2.0, true), None => (if ins.target < ins.addr { all.top() } else { all.bottom() }, false) };
            let back = ins.target < ins.addr;
            let (col, wid) = if stopped && ins.addr == rip {
                match jcc_taken(&ins.mnem, l) { Some(false) => (xp.line_idle, 1.5), _ => (xp.line_true, 1.5) }
            } else if l.dbg.sel == Some(ins.addr) { (if back { xp.line_back } else { xp.line_false }, 1.5) } else { (xp.line_idle, 1.0) };
            jumps.push((k, ys, yd, inview, col, wid));
        }
        // lanes: short jumps nearest the addresses
        jumps.sort_by(|a, b| (a.1 - a.2).abs().partial_cmp(&(b.1 - b.2).abs()).unwrap_or(std::cmp::Ordering::Equal));
        let mut lanes: Vec<Vec<(f32, f32)>> = vec![];
        let right = all.left() + side - 15.0;
        for (_, ys, yd, inview, col, wid) in &jumps {
            let (lo, hi) = if ys < yd { (*ys, *yd) } else { (*yd, *ys) };
            let lane = (0..).find(|&n| lanes.get(n).map(|v: &Vec<(f32, f32)>| v.iter().all(|(a, b)| hi < *a - 1.0 || lo > *b + 1.0)).unwrap_or(true)).unwrap_or(0);
            if lanes.len() <= lane { lanes.resize(lane + 1, vec![]); }
            lanes[lane].push((lo, hi));
            let lx = (right - 5.0 - lane as f32 * 5.0).max(all.left() + 2.0);
            let s = Stroke::new(*wid, *col);
            let pts = if *inview { vec![pos2(right, *ys), pos2(lx, *ys), pos2(lx, *yd), pos2(right, *yd)] } else { vec![pos2(right, *ys), pos2(lx, *ys), pos2(lx, *yd)] };
            ui.painter().add(egui::Shape::line(pts, s));
            if *inview {
                ui.painter().add(egui::Shape::convex_polygon(vec![pos2(right + 1.0, *yd), pos2(right - 4.0, *yd - 3.0), pos2(right - 4.0, *yd + 3.0)], *col, Stroke::NONE));
            }
        }
    });
    // endless scrolling: near an end of the code held, read on
    if scroll_to.is_none() && show_row.is_none() && !insns.is_empty() {
        let (top, view, all) = (shown.state.offset.y, shown.inner_rect.height(), shown.content_size.y);
        let down = top + view > all - 20.0 * ROW;
        if down || top < 20.0 * ROW {
            let n = insns.len();
            let moved = l.disasm_more(down);
            if moved != 0 { l.x.disasm_offset = Some((top + moved as f32 * ROW).max(0.0)); }
            if moved != 0 || l.dbg.insns.len() != n { ui.ctx().request_repaint(); }
        }
    }
    if let Some((a, kind)) = act.inject { l.dbg.sel = Some(a); l.script_from_template(a, kind); }
    if let Some(a) = act.refs { l.refs_to(a); }
    if let Some((a, kind)) = act.note { l.dbg.sel = Some(a); if kind == "bookmark" { l.toggle_bookmark(a); } else { l.note_edit(kind, a); } }
    if let Some(a) = act.toggle { l.toggle_bp(a); }
    if let Some(a) = act.form { l.dbg.sel = Some(a); l.dbg.form = Some(BpForm::new(format!("0x{a:X}"), "sw")); }
    if let Some(a) = l.dbg.sel { if !l.dbg.dec.as_ref().map(|d| d.contains(a)).unwrap_or(false) { l.ensure_dec(a); } }
    if let Some(t) = act.follow { l.goto_disasm(t); }
}

fn row_menu(ui: &mut Ui, l: &mut Live, ins: &super::cpu::Insn, act: &mut RowAct) {
    let a = ins.addr;
    if ui.button("Assemble                 Space").clicked() { l.dbg.asm = Some(AsmDlg { addr: a, text: format!("{} {}", ins.mnem, ins.ops).trim().to_string(), nop_fill: true, ..Default::default() }); ui.close_menu(); }
    ui.menu_button("Breakpoint", |ui| {
        if ui.button("Toggle                   F2").clicked() { act.toggle = Some(a); ui.close_menu(); }
        if ui.button("Edit / conditional...    Shift+F2").clicked() { act.form = Some(a); ui.close_menu(); }
        if ui.button("Set hardware on execution").clicked() { let _ = l.call("bp_add", json!({ "kind": "hw", "addr": format!("0x{a:X}") })); l.refresh_bps(); ui.close_menu(); }
    });
    if ui.button("Run until selection       F4").clicked() { l.run_ctl("to"); ui.close_menu(); }
    if l.dbg.rec.pos > 0 && ui.button("Run back to selection     Shift+F4").clicked() { l.rec_back("to"); ui.close_menu(); }
    if ui.button("Set New Origin Here      Ctrl+*").clicked() { l.set_rip(a); ui.close_menu(); }
    if ins.target != 0 && ui.button("Follow                   Enter").clicked() { act.follow = Some(ins.target); ui.close_menu(); }
    ui.separator();
    if ui.button("Label                    :").clicked() { act.note = Some((a, "label")); ui.close_menu(); }
    if ui.button("Comment                  ;").clicked() { act.note = Some((a, "comment")); ui.close_menu(); }
    if ui.button(if ins.bookmark { "Remove bookmark          Ctrl+D" } else { "Bookmark                 Ctrl+D" }).clicked() { act.note = Some((a, "bookmark")); ui.close_menu(); }
    ui.separator();
    ui.menu_button("Find references to", |ui| {
        if ui.button("Selected address         Ctrl+R").clicked() { act.refs = Some(a); ui.close_menu(); }
        if ins.target != 0 && ui.button("Address / constant (the operand)").clicked() { act.refs = Some(ins.target); ui.close_menu(); }
    });
    ui.menu_button("Copy", |ui| {
        super::addr::copy_menu(ui, l, a);
        if ui.button("Selection (address, bytes, instruction, comment)").clicked() {
            ui.ctx().copy_text(format!("{} | {} | {} {} | {}", l.show_addr(a), bytes_text(&ins.bytes), ins.mnem, ins.ops, ins.comment).trim_end_matches(" | ").to_string()); ui.close_menu();
        }
        if ui.button("Instruction").clicked() { ui.ctx().copy_text(format!("{} {}", ins.mnem, ins.ops).trim().to_string()); ui.close_menu(); }
        if ui.button("Bytes").clicked() { ui.ctx().copy_text(bytes_text(&ins.bytes)); ui.close_menu(); }
    });
    ui.separator();
    if ui.button("AOB injection (Cheat Engine script)...").clicked() { act.inject = Some((a, "aob")); ui.close_menu(); }
    if ui.button("Code injection (Cheat Engine script)...").clicked() { act.inject = Some((a, "code")); ui.close_menu(); }
}

/// x64dbg's info box under the disassembly: the selected instruction's operands (address = value), whether the jump at
/// RIP is taken, and the address in every form.
pub fn info_box(ui: &mut Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
    let Some(a) = l.dbg.sel else { return };
    let Some(ins) = l.dbg.insns.iter().find(|i| i.addr == a).cloned() else { return };
    super::cpu::info_compute(l, a, &ins);
    let (forms, vals) = l.dbg.info_text.clone();
    let mono = mono();
    ui.add_space(2.0);
    if l.dbg.attached && l.dbg.state == "stopped" && a == l.dbg.rip && ins.kind == "jcc" {
        if let Some(t) = jcc_taken(&ins.mnem, l) { ui.label(RichText::new(if t { "Jump is taken" } else { "Jump is not taken" }).font(mono.clone()).color(xp.text)); }
    }
    for v in vals.split("   ").filter(|s| !s.is_empty()) { ui.label(RichText::new(v).font(mono.clone()).color(xp.text)); }
    if ins.target != 0 { ui.label(RichText::new(format!("{} {}", if ins.kind == "call" { "Call to" } else if ins.kind.starts_with('j') { "Jump to" } else { "Target" }, l.show_addr(ins.target))).font(mono.clone()).color(xp.text)); }
    let r = ui.add(egui::Label::new(RichText::new(&forms).font(mono).color(xp.addr)).sense(Sense::click()));
    r.on_hover_text("Right-click: copy the address in any form").context_menu(|ui| { super::addr::copy_menu(ui, l, a); });
}

const ERRS: &[(u32, &str)] = &[(0, "ERROR_SUCCESS"), (2, "ERROR_FILE_NOT_FOUND"), (3, "ERROR_PATH_NOT_FOUND"), (5, "ERROR_ACCESS_DENIED"), (6, "ERROR_INVALID_HANDLE"),
    (8, "ERROR_NOT_ENOUGH_MEMORY"), (18, "ERROR_NO_MORE_FILES"), (32, "ERROR_SHARING_VIOLATION"), (87, "ERROR_INVALID_PARAMETER"), (122, "ERROR_INSUFFICIENT_BUFFER"),
    (126, "ERROR_MOD_NOT_FOUND"), (127, "ERROR_PROC_NOT_FOUND"), (183, "ERROR_ALREADY_EXISTS"), (203, "ERROR_ENVVAR_NOT_FOUND"), (234, "ERROR_MORE_DATA"),
    (259, "ERROR_NO_MORE_ITEMS"), (997, "ERROR_IO_PENDING"), (1168, "ERROR_NOT_FOUND"), (1400, "ERROR_INVALID_WINDOW_HANDLE")];
const STATUS: &[(u32, &str)] = &[(0, "STATUS_SUCCESS"), (0x103, "STATUS_PENDING"), (0x80000005, "STATUS_BUFFER_OVERFLOW"), (0x80000006, "STATUS_NO_MORE_FILES"),
    (0x8000001A, "STATUS_NO_MORE_ENTRIES"), (0xC0000005, "STATUS_ACCESS_VIOLATION"), (0xC0000008, "STATUS_INVALID_HANDLE"), (0xC000000D, "STATUS_INVALID_PARAMETER"),
    (0xC0000022, "STATUS_ACCESS_DENIED"), (0xC0000023, "STATUS_BUFFER_TOO_SMALL"), (0xC0000034, "STATUS_OBJECT_NAME_NOT_FOUND"), (0xC0000035, "STATUS_OBJECT_NAME_COLLISION"),
    (0xC000003A, "STATUS_OBJECT_PATH_NOT_FOUND"), (0xC0000135, "STATUS_DLL_NOT_FOUND"), (0xC0000139, "STATUS_ENTRYPOINT_NOT_FOUND"), (0xC0000225, "STATUS_NOT_FOUND")];

pub fn regs_pane(ui: &mut Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
    let mono = mono();
    ui.horizontal(|ui| {
        if ui.add(egui::Button::new(RichText::new(if l.x.show_fpu { "Hide FPU" } else { "Show FPU" }).size(11.5)).small()).clicked() { l.x.show_fpu = !l.x.show_fpu; }
        if l.dbg.tid != 0 { ui.label(RichText::new(format!("thread {}", l.dbg.tid)).size(11.5).color(xp.addr)); }
    });
    if !l.dbg.attached { ui.label(RichText::new("Not debugging").font(mono).color(xp.addr)); return; }
    if l.dbg.state != "stopped" { ui.label(RichText::new("Running").font(mono).color(xp.addr)); return; }
    let regs = l.dbg.regs.clone();
    let mut follow: Option<super::addr::Follow> = None;
    let mut flip: Option<(String, u64)> = None;
    let mut from: Option<(String, u64)> = None;
    egui::ScrollArea::vertical().id_salt("x64-regs").auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let cw = ui.fonts(|f| f.glyph_width(&mono, '0'));
        let mut reg_row = |ui: &mut Ui, l: &mut Live, n: &str, v: u64, follow: &mut Option<super::addr::Follow>| {
            let changed = l.dbg.prev_regs.iter().find(|r| r.0 == n).map(|r| r.1 != v).unwrap_or(false);
            let (r, resp) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::click());
            let y = r.center().y;
            if resp.hovered() { ui.painter().rect_filled(r, 0.0, xp.sel.gamma_multiply(0.5)); }
            ui.painter().text(pos2(r.left() + 4.0, y), Align2::LEFT_CENTER, n.to_uppercase(), mono.clone(), xp.text);
            ui.painter().text(pos2(r.left() + 4.0 + 7.0 * cw, y), Align2::LEFT_CENTER, format!("{v:016X}"), mono.clone(), if changed { xp.regs_mod } else { xp.text });
            let note = l.annotate_cached(v);
            if !note.is_empty() { ui.painter().text(pos2(r.left() + 4.0 + 25.0 * cw, y), Align2::LEFT_CENTER, &note, mono.clone(), if note.starts_with('"') { xp.text } else { xp.auto_comment }); }
            if resp.double_clicked() { l.dbg.reg_edit = Some((n.to_string(), format!("{v:X}"))); }
            resp.context_menu(|ui| {
                if l.dbg.rec.pos > 0 && n != "rip" { if ui.button("Where did this value come from?").clicked() { from = Some((n.to_string(), 0)); ui.close_menu(); } ui.separator(); }
                if l.dbg.rec.past { ui.label("A recorded moment: go back to now to change registers."); if let Some(f) = super::addr::value_menu(ui, l, v) { *follow = Some(f); } return; }
                if ui.button("Modify value             Enter").clicked() { l.dbg.reg_edit = Some((n.to_string(), format!("{v:X}"))); ui.close_menu(); }
                if ui.button("Increment                +").clicked() { let _ = l.call("dbg_set_reg", json!({ "tid": l.dbg.tid, "name": n, "value": format!("0x{:X}", v.wrapping_add(1)) })); l.refresh_regs(); ui.close_menu(); }
                if ui.button("Decrement                -").clicked() { let _ = l.call("dbg_set_reg", json!({ "tid": l.dbg.tid, "name": n, "value": format!("0x{:X}", v.wrapping_sub(1)) })); l.refresh_regs(); ui.close_menu(); }
                if ui.button("Zero value               0").clicked() { let _ = l.call("dbg_set_reg", json!({ "tid": l.dbg.tid, "name": n, "value": "0" })); l.refresh_regs(); ui.close_menu(); }
                ui.separator();
                if let Some(f) = super::addr::value_menu(ui, l, v) { *follow = Some(f); }
            });
        };
        for (n, v) in regs.iter().filter(|r| !["rflags", "gs_base", "fs_base"].contains(&r.0.as_str())) {
            if n == "rip" { ui.add_space(6.0); }
            reg_row(ui, l, n, *v, &mut follow);
        }
        ui.add_space(6.0);
        if let Some((_, v)) = regs.iter().find(|r| r.0 == "rflags") { reg_row(ui, l, "rflags", *v, &mut follow); }
        let fl = l.dbg.flags.clone();
        for row in [["zf", "pf", "af"], ["of", "sf", "df"], ["cf", "tf", "if"]] {
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
            for (c, n) in row.iter().enumerate() {
                let v = fl.iter().find(|f| f.0 == *n).map(|f| f.1).unwrap_or(0);
                let changed = l.dbg.prev_flags.iter().find(|f| f.0 == *n).map(|f| f.1 != v).unwrap_or(false);
                let x = r.left() + 4.0 + c as f32 * 7.0 * cw;
                ui.painter().text(pos2(x, r.center().y), Align2::LEFT_CENTER, n.to_uppercase(), mono.clone(), xp.text);
                ui.painter().text(pos2(x + 3.0 * cw, r.center().y), Align2::LEFT_CENTER, v.to_string(), mono.clone(), if changed { xp.regs_mod } else { xp.text });
                let cell = Rect::from_min_size(pos2(x, r.top()), vec2(5.0 * cw, ROW));
                if ui.interact(cell, ui.id().with(("flag", *n)), Sense::click()).on_hover_text("Double-click flips it").double_clicked() { flip = Some((n.to_string(), v)); }
            }
        }
        ui.add_space(6.0);
        if let Some((e, s)) = l.dbg.lasterr {
            let en = ERRS.iter().find(|x| x.0 == e).map(|x| x.1).unwrap_or("");
            let sn = STATUS.iter().find(|x| x.0 == s).map(|x| x.1).unwrap_or("");
            for t in [format!("LastError  {e:08X} ({en})"), format!("LastStatus {s:08X} ({sn})")] {
                let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
                ui.painter().text(pos2(r.left() + 4.0, r.center().y), Align2::LEFT_CENTER, t, mono.clone(), xp.text);
            }
            ui.add_space(6.0);
        }
        let gs = regs.iter().find(|r| r.0 == "gs_base").map(|r| r.1).unwrap_or(0);
        if gs != 0 { ui.label(RichText::new(format!("GS base    {gs:016X}  (TEB)")).font(mono.clone()).color(xp.text)); }
        if l.x.show_fpu {
            ui.add_space(6.0);
            for (i, x) in l.dbg.xmm.iter().enumerate() { ui.label(RichText::new(format!("XMM{i:<2} {x}")).font(mono.clone()).color(xp.text)); }
        }
    });
    if let Some((n, v)) = flip { let _ = l.call("dbg_set_reg", json!({ "tid": l.dbg.tid, "name": n, "value": if v == 0 { "1" } else { "0" } })); l.refresh_regs(); }
    if let Some((r, _)) = from { l.origin_of(&r, "", 8); }
    if let Some(f) = follow { l.follow(f); }
    reg_edit_window(ui.ctx(), l);
}

fn reg_edit_window(ctx: &Context, l: &mut Live) {
    let Some((n, mut t)) = l.dbg.reg_edit.take() else { return };
    let mut keep = true;
    egui::Window::new(format!("Modify value: {}", n.to_uppercase())).collapsible(false).resizable(false).show(ctx, |ui| {
        ui.label(RichText::new("Expression: 1F (hex), .31 (decimal), rcx+8, [rsp]").size(11.5));
        let r = ui.add(egui::TextEdit::singleline(&mut t).font(egui::TextStyle::Monospace).desired_width(260.0));
        r.request_focus();
        if ui.input(|i| i.key_pressed(Key::Enter)) {
            if l.call("dbg_set_reg", json!({ "tid": l.dbg.tid, "name": n, "value": t })).is_some() { l.refresh_regs(); }
            keep = false;
        }
        if ui.input(|i| i.key_pressed(Key::Escape)) { keep = false; }
    });
    if keep { l.dbg.reg_edit = Some((n, t)); }
}

/// The arguments under the registers: x64 fastcall (rcx, rdx, r8, r9, then the stack above the return address).
pub fn args_pane(ui: &mut Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
    let mono = mono();
    ui.set_min_height(ui.available_height());   // (a panel takes its content's height: one line of text would shrink it for good)
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (args, n) in [(false, "Variables"), (true, "Arguments")] { if tab_button(ui, n, l.x.args_tab == args).clicked() { l.x.args_tab = args; } }
    });
    if !l.x.args_tab { super::locals::pane(ui, l); return; }
    if l.dbg.params.is_empty() || l.dbg.state != "stopped" { ui.horizontal(|ui| {
        ui.label(RichText::new("Default (x64 fastcall)").size(11.5).color(xp.text));
        egui::ComboBox::from_id_salt("x64-argn").selected_text(l.x.args_n.to_string()).width(44.0).show_ui(ui, |ui| {
            for n in 1..=10 { ui.selectable_value(&mut l.x.args_n, n, n.to_string()); }
        });
    }); }
    if !(l.dbg.attached && l.dbg.state == "stopped") { return; }
    if !l.dbg.params.is_empty() { super::rec::params(ui, l); return; }
    egui::ScrollArea::vertical().id_salt("x64-args").auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        for i in 1..=l.x.args_n {
            let (src, v) = match i {
                1 => ("rcx".to_string(), l.reg("rcx")), 2 => ("rdx".to_string(), l.reg("rdx")), 3 => ("r8".to_string(), l.reg("r8")), 4 => ("r9".to_string(), l.reg("r9")),
                _ => { let off = 0x28 + 8 * (i as u64 - 5); (format!("[rsp+{off:X}]"), l.dbg.stack.get(off as usize / 8).map(|s| s.1).unwrap_or(0)) }
            };
            let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
            let cw = ui.fonts(|f| f.glyph_width(&mono, '0'));
            let y = r.center().y;
            ui.painter().text(pos2(r.left() + 4.0, y), Align2::LEFT_CENTER, format!("{i}: {src}"), mono.clone(), xp.arg_label);
            ui.painter().text(pos2(r.left() + 4.0 + 15.0 * cw, y), Align2::LEFT_CENTER, format!("{v:016X}"), mono.clone(), xp.text);
            let n = l.annotate_cached(v);
            if !n.is_empty() { ui.painter().text(pos2(r.left() + 4.0 + 33.0 * cw, y), Align2::LEFT_CENTER, n, mono.clone(), xp.auto_comment); }
        }
    });
}

#[derive(Clone, Default)]
pub struct WatchRow { pub expr: String, pub ty: String, pub value: String, pub prev: String }

pub struct XState {
    pub show_fpu: bool,
    pub args_n: usize,
    pub args_tab: bool,                // the pane under the registers: Variables / Arguments
    pub dump_tab: usize,               // 0..2 Dump 1-3, 3 Watch 1
    pub dumps: [(u64, String); 3],
    pub watches: Vec<WatchRow>,
    pub watch_new: String,
    pub disasm_scroll: Option<u64>,    // put this row in the middle
    pub disasm_show: Option<u64>,      // scroll only as far as this row needs to be seen
    pub disasm_offset: Option<f32>,    // the scroll position after rows were added or dropped above
    pub dump_offset: Option<f32>,
    pub goto: Option<(u8, String, String)>,   // (0 disassembly / 1 dump, text, error): Ctrl+G
    pub cmd: String,
    pub hist: Vec<String>,
    pub hist_pos: Option<usize>,
    pub debug_time: Duration,
    pub debug_since: Option<Instant>,
    pub title: String,
    pub focus_cmd: bool,
    pub help: bool,
}

impl Default for XState {
    fn default() -> Self {
        XState { show_fpu: false, args_n: 5, args_tab: false, dump_tab: 0, dumps: Default::default(), watches: vec![], watch_new: String::new(), disasm_scroll: None, disasm_show: None, disasm_offset: None, dump_offset: None, goto: None,
            cmd: String::new(), hist: vec![], hist_pos: None, debug_time: Duration::ZERO, debug_since: None, title: String::new(), focus_cmd: false, help: false }
    }
}

pub fn dump_pane(ui: &mut Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (k, n) in ["Dump 1", "Dump 2", "Dump 3", "Watch 1"].iter().enumerate() {
            if tab_button(ui, n, l.x.dump_tab == k).clicked() && l.x.dump_tab != k { l.switch_dump(k); }
        }
    });
    if l.x.dump_tab == 3 { watch_pane(ui, l, &xp); return; }
    let mono = mono();
    let cw = ui.fonts(|f| f.glyph_width(&mono, '0'));
    let base = l.dbg.dump_addr;
    let addr_w = (l.show_addr(base).len().max(16) as f32 + 2.0) * cw;
    // header
    let (hr, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW), Sense::hover());
    ui.painter().rect_filled(hr, 0.0, xp.header_bg);
    let xh = hr.left() + 4.0 + addr_w;
    ui.painter().text(pos2(hr.left() + 4.0, hr.center().y), Align2::LEFT_CENTER, "Address", mono.clone(), xp.header_fg);
    ui.painter().text(pos2(xh, hr.center().y), Align2::LEFT_CENTER, "Hex", mono.clone(), xp.header_fg);
    ui.painter().text(pos2(xh + 49.0 * cw, hr.center().y), Align2::LEFT_CENTER, "ASCII", mono.clone(), xp.header_fg);
    let mut from: Option<(u64, u64)> = None;
    let mut follow: Option<super::addr::Follow> = None;
    let mut area = egui::ScrollArea::vertical().id_salt("x64-dump").auto_shrink([false, false]);
    if let Some(o) = l.x.dump_offset.take() { area = area.vertical_scroll_offset(o); }
    let shown = area.show(ui, |ui| {
        let n = l.dbg.dump.len().div_ceil(16);
        let (all, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW * n as f32), Sense::hover());
        for (row, c) in l.dbg.dump.clone().chunks(16).enumerate() {
            let r = Rect::from_min_size(pos2(all.left(), all.top() + ROW * row as f32), vec2(all.width(), ROW));
            if !ui.is_rect_visible(r) { continue; }
            let y = r.center().y;
            let ra = base + 16 * row as u64;
            ui.painter().text(pos2(r.left() + 4.0, y), Align2::LEFT_CENTER, l.show_addr(ra), mono.clone(), xp.text);
            for (i, b) in c.iter().enumerate() {
                let col = match *b { 0 => xp.d00, 0x7F => xp.d7f, 0xFF => xp.dff, 0x20..=0x7E => xp.dprint, _ => xp.text };
                ui.painter().text(pos2(xh + (i as f32 * 3.0 + if i >= 8 { 1.0 } else { 0.0 }) * cw, y), Align2::LEFT_CENTER, format!("{b:02X}"), mono.clone(), col);
            }
            let asc: String = c.iter().map(|&b| if (0x20..0x7F).contains(&b) { b as char } else { '.' }).collect();
            ui.painter().text(pos2(xh + 49.0 * cw, y), Align2::LEFT_CENTER, asc, mono.clone(), xp.text);
            let resp = ui.interact(r, ui.id().with(("x64-dump", row)), Sense::click());
            resp.context_menu(|ui| {
                if ui.button("Go to expression...       Ctrl+G").clicked() { l.x.goto = Some((1, String::new(), String::new())); ui.close_menu(); }
                if l.dbg.attached && l.dbg.rec.pos > 0 && l.dbg.state == "stopped" {
                    ui.menu_button("Where did it come from?", |ui| {
                        for (o, s) in [(0usize, 8u64), (8, 8), (0, 4), (4, 4), (8, 4), (12, 4)] {
                            if o + s as usize <= c.len() && ui.button(format!("{} at {}", if s == 8 { "qword" } else { "dword" }, l.show_addr(ra + o as u64))).clicked() { from = Some((ra + o as u64, s)); ui.close_menu(); }
                        }
                    });
                }
                if c.len() >= 8 {
                    let q = u64::from_le_bytes(c[0..8].try_into().unwrap());
                    ui.menu_button(format!("The qword here: {q:X}"), |ui| { if let Some(f) = super::addr::value_menu(ui, l, q) { follow = Some(f); } });
                }
                super::addr::copy_menu(ui, l, ra);
            });
        }
    });
    // endless scrolling: down as the end comes near, up when the wheel turns at the top (the start is the address asked for)
    let (top, view, all) = (shown.state.offset.y, shown.inner_rect.height(), shown.content_size.y);
    let wheel = if ui.rect_contains_pointer(shown.inner_rect) { ui.input(|i| i.smooth_scroll_delta.y + i.raw_scroll_delta.y) } else { 0.0 };
    let turning = wheel != 0.0 || top > 0.0;
    let moved = if turning && top + view > all - 4.0 * ROW { l.dump_more(true) } else if wheel > 0.0 && top < 4.0 * ROW { l.dump_more(false) } else { 0 };
    if moved != 0 { l.x.dump_offset = Some((top + moved as f32 * ROW).max(0.0)); }
    if let Some((a, n)) = from { l.origin_of("", &format!("0x{a:X}"), n); }
    if let Some(f) = follow { l.follow(f); }
}

fn watch_pane(ui: &mut Ui, l: &mut Live, xp: &XPal) {
    let mono = mono();
    let mut del: Option<usize> = None;
    egui_extras::TableBuilder::new(ui).id_salt("x64-watch").striped(false).resizable(true)
        .column(egui_extras::Column::initial(220.0)).column(egui_extras::Column::initial(260.0)).column(egui_extras::Column::remainder())
        .header(ROW + 2.0, |mut h| { for t in ["Expression", "Value", "Type"] { h.col(|ui| { ui.label(RichText::new(t).font(mono.clone()).color(xp.header_fg)); }); } })
        .body(|mut body| {
            for (i, w) in l.x.watches.clone().iter().enumerate() {
                body.row(ROW + 2.0, |mut row| {
                    row.col(|ui| { ui.label(RichText::new(&w.expr).font(mono.clone()).color(xp.text)); });
                    row.col(|ui| { ui.label(RichText::new(&w.value).font(mono.clone()).color(if !w.prev.is_empty() && w.prev != w.value { xp.regs_mod } else { xp.text })); });
                    row.col(|ui| {
                        let mut ty = w.ty.clone();
                        egui::ComboBox::from_id_salt(("wt", i)).selected_text(&ty).width(80.0).show_ui(ui, |ui| {
                            for t in ["uint", "int", "float", "ascii", "unicode"] { ui.selectable_value(&mut ty, t.to_string(), t); }
                        });
                        if ty != w.ty { l.x.watches[i].ty = ty; l.eval_watches(); }
                    });
                    row.response().context_menu(|ui| { if ui.button("Delete").clicked() { del = Some(i); ui.close_menu(); } });
                });
            }
        });
    if let Some(i) = del { l.x.watches.remove(i); }
    ui.horizontal(|ui| {
        let r = ui.add(egui::TextEdit::singleline(&mut l.x.watch_new).hint_text("add a watch: rax, [rsp+8], dword:[game.exe+1234]").desired_width(340.0).font(egui::TextStyle::Monospace));
        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) && !l.x.watch_new.trim().is_empty() {
            l.x.watches.push(WatchRow { expr: l.x.watch_new.trim().to_string(), ty: "uint".into(), ..Default::default() });
            l.x.watch_new.clear(); l.eval_watches();
        }
    });
}

pub fn stack_pane(ui: &mut Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    ui.painter().rect_filled(ui.max_rect(), 0.0, xp.bg);
    let mono = mono();
    let cw = ui.fonts(|f| f.glyph_width(&mono, '0'));
    let rsp = l.reg("rsp");
    let mut follow: Option<super::addr::Follow> = None;
    let stack = l.dbg.stack.clone();
    let mut from: Option<u64> = None;
    let aw = (stack.iter().map(|s| l.show_addr(s.0).len()).max().unwrap_or(16).max(16) as f32 + 2.0) * cw;
    egui::ScrollArea::vertical().id_salt("x64-stack").auto_shrink([false, false]).show(ui, |ui| {
        let (all, _) = ui.allocate_exact_size(vec2(ui.available_width(), ROW * stack.len() as f32), Sense::hover());
        for (k, (a, v, note, ret)) in stack.iter().enumerate() {
            let r = Rect::from_min_size(pos2(all.left(), all.top() + ROW * k as f32), vec2(all.width(), ROW));
            let y = r.center().y;
            let (afg, abg) = if *a == rsp { (xp.csp_fg, xp.csp_bg) } else { (xp.addr, T) };
            if abg != T { ui.painter().rect_filled(Rect::from_min_max(r.min, pos2(r.left() + aw, r.bottom())), 0.0, abg); }
            ui.painter().text(pos2(r.left() + 4.0, y), Align2::LEFT_CENTER, l.show_addr(*a), mono.clone(), afg);
            ui.painter().text(pos2(r.left() + aw + 4.0, y), Align2::LEFT_CENTER, format!("{v:016X}"), mono.clone(), xp.text);
            if !note.is_empty() { ui.painter().text(pos2(r.left() + aw + 20.0 * cw, y), Align2::LEFT_CENTER, note, mono.clone(), if *ret { xp.return_to } else { xp.text }); }
            let resp = ui.interact(r, ui.id().with(("x64-stack", k)), Sense::click());
            if resp.double_clicked() && l.module_of(*v).is_some() { follow = Some(super::addr::Follow::Disasm(*v)); }
            let (a, v) = (*a, *v);
            resp.context_menu(|ui| {
                if l.dbg.rec.pos > 0 { if ui.button("Where did this value come from?").clicked() { from = Some(a); ui.close_menu(); } ui.separator(); }
                if let Some(f) = super::addr::value_menu(ui, l, v) { follow = Some(f); }
                ui.separator();
                ui.menu_button("This slot's address", |ui| { if let Some(f) = super::addr::value_menu(ui, l, a) { follow = Some(f); } });
            });
        }
    });
    if let Some(a) = from { l.origin_of("", &format!("0x{a:X}"), 8); }
    if let Some(f) = follow { l.follow(f); }
}

// ---- Live: the pieces the panes need -------------------------------------------------------------------------------

impl Live {
    pub fn goto_disasm(&mut self, a: u64) {
        self.dbg.follow = false;
        if !self.dbg.insns.iter().skip(4).take(self.dbg.insns.len().saturating_sub(12)).any(|i| i.addr == a) { self.disasm_at(a, 12); }
        self.dbg.sel = Some(a);
        self.x.disasm_scroll = Some(a);
    }
    pub fn set_rip(&mut self, a: u64) {
        let _ = self.call("dbg_set_reg", json!({ "tid": self.dbg.tid, "name": "rip", "value": format!("0x{a:X}") }));
        self.refresh_regs();
    }
    pub fn switch_dump(&mut self, k: usize) {
        let cur = self.x.dump_tab;
        if cur < 3 { self.x.dumps[cur] = (self.dbg.dump_addr, self.dbg.dump_text.clone()); }
        self.x.dump_tab = k;
        if k < 3 {
            let (a, t) = self.x.dumps[k].clone();
            if a != 0 { self.dbg.dump_addr = a; self.dbg.dump_text = t; self.read_dump(); }
        } else { self.eval_watches(); }
    }
    /// Evaluate an expression: through the debugger while stopped (registers, [memory]), else the address resolver.
    pub fn eval_expr(&mut self, e: &str) -> Result<u64, String> {
        let saved = std::mem::take(&mut self.error);
        let mut r = Err(String::new());
        if self.dbg.attached && self.dbg.state == "stopped" {
            r = match self.call("dbg_eval", json!({ "expr": e, "tid": self.dbg.tid })) { Some(v) => Ok(hexv(&v["value"])), None => Err(std::mem::take(&mut self.error)) };
        }
        if r.is_err() {
            if let Some(v) = self.call("resolve", json!({ "expr": e })) { r = Ok(hexv(&v["addr"])); } else if r.as_ref().err().map(|s| s.is_empty()).unwrap_or(true) { r = Err(std::mem::take(&mut self.error)); }
        }
        self.error = saved;
        r
    }
    pub fn eval_watches(&mut self) {
        for i in 0..self.x.watches.len() {
            let w = self.x.watches[i].clone();
            let v = match self.eval_expr(&w.expr) {
                Ok(v) => match w.ty.as_str() {
                    "int" => format!("{}", v as i64),
                    "float" => format!("{} / {}", f32::from_bits(v as u32), f64::from_bits(v)),
                    "ascii" | "unicode" => {
                        let r = self.call("read", json!({ "addr": format!("0x{v:X}"), "size": 128 })).map(|x| super::cpu::unhex(x["hex"].as_str().unwrap_or(""))).unwrap_or_default();
                        if w.ty == "ascii" { format!("\"{}\"", r.iter().take_while(|&&c| c != 0).map(|&c| if (0x20..0x7F).contains(&c) { c as char } else { '.' }).collect::<String>()) }
                        else { let u: Vec<u16> = r.chunks(2).filter(|c| c.len() == 2).map(|c| u16::from_le_bytes([c[0], c[1]])).take_while(|&c| c != 0).collect(); format!("L\"{}\"", String::from_utf16_lossy(&u)) }
                    }
                    _ => format!("{v:016X}"),
                },
                Err(e) => if e.is_empty() { "???".into() } else { format!("??? ({e})") },
            };
            let wr = &mut self.x.watches[i];
            wr.prev = std::mem::replace(&mut wr.value, v);
        }
    }
    /// Registers again after a change made while stopped (x64dbg updates the views at once).
    pub fn refresh_regs(&mut self) { self.dbg_poll_force_stop(); }
}

// ---- chrome: menus, toolbar, tabs, command line, status bar --------------------------------------------------------

pub fn tab_button(ui: &mut Ui, text: &str, on: bool) -> egui::Response {
    let p = crate::ui::theme::pal(ui.ctx());
    let font = FontId::proportional(12.5);
    let w = ui.fonts(|f| f.layout_no_wrap(text.to_string(), font.clone(), p.text).size().x) + 18.0;
    let (r, resp) = ui.allocate_exact_size(vec2(w, 22.0), Sense::click());
    let bg = if on { ui.visuals().panel_fill } else if resp.hovered() { p.hover_bg } else { ui.visuals().faint_bg_color };
    let rr = if on { r } else { r.shrink2(vec2(0.0, 1.0)).translate(vec2(0.0, 1.0)) };
    ui.painter().rect_filled(rr, egui::CornerRadius { nw: 3, ne: 3, sw: 0, se: 0 }, bg);
    let s = Stroke::new(1.0, p.border_strong);
    ui.painter().line_segment([rr.left_bottom(), rr.left_top()], s);
    ui.painter().line_segment([rr.left_top(), rr.right_top()], s);
    ui.painter().line_segment([rr.right_top(), rr.right_bottom()], s);
    if !on { ui.painter().line_segment([r.left_bottom(), r.right_bottom()], s); }
    ui.painter().text(rr.center(), Align2::CENTER_CENTER, text, font, if on { p.text_strong } else { p.text });
    resp
}

#[derive(Clone, Copy, PartialEq)]
enum Icon { Open, Restart, Close, Attach, Run, Pause, Into, Over, Return, User, Cursor, Line, Back, BackOver, BackLine, BackRun, Bp, Patch, Exc, Cmd }

fn icon_button(ui: &mut Ui, icon: Icon, enabled: bool, tip: &str) -> bool {
    let (r, resp) = ui.allocate_exact_size(vec2(24.0, 22.0), if enabled { Sense::click() } else { Sense::hover() });
    let p = crate::ui::theme::pal(ui.ctx());
    if enabled && resp.hovered() { ui.painter().rect(r, 3.0, p.hover_bg, Stroke::new(1.0, p.border), egui::StrokeKind::Inside); }
    let dim = |c: Color32| if enabled { c } else { c.gamma_multiply(0.3) };
    let g = dim(rgb(0x2EA043)); let b = dim(rgb(0x3B82F6)); let red = dim(rgb(0xE5484D)); let y = dim(rgb(0xE8B931)); let o = dim(rgb(0xE07B1A)); let fg = dim(p.text);
    let c = r.center();
    let pt = ui.painter();
    let tri = |pt: &egui::Painter, cx: f32, col: Color32| pt.add(egui::Shape::convex_polygon(vec![pos2(cx - 4.0, c.y - 6.0), pos2(cx + 5.0, c.y), pos2(cx - 4.0, c.y + 6.0)], col, Stroke::NONE));
    let arrow = |pt: &egui::Painter, from: egui::Pos2, to: egui::Pos2, col: Color32| {
        pt.line_segment([from, to], Stroke::new(2.0, col));
        let d = (to - from).normalized(); let n = vec2(-d.y, d.x);
        pt.add(egui::Shape::convex_polygon(vec![to + d * 2.0, to - d * 4.0 + n * 4.0, to - d * 4.0 - n * 4.0], col, Stroke::NONE));
    };
    match icon {
        Icon::Open => { pt.rect_filled(Rect::from_center_size(c + vec2(0.0, 1.5), vec2(15.0, 10.0)), 1.0, y); pt.rect_filled(Rect::from_min_size(c + vec2(-7.5, -6.0), vec2(6.0, 3.0)), 1.0, y); }
        Icon::Restart => { pt.add(egui::Shape::line((0..=20).map(|i| { let a = 0.6 + i as f32 * 0.24; c + vec2(a.cos(), a.sin()) * 6.0 }).collect(), Stroke::new(2.0, b))); arrow(pt, c + vec2(5.0, -5.0), c + vec2(6.5, -1.0), b); }
        Icon::Close => { let s = Stroke::new(2.5, red); pt.line_segment([c + vec2(-5.0, -5.0), c + vec2(5.0, 5.0)], s); pt.line_segment([c + vec2(5.0, -5.0), c + vec2(-5.0, 5.0)], s); }
        Icon::Attach => { pt.circle_stroke(c + vec2(-3.0, 0.0), 4.0, Stroke::new(2.0, g)); pt.circle_stroke(c + vec2(3.0, 0.0), 4.0, Stroke::new(2.0, g)); }
        Icon::Run => { tri(pt, c.x, g); }
        Icon::Pause => { pt.rect_filled(Rect::from_center_size(c + vec2(-3.0, 0.0), vec2(3.5, 12.0)), 0.0, b); pt.rect_filled(Rect::from_center_size(c + vec2(3.0, 0.0), vec2(3.5, 12.0)), 0.0, b); }
        Icon::Into => { arrow(pt, c + vec2(0.0, -7.0), c + vec2(0.0, 3.0), b); pt.circle_filled(c + vec2(0.0, 7.0), 2.0, fg); }
        Icon::Over => { pt.add(egui::Shape::line((0..=16).map(|i| { let a = std::f32::consts::PI + i as f32 * std::f32::consts::PI / 16.0; c + vec2(a.cos() * 6.0, a.sin() * 6.0 + 2.0) }).collect(), Stroke::new(2.0, b))); arrow(pt, c + vec2(6.0, 0.0), c + vec2(6.0, 4.0), b); pt.circle_filled(c + vec2(0.0, 6.5), 2.0, fg); }
        Icon::Return => { arrow(pt, c + vec2(0.0, 6.0), c + vec2(0.0, -4.0), b); pt.line_segment([c + vec2(-6.0, -8.0), c + vec2(6.0, -8.0)], Stroke::new(1.5, fg)); }
        Icon::User => { tri(pt, c.x - 3.0, g); pt.text(c + vec2(6.0, 2.0), Align2::CENTER_CENTER, "U", FontId::proportional(10.0), fg); }
        Icon::Cursor => { tri(pt, c.x - 3.0, g); pt.line_segment([c + vec2(6.0, -7.0), c + vec2(6.0, 7.0)], Stroke::new(2.0, fg)); }
        Icon::Line => { pt.text(c + vec2(-3.0, 0.0), Align2::CENTER_CENTER, "C", FontId::monospace(13.0), fg); arrow(pt, c + vec2(5.0, -6.0), c + vec2(5.0, 3.0), b); }
        // the same steps, backwards: orange, pointing left
        Icon::Back => { arrow(pt, c + vec2(7.0, 0.0), c + vec2(-3.0, 0.0), o); pt.circle_filled(c + vec2(-8.0, 0.0), 2.0, fg); }
        Icon::BackOver => { pt.add(egui::Shape::line((0..=16).map(|i| { let a = std::f32::consts::PI + i as f32 * std::f32::consts::PI / 16.0; c + vec2(a.cos() * 6.0, a.sin() * 6.0 + 2.0) }).collect(), Stroke::new(2.0, o))); arrow(pt, c + vec2(-6.0, 1.0), c + vec2(-6.0, 4.0), o); pt.circle_filled(c + vec2(0.0, 6.0), 2.0, fg); }
        Icon::BackLine => { pt.text(c + vec2(4.0, 0.0), Align2::CENTER_CENTER, "C", FontId::monospace(13.0), fg); arrow(pt, c + vec2(-5.0, 6.0), c + vec2(-5.0, -3.0), o); }
        Icon::BackRun => { pt.add(egui::Shape::convex_polygon(vec![c + vec2(-6.0, 0.0), c + vec2(4.0, -6.0), c + vec2(4.0, 6.0)], o, Stroke::NONE)); }
        Icon::Bp => { pt.circle_filled(c, 5.5, red); }
        Icon::Patch => { pt.text(c, Align2::CENTER_CENTER, "P", FontId::monospace(14.0), dim(rgb(0xD97706))); }
        Icon::Exc => { pt.add(egui::Shape::convex_polygon(vec![c + vec2(1.0, -8.0), c + vec2(-5.0, 1.0), c + vec2(0.0, 1.0)], y, Stroke::NONE)); pt.add(egui::Shape::convex_polygon(vec![c + vec2(0.0, -1.0), c + vec2(5.0, -1.0), c + vec2(-1.0, 8.0)], y, Stroke::NONE)); }
        Icon::Cmd => { pt.text(c, Align2::CENTER_CENTER, ">_", FontId::monospace(11.0), fg); }
    }
    let resp = resp.on_hover_text(tip);
    enabled && resp.clicked()
}

fn sep(ui: &mut Ui) { let (r, _) = ui.allocate_exact_size(vec2(9.0, 20.0), Sense::hover()); ui.painter().vline(r.center().x, r.y_range(), Stroke::new(1.0, crate::ui::theme::pal(ui.ctx()).border_strong)); }

pub fn menus(ui: &mut Ui, l: &mut Live) {
    let attached = l.dbg.attached;
    let stopped = attached && l.dbg.state == "stopped";
    egui::menu::bar(ui, |ui| {
        ui.menu_button("File", |ui| {
            if ui.button("Open / launch a program...     F3").clicked() { l.show_launch = true; ui.close_menu(); }
            if ui.button("Attach to a process...         Alt+A").clicked() { l.show_procs = true; l.refresh_procs(); ui.close_menu(); }
            if ui.add_enabled(l.pid.is_some() && !attached, egui::Button::new("Start debugging this process")).clicked() { l.dbg_attach(); ui.close_menu(); }
            if ui.add_enabled(attached, egui::Button::new("Detach                          Ctrl+Alt+F2")).clicked() { l.dbg_detach(); ui.close_menu(); }
            ui.separator();
            if ui.button("Exit                            Alt+X").clicked() { ui.ctx().send_viewport_cmd(egui::ViewportCommand::Close); ui.close_menu(); }
        });
        ui.menu_button("View", |ui| {
            for (t, n, k) in TABS { if ui.button(format!("{n:<26}{k}")).clicked() { l.tab = t; ui.close_menu(); } }
            ui.separator();
            let mut c = !l.dbg.hide_c;
            if ui.checkbox(&mut c, "Decompiled C beside the disassembly").changed() { l.dbg.hide_c = !c; ui.close_menu(); }
            if ui.add_enabled(l.pid.is_some(), egui::Button::new("Memory view (Cheat Engine)")).clicked() {
                let a = l.main_module().map(|m| format!("0x{:X}", m.1)).unwrap_or_default();
                l.open_mem(&a); ui.close_menu();
            }
        });
        ui.menu_button("Debug", |ui| {
            let item = |ui: &mut Ui, en: bool, t: &str| ui.add_enabled(en, egui::Button::new(t)).clicked();
            if item(ui, stopped, "Run                             F9") { l.run_ctl("run"); ui.close_menu(); }
            if item(ui, attached && l.dbg.state == "running", "Pause                           F12") { l.run_ctl("pause"); ui.close_menu(); }
            if item(ui, attached, "Detach                          Ctrl+Alt+F2") { l.dbg_detach(); ui.close_menu(); }
            ui.separator();
            if item(ui, stopped, "Step into                       F7") { l.run_ctl("into"); ui.close_menu(); }
            if item(ui, stopped, "Step over                       F8") { l.run_ctl("over"); ui.close_menu(); }
            if item(ui, stopped, "Execute till return             Ctrl+F9") { l.run_ctl("out"); ui.close_menu(); }
            if item(ui, stopped, "Run to user code                Alt+F9") { l.run_to_user(); ui.close_menu(); }
            if item(ui, stopped && l.dbg.sel.is_some(), "Run until selection             F4") { l.run_ctl("to"); ui.close_menu(); }
            if item(ui, stopped, "Step C line                     Shift+F8") { l.step_line(); ui.close_menu(); }
            ui.separator();
            let back = stopped && l.dbg.rec.pos > 0;
            if item(ui, back, "Run back to a breakpoint        Shift+F9") { l.rec_back("run"); ui.close_menu(); }
            if item(ui, back, "Step back                       Shift+F7") { l.rec_back("into"); ui.close_menu(); }
            if item(ui, back, "Step back over                  Ctrl+F8") { l.rec_back("over"); ui.close_menu(); }
            if item(ui, back, "Back to the call                Ctrl+Shift+F9") { l.rec_back("out"); ui.close_menu(); }
            if item(ui, back, "Step back a C line              Ctrl+Shift+F8") { l.rec_back_line(); ui.close_menu(); }
            if item(ui, back && l.dbg.sel.is_some(), "Run back to selection           Shift+F4") { l.rec_back("to"); ui.close_menu(); }
            if item(ui, l.dbg.rec.past, "Back to now") { l.rec_goto(None); ui.close_menu(); }
            ui.separator();
            if item(ui, stopped, "Record until this function returns   Ctrl+F7") { l.rec_start(true); ui.close_menu(); }
            if item(ui, stopped, "Record until a breakpoint or Pause   Ctrl+Shift+F7") { l.rec_start(false); ui.close_menu(); }
            ui.separator();
            if item(ui, true, "Command line                    Ctrl+Enter") { l.x.focus_cmd = true; ui.close_menu(); }
        });
        super::view::table_menu(ui, l);
        ui.menu_button("Options", |ui| {
            ui.label(RichText::new("Theme").strong());
            for (k, n) in [("light", "x64dbg default (light)"), ("dark", "Dark")] {
                let on = (if l.settings.theme.is_empty() { "light" } else { l.settings.theme.as_str() }) == k;
                if ui.radio(on, n).clicked() { l.settings.theme = k.into(); l.save_settings(); ui.close_menu(); }
            }
            ui.separator();
            ui.label(RichText::new("Addresses read as").strong());
            for (k, n) in super::addr::STYLES { if ui.radio(l.settings.addr_style == k, n).clicked() { l.settings.addr_style = k.into(); l.save_settings(); ui.close_menu(); } }
            ui.separator();
            if ui.button("Exceptions and events...").clicked() { l.open_exception_settings(); ui.close_menu(); }
        });
        ui.menu_button("Help", |ui| { if ui.button("Keyboard shortcuts").clicked() { l.x.help = true; ui.close_menu(); } });
    });
}

pub const TABS: [(Tab, &str, &str); 16] = [
    (Tab::Cpu, "CPU", "Alt+C"), (Tab::Log, "Log", "Alt+L"), (Tab::Notes, "Bookmarks", "Alt+N"), (Tab::Breakpoints, "Breakpoints", "Alt+B"),
    (Tab::Memory, "Memory Map", "Alt+M"), (Tab::Stack, "Call Stack", "Alt+K"), (Tab::Symbols, "Symbols", "Alt+E"), (Tab::Modules, "Modules", ""),
    (Tab::Trace, "Trace", ""), (Tab::Refs, "References", "Alt+R"), (Tab::Threads, "Threads", "Alt+T"), (Tab::Profile, "Profile", "Alt+P"), (Tab::Patches, "Patches", "Ctrl+P"), (Tab::Scanner, "Scanner", "Alt+S"),
    (Tab::Pointers, "Pointers", ""), (Tab::Structure, "Structure", ""),
];

pub fn toolbar(ui: &mut Ui, l: &mut Live) {
    let attached = l.dbg.attached;
    let stopped = attached && l.dbg.state == "stopped";
    let running = attached && l.dbg.state == "running";
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 1.0;
        if icon_button(ui, Icon::Open, true, "Open / launch a program (F3)") { l.show_launch = true; }
        if icon_button(ui, Icon::Restart, l.pid.is_some() && !l.settings.launch_exe.is_empty(), "Restart: launch the program again (Ctrl+F2)") { l.restart(); }
        if icon_button(ui, Icon::Close, attached, "Detach: remove the breakpoints and let the program run (Ctrl+Alt+F2)") { l.dbg_detach(); }
        if icon_button(ui, Icon::Attach, l.pid.is_some() && !attached, "Debug this process (attach the debugger)") { l.dbg_attach(); }
        sep(ui);
        if icon_button(ui, Icon::Run, stopped, "Run (F9)") { l.run_ctl("run"); }
        if icon_button(ui, Icon::Pause, running, "Pause (F12)") { l.run_ctl("pause"); }
        sep(ui);
        if icon_button(ui, Icon::Into, stopped, "Step into (F7)") { l.run_ctl("into"); }
        if icon_button(ui, Icon::Over, stopped, "Step over (F8)") { l.run_ctl("over"); }
        if icon_button(ui, Icon::Return, stopped, "Execute till return (Ctrl+F9)") { l.run_ctl("out"); }
        if icon_button(ui, Icon::User, stopped, "Run to user code (Alt+F9): back out of system DLLs") { l.run_to_user(); }
        if icon_button(ui, Icon::Cursor, stopped && l.dbg.sel.is_some(), "Run until selection (F4)") { l.run_ctl("to"); }
        if icon_button(ui, Icon::Line, stopped, "Step the decompiled C line (Shift+F8)") { l.step_line(); }
        sep(ui);
        let back = stopped && l.dbg.rec.pos > 0;
        if icon_button(ui, Icon::BackRun, back, "Run back to a breakpoint (Shift+F9)") { l.rec_back("run"); }
        if icon_button(ui, Icon::Back, back, "Step back (Shift+F7)") { l.rec_back("into"); }
        if icon_button(ui, Icon::BackOver, back, "Step back over a call (Ctrl+F8)") { l.rec_back("over"); }
        if icon_button(ui, Icon::BackLine, back, "Step back a C line (Ctrl+Shift+F8)") { l.rec_back_line(); }
        sep(ui);
        if icon_button(ui, Icon::Bp, l.pid.is_some(), "Breakpoints (Alt+B)") { l.tab = Tab::Breakpoints; }
        if icon_button(ui, Icon::Patch, l.pid.is_some(), "Patches (Ctrl+P)") { l.tab = Tab::Patches; }
        if icon_button(ui, Icon::Exc, attached, "Exceptions and events") { l.open_exception_settings(); }
        if icon_button(ui, Icon::Cmd, true, "Command line (Ctrl+Enter)") { l.x.focus_cmd = true; }
        sep(ui);
        let p = crate::ui::theme::pal(ui.ctx());
        match l.pid {
            Some(pid) => { ui.label(RichText::new(format!(" {}  -  PID: {pid}", l.proc_name)).color(p.text)); }
            None => { ui.label(RichText::new(if l.pending.is_some() { " starting..." } else { " no process: File > Open or Attach" }).color(p.muted)); }
        }
    });
}

pub fn tab_strip(ui: &mut Ui, l: &mut Live) {
    ui.horizontal(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (t, n, k) in TABS {
            if t == Tab::Scanner { ui.add_space(10.0); }
            let r = tab_button(ui, n, l.tab == t);
            let r = if k.is_empty() { r } else { r.on_hover_text(k) };
            if r.clicked() { l.tab = t; }
        }
        let (r, _) = ui.allocate_exact_size(vec2(ui.available_width(), 22.0), Sense::hover());
        ui.painter().line_segment([r.left_bottom(), r.right_bottom()], Stroke::new(1.0, crate::ui::theme::pal(ui.ctx()).border_strong));
    });
}

/// x64dbg's command bar: its commands (bp, bc, bph, g, sti, sto, rtr, rtu, d, dis, lbl, cmt, set a register) and any
/// expression (its value goes to the log).
pub fn command_bar(ui: &mut Ui, l: &mut Live) {
    ui.horizontal(|ui| {
        ui.label("Command:");
        let r = ui.add(egui::TextEdit::singleline(&mut l.x.cmd).desired_width(ui.available_width() - 90.0).font(egui::TextStyle::Monospace)
            .hint_text("bp game.exe+1234 | bph rcx,w,4 | bc | g | sti | sto | rtr | rtu | d rsp | dis rip | rax=5 | lbl addr,name | [rsp+8]"));
        if std::mem::take(&mut l.x.focus_cmd) { r.request_focus(); }
        if r.has_focus() {
            let up = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowUp));
            let down = ui.input_mut(|i| i.consume_key(Modifiers::NONE, Key::ArrowDown));
            if (up || down) && !l.x.hist.is_empty() {
                let n = l.x.hist.len();
                let pos = match (l.x.hist_pos, up) { (None, true) => Some(n - 1), (None, false) => None, (Some(p), true) => Some(p.saturating_sub(1)), (Some(p), false) => if p + 1 < n { Some(p + 1) } else { None } };
                l.x.hist_pos = pos;
                l.x.cmd = pos.map(|p| l.x.hist[p].clone()).unwrap_or_default();
            }
        }
        if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) {
            let c = l.x.cmd.trim().to_string();
            if !c.is_empty() {
                if l.x.hist.last() != Some(&c) { l.x.hist.push(c.clone()); }
                l.x.hist_pos = None;
                l.x.cmd.clear();
                l.run_command(&c);
            }
            r.request_focus();
        }
        ui.label(RichText::new("Default").color(crate::ui::theme::pal(ui.ctx()).muted));
    });
}

pub fn status_bar(ui: &mut Ui, l: &mut Live) {
    let p = crate::ui::theme::pal(ui.ctx());
    if l.dbg.attached { if l.x.debug_since.is_none() { l.x.debug_since = Some(Instant::now()); } }
    else if let Some(s) = l.x.debug_since.take() { l.x.debug_time += s.elapsed(); }
    ui.horizontal(|ui| {
        let (txt, bg, fg) = match (l.dbg.attached, l.dbg.state.as_str()) {
            (true, "stopped") if l.dbg.rec.past => ("Looking back", rgb(0xE6AA3C), rgb(0x000000)),
            (true, "stopped") => ("Paused", rgb(0xFFFF00), rgb(0xFF0000)),
            (true, "running") => ("Running", rgb(0x00C000), rgb(0xFFFFFF)),
            (_, "exited") => ("Terminated", rgb(0xC00000), rgb(0xFFFFFF)),
            _ => (if l.pid.is_some() { "Not debugging" } else { "Ready" }, p.surface, p.text),
        };
        let font = FontId::proportional(12.5);
        let w = ui.fonts(|f| f.layout_no_wrap(txt.to_string(), font.clone(), fg).size().x) + 14.0;
        let (r, _) = ui.allocate_exact_size(vec2(w.max(84.0), 18.0), Sense::hover());
        ui.painter().rect_filled(r, 0.0, bg);
        ui.painter().text(r.center(), Align2::CENTER_CENTER, txt, font, fg);
        ui.label(RichText::new(l.status_message()).color(p.text));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            let t = l.x.debug_time + l.x.debug_since.map(|s| s.elapsed()).unwrap_or_default();
            let s = t.as_secs();
            ui.label(RichText::new(format!("Time Wasted Debugging: {}:{:02}:{:02}:{:02}", s / 86400, s / 3600 % 24, s / 60 % 60, s % 60)).color(p.muted));
        });
    });
}

impl Live {
    fn status_message(&self) -> String {
        if !self.dbg.attached { return self.pid.map(|_| "The scanner and memory work without the debugger; the attach button starts debugging.".to_string()).unwrap_or_default(); }
        if self.dbg.state != "stopped" { return String::new(); }
        if let Some(e) = &self.dbg.exception {
            return format!("{} exception on {} ({}, {})!", if e.chance == "unhandled" { "Last chance" } else { "First chance" }, self.show_addr(e.addr), e.code, e.name);
        }
        let at = self.show_addr(self.dbg.rip);
        let r = self.dbg.reason.to_lowercase();
        if self.dbg.rec.past { return format!("Recorded moment at {at}: {}", self.dbg.reason); }
        if r.contains("breakpoint") { format!("INT3 breakpoint at {at}!") }
        else if r.contains("step") { format!("{} at {at}", if r.contains("line") { "Stepped a C line" } else { "Single step" }) }
        else { format!("Paused ({}) at {at}", self.dbg.reason) }
    }

    /// Restart: the last launch again (x64dbg Ctrl+F2).
    pub fn restart(&mut self) {
        if self.dbg.attached { self.dbg_detach(); }
        if self.pid.is_some() && self.call("kill", json!({})).is_none() { return; }
        self.pid = None;
        self.dbg = Default::default();
        self.launch();
    }

    /// Run to user code: run to the return into the first non-system module up the call stack.
    pub fn run_to_user(&mut self) {
        self.load_callstack();
        let sys = |m: &str| self.module_sys.contains(&m.to_lowercase());
        let cur = self.module_of(self.dbg.rip).map(|m| m.0).unwrap_or_default();
        if !cur.is_empty() && !sys(&cur) { self.toast("Already in user code"); return; }
        let target = self.views.frames.iter().skip(1).find(|f| { let m = self.module_of(f.pc).map(|m| m.0).unwrap_or_default(); !m.is_empty() && !sys(&m) }).map(|f| f.pc);
        match target {
            Some(a) => { if self.call("dbg_run_to", json!({ "addr": format!("0x{a:X}") })).is_some() { self.dbg.follow = true; self.dbg_poll_force_stop(); } }
            None => self.toast("No user code on this thread's call stack"),
        }
    }

    pub fn log_line(&mut self, s: String) { self.dbg.log.push(s); }

    pub fn run_command(&mut self, c: &str) {
        self.log_line(format!("> {c}"));
        let (verb, rest) = c.split_once(char::is_whitespace).map(|(a, b)| (a.to_lowercase(), b.trim().to_string())).unwrap_or((c.to_lowercase(), String::new()));
        let args: Vec<String> = if rest.is_empty() { vec![] } else { rest.split(',').map(|s| s.trim().to_string()).collect() };
        let need_dbg = |l: &mut Live| { if !l.dbg.attached { l.log_line("The debugger is not attached (File > Start debugging)".into()); false } else { true } };
        let stopped = self.dbg.attached && self.dbg.state == "stopped";
        let addr = |l: &mut Live, e: &str| -> Option<u64> { match l.eval_expr(e) { Ok(a) => Some(a), Err(err) => { l.log_line(format!("Invalid expression \"{e}\"{}", if err.is_empty() { String::new() } else { format!(": {err}") })); None } } };
        match verb.as_str() {
            "g" | "run" | "go" => { if need_dbg(self) { self.run_ctl("run"); } }
            "pause" => { if need_dbg(self) { self.run_ctl("pause"); } }
            "sti" | "stepinto" | "t" => { if stopped { self.run_ctl("into"); } }
            "sto" | "stepover" | "p" => { if stopped { self.run_ctl("over"); } }
            "rtr" | "stepout" => { if stopped { self.run_ctl("out"); } }
            "rtu" => { if stopped { self.run_to_user(); } }
            "back" | "stib" => { if stopped { self.rec_back("into"); } }
            "backover" | "stob" => { if stopped { self.rec_back("over"); } }
            "backrun" => { if stopped { self.rec_back("run"); } }
            "now" => { if stopped { self.rec_goto(None); } }
            "record" => { if stopped { self.rec_start(args.first().map(|a| a == "return").unwrap_or(false)); } }
            "from" => {   // where a value came from: from rax | from [rsp+8],4
                if !stopped { return; }
                let Some(e) = args.first().cloned() else { self.log_line("from <register> or from [address][,size]".into()); return };
                let size = args.get(1).and_then(|s| s.parse::<u64>().ok()).unwrap_or(8);
                match e.strip_prefix('[').and_then(|x| x.strip_suffix(']')) {
                    Some(a) => { if let Some(a) = addr(self, a) { self.origin_of("", &format!("0x{a:X}"), size); } }
                    None => self.origin_of(&e, "", 8),
                }
            }
            "detach" => { if self.dbg.attached { self.dbg_detach(); } }
            "bp" | "bpx" | "setbpx" => {
                if !need_dbg(self) { return; }
                let Some(e) = args.first() else { self.log_line("bp <address>".into()); return };
                if let Some(a) = addr(self, e) {
                    if self.dbg.bps.iter().any(|b| b.addr == a && b.kind == "sw") { self.log_line(format!("Breakpoint already set at {}", self.show_addr(a))); }
                    else if self.call("bp_add", json!({ "kind": "sw", "addr": format!("0x{a:X}") })).is_some() { self.refresh_bps(); self.log_line(format!("Breakpoint at {} set!", self.show_addr(a))); }
                }
            }
            "bph" | "bphws" | "setbph" => {
                if !need_dbg(self) { return; }
                let Some(e) = args.first() else { self.log_line("bph <address>[,r|w|x[,size]]".into()); return };
                let kind = match args.get(1).map(|s| s.as_str()) { Some("w") => "write", Some("r") | Some("a") => "access", _ => "hw" };
                let size = args.get(2).and_then(|s| s.parse::<u64>().ok()).unwrap_or(if kind == "hw" { 1 } else { 1 });
                if let Some(a) = addr(self, e) {
                    let mut f = BpForm::new(format!("0x{a:X}"), kind);
                    f.size = size.to_string(); if kind != "hw" { f.action = "break".into(); }
                    self.dbg.form = Some(f); self.submit_bp();
                    match self.dbg.form.take() { Some(f) => self.log_line(format!("Error: {}", f.error)), None => self.log_line(format!("Hardware breakpoint at {} set!", self.show_addr(a))) }
                }
            }
            "bc" | "bpc" | "deletebpx" | "bd" | "bpd" | "be" | "bpe" => {
                if !need_dbg(self) { return; }
                let ids: Vec<i64> = match args.first() {
                    None => self.dbg.bps.iter().map(|b| b.id).collect(),
                    Some(e) => match addr(self, e) { Some(a) => self.dbg.bps.iter().filter(|b| b.addr == a).map(|b| b.id).collect(), None => return },
                };
                let what = &verb[1..];
                for id in &ids {
                    if what.starts_with('c') || verb == "deletebpx" { let _ = self.call("bp_remove", json!({ "bp": id })); }
                    else { let _ = self.call("bp_enable", json!({ "bp": id, "on": what.starts_with('e') || verb.ends_with('e') })); }
                }
                self.refresh_bps();
                self.log_line(format!("{} breakpoint(s) {}", ids.len(), if verb.starts_with("bc") || verb == "deletebpx" || verb == "bpc" { "deleted" } else if verb.ends_with('e') { "enabled" } else { "disabled" }));
            }
            "d" | "dump" => { if let Some(a) = args.first().and_then(|e| addr(self, e)) { if self.x.dump_tab == 3 { self.switch_dump(0); } self.follow(super::addr::Follow::Dump(a)); } }
            "dis" | "disasm" | "u" => { if let Some(a) = args.first().and_then(|e| addr(self, e)) { self.tab = Tab::Cpu; self.goto_disasm(a); } }
            "lbl" | "lbladd" | "cmt" | "cmtset" | "bookmark" | "bookmarkset" => {
                let kind = if verb.starts_with("lbl") { "label" } else if verb.starts_with("cmt") { "comment" } else { "bookmark" };
                let Some(a) = args.first().and_then(|e| addr(self, e)) else { return };
                let text = if kind == "bookmark" { "1".to_string() } else { rest.split_once(',').map(|x| x.1.trim().trim_matches('"').to_string()).unwrap_or_default() };
                match self.note_set(kind, a, &text) { Ok(()) => self.log_line(format!("{kind} set at {}", self.show_addr(a))), Err(e) => self.log_line(format!("Error: {e}")) }
            }
            "watch" | "addwatch" => { if let Some(e) = args.first() { self.x.watches.push(WatchRow { expr: e.clone(), ty: "uint".into(), ..Default::default() }); self.eval_watches(); self.switch_dump(3); } }
            "log" => self.log_line(rest.clone()),
            "cls" | "lc" | "clearlog" => self.dbg.log.clear(),
            _ => {
                // reg=value, or an expression whose value is logged
                if let Some((lhs, rhs)) = c.split_once('=').filter(|(a, b)| !a.trim().is_empty() && !b.starts_with('=') && !a.ends_with(['!', '<', '>'])) {
                    let n = lhs.trim().to_lowercase();
                    if self.dbg.regs.iter().any(|r| r.0 == n) || ["zf", "cf", "sf", "of", "pf", "af", "df", "tf", "if"].contains(&n.as_str()) {
                        if stopped && self.call("dbg_set_reg", json!({ "tid": self.dbg.tid, "name": n, "value": rhs.trim() })).is_some() { self.refresh_regs(); self.log_line(format!("{n} = {}", rhs.trim())); }
                        else { self.log_line("Registers can be changed while the program is paused".into()); }
                        return;
                    }
                }
                match self.eval_expr(c) {
                    Ok(v) => self.log_line(format!("{v:X}    {}", v as i64)),
                    Err(e) => self.log_line(format!("Invalid expression or command \"{c}\"{}", if e.is_empty() { String::new() } else { format!(": {e}") })),
                }
            }
        }
    }
}

/// Global keys, x64dbg's.
pub fn keys(ctx: &Context, l: &mut Live) {
    let k = |key: Key, m: Modifiers| ctx.input_mut(|i| i.consume_key(m, key));
    if k(Key::Enter, Modifiers::CTRL) { l.x.focus_cmd = true; }
    if ctx.wants_keyboard_input() { return; }
    let alt = Modifiers::ALT;
    for (t, _, key) in TABS {
        let hit = match key { "Alt+C" => k(Key::C, alt), "Alt+L" => k(Key::L, alt), "Alt+N" => k(Key::N, alt), "Alt+B" => k(Key::B, alt), "Alt+M" => k(Key::M, alt),
            "Alt+K" => k(Key::K, alt), "Alt+E" => k(Key::E, alt), "Alt+R" => k(Key::R, alt), "Alt+T" => k(Key::T, alt), "Alt+P" => k(Key::P, alt), "Ctrl+P" => k(Key::P, Modifiers::CTRL), "Alt+S" => k(Key::S, alt), _ => false };
        if hit { l.tab = t; }
    }
    if k(Key::F3, Modifiers::NONE) { l.show_launch = true; }
    if k(Key::A, alt) { l.show_procs = true; l.refresh_procs(); }
    if k(Key::X, alt) { ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
    if k(Key::G, Modifiers::CTRL) { l.x.goto = Some((if l.tab == Tab::Cpu { 0 } else { 0 }, String::new(), String::new())); }
    let stopped = l.dbg.attached && l.dbg.state == "stopped";
    if l.dbg.attached {
        if k(Key::F2, Modifiers::CTRL | Modifiers::ALT) { l.dbg_detach(); return; }
        let ctrl_shift = Modifiers::CTRL | Modifiers::SHIFT;   // before the plain keys: those match with Shift held too
        if k(Key::F9, ctrl_shift) && stopped { l.rec_back("out"); }
        if k(Key::F8, ctrl_shift) && stopped { l.rec_back_line(); }
        if k(Key::F7, ctrl_shift) && stopped { l.rec_start(false); }
        if k(Key::F9, Modifiers::SHIFT) && stopped { l.rec_back("run"); }
        if k(Key::F7, Modifiers::SHIFT) && stopped { l.rec_back("into"); }
        if k(Key::F4, Modifiers::SHIFT) && stopped { l.rec_back("to"); }
        if k(Key::F8, Modifiers::CTRL) && stopped { l.rec_back("over"); }
        if k(Key::F7, Modifiers::CTRL) && stopped { l.rec_start(true); }
        if k(Key::F9, Modifiers::CTRL) && stopped { l.run_ctl("out"); }
        if k(Key::F9, alt) && stopped { l.run_to_user(); }
        if k(Key::F9, Modifiers::NONE) && stopped { l.run_ctl("run"); }
        if k(Key::F12, Modifiers::NONE) && l.dbg.state == "running" { l.run_ctl("pause"); }
        if k(Key::F7, Modifiers::NONE) && stopped { l.run_ctl("into"); }
        if k(Key::F8, Modifiers::SHIFT) && stopped { l.step_line(); }
        if k(Key::F8, Modifiers::NONE) && stopped { l.run_ctl("over"); }
        if k(Key::F4, Modifiers::NONE) && stopped { l.run_ctl("to"); }
    }
    if k(Key::F2, Modifiers::CTRL) && l.pid.is_some() { l.restart(); }
    if l.tab != Tab::Cpu || l.dbg.asm.is_some() || l.notes.dlg.is_some() { return; }
    let Some(a) = l.dbg.sel else { return };
    if l.dbg.attached {
        if k(Key::F2, Modifiers::SHIFT) { l.dbg.form = Some(BpForm::new(format!("0x{a:X}"), "sw")); }
        if k(Key::F2, Modifiers::NONE) { l.toggle_bp(a); }
        if k(Key::Num8, Modifiers::CTRL | Modifiers::SHIFT) && stopped { l.set_rip(a); }
    }
    // ':' label, ';' comment, Ctrl+D bookmark, Space assemble, Enter follow, '*' / Num* back to RIP, Ctrl+R references
    let colon = ctx.input_mut(|i| i.consume_key(Modifiers::NONE, Key::Colon) || i.consume_key(Modifiers::SHIFT, Key::Semicolon) || i.consume_key(Modifiers::SHIFT, Key::Colon));
    if colon { l.note_edit("label", a); }
    else if k(Key::Semicolon, Modifiers::NONE) { l.note_edit("comment", a); }
    if k(Key::D, Modifiers::COMMAND) { l.toggle_bookmark(a); }
    if k(Key::R, Modifiers::CTRL) { l.refs_to(a); }
    if k(Key::Space, Modifiers::NONE) {
        let cur = l.dbg.insns.iter().find(|i| i.addr == a).map(|i| format!("{} {}", i.mnem, i.ops).trim().to_string()).unwrap_or_default();
        l.dbg.asm = Some(AsmDlg { addr: a, text: cur, nop_fill: true, ..Default::default() });
    }
    if k(Key::Enter, Modifiers::NONE) { if let Some(t) = l.dbg.insns.iter().find(|i| i.addr == a).map(|i| i.target).filter(|t| *t != 0) { l.goto_disasm(t); } }
    let star = ctx.input(|i| i.events.iter().any(|e| matches!(e, egui::Event::Text(t) if t == "*")));
    if star && stopped { let rip = l.dbg.rip; l.dbg.follow = true; l.goto_disasm(rip); }
    // arrows move the selection
    let down = k(Key::ArrowDown, Modifiers::NONE); let up = k(Key::ArrowUp, Modifiers::NONE);
    if up || down {
        if let Some(i) = l.dbg.insns.iter().position(|x| x.addr == a) {
            let j = if down { (i + 1).min(l.dbg.insns.len().saturating_sub(1)) } else { i.saturating_sub(1) };
            let to = l.dbg.insns[j].addr;
            l.dbg.sel = Some(to);
            if j + 3 >= l.dbg.insns.len() || j < 3 { l.disasm_at(to, 20); }
            l.x.disasm_scroll = Some(to);
        }
    }
}

/// Ctrl+G and the keyboard-shortcuts window.
pub fn windows(ctx: &Context, l: &mut Live) {
    if let Some((target, mut text, mut err)) = l.x.goto.take() {
        let mut keep = true;
        egui::Window::new(if target == 0 { "Enter expression to follow in Disassembler..." } else { "Enter expression to follow in Dump..." }).collapsible(false).resizable(false).show(ctx, |ui| {
            let r = ui.add(egui::TextEdit::singleline(&mut text).font(egui::TextStyle::Monospace).desired_width(360.0).hint_text("game.exe+1234, 7FF6..., static VA, rcx+8, [rsp], a label"));
            r.request_focus();
            let pv = if text.trim().is_empty() { String::new() } else { match l.eval_expr(text.trim()) { Ok(a) => format!("Correct expression! -> {}", l.show_addr(a)), Err(e) => format!("Invalid expression{}", if e.is_empty() { String::new() } else { format!(": {e}") }) } };
            ui.label(RichText::new(&pv).size(11.5));
            if !err.is_empty() { ui.colored_label(crate::ui::theme::pal(ctx).bad, &err); }
            ui.horizontal(|ui| {
                let ok = ui.button("OK").clicked() || ui.input(|i| i.key_pressed(Key::Enter));
                if ok {
                    match l.eval_expr(text.trim()) {
                        Ok(a) => { keep = false; if target == 0 { l.tab = Tab::Cpu; l.goto_disasm(a); } else { l.follow(super::addr::Follow::Dump(a)); } }
                        Err(e) => err = if e.is_empty() { "Invalid expression".into() } else { e },
                    }
                }
                if ui.button("Cancel").clicked() { keep = false; }
            });
        });
        if ctx.input(|i| i.key_pressed(Key::Escape)) { keep = false; }
        if keep { l.x.goto = Some((target, text, err)); }
    }
    if l.x.help {
        let mut open = true;
        egui::Window::new("Keyboard shortcuts").open(&mut open).collapsible(false).show(ctx, |ui| {
            egui::Grid::new("keys").striped(true).show(ui, |ui| {
                for (k, d) in [("F9 / F12", "Run / Pause"), ("F7 / F8", "Step into / over"), ("Ctrl+F9", "Execute till return"), ("Alt+F9", "Run to user code"), ("F4", "Run until selection"),
                    ("Shift+F8", "Step the C line"), ("Shift+F7 / Ctrl+F8", "Step back / back over a call"), ("Ctrl+Shift+F8", "Step back a C line"), ("Shift+F9 / Shift+F4", "Run back to a breakpoint / to the selection"), ("Ctrl+Shift+F9", "Back to the call of this function"), ("Ctrl+F7 / Ctrl+Shift+F7", "Record until the function returns / until a breakpoint"), ("F2 / Shift+F2", "Toggle breakpoint / conditional"), ("Ctrl+G", "Go to an expression"), ("Space", "Assemble"), (": / ;", "Label / comment"),
                    ("Ctrl+D", "Bookmark"), ("Ctrl+R", "Find references"), ("Enter", "Follow a jump / call"), ("*", "Back to RIP"), ("Ctrl+Shift+8", "Set new origin (RIP) here"),
                    ("Ctrl+Enter", "Command line"), ("Alt+C/L/N/B/M/K/E/R/T", "CPU / Log / Bookmarks / Breakpoints / Memory map / Call stack / Symbols / References / Threads"),
                    ("Alt+P", "Profile"), ("Ctrl+P / Alt+S", "Patches / Scanner"), ("F3 / Alt+A", "Open / Attach"), ("Ctrl+F2 / Ctrl+Alt+F2", "Restart / Detach")] {
                    ui.label(RichText::new(k).monospace()); ui.label(d); ui.end_row();
                }
            });
        });
        l.x.help = open;
    }
}
