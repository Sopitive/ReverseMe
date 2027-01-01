//! The decompiled function's variables with their values at the moment shown (a stop, or an earlier recorded one). The
//! decompiler says where each variable is at each instruction (src/dc/VarLoc.cpp); where it says nothing the value is
//! gone from the machine, and none is shown.
use super::app::Live;
use super::cpu::unhex;
use super::x64::{mono, xpal, ROW};
use egui::{Color32, RichText};
use serde_json::json;

#[derive(Clone, Default, Debug, PartialEq)]
pub struct Local { pub name: String, pub ty: String, pub place: String, pub value: u64, pub addr: u64, pub text: String, pub note: String, pub changed: bool, pub mem: bool }

/// A value as its C type shows it: numbers decimal and hexadecimal, floats as floats, pointers as addresses.
pub fn show(ty: &str, size: usize, float: bool, b: &[u8]) -> (u64, String) {
    let mut q = [0u8; 8];
    let n = size.min(8).min(b.len());
    q[..n].copy_from_slice(&b[..n]);
    let v = u64::from_le_bytes(q);
    let f32s = |b: &[u8]| b.chunks_exact(4).map(|c| format!("{}", f32::from_le_bytes([c[0], c[1], c[2], c[3]]))).collect::<Vec<_>>().join(", ");
    let text = if size == 16 && b.len() >= 16 {
        match ty {
            "__m128d" => b[..16].chunks_exact(8).map(|c| format!("{}", f64::from_le_bytes(c.try_into().unwrap()))).collect::<Vec<_>>().join(", "),
            "__m128i" => format!("{:032X}", u128::from_le_bytes(b[..16].try_into().unwrap())),
            _ => f32s(&b[..16]),
        }
    } else if float && size == 4 { format!("{}", f32::from_bits(v as u32)) }
    else if float && size == 8 { format!("{}", f64::from_bits(v)) }
    else if ty.ends_with('*') || size > 8 { format!("{v:016X}") }
    else if ty == "bool" { if v & 0xFF != 0 { "true".into() } else { "false".into() } }
    else {
        let unsigned = ty.starts_with("unsigned") || ty.starts_with("_BYTE") || ty.starts_with("_WORD") || ty.starts_with("_DWORD") || ty.starts_with("_QWORD") || ty.starts_with("size_t");
        let shift = 64 - 8 * n.max(1) as u32;
        let s = if unsigned { format!("{v}") } else { format!("{}", ((v << shift) as i64) >> shift) };
        // a large 64-bit number is more likely an address or a set of bits
        if n == 8 && v > 0xFFFF_FFFF && (v as i64) < -0xFFFF_FFFF || n == 8 && (v as i64) > 0xFFFF_FFFF { format!("{v:016X}") }
        else if v < 10 { s } else { format!("{s}  (0x{v:X})") }
    };
    (v, text)
}

impl Live {
    pub fn read_locals(&mut self) {
        let before = std::mem::take(&mut self.dbg.locals);
        let was = self.dbg.locals_of;
        self.dbg.locals_away = 0;
        let rip = self.dbg.rip;
        let Some((start, rva)) = self.dbg.dec.as_ref().filter(|d| d.contains(rip)).map(|d| (d.start, d.rva(rip))) else { return };
        if self.dbg.state != "stopped" { return; }
        let vars: Vec<(crate::model::linemap::MapVar, Option<String>, usize)> = self.dbg.dec.as_ref().map(|d| d.lm.vars.iter().map(|v| { let p = v.place(rva); let mut v = v.clone(); let low = p.map(|p| p.1).unwrap_or(0); if low > 0 { v.size = low; } (v, p.map(|p| p.0.to_string()), low) }).collect()).unwrap_or_default();
        self.dbg.locals_of = start;
        self.dbg.locals_away = vars.iter().filter(|v| v.1.is_none()).count();
        let slot = |p: &str| p.strip_prefix("[rsp+").and_then(|x| x.strip_suffix(']')).and_then(|x| u64::from_str_radix(x, 16).ok());
        let rsp = self.reg("rsp");
        // the frame in one read
        let end = vars.iter().filter_map(|(v, p, _)| Some(slot(p.as_deref()?)? + v.size.min(16) as u64)).max().unwrap_or(0).min(0x10000);
        let saved = std::mem::take(&mut self.error);
        let frame = if end == 0 { vec![] } else { self.call("read", json!({ "addr": format!("0x{rsp:X}"), "size": end })).map(|v| unhex(v["hex"].as_str().unwrap_or(""))).unwrap_or_default() };
        self.error = saved;
        for (v, p, low) in vars {
            let Some(p) = p else { continue };
            let mut l = Local { name: v.name.clone(), ty: v.ty.clone(), place: p.clone(), mem: v.mem, ..Default::default() };
            let bytes: Vec<u8> = if let Some(k) = slot(&p) {
                l.addr = rsp.wrapping_add(k);
                frame.get(k as usize..(k as usize + v.size.min(16)).min(frame.len())).map(|b| b.to_vec()).unwrap_or_default()
            } else if let Some(x) = p.strip_prefix("xmm").and_then(|n| n.parse::<usize>().ok()) {
                // the engine prints a register's 16 bytes as one number
                self.dbg.xmm.get(x).and_then(|h| u128::from_str_radix(h.trim_start_matches("0x"), 16).ok()).map(|q| q.to_le_bytes().to_vec()).unwrap_or_default()
            } else { self.reg(&p).to_le_bytes().to_vec() };
            if bytes.len() < v.size.min(16) { continue; }
            if v.mem && (v.size > 16 || v.ty.ends_with(']')) {
                l.value = l.addr;
                l.text = format!("{:016X}", l.addr);
                l.note = bytes.iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ") + if v.size > 16 { " ..." } else { "" };
            } else {
                (l.value, l.text) = show(&v.ty, v.size, v.float, &bytes);
                if v.size == 8 && !v.float { l.note = self.annotate(l.value); }
                if low > 0 { l.note = format!("low {low} bytes"); }
            }
            l.changed = was == start && before.iter().find(|b| b.name == l.name).map(|b| b.text != l.text).unwrap_or(false);
            self.dbg.locals.push(l);
        }
    }
}

/// The list: name, value, what it points to, type and place.
pub fn pane(ui: &mut egui::Ui, l: &mut Live) {
    let xp = xpal(ui.ctx());
    let say = |ui: &mut egui::Ui, t: &str| { ui.add(egui::Label::new(RichText::new(t).size(11.5).color(xp.addr)).wrap()); };
    if !l.dbg.attached || l.dbg.state != "stopped" { say(ui, "The values of the function's variables show here while the program is stopped."); return; }
    let here = l.dbg.dec.as_ref().map(|d| d.contains(l.dbg.rip)).unwrap_or(false);
    if !here { say(ui, if l.dbg.dec_pending.is_some() { "Decompiling this function..." } else { "The function the program is stopped in has no decompiled C." }); return; }
    if l.dbg.locals.is_empty() && l.dbg.locals_away == 0 { say(ui, "This function has no variables."); return; }
    let mut follow = None;
    egui::ScrollArea::vertical().id_salt("x64-locals").auto_shrink([false, false]).show(ui, |ui| {
        ui.spacing_mut().item_spacing.y = 0.0;
        let cw = ui.fonts(|f| f.glyph_width(&mono(), '0'));
        let rows = l.dbg.locals.clone();
        let w = rows.iter().map(|p| p.name.chars().count()).max().unwrap_or(2).clamp(2, 20) as f32 + 2.0;
        let vw = rows.iter().map(|p| p.text.chars().count()).max().unwrap_or(8).clamp(8, 26) as f32 + 2.0;
        for q in rows {
            let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), ROW), egui::Sense::click());
            let put = |x: f32, t: &str, c: Color32| { ui.painter().text(egui::pos2(r.left() + 4.0 + x * cw, r.center().y), egui::Align2::LEFT_CENTER, t, mono(), c); };
            put(0.0, &q.name, xp.arg_label);
            put(w, &q.text, if q.changed { xp.regs_mod } else { xp.text });
            put(w + vw, &if q.note.is_empty() { q.ty.clone() } else { format!("{}  {}", q.note, q.ty) }, xp.auto_comment);
            resp.on_hover_text(tip(&q)).context_menu(|ui| {
                if q.addr != 0 && ui.button("Show it in the dump").clicked() { follow = Some(super::addr::Follow::Dump(q.addr)); ui.close_menu(); }
                if ui.button("Copy value").clicked() { ui.ctx().copy_text(q.text.clone()); ui.close_menu(); }
                if let Some(f) = super::addr::value_menu(ui, l, q.value) { follow = Some(f); }
            });
        }
        if l.dbg.locals_away > 0 { say(ui, &format!("{} more without a value here: not set yet, or no longer kept anywhere.", l.dbg.locals_away)); }
    });
    if let Some(f) = follow { l.follow(f); }
}

pub fn tip(q: &Local) -> String {
    let mut s = format!("{} {} = {}", q.ty, q.name, q.text);
    if !q.note.is_empty() { s += &format!("\n{}", q.note); }
    s += &format!("\nin {}", q.place);
    if q.note.starts_with("low ") { s += "\nOnly the low bytes of the value are still kept."; }
    if q.mem { s += "\nAn object in the frame: until the program writes it, this is whatever was there before."; }
    s
}

/// The variable written at a column of a printed line: `v7`, or `v7.m10`.
pub fn name_at(chars: &[char], k: usize) -> Option<(String, String)> {
    let id = |c: char| c.is_alphanumeric() || c == '_';
    if !id(*chars.get(k)?) { return None; }
    let (mut a, mut b) = (k, k + 1);
    while a > 0 && id(chars[a - 1]) { a -= 1; }
    while b < chars.len() && id(chars[b]) { b += 1; }
    let word: String = chars[a..b].iter().collect();
    // the member of a frame object, from either side of the dot
    let mut long = word.clone();
    if a > 1 && chars[a - 1] == '.' && id(chars[a - 2]) { let mut s = a - 1; while s > 0 && id(chars[s - 1]) { s -= 1; } long = chars[s..b].iter().collect(); }
    Some((long, word))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn values_read_as_their_type() {
        assert_eq!(show("int", 4, false, &(-5i32).to_le_bytes()).1, "-5  (0xFFFFFFFB)");
        assert_eq!(show("unsigned int", 4, false, &(-5i32).to_le_bytes()).1, "4294967291  (0xFFFFFFFB)");
        assert_eq!(show("int", 4, false, &7u64.to_le_bytes()).1, "7");
        assert_eq!(show("float", 4, true, &1.5f32.to_le_bytes()).1, "1.5");
        assert_eq!(show("__int64", 8, false, &0x7FF6_1234_5678u64.to_le_bytes()).1, "00007FF612345678");
        assert_eq!(show("__int64", 8, false, &(-2i64).to_le_bytes()).1, "-2  (0xFFFFFFFFFFFFFFFE)");
        assert_eq!(show("_BYTE *", 8, false, &0x1000u64.to_le_bytes()).1, "0000000000001000");
        assert_eq!(show("char", 1, false, &[0xFF, 1, 2]).1, "-1  (0xFF)");
        let v: Vec<u8> = [1.0f32, 2.0, 3.0, 4.0].iter().flat_map(|f| f.to_le_bytes()).collect();
        assert_eq!(show("__m128", 16, true, &v).1, "1, 2, 3, 4");
    }
    #[test]
    fn the_name_under_the_pointer() {
        let c: Vec<char> = "  v7.m10 = a1 + 2;".chars().collect();
        assert_eq!(name_at(&c, 2).unwrap().0, "v7");
        assert_eq!(name_at(&c, 6).unwrap().0, "v7.m10");
        assert_eq!(name_at(&c, 11).unwrap().0, "a1");
        assert!(name_at(&c, 9).is_none());
    }
}
