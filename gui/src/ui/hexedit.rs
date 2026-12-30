//! The hex editor: offsets, bytes and text side by side, typed over in place. One plain look: changed bytes are the only
//! ones in another colour, and a structure laid over the bytes is thin outlines with a list beside it.
use super::theme::{mono, pal, Pal};
use crate::app::action::Action;
use crate::app::hexed::{pe_place, Ask, Geometry, HexAct, HexEd, HexFile, TEXT_AT};
use crate::model::copy_bytes::{fmt_bytes, ByteFmt};
use crate::model::hexdoc::{parse_hex, Column};
use crate::model::hexlayout::value;
use crate::model::tables::typecat::Members;
use egui::{Align2, Context, Event, Key, Modifiers, Rect, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};

const ROW: usize = 16;

/// `alone`: no module is open, so it fills the window. `h.focused`: it has the keyboard.
pub fn show(ui: &mut Ui, h: &mut HexEd, alone: bool, acts: &mut Vec<Action>) {
    let ctx = &ui.ctx().clone();
    let p = pal(ctx);
    let mut act = |a: HexAct| acts.push(Action::HexEd(a));
    if h.focused { keys(ctx, h, &mut act); }
    egui::TopBottomPanel::top("hexed-bar").show_inside(ui, |ui| {
        ui.add_space(3.0);
        ui.horizontal_wrapped(|ui| {
            if alone && ui.button("\u{2190} Back").on_hover_text("The files here stay open").clicked() { act(HexAct::Show(false)); }
            if ui.button("Open file...").clicked() { act(HexAct::Browse); }
            ui.separator();
            for (i, f) in h.files.iter().enumerate() {
                let t = format!("{}{}", f.title(), if f.doc.dirty() { " *" } else { "" });
                let r = super::widgets::tab(ui, i == h.active, &t, true, &f.doc.path.to_string_lossy());
                if r.clicked { h.active = i; }
                if r.close { act(HexAct::Close(i)); }
            }
        });
        let i = h.active;
        ui.horizontal_wrapped(|ui| {
            let Some(f) = h.files.get_mut(i) else { return };
            if ui.add_enabled(f.doc.dirty(), egui::Button::new("Save")).on_hover_text("Ctrl+S. The first version of the file is kept as .bak").clicked() { act(HexAct::Save(i)); }
            if ui.button("Save as...").clicked() { act(HexAct::SaveAs(i)); }
            if ui.add_enabled(f.doc.can_undo(), egui::Button::new("Undo")).clicked() { f.doc.undo(); f.scroll_to_caret = true; }
            if ui.add_enabled(f.doc.can_redo(), egui::Button::new("Redo")).clicked() { f.doc.redo(); f.scroll_to_caret = true; }
            ui.checkbox(&mut f.doc.insert, "Insert").on_hover_text("Ins key. On: typing adds bytes and the file grows. Off: typing replaces them");
            ui.separator();
            ui.label("Go to");
            let r = ui.add(egui::TextEdit::singleline(&mut h.goto_text).hint_text("offset, hex").desired_width(90.0));
            if std::mem::take(&mut h.focus_goto) { r.request_focus(); }
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) { act(HexAct::Goto); }
            ui.label("Find");
            let r = ui.add(egui::TextEdit::singleline(&mut h.find_text).hint_text(if h.find_as_text { "text" } else { "48 8B ?? 05" }).desired_width(170.0));
            if std::mem::take(&mut h.focus_find) { r.request_focus(); }
            if r.lost_focus() && ui.input(|i| i.key_pressed(Key::Enter)) { act(HexAct::Find { back: false }); r.request_focus(); }
            ui.selectable_value(&mut h.find_as_text, false, "Hex");
            ui.selectable_value(&mut h.find_as_text, true, "Text");
            if ui.button("Previous").clicked() { act(HexAct::Find { back: true }); }
            if ui.button("Next").clicked() { act(HexAct::Find { back: false }); }
            ui.separator();
            ui.toggle_value(&mut h.structs, "Structure").on_hover_text("Lay a structure over the bytes and read its fields");
        });
        ui.add_space(3.0);
    });
    egui::TopBottomPanel::bottom("hexed-status").show_inside(ui, |ui| { if let Some(f) = h.files.get(h.active) { status(ui, &p, f, &h.message); } });
    if h.structs { egui::SidePanel::right("hexed-structs").default_width((ui.available_width() * 0.4).clamp(260.0, 400.0)).width_range(200.0..=900.0).show_inside(ui, |ui| structs(ui, &p, h, &mut act)); }
    egui::CentralPanel::default().show_inside(ui, |ui| match h.files.get_mut(h.active) {
        Some(f) => bytes(ui, &p, f, &mut h.message, acts),
        None => { ui.label(RichText::new("Open a file to see and edit its bytes.").color(p.muted)); }
    });
}

fn keys(ctx: &Context, h: &mut HexEd, act: &mut impl FnMut(HexAct)) {
    if h.ask.is_some() { return; }
    let k = |m, key| ctx.input_mut(|i| i.consume_key(m, key));
    let shift = Modifiers::SHIFT;
    if k(Modifiers::COMMAND | shift, Key::S) { act(HexAct::SaveAs(h.active)); }
    if k(Modifiers::COMMAND, Key::S) { act(HexAct::Save(h.active)); }
    if k(Modifiers::COMMAND, Key::W) { act(HexAct::Close(h.active)); }
    if k(Modifiers::COMMAND, Key::F) { h.focus_find = true; }
    if k(Modifiers::COMMAND, Key::G) { h.focus_goto = true; }
    if k(shift, Key::F3) { act(HexAct::Find { back: true }); }
    if k(Modifiers::NONE, Key::F3) { act(HexAct::Find { back: false }); }
}

fn bytes(ui: &mut Ui, p: &Pal, f: &mut HexFile, message: &mut String, acts: &mut Vec<Action>) {
    let font = mono(ui.ctx());
    let cw = super::theme::char_w(ui.ctx(), &font);
    let rh = (ui.text_style_height(&egui::TextStyle::Monospace) + 4.0).round();
    let area = ui.available_rect_before_wrap();
    let head = Rect::from_min_size(area.min, Vec2::new(area.width(), rh + 3.0));
    let body = Rect::from_min_max(egui::pos2(area.left(), head.bottom()), egui::pos2(area.right() - 14.0, area.bottom()));
    let rows_fit = ((body.height() / rh).floor() as usize).max(1);
    f.geo = Geometry { x: body.left(), y: body.top(), cw, rh, rows: rows_fit };
    let surface = ui.interact(body, ui.id().with("hexed-bytes"), Sense::click_and_drag());
    let total = f.doc.len() / ROW + 1;   // the caret may stand after the last byte
    let max_top = total.saturating_sub(rows_fit);

    // mouse
    let at = |f: &HexFile, q: egui::Pos2| {
        let row = f.top as i64 + ((q.y - body.top()) / rh).floor() as i64;
        let (i, text) = Geometry::at((q.x - body.left()) / cw);
        ((row.max(0) as usize * ROW + i.min(ROW - 1)).min(f.doc.len()), text)
    };
    let (pressed, right, shift) = ui.input(|i| (i.pointer.primary_pressed(), i.pointer.secondary_pressed(), i.modifiers.shift));
    if let Some(q) = ui.input(|i| i.pointer.latest_pos()) {
        if surface.contains_pointer() && (pressed || right) {
            surface.request_focus();
            let (i, text) = at(f, q);
            if pressed || !f.doc.selection().contains(&i) {
                f.doc.go(i, shift && pressed);
                f.doc.column = if text { Column::Text } else { Column::Hex };
            }
        } else if surface.dragged_by(egui::PointerButton::Primary) {
            let (i, _) = at(f, q);
            f.doc.go(i.min(f.doc.len().saturating_sub(1)), true);
            f.scroll_to_caret = true;
        }
    }
    if surface.contains_pointer() {
        let dy = ui.input(|i| if i.modifiers.command { 0.0 } else { i.smooth_scroll_delta.y });
        let acc = ui.id().with("hexed-wheel");
        let sum = ui.data(|d| d.get_temp::<f32>(acc)).unwrap_or(0.0) - dy / rh;
        let n = sum.trunc();
        ui.data_mut(|d| d.insert_temp(acc, sum - n));
        f.top = (f.top as i64 + n as i64).clamp(0, max_top as i64) as usize;
    }

    // keyboard
    if surface.has_focus() {
        ui.memory_mut(|m| m.set_focus_lock_filter(surface.id, egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: false }));
        typing(ui, f, rows_fit, message, acts);
    }
    if std::mem::take(&mut f.scroll_to_caret) {
        let r = f.doc.caret / ROW;
        if r < f.top { f.top = r; } else if r >= f.top + rows_fit { f.top = r + 1 - rows_fit; }
    }
    f.top = f.top.min(max_top);

    // drawing
    let g = ui.painter_at(area);
    let digits = if f.doc.len() > 0xFFFF_FFFF { 10 } else { 8 };
    for i in 0..ROW {
        let (hx, tx) = (body.left() + Geometry::hex_col(i) * cw, body.left() + (TEXT_AT + i as f32) * cw);
        g.text(egui::pos2(hx, head.center().y), Align2::LEFT_CENTER, format!("{i:02X}"), font.clone(), p.faint);
        g.text(egui::pos2(tx, head.center().y), Align2::LEFT_CENTER, format!("{i:X}"), font.clone(), p.faint);
    }
    g.hline(area.x_range(), head.bottom() - 1.0, Stroke::new(1.0_f32, p.border));
    let g = ui.painter_at(body);
    let (sel, focus) = (f.doc.selection(), surface.has_focus());
    let first = f.top * ROW;
    let end = (first + rows_fit * ROW).min(f.doc.len());
    let y_of = |i: usize| body.top() + ((i / ROW - f.top) as f32) * rh;
    let hex_box = |a: usize, z: usize| Rect::from_min_max(egui::pos2(body.left() + (Geometry::hex_col(a % ROW) - 0.4) * cw, y_of(a)), egui::pos2(body.left() + (Geometry::hex_col(z % ROW) + 2.4) * cw, y_of(a) + rh));
    let text_box = |a: usize, z: usize| Rect::from_min_max(egui::pos2(body.left() + (TEXT_AT + (a % ROW) as f32) * cw, y_of(a)), egui::pos2(body.left() + (TEXT_AT + (z % ROW) as f32 + 1.0) * cw, y_of(a) + rh));
    // [a, z) on screen, one piece per row
    let pieces = |a: usize, z: usize| {
        let (mut a, z) = (a.max(first), z.min(end));
        let mut v = vec![];
        while a < z { let e = ((a / ROW + 1) * ROW).min(z); v.push((a, e - 1)); a = e; }
        v
    };
    if let Some(l) = &f.layout {
        for (n, x) in l.fields.iter().enumerate() {
            let a = f.layout_at.saturating_add(x.off as usize);
            for (s, e) in pieces(a, a.saturating_add(x.size as usize)) {
                let (r, picked) = (hex_box(s, e).shrink2(egui::vec2(0.0, 1.0)), f.field == Some(n));
                g.rect(r, 2.0, if picked { p.accent_soft } else if n % 2 == 0 { p.hover_bg } else { egui::Color32::TRANSPARENT }, Stroke::new(1.0_f32, if picked { p.accent } else { p.border_strong }), StrokeKind::Inside);
                if picked { g.rect_filled(text_box(s, e), 0.0, p.accent_soft); }
            }
        }
    }
    if f.doc.has_range() { for (s, e) in pieces(sel.start, sel.end) { g.rect_filled(hex_box(s, e), 2.0, p.sel_text); g.rect_filled(text_box(s, e), 0.0, p.sel_text); } }
    for r in 0..rows_fit {
        let start = first + r * ROW;
        if start > f.doc.len() { break; }
        let y = body.top() + (r as f32 + 0.5) * rh;
        g.text(egui::pos2(body.left() + 4.0, y), Align2::LEFT_CENTER, format!("{start:0digits$X}"), font.clone(), p.addr);
        for i in start..(start + ROW).min(f.doc.len()) {
            let b = f.doc.data()[i];
            let col = if f.doc.changed(i) { p.bad } else if b == 0 { p.faint } else { p.text };
            g.text(egui::pos2(body.left() + Geometry::hex_col(i % ROW) * cw, y), Align2::LEFT_CENTER, format!("{b:02X}"), font.clone(), col);
            let printable = b.is_ascii_graphic() || b == b' ';
            g.text(egui::pos2(body.left() + (TEXT_AT + (i % ROW) as f32) * cw, y), Align2::LEFT_CENTER, if printable { b as char } else { '.' }, font.clone(), if f.doc.changed(i) { p.bad } else if printable { p.text } else { p.faint });
        }
    }
    // the caret: solid where typing goes, an outline in the other column
    let c = f.doc.caret;
    if c >= first && c < first + rows_fit * ROW {
        let (mut hx, tx) = (hex_box(c, c), text_box(c, c));
        if f.doc.half { hx.set_left(hx.center().x); }
        let line = |r: Rect, here: bool| { g.rect_stroke(r, 1.0, Stroke::new(if here && focus { 2.0_f32 } else { 1.0 }, if here && focus { p.accent } else { p.muted }), StrokeKind::Inside); };
        line(hx, f.doc.column == Column::Hex);
        line(tx, f.doc.column == Column::Text);
    }
    menu(&surface, f, message, acts);
    scrollbar(ui, p, Rect::from_min_max(egui::pos2(area.right() - 11.0, body.top()), area.max), f, total, rows_fit, max_top);
    ui.allocate_rect(area, Sense::hover());
}

fn scrollbar(ui: &mut Ui, p: &Pal, r: Rect, f: &mut HexFile, total: usize, fit: usize, max_top: usize) {
    if max_top == 0 { return; }
    let bar = ui.interact(r, ui.id().with("hexed-scroll"), Sense::click_and_drag());
    let len = (r.height() * (fit as f32 / total as f32)).max(24.0);
    let room = (r.height() - len).max(1.0);
    if let Some(q) = bar.interact_pointer_pos() { f.top = (((q.y - r.top() - len / 2.0) / room).clamp(0.0, 1.0) as f64 * max_top as f64).round() as usize; }
    let y = r.top() + room * (f.top as f64 / max_top as f64) as f32;
    let col = if bar.dragged() || bar.hovered() { p.muted } else { p.border_strong };
    ui.painter().rect_filled(Rect::from_min_size(egui::pos2(r.left() + 2.0, y), Vec2::new(7.0, len)), 3.0, col);
}

fn typing(ui: &mut Ui, f: &mut HexFile, fit: usize, message: &mut String, acts: &mut Vec<Action>) {
    let events = ui.input(|i| i.events.clone());
    let before = (f.doc.caret, f.doc.half, f.doc.len());
    for e in events {
        match e {
            Event::Text(t) => for c in t.chars() {
                match f.doc.column {
                    Column::Hex => if let Some(v) = c.to_digit(16) { f.doc.type_digit(v as u8); },
                    Column::Text => if c.is_ascii() && !c.is_ascii_control() { f.doc.type_char(c as u8); } else { *message = format!("'{c}' is not one byte: only plain ASCII can be typed here."); },
                }
            },
            Event::Copy | Event::Cut => if !f.doc.is_empty() { copy(f, if f.doc.column == Column::Text { None } else { Some(ByteFmt::Spaced) }, acts); if matches!(e, Event::Cut) && f.doc.has_range() { f.doc.delete(); } },
            Event::Paste(t) => paste(f, &t, message),
            Event::Key { key, pressed: true, modifiers: m, .. } => {
                let (c, n) = (f.doc.caret, f.doc.len());
                let mut go = |to: usize| f.doc.go(to, m.shift);
                match key {
                    Key::ArrowLeft => go(c.saturating_sub(1)),
                    Key::ArrowRight => go(c + 1),
                    Key::ArrowUp => go(c.checked_sub(ROW).unwrap_or(c)),
                    Key::ArrowDown => go(if c + ROW <= n { c + ROW } else { c }),
                    Key::PageUp => go(c.checked_sub(fit * ROW).unwrap_or(c % ROW)),
                    Key::PageDown => go(c + fit * ROW),
                    Key::Home => go(if m.command { 0 } else { c / ROW * ROW }),
                    Key::End => go(if m.command { n } else { (c / ROW * ROW + ROW - 1).min(n) }),
                    Key::Tab => f.doc.column = if f.doc.column == Column::Hex { Column::Text } else { Column::Hex },
                    Key::Insert => f.doc.insert = !f.doc.insert,
                    Key::Delete => f.doc.delete(),
                    Key::Backspace if f.doc.has_range() => f.doc.delete(),
                    Key::Backspace if c > 0 => { f.doc.go(c - 1, false); if f.doc.insert { f.doc.delete(); } }
                    Key::A if m.command => { f.doc.go(0, false); f.doc.go(n.saturating_sub(1), true); }
                    Key::Z if m.command && m.shift => f.doc.redo(),
                    Key::Z if m.command => f.doc.undo(),
                    Key::Y if m.command => f.doc.redo(),
                    _ => {}
                }
            }
            _ => {}
        }
    }
    if before != (f.doc.caret, f.doc.half, f.doc.len()) { f.scroll_to_caret = true; ui.ctx().request_repaint(); }
}

fn copy(f: &HexFile, fmt: Option<ByteFmt>, acts: &mut Vec<Action>) {
    let b = &f.doc.data()[f.doc.selection()];
    let t = match fmt { Some(k) => fmt_bytes(b, k), None => String::from_utf8_lossy(b).into_owned() };
    acts.push(Action::CopyLabeled(t, format!("{} byte(s)", b.len())));
}

fn paste(f: &mut HexFile, t: &str, message: &mut String) {
    if f.doc.column == Column::Text { f.doc.paste(t.as_bytes()); return; }
    match parse_hex(t) {
        Ok(v) if v.iter().all(|b| b.is_some()) => f.doc.paste(&v.into_iter().flatten().collect::<Vec<_>>()),
        Ok(_) => *message = "Not pasted: ?? is not a value.".into(),
        Err(e) => *message = format!("Not pasted: {e}. To paste text, click the text column first."),
    }
}

fn menu(surface: &egui::Response, f: &mut HexFile, message: &mut String, acts: &mut Vec<Action>) {
    surface.context_menu(|ui| {
        let n = f.doc.selection().len();
        ui.label(RichText::new(format!("{n} byte(s) at {:X}", f.doc.selection().start)).weak());
        for (label, k) in [("Copy hex", Some(ByteFmt::Spaced)), ("Copy as text", None), ("Copy as C array", Some(ByteFmt::CArray)), ("Copy as Python bytes", Some(ByteFmt::Python))] {
            if ui.add_enabled(n > 0, egui::Button::new(label)).clicked() { copy(f, k, acts); ui.close_menu(); }
        }
        if ui.button("Copy offset").clicked() { acts.push(Action::CopyLabeled(format!("0x{:X}", f.doc.selection().start), "offset".into())); ui.close_menu(); }
        ui.separator();
        if ui.add_enabled(n > 0, egui::Button::new("Fill with 00")).clicked() { f.doc.fill(0); ui.close_menu(); }
        if ui.add_enabled(n > 0, egui::Button::new("Fill with 90 (NOP)")).clicked() { f.doc.fill(0x90); ui.close_menu(); }
        if ui.add_enabled(n > 0, egui::Button::new("Delete bytes")).on_hover_text("The file gets shorter; everything after them moves up").clicked() { f.doc.delete(); message.clear(); ui.close_menu(); }
        ui.separator();
        if ui.button("Place the typed structure here").clicked() { acts.push(Action::HexEd(HexAct::Place(None))); ui.close_menu(); }
    });
}

fn status(ui: &mut Ui, p: &Pal, f: &HexFile, message: &str) {
    let (d, s) = (f.doc.data(), f.doc.selection());
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(format!("Offset {:X}", f.doc.caret)).monospace());
        if let Some((sec, rva)) = pe_place(d, f.doc.caret) { ui.label(RichText::new(format!("{sec}  RVA {rva:X}")).monospace().color(p.muted)); }
        if f.doc.has_range() { ui.label(RichText::new(format!("Selected {} (0x{:X})", s.len(), s.len())).monospace()); }
        ui.label(RichText::new(format!("Size {} (0x{:X})", d.len(), d.len())).monospace().color(p.muted));
        ui.label(RichText::new(if f.doc.insert { "INS" } else { "OVR" }).monospace().color(p.muted));
        if !message.is_empty() { ui.label(RichText::new(message).color(p.warn)); }
        ui.separator();
        // the bytes at the caret (or the start of the selection) as numbers
        let at = s.start;
        let g = |n: usize| d.get(at..at + n);
        let mut item = |k: &str, v: String| { ui.label(RichText::new(k).color(p.muted)); ui.label(RichText::new(v).monospace()); };
        let both = |u: String, i: String| if u == i { u } else { format!("{u} / {i}") };
        if let Some(b) = g(1) { item("8", both(b[0].to_string(), (b[0] as i8).to_string())); }
        if let Some(b) = g(2) { let v = u16::from_le_bytes([b[0], b[1]]); item("16", both(v.to_string(), (v as i16).to_string())); }
        if let Some(b) = g(4) { let v = u32::from_le_bytes(b.try_into().unwrap()); item("32", both(v.to_string(), (v as i32).to_string())); let x = f32::from_bits(v); item("float", if x == 0.0 || (1e-4..1e9).contains(&x.abs()) { x.to_string() } else { format!("{x:.5e}") }); }
        if let Some(b) = g(8) { let v = u64::from_le_bytes(b.try_into().unwrap()); item("64", format!("0x{v:X}")); let x = f64::from_bits(v); item("double", if x == 0.0 || (1e-4..1e9).contains(&x.abs()) { x.to_string() } else { format!("{x:.5e}") }); }
    });
}

fn structs(ui: &mut Ui, p: &Pal, h: &mut HexEd, act: &mut impl FnMut(HexAct)) {
    ui.add_space(4.0);
    ui.label(RichText::new("Structure").heading());
    let cat = h.catalog.clone();
    if let Some(c) = cat.filter(|c| c.items.iter().any(|t| matches!(t.members, Members::Fields(_)))) {
        ui.add(egui::TextEdit::singleline(&mut h.filter).hint_text("find a type of this module").desired_width(f32::INFINITY));
        let q = h.filter.trim().to_lowercase();
        if !q.is_empty() {
            egui::ScrollArea::vertical().id_salt("hexed-types").max_height(130.0).show(ui, |ui| {
                for t in c.items.iter().filter(|t| matches!(t.members, Members::Fields(_)) && !t.forward && t.name.to_lowercase().contains(&q)).take(100) {
                    if ui.selectable_label(false, format!("{}  ({} fields)", t.name, t.n_members())).on_hover_text("Lay it over the bytes at the caret").clicked() { act(HexAct::Place(Some(t.name.clone()))); }
                }
            });
        }
        ui.add_space(4.0);
        ui.label(RichText::new("or type one:").color(p.muted));
    }
    egui::ScrollArea::vertical().id_salt("hexed-src").max_height(150.0).show(ui, |ui| {
        ui.add(egui::TextEdit::multiline(&mut h.typed_src).code_editor().hint_text("struct Header {\n    char magic[4];\n    u32  count;\n    float scale;\n};").desired_rows(6).desired_width(f32::INFINITY));
    });
    ui.horizontal(|ui| {
        if ui.button("Place at the caret").clicked() { act(HexAct::Place(None)); }
        if ui.add_enabled(h.files.get(h.active).is_some_and(|f| f.layout.is_some()), egui::Button::new("Remove")).clicked() { act(HexAct::ClearLayout); }
    });
    if !h.message.is_empty() { ui.colored_label(p.warn, &h.message); }
    ui.separator();
    let Some(f) = h.files.get_mut(h.active) else { return };
    let Some(l) = &f.layout else { ui.label(RichText::new("Its fields are listed here with their values, and outlined in the bytes.").color(p.muted)); return };
    ui.label(format!("{} at {:X}, 0x{:X} bytes", l.name, f.layout_at, l.size));
    for n in l.notes.iter().take(5) { ui.label(RichText::new(n).color(p.warn)); }
    // clicking bytes picks their field too
    let c = f.doc.caret;
    let under = l.fields.iter().position(|x| { let a = f.layout_at.saturating_add(x.off as usize); c >= a && c - a < x.size as usize });
    let memo = ui.id().with("hexed-caret");
    if ui.data(|d| d.get_temp::<usize>(memo)) != Some(c) { ui.data_mut(|d| d.insert_temp(memo, c)); if !f.field.is_some_and(|i| l.fields.get(i).is_some_and(|x| { let a = f.layout_at.saturating_add(x.off as usize); c >= a && c - a < x.size as usize })) { f.field = under; } }
    let data = f.doc.data().get(f.layout_at..).unwrap_or(&[]);
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 5.0;
    let mut pick = None;
    egui::ScrollArea::both().id_salt("hexed-fields").auto_shrink([false, false]).show_rows(ui, rh, l.fields.len(), |ui, rows| {
        egui::Grid::new("hexed-grid").num_columns(4).spacing([14.0, 2.0]).min_row_height(rh - 2.0).start_row(rows.start).show(ui, |ui| {
            for i in rows {
                let x = &l.fields[i];
                ui.label(RichText::new(format!("{:X}", x.off)).monospace().color(p.addr));
                if ui.selectable_label(f.field == Some(i), RichText::new(&x.path).monospace()).clicked() { pick = Some(i); }
                match value(x, data) { Some(v) => ui.label(RichText::new(v).monospace()), None => ui.label(RichText::new("past the end of the file").color(p.warn)) };
                ui.label(RichText::new(&x.ty).monospace().color(p.muted));
                ui.end_row();
            }
        });
    });
    if let Some(i) = pick {
        let a = f.layout_at.saturating_add(l.fields[i].off as usize);
        f.field = Some(i);
        f.doc.go(a, false);
        f.scroll_to_caret = true;
    }
}

/// Drawn whatever is on screen: a question about an open file has to be asked even when the editor is not showing.
pub fn questions(ctx: &Context, h: &mut HexEd, acts: &mut Vec<Action>) {
    // closing the window with unsaved files asks first
    if ctx.input(|i| i.viewport().close_requested()) && h.unsaved() > 0 && !h.quit_anyway {
        ctx.send_viewport_cmd(egui::ViewportCommand::CancelClose);
        h.ask = Some(Ask::Quit);
    }
    let Some(ask) = h.ask.clone() else { return };
    let name = |i: usize| h.files.get(i).map(|f| f.title()).unwrap_or_default();
    let (title, text) = match ask {
        Ask::Close(i) => ("Unsaved changes", format!("{} has changes that are not saved.", name(i))),
        Ask::Overwrite(i) => ("The file changed on disk", format!("Another program changed {} since it was opened here. Saving replaces that version.", name(i))),
        Ask::Quit => ("Unsaved changes", format!("{} file(s) in the hex editor have changes that are not saved.", h.unsaved())),
    };
    egui::Window::new(title).collapsible(false).resizable(false).anchor(Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
        ui.label(text);
        ui.add_space(8.0);
        ui.horizontal(|ui| {
            match ask {
                Ask::Close(i) => {
                    if ui.button("Save").clicked() { h.ask = None; acts.push(Action::HexEd(HexAct::Save(i))); }
                    if ui.button("Close without saving").clicked() { acts.push(Action::HexEd(HexAct::Discard(i))); }
                }
                Ask::Overwrite(i) => {
                    if ui.button("Save anyway").clicked() { acts.push(Action::HexEd(HexAct::Overwrite(i))); }
                    if ui.button("Save as...").clicked() { h.ask = None; acts.push(Action::HexEd(HexAct::SaveAs(i))); }
                }
                Ask::Quit => {
                    if ui.button("Quit without saving").clicked() { h.quit_anyway = true; h.ask = None; ctx.send_viewport_cmd(egui::ViewportCommand::Close); }
                    if ui.button("Show them").clicked() { h.ask = None; h.show = true; }
                }
            }
            if ui.button("Cancel").clicked() { h.ask = None; }
        });
    });
}
