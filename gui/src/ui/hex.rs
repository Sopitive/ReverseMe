//! Hex view with a data inspector and "go to address".
use super::theme::{mono, pal};
use crate::app::action::Action;
use crate::app::extra::{DataView, FnSlot, HexState};
use crate::app::slot::Slot;
use crate::model::copy_bytes::{fmt_bytes, ByteFmt};
use egui::{Align2, Rect, RichText, Sense, Ui, Vec2};

pub fn show(ui: &mut Ui, h: &mut HexState, md: &crate::model::ModuleData, acts: &mut Vec<Action>) {
    let image_base = md.image_base;
    ui.horizontal(|ui| {
        ui.label(RichText::new("Data").heading());
        for (v, label, tip) in [(DataView::Listing, "Listing", "One row per data item: pointers named, strings as text, zeros collapsed"), (DataView::Hex, "Hex", "Raw bytes, 16 per row, with a data inspector")] {
            if ui.selectable_label(h.view == v, label).on_hover_text(tip).clicked() && h.view != v {
                acts.push(Action::SetDataView(v));
            }
        }
        ui.separator();
        ui.label("Go to");
        let r = ui.add(egui::TextEdit::singleline(&mut h.addr_text).hint_text("0x1A30 or 0x1800...").desired_width(160.0));
        let go = ui.button("Go").clicked() || (r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter)));
        if go {
            if let Some(v) = crate::util::parse_num(&h.addr_text) {
                let rva = if v >= image_base { v - image_base } else { v };
                acts.push(if h.view == DataView::Listing { Action::ReadListing(rva) } else { Action::ReadHex(rva) });
            }
        }
        if h.view == DataView::Hex {
            if ui.button("< Previous").clicked() {
                acts.push(Action::ReadHex(h.base.saturating_sub(h.size as u64)));
            }
            if ui.button("Next >").clicked() {
                acts.push(Action::ReadHex(h.base + h.size as u64));
            }
            ui.separator();
            // "Function table": read this data as a table of function pointers (a vtable / handler / callback
            // list) instead of raw bytes -- each slot resolved to its function, clickable.
            if ui.selectable_label(h.as_table, "Function table").on_hover_text("Read this data as a table of function pointers").clicked() {
                h.as_table = !h.as_table;
                if h.as_table { acts.push(Action::ReadFnTable(h.base)); }
            }
        }
    });
    if h.view == DataView::Listing {
        ui.separator();
        super::listing::show(ui, &mut h.listing, md, acts);
        return;
    }
    hex_body(ui, h, image_base, acts);
}

fn hex_body(ui: &mut Ui, h: &mut HexState, image_base: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.separator();
    if h.as_table {
        if h.fntable_base != h.base && !h.fntable.is_loading() { acts.push(Action::ReadFnTable(h.base)); }
        fn_table(ui, h, image_base, acts);
        return;
    }
    let bytes = match &h.bytes {
        Slot::Ready(b) => b.clone(),
        Slot::Loading { .. } => {
            ui.spinner();
            return;
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
            return;
        }
        Slot::Empty => {
            ui.label(RichText::new("Type an address above, or click a global/string anywhere to see its bytes here.").color(p.muted));
            return;
        }
    };
    let font = mono(ui.ctx());
    let cw = super::theme::char_w(ui.ctx(), &font);
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 4.0;
    let (hex_x0, asc_x0) = (10.0, 10.0 + 49.0);
    let sel = h.range();
    let mut top_left = None;
    egui::ScrollArea::vertical().max_height(ui.available_height() - 142.0).drag_to_scroll(false).show(ui, |ui| {
        let width = ui.available_width();
        let origin = ui.cursor().min;
        top_left = Some(origin);
        let area = Rect::from_min_size(origin, Vec2::new(width, rh * (bytes.len().div_ceil(16)) as f32));
        let surface = ui.interact(area, ui.id().with("hex-surface"), Sense::click_and_drag());
        // pointer -> byte index (hex or ASCII column)
        let idx_at = |p: egui::Pos2| -> Option<usize> {
            let row = (((p.y - origin.y) / rh).floor().max(0.0)) as usize;
            let cx = (p.x - origin.x) / cw;
            let col = if cx >= asc_x0 - 0.5 { (cx - asc_x0).floor().max(0.0) as usize } else { crate::app::hexed::Geometry::at(cx - hex_x0 + crate::app::hexed::HEX_AT).0 };
            let i = row * 16 + col.min(15);
            (i < bytes.len()).then_some(i.min(bytes.len() - 1))
        };
        let (pressed, down) = ui.input(|i| (i.pointer.primary_pressed(), i.pointer.primary_down()));
        let shift = ui.input(|i| i.modifiers.shift);
        if let Some(p) = ui.input(|i| i.pointer.latest_pos()) {
            if pressed && surface.hovered() {
                if let Some(i) = idx_at(p) {
                    if !(shift && h.cursor.is_some()) {
                        h.anchor = Some(i);
                    }
                    h.cursor = Some(i);
                    surface.request_focus();
                }
            } else if down && surface.dragged() {
                if let Some(i) = idx_at(p) {
                    h.cursor = Some(i);
                }
            }
        }
        for (row, chunk) in bytes.chunks(16).enumerate() {
            let rect = Rect::from_min_size(origin + Vec2::new(0.0, row as f32 * rh), Vec2::new(width, rh));
            ui.allocate_rect(rect, Sense::hover());
            let y = rect.center().y;
            ui.painter().text(egui::pos2(rect.left(), y), Align2::LEFT_CENTER, format!("{:08X}", image_base + h.base + row as u64 * 16), font.clone(), p.addr);
            for (i, b) in chunk.iter().enumerate() {
                let x = rect.left() + (hex_x0 + i as f32 * 3.0 + if i >= 8 { 1.0 } else { 0.0 }) * cw;
                let idx = row * 16 + i;
                let inside = sel.map(|(a, z)| idx >= a && idx <= z).unwrap_or(false);
                if inside {
                    ui.painter().rect_filled(Rect::from_min_size(egui::pos2(x - cw * 0.3, rect.top()), Vec2::new(cw * 2.6, rh)), 2.0, p.sel_text);
                    ui.painter().rect_filled(Rect::from_min_size(egui::pos2(rect.left() + (asc_x0 + i as f32) * cw, rect.top()), Vec2::new(cw, rh)), 0.0, p.sel_text);
                }
                let col = if *b == 0 { p.addr.gamma_multiply(0.6) } else { p.text };
                ui.painter().text(egui::pos2(x, y), Align2::LEFT_CENTER, format!("{:02X}", b), font.clone(), col);
                let ax = rect.left() + (asc_x0 + i as f32) * cw;
                let ch = if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' };
                ui.painter().text(egui::pos2(ax, y), Align2::LEFT_CENTER, ch, font.clone(), if h.cursor == Some(idx) { p.accent } else { p.string });
            }
        }
        // Ctrl+C / Ctrl+A and the right-click menu act on the selected bytes
        if surface.has_focus() || surface.hovered() {
            if let Some(k) = super::seltext_paint::copy_key(ui.ctx()) {
                let _ = k;
                acts.push(Action::CopyLabeled(hex_text(&bytes, sel, ByteFmt::Spaced), format!("{} bytes", sel.map(|(a, z)| z - a + 1).unwrap_or(bytes.len()))));
            }
            if ui.ctx().input_mut(|i| i.consume_key(egui::Modifiers::COMMAND, egui::Key::A)) {
                h.anchor = Some(0);
                h.cursor = Some(bytes.len().saturating_sub(1));
            }
        }
        surface.context_menu(|ui| {
            let Some((a, z)) = sel else { return };
            let n = z - a + 1;
            ui.label(RichText::new(format!("{} byte(s) selected", n)).color(p.muted));
            for (label, f) in [("Copy bytes (hex, spaced)", ByteFmt::Spaced), ("Copy bytes (hex, compact)", ByteFmt::Compact), ("Copy bytes as C array", ByteFmt::CArray), ("Copy bytes as Python bytes", ByteFmt::Python), ("Copy bytes as escaped C string", ByteFmt::CString)] {
                if ui.button(label).clicked() {
                    acts.push(Action::CopyLabeled(hex_text(&bytes, sel, f), format!("{} bytes", n)));
                    ui.close_menu();
                }
            }
            if ui.button("Copy as ASCII text").clicked() {
                acts.push(Action::CopyLabeled(bytes[a..=z].iter().map(|b| if b.is_ascii_graphic() || *b == b' ' { *b as char } else { '.' }).collect(), format!("{} characters", n)));
                ui.close_menu();
            }
            ui.separator();
            let rva = h.base + a as u64;
            for (label, t) in [("Copy address (RVA)", format!("0x{:X}", rva)), ("Copy address (VA)", format!("0x{:X}", image_base + rva))] {
                if ui.button(label).clicked() {
                    acts.push(Action::CopyLabeled(t, "address".into()));
                    ui.close_menu();
                }
            }
        });
    });
    let _ = top_left;
    ui.separator();
    inspector(ui, &bytes, h.cursor, h.base, image_base, acts);
}

// The data at the current address shown as a table of function pointers (the `table` verb): one row per
// slot, each resolved function a link to open it.
fn fn_table(ui: &mut Ui, h: &HexState, image_base: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let slots: &Vec<FnSlot> = match &h.fntable {
        Slot::Ready(s) => s,
        Slot::Loading { .. } => { ui.spinner(); return; }
        Slot::Failed(e) => { ui.colored_label(p.bad, &e.message); return; }
        Slot::Empty => { ui.label(RichText::new("Reading...").color(p.muted)); return; }
    };
    if slots.is_empty() {
        ui.label(RichText::new("Not a function-pointer table here (no slot points to a known function). Toggle off for bytes.").color(p.muted));
        return;
    }
    ui.label(RichText::new(format!("{} slot(s) at 0x{:X}", slots.len(), image_base + h.base)).color(p.muted));
    let font = mono(ui.ctx());
    egui::ScrollArea::vertical().max_height(ui.available_height()).show(ui, |ui| {
        for s in slots {
            ui.horizontal(|ui| {
                ui.label(RichText::new(format!("[{:3}] 0x{:08X}", s.idx, image_base + s.rva)).font(font.clone()).color(p.addr));
                if s.is_fn {
                    if ui.link(RichText::new(&s.name).font(font.clone()).color(p.accent)).on_hover_text("Open this function").clicked() {
                        acts.push(Action::Goto(s.rva));
                    }
                    if !s.gist.is_empty() { ui.label(RichText::new(&s.gist).font(font.clone()).color(p.muted)); }
                } else {
                    ui.label(RichText::new(if s.name.is_empty() { "(not a function)" } else { &s.name }).font(font.clone()).color(p.muted));
                }
            });
        }
    });
}

pub(crate) fn inspector(ui: &mut Ui, b: &[u8], cur: Option<usize>, base: u64, image_base: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Some(i) = cur.filter(|i| *i < b.len()) else {
        ui.label(RichText::new("Click a byte to see it as numbers, text and a pointer.").color(p.muted));
        return;
    };
    // unsigned / signed, once when they are the same; floats short enough for their column
    let both = |u: String, s: String| if u == s { u } else { format!("{u} / {s}") };
    let flt = |v: f64| if v == 0.0 || (1e-4..1e9).contains(&v.abs()) { format!("{v}") } else { format!("{v:.6e}") };
    let g = |n: usize| -> Option<&[u8]> { b.get(i..i + n) };
    let mut items: Vec<(String, String)> = vec![("Address".into(), format!("0x{:X}", image_base + base + i as u64)), ("u8 / i8".into(), both(b[i].to_string(), (b[i] as i8).to_string()))];
    if let Some(s) = g(2) {
        let v = u16::from_le_bytes([s[0], s[1]]);
        items.push(("u16 / i16".into(), both(v.to_string(), (v as i16).to_string())));
    }
    if let Some(s) = g(4) {
        let v = u32::from_le_bytes(s.try_into().unwrap());
        items.push(("u32 / i32".into(), both(v.to_string(), (v as i32).to_string())));
        items.push(("f32".into(), flt(f32::from_bits(v) as f64)));
    }
    if let Some(s) = g(8) {
        let v = u64::from_le_bytes(s.try_into().unwrap());
        items.push(("u64 / i64".into(), both(v.to_string(), (v as i64).to_string())));
        items.push(("f64".into(), flt(f64::from_bits(v))));
        items.push(("pointer".into(), format!("0x{:X}", v)));
        if v >= image_base && v < image_base + 0x4000_0000 {
            ui.horizontal(|ui| {
                ui.label(RichText::new("This 8-byte value looks like an address in this file:").color(p.muted));
                if ui.link(format!("0x{:X}", v)).on_hover_text("Open it").clicked() {
                    acts.push(Action::GotoAddr(v - image_base));
                }
            });
        }
    }
    egui::Grid::new("inspect").num_columns(4).spacing([18.0, 4.0]).show(ui, |ui| {
        for (n, (k, v)) in items.iter().enumerate() {
            ui.label(RichText::new(k).color(p.muted));
            ui.label(RichText::new(v).monospace());
            if n % 2 == 1 {
                ui.end_row();
            }
        }
    });
}

fn hex_text(bytes: &[u8], sel: Option<(usize, usize)>, f: ByteFmt) -> String {
    let (a, z) = sel.unwrap_or((0, bytes.len().saturating_sub(1)));
    fmt_bytes(&bytes[a.min(bytes.len())..(z + 1).min(bytes.len())], f)
}
