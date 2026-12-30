//! Painting the selection and the keys that move it.
use crate::model::textsel::{Selection, SelDoc};
use crate::model::textsel_nav::Move;
use egui::{Color32, Context, Event, Key, Modifiers, Pos2, Rect, Ui};

/// Highlight the selected part of one row (under the glyphs). `len` = the row's length in chars.
pub fn paint_row(ui: &Ui, sel: &Selection, line: usize, len: usize, rect: Rect, x0: f32, cw: f32, color: Color32) {
    if let Some((s, e)) = sel.span_in_line(line, len) {
        let extra = if sel.spans_break(line) { cw * 0.6 } else { 0.0 };
        let r = Rect::from_min_max(Pos2::new(x0 + s as f32 * cw, rect.top()), Pos2::new(x0 + e as f32 * cw + extra, rect.bottom()));
        ui.painter().rect_filled(r, 0.0, color);
    }
}

/// The caret as a thin bar (only when nothing is selected, as in an editor).
/// What Ctrl+F found on this row.
pub fn paint_hits(ui: &Ui, hits: &[crate::model::findtext::Hit], rect: Rect, x0: f32, cw: f32, color: Color32) {
    for h in hits {
        let r = Rect::from_min_max(egui::pos2(x0 + h.from as f32 * cw, rect.top()), egui::pos2(x0 + h.to as f32 * cw, rect.bottom()));
        ui.painter().rect_filled(r, 2.0, color.gamma_multiply(0.25));
    }
}

pub fn paint_caret(ui: &Ui, sel: &Selection, line: usize, rect: Rect, x0: f32, cw: f32, color: Color32) {
    if sel.active && sel.is_empty() && sel.head.line == line {
        let x = x0 + sel.head.col as f32 * cw;
        ui.painter().line_segment([Pos2::new(x, rect.top() + 1.0), Pos2::new(x, rect.bottom() - 1.0)], egui::Stroke::new(1.5, color));
    }
}

#[derive(Default, Debug, Clone, Copy)]
pub struct KeyOut {
    pub moved: bool,
    pub select_all: bool,
}

/// Caret / selection keys. Only call for the pane that has focus and while no text box does.
pub fn keys(ctx: &Context, sel: &mut Selection, doc: &dyn SelDoc, page: usize) -> KeyOut {
    let mut out = KeyOut::default();
    let table: [(Key, Move); 10] = [
        (Key::ArrowLeft, Move::Left),
        (Key::ArrowRight, Move::Right),
        (Key::ArrowUp, Move::Up),
        (Key::ArrowDown, Move::Down),
        (Key::Home, Move::Home),
        (Key::End, Move::End),
        (Key::PageUp, Move::PageUp(page)),
        (Key::PageDown, Move::PageDown(page)),
        (Key::Home, Move::DocStart),
        (Key::End, Move::DocEnd),
    ];
    for (i, (key, mv)) in table.iter().enumerate() {
        let ctrl_variant = i >= 8;
        for shift in [true, false] {
            let mut m = if ctrl_variant { Modifiers::COMMAND } else { Modifiers::NONE };
            if shift {
                m.shift = true;
            }
            if ctx.input_mut(|inp| inp.consume_key(m, *key)) {
                sel.move_caret(doc, *mv, shift);
                out.moved = true;
            }
        }
    }
    for (key, mv) in [(Key::ArrowLeft, Move::WordLeft), (Key::ArrowRight, Move::WordRight)] {
        for shift in [true, false] {
            let mut m = Modifiers::COMMAND;
            m.shift = shift;
            if ctx.input_mut(|inp| inp.consume_key(m, key)) {
                sel.move_caret(doc, mv, shift);
                out.moved = true;
            }
        }
    }
    if ctx.input_mut(|inp| inp.consume_key(Modifiers::COMMAND, Key::A)) {
        sel.select_all(doc);
        out.select_all = true;
        out.moved = true;
    }
    out
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum CopyKey {
    /// Ctrl+C
    Plain,
    /// Ctrl+Shift+C: open the Copy special chooser
    Chooser,
    /// Ctrl+Alt+C: repeat the last special copy
    Repeat,
}

/// Ctrl+C arrives as an `Event::Copy` (egui-winit swallows the key); the modifiers say which variant.
pub fn copy_key(ctx: &Context) -> Option<CopyKey> {
    ctx.input_mut(|i| {
        let pos = i.events.iter().position(|e| matches!(e, Event::Copy));
        let by_key = i.consume_key(Modifiers::COMMAND | Modifiers::SHIFT, Key::C);
        let alt = i.consume_key(Modifiers::COMMAND | Modifiers::ALT, Key::C);
        let plain = i.consume_key(Modifiers::COMMAND, Key::C);
        let m = i.modifiers;
        if let Some(p) = pos {
            i.events.remove(p);
            return Some(if m.shift { CopyKey::Chooser } else if m.alt { CopyKey::Repeat } else { CopyKey::Plain });
        }
        if by_key { Some(CopyKey::Chooser) } else if alt { Some(CopyKey::Repeat) } else if plain { Some(CopyKey::Plain) } else { None }
    })
}

