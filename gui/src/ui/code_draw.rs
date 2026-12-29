//! Painting pieces of the C view: line-map marker, number, fold button, coloured tokens.
use super::theme::{mono, Pal};
use crate::app::core::{DecompDoc, FnState};
use crate::model::lex::{Kind, Line};
use egui::{Align2, Pos2, Rect, Sense, Stroke, Ui, Vec2};

pub struct Metrics {
    pub cw: f32,
    pub rh: f32,
    pub gutter: f32,
}

impl Metrics {
    /// Left edge of column 0 for a row starting at `left`.
    pub fn x0(&self, left: f32) -> f32 {
        left + self.gutter
    }
}

/// How a line's instructions are known: a filled dot = exactly one instruction, a ring = folded together / inferred.
pub fn marker(ui: &Ui, p: &Pal, doc: &DecompDoc, li: usize, rect: Rect) -> Option<Rect> {
    let lm = doc.linemap.as_ref()?;
    let l = lm.lines.get(li)?;
    if l.insns.is_empty() || li == 0 {
        return None;
    }
    let c = Pos2::new(rect.left() + 7.0, rect.center().y);
    let col = if l.kind == 'e' { p.accent } else { p.muted };
    if l.kind == 'e' {
        ui.painter().circle_filled(c, 2.6, col);
    } else {
        ui.painter().circle_stroke(c, 2.8, Stroke::new(1.2, col));
    }
    Some(Rect::from_center_size(c, Vec2::splat(10.0)))
}

pub fn marker_tip(doc: &DecompDoc, li: usize) -> String {
    let Some(l) = doc.linemap.as_ref().and_then(|m| m.lines.get(li)) else { return String::new() };
    match l.kind {
        'e' => "Exact: this line is one instruction".to_string(),
        'm' => format!("Merged: {} instructions were folded into this line. Approximate: a click still goes to the nearest of them.", l.insns.len()),
        's' => "Synthesised: the decompiler added this line (a copy or the signature). It is placed next to the nearest instruction.".to_string(),
        _ => String::new(),
    }
}

pub fn number_and_fold(ui: &mut Ui, p: &Pal, m: &Metrics, doc: &DecompDoc, st: &mut FnState, li: usize, rect: Rect) {
    ui.painter().text(Pos2::new(rect.left() + m.gutter - 20.0, rect.center().y), Align2::RIGHT_CENTER, (li + 1).to_string(), mono(ui.ctx()), p.addr);
    if doc.folds[li].is_some() {
        let r = Rect::from_center_size(Pos2::new(rect.left() + m.gutter - 10.0, rect.center().y), Vec2::splat(m.rh));
        let open = !st.collapsed.contains(&li);
        let resp = ui.interact(r, ui.id().with(("fold", li)), Sense::click()).on_hover_text(if open { "Collapse this block" } else { "Expand this block" });
        ui.painter().text(r.center(), Align2::CENTER_CENTER, if open { "-" } else { "+" }, mono(ui.ctx()), p.muted);
        if resp.clicked() && !st.collapsed.remove(&li) {
            st.collapsed.insert(li);
            // a selection inside a block that just folded away would be invisible: keep it on the header
            if st.code_sel.active && st.code_sel.head.line > li {
                st.code_sel.clear();
            }
        }
    }
}

/// The token under column `col` of a line (indent spaces are not tokens).
pub fn token_at_col(line: &Line, col: usize) -> Option<usize> {
    if col < line.indent {
        return None;
    }
    let col = col - line.indent;
    let mut c = 0;
    for (i, t) in line.toks.iter().enumerate() {
        let n = t.text.chars().count();
        if col < c + n {
            return (t.kind != Kind::Space).then_some(i);
        }
        c += n;
    }
    None
}

#[allow(clippy::too_many_arguments)]
pub fn draw_tokens(ui: &Ui, p: &Pal, font: &egui::FontId, m: &Metrics, line: &Line, st: &FnState, x_text: f32, rect: Rect, hov: Option<usize>, follow_hint: bool) {
    let mut x = x_text + line.indent as f32 * m.cw;
    let y = rect.center().y;
    for (i, t) in line.toks.iter().enumerate() {
        let w = t.text.chars().count() as f32 * m.cw;
        if t.kind == Kind::Hint && !st.show_hints {
            continue;
        }
        if t.kind == Kind::Space {
            x += w;
            continue;
        }
        let r = Rect::from_min_size(Pos2::new(x, rect.top()), Vec2::new(w, m.rh));
        if st.hl_word.as_deref() == Some(t.text.as_str()) {
            ui.painter().rect_filled(r, 2.0, p.accent.gamma_multiply(0.3));
        }
        ui.painter().text(Pos2::new(x, y), Align2::LEFT_CENTER, &t.text, font.clone(), p.kind(t.kind));
        if hov == Some(i) && t.target.is_some() && follow_hint {
            ui.painter().line_segment([Pos2::new(x, r.bottom() - 2.0), Pos2::new(x + w, r.bottom() - 2.0)], Stroke::new(1.0, p.kind(t.kind)));
        }
        x += w;
    }
}
