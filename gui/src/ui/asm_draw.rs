//! Painting pieces of the disassembly view: segments by column, jump arrows.
use super::theme::Pal;
use crate::model::asmrow::{Row, Seg};
use egui::{Align2, Color32, Pos2, Stroke, Ui};

pub fn seg_color(p: &Pal, s: Seg) -> Color32 {
    match s {
        Seg::Addr => p.addr,
        Seg::Bytes => p.addr.gamma_multiply(0.75),
        Seg::Mnem | Seg::Text => p.text,
        Seg::MnemCall | Seg::Label => p.func,
        Seg::MnemBranch => p.keyword,
        Seg::MnemRet => p.bad,
        Seg::Reg => p.local,
        Seg::Num => p.number,
        Seg::Keyword => p.typ,
        Seg::Punct => p.punct,
        Seg::Comment => p.hint,
    }
}

/// Paint a row's segments on the character grid (column 0 at `x0`).
pub fn paint_row(ui: &Ui, p: &Pal, font: &egui::FontId, row: &Row, x0: f32, cw: f32, y: f32) {
    let chars: Vec<char> = row.text.chars().collect();
    for &(c0, n, kind) in &row.segs {
        if c0 >= chars.len() {
            continue;
        }
        let s: String = chars[c0..(c0 + n).min(chars.len())].iter().collect();
        ui.painter().text(Pos2::new(x0 + c0 as f32 * cw, y), Align2::LEFT_CENTER, s, font.clone(), seg_color(p, kind));
    }
}

#[allow(clippy::too_many_arguments)]
pub fn draw_arrows(ui: &Ui, p: &Pal, arrows: &[(usize, usize, usize)], first: usize, end: usize, top: f32, rh: f32, left: f32, gut: f32, hot_item: Option<usize>) {
    let y_of = |i: usize| top + (i as f32 - first as f32) * rh + rh / 2.0;
    for &(a, b, lane) in arrows {
        let (lo, hi) = (a.min(b), a.max(b));
        if hi < first || lo >= end {
            continue;
        }
        let x = left + gut - 6.0 - lane as f32 * 9.0;
        let hot = hot_item == Some(a) || hot_item == Some(b);
        let col = if hot { p.accent } else { p.muted.gamma_multiply(0.6) };
        let st = Stroke::new(if hot { 1.8 } else { 1.0 }, col);
        let (ya, yb) = (y_of(a), y_of(b));
        let pt = ui.painter();
        pt.line_segment([Pos2::new(left + gut - 3.0, ya), Pos2::new(x, ya)], st);
        pt.line_segment([Pos2::new(x, ya), Pos2::new(x, yb)], st);
        pt.line_segment([Pos2::new(x, yb), Pos2::new(left + gut - 3.0, yb)], st);
        let d = Pos2::new(left + gut - 3.0, yb);
        pt.add(egui::Shape::convex_polygon(vec![d, Pos2::new(d.x - 5.0, d.y - 3.5), Pos2::new(d.x - 5.0, d.y + 3.5)], col, Stroke::NONE));
    }
}

pub fn lane_layout(arrows_in: &[(usize, usize)]) -> (Vec<(usize, usize, usize)>, usize) {
    let mut arrows: Vec<(usize, usize)> = arrows_in.to_vec();
    arrows.sort_by_key(|&(a, b)| (a.max(b) - a.min(b), a));
    let mut placed: Vec<(usize, usize, usize)> = vec![];
    let mut nl = 0;
    for (a, b) in arrows {
        let (lo, hi) = (a.min(b), a.max(b));
        let mut lane = 0;
        while placed.iter().any(|&(pa, pb, pl)| pl == lane && lo <= pa.max(pb) && hi >= pa.min(pb)) {
            lane += 1;
        }
        nl = nl.max(lane + 1);
        placed.push((a, b, lane));
    }
    (placed, nl.min(8))
}

/// (text, colour) pieces of an operand string (the graph view paints blocks with these).
pub fn operand_parts(ops: &str, p: &Pal) -> Vec<(String, Color32)> {
    let chars: Vec<char> = ops.chars().collect();
    crate::model::asmrow::operand_segs(ops, 0).into_iter().map(|(c, n, k)| (chars[c..(c + n).min(chars.len())].iter().collect::<String>(), seg_color(p, k))).collect()
}
