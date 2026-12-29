//! Control-flow graph view: auto-laid-out basic blocks, zoom/pan, minimap.
use super::asm_draw::operand_parts;
use super::theme::{mono, pal, Pal};
use crate::app::core::{DisasmDoc, FnState};
use crate::model::disasm::Item;
use crate::model::graph::{layout, EdgeKind};
use crate::model::ModuleData;
use egui::{Align2, Color32, Pos2, Rect, Sense, Stroke, Ui, Vec2};
use std::sync::Arc;

const MAX_BLOCK_LINES: usize = 40;

#[derive(Clone)]
struct View {
    pan: Vec2,
    zoom: f32,
    fitted: bool,
    pos: Arc<Vec<(f32, f32)>>,
    sizes: Arc<Vec<(f32, f32)>>,
    key: (usize, u32),
}

fn block_lines(doc: &DisasmDoc, bi: usize) -> Vec<&crate::model::disasm::Insn> {
    let b = &doc.cfg.blocks[bi];
    doc.d.items[b.first..b.last].iter().filter_map(|i| if let Item::Insn(x) = i { Some(x) } else { None }).take(MAX_BLOCK_LINES + 1).collect()
}

pub fn show(ui: &mut Ui, md: &ModuleData, doc: &DisasmDoc, st: &mut FnState, rva: u64, show_minimap: bool) {
    let p = pal(ui.ctx());
    let font = mono(ui.ctx());
    let cw = super::theme::char_w(ui.ctx(), &font);
    let rh = font.size + 4.0;
    if doc.cfg.blocks.is_empty() {
        ui.label("No instructions to draw.");
        return;
    }
    let id = egui::Id::new(("cfgview", rva));
    let key = (doc.cfg.blocks.len(), (font.size * 10.0) as u32);
    let mut v: View = ui.ctx().data_mut(|d| d.get_temp::<View>(id)).filter(|v| v.key == key).unwrap_or_else(|| {
        let sizes: Vec<(f32, f32)> = (0..doc.cfg.blocks.len())
            .map(|bi| {
                let ls = block_lines(doc, bi);
                let w = ls.iter().map(|x| x.mnem.len() + 1 + x.ops.len() + 3 + 20).max().unwrap_or(12).max(doc.cfg.blocks[bi].label.len() + 2) as f32 * cw;
                (w + 16.0, (ls.len().min(MAX_BLOCK_LINES + 1) as f32 + 1.2) * rh + 10.0)
            })
            .collect();
        let edges: Vec<(usize, usize)> = doc.cfg.edges.iter().map(|e| (e.0, e.1)).collect();
        let pos = layout(&sizes, &edges, 40.0, 50.0);
        View { pan: Vec2::ZERO, zoom: 1.0, fitted: false, pos: Arc::new(pos), sizes: Arc::new(sizes), key }
    });
    let (rect, resp) = ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
    let (gw, gh) = bounds(&v);
    if !v.fitted {
        let z = ((rect.width() - 40.0) / gw).min((rect.height() - 40.0) / gh).clamp(0.55, 1.0);
        v.zoom = z;
        v.pan = Vec2::new(((rect.width() / z - gw) / 2.0).max(10.0 / z), 20.0 / z);
        v.fitted = true;
    }
    if resp.dragged() {
        v.pan += resp.drag_delta() / v.zoom;
    }
    if resp.hovered() {
        let scroll = ui.input(|i| i.smooth_scroll_delta.y);
        if scroll != 0.0 {
            let nz = (v.zoom * (1.0 + scroll * 0.0015)).clamp(0.08, 3.0);
            if let Some(m) = resp.hover_pos() {
                let before = (m - rect.min) / v.zoom - v.pan;
                v.zoom = nz;
                v.pan = (m - rect.min) / nz - before;
            }
        }
    }
    let to_screen = |g: (f32, f32), v: &View| rect.min + (Vec2::new(g.0, g.1) + v.pan) * v.zoom;
    ui.painter().rect_filled(rect, 0.0, p.bg);
    let clip = ui.painter().with_clip_rect(rect);
    draw_edges(&clip, &p, doc, &v, &to_screen);
    let mut clicked_block = None;
    for bi in 0..doc.cfg.blocks.len() {
        let (x, y) = v.pos[bi];
        let (w, h) = v.sizes[bi];
        let r = Rect::from_min_max(to_screen((x, y), &v), to_screen((x + w, y + h), &v));
        if !r.intersects(rect) {
            continue;
        }
        let first_item = doc.cfg.blocks[bi].first;
        let sel = st.sel_item.map(|s| s >= first_item && s < doc.cfg.blocks[bi].last).unwrap_or(false);
        draw_block(&clip, &p, &font, doc, bi, r, v.zoom, sel, rh);
        if resp.clicked() && resp.interact_pointer_pos().map(|pp| r.contains(pp)).unwrap_or(false) {
            clicked_block = Some((first_item, doc.cfg.blocks[bi].last));
        }
    }
    if let Some((first, last)) = clicked_block {
        crate::app::link::select_block(st, md, doc, first, last);
    }
    if show_minimap {
        minimap(ui, &p, rect, &mut v, doc);
    }
    ui.painter().text(rect.right_top() + Vec2::new(-8.0, 6.0), Align2::RIGHT_TOP, format!("{:.0}%   drag to pan, scroll to zoom, double-click to fit", v.zoom * 100.0), egui::FontId::proportional(11.0), p.muted);
    if resp.double_clicked() {
        v.fitted = false;
    }
    ui.ctx().data_mut(|d| d.insert_temp(id, v));
}

fn bounds(v: &View) -> (f32, f32) {
    let mut w = 1.0f32;
    let mut h = 1.0f32;
    for (i, p) in v.pos.iter().enumerate() {
        w = w.max(p.0 + v.sizes[i].0);
        h = h.max(p.1 + v.sizes[i].1);
    }
    (w, h)
}

#[allow(clippy::too_many_arguments)]
fn draw_block(pt: &egui::Painter, p: &Pal, font: &egui::FontId, doc: &DisasmDoc, bi: usize, r: Rect, z: f32, sel: bool, rh: f32) {
    let bg = p.surface;
    pt.rect_filled(r, 4.0 * z, bg);
    pt.rect_stroke(r, 4.0 * z, Stroke::new(if sel { 2.5 } else { 1.0 }, if sel { p.accent } else { p.border_strong }), egui::StrokeKind::Inside);
    if z < 0.3 {
        return;
    }
    let f = egui::FontId::monospace(font.size * z);
    let zcw = super::theme::char_w(pt.ctx(), &f); // the zoomed font has its own pixel grid
    let x0 = r.left() + 8.0 * z;
    let mut y = r.top() + 6.0 * z + rh * z / 2.0;
    pt.text(Pos2::new(x0, y), Align2::LEFT_CENTER, format!("{}:", doc.cfg.blocks[bi].label), f.clone(), p.func);
    y += rh * z;
    let lines = block_lines(doc, bi);
    for (n, x) in lines.iter().enumerate() {
        if n >= MAX_BLOCK_LINES {
            pt.text(Pos2::new(x0, y), Align2::LEFT_CENTER, "...", f.clone(), p.muted);
            break;
        }
        let mc = if x.is_call { p.func } else if x.is_branch { p.keyword } else if x.is_ret { p.bad } else { p.text };
        pt.text(Pos2::new(x0, y), Align2::LEFT_CENTER, &x.mnem, f.clone(), mc);
        let mut ox = x0 + 7.0 * zcw;
        for (t, c) in operand_parts(&x.ops, p) {
            pt.text(Pos2::new(ox, y), Align2::LEFT_CENTER, &t, f.clone(), c);
            ox += t.chars().count() as f32 * zcw;
        }
        y += rh * z;
    }
}

fn draw_edges(pt: &egui::Painter, p: &Pal, doc: &DisasmDoc, v: &View, to: &dyn Fn((f32, f32), &View) -> Pos2) {
    for &(a, b, k) in &doc.cfg.edges {
        let col = match k {
            EdgeKind::True => Color32::from_rgb(70, 170, 90),
            EdgeKind::False => Color32::from_rgb(210, 80, 80),
            EdgeKind::Jump => p.accent,
            EdgeKind::Fall => p.muted,
        };
        let (pa, sa) = (v.pos[a], v.sizes[a]);
        let (pb, sb) = (v.pos[b], v.sizes[b]);
        let s = to((pa.0 + sa.0 / 2.0, pa.1 + sa.1), v);
        let e = to((pb.0 + sb.0 / 2.0, pb.1), v);
        let back = pb.1 <= pa.1;
        let off = if back { 90.0 * v.zoom } else { 40.0 * v.zoom };
        let (c1, c2) = if back { (s + Vec2::new(off, off), e + Vec2::new(off, -off)) } else { (s + Vec2::new(0.0, off), e - Vec2::new(0.0, off)) };
        let w = 1.6 * v.zoom.max(0.6);
        pt.add(egui::epaint::CubicBezierShape::from_points_stroke([s, c1, c2, e], false, Color32::TRANSPARENT, Stroke::new(w, col)));
        let ar = 6.0 * v.zoom.max(0.5);
        pt.add(egui::Shape::convex_polygon(vec![e, e + Vec2::new(-ar * 0.6, -ar), e + Vec2::new(ar * 0.6, -ar)], col, Stroke::NONE));
    }
}

fn minimap(ui: &mut Ui, p: &Pal, rect: Rect, v: &mut View, doc: &DisasmDoc) {
    let (gw, gh) = bounds(v);
    let mw = 150.0;
    let mh = (mw * gh / gw).clamp(30.0, 130.0);
    let mr = Rect::from_min_size(rect.right_bottom() - Vec2::new(mw + 10.0, mh + 10.0), Vec2::new(mw, mh));
    let s = (mw / gw).min(mh / gh);
    let pt = ui.painter();
    pt.rect_filled(mr, 3.0, p.hover_bg.gamma_multiply(0.9));
    pt.rect_stroke(mr, 3.0, Stroke::new(1.0, p.muted), egui::StrokeKind::Inside);
    for i in 0..doc.cfg.blocks.len() {
        let r = Rect::from_min_size(mr.min + Vec2::new(v.pos[i].0, v.pos[i].1) * s, Vec2::new(v.sizes[i].0, v.sizes[i].1) * s);
        pt.rect_filled(r, 1.0, p.muted);
    }
    let vr = Rect::from_min_size(mr.min + (-v.pan) * s, rect.size() / v.zoom * s).intersect(mr);
    pt.rect_stroke(vr, 1.0, Stroke::new(1.5, p.accent), egui::StrokeKind::Inside);
    let resp = ui.interact(mr, egui::Id::new("minimap"), Sense::click_and_drag());
    if let (true, Some(pp)) = (resp.dragged() || resp.clicked(), resp.interact_pointer_pos()) {
        let g = (pp - mr.min) / s;
        v.pan = -g + rect.size() / v.zoom / 2.0;
    }
}
