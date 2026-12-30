//! Call-graph tab: callers above, callees below, to a chosen depth.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::extra::CgNode;
use crate::model::graph::layout;
use egui::{Align2, Color32, Pos2, Rect, Sense, Stroke, Ui, Vec2};

/// A node's left-edge identity bar and border colour: `None` for game code (the function list's
/// "no bar at all" convention, `funclist.rs`'s `paint_func`), `Some(lib_color(lib, dark))` for a
/// library function -- same swatch as the Libraries tab and the function list, never a second
/// palette.
fn ident_color(lib: u8, dark: bool) -> Option<Color32> {
    (lib != 0).then(|| super::sdk::lib_color(lib, dark))
}

/// One legend entry: a small colour swatch and a label, measured as one piece so the row wraps between entries.
fn chip(ui: &mut Ui, color: Color32, edge: Color32, label: &str) {
    let g = ui.painter().layout_no_wrap(label.to_string(), egui::FontId::proportional(12.0), pal(ui.ctx()).text);
    let (r, _) = ui.allocate_exact_size(egui::vec2(16.0 + g.size().x + 8.0, 18.0), egui::Sense::hover());
    ui.painter().rect(Rect::from_center_size(Pos2::new(r.left() + 5.0, r.center().y), Vec2::splat(10.0)), 2.0, color, Stroke::new(1.0, edge), egui::StrokeKind::Inside);
    ui.painter().galley(Pos2::new(r.left() + 16.0, r.center().y - g.size().y / 2.0), g, Color32::PLACEHOLDER);
}

/// The library-boundary key: one chip per library actually present among this graph's nodes
/// (never the module's full library list -- a small graph should show a small legend), plus the
/// always-present "program code" and "crosses a library boundary" / "current function" entries.
fn legend(ui: &mut Ui, md: &crate::model::ModuleData, nodes: &[CgNode], p: &super::theme::Pal) {
    let mut libs: Vec<u8> = nodes.iter().map(|n| n.lib).filter(|&x| x != 0).collect();
    libs.sort_unstable();
    libs.dedup();
    ui.horizontal_wrapped(|ui| {
        chip(ui, p.surface, p.border_strong, "program code");
        for lib in libs {
            let name = md.libs.get(lib as usize - 1).map(|s| s.as_str()).unwrap_or("library");
            let c = super::sdk::lib_color(lib, p.dark);
            chip(ui, c, c, name);
        }
        chip(ui, p.lib, p.lib, "call into or out of a library");
        chip(ui, p.accent, p.accent, "this function");
    });
}

pub fn show(ui: &mut Ui, l: &mut Loaded, rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let name = l.md.name_of(rva);
    let depth = l.extra.cg.entry(rva).or_default().depth.max(1);
    ui.horizontal(|ui| {
        ui.label(egui::RichText::new(format!("Call graph of {}", name)).strong());
        ui.separator();
        ui.label("Depth");
        let mut d = depth;
        if ui.add(egui::DragValue::new(&mut d).range(1..=6)).on_hover_text("How many levels of callers and callees to show").changed() {
            l.extra.cg.entry(rva).or_default().depth = d;
            acts.push(Action::LoadCallGraph(rva));
        }
        if ui.button("Reload").clicked() {
            acts.push(Action::LoadCallGraph(rva));
        }
        if ui.button("Centre").on_hover_text("Bring this function back to the middle").clicked() {
            ui.ctx().data_mut(|d| d.remove::<(Vec2, f32)>(egui::Id::new(("cgview", rva))));
        }
        ui.add(egui::Label::new(egui::RichText::new("Click a box to open it, double-click to centre the graph on it.").color(p.muted)).truncate());
    });
    let st = l.extra.cg.entry(rva).or_default();
    if st.nodes.is_empty() {
        acts.push(Action::LoadCallGraph(rva));
    }
    match &st.nodes {
        crate::app::slot::Slot::Ready((nodes, edges)) => {
            legend(ui, &l.md, nodes, &p);
            let font = egui::FontId::monospace(12.0);
            let cw = super::theme::char_w(ui.ctx(), &font);
            let sizes: Vec<(f32, f32)> = nodes.iter().map(|n| (n.name.chars().count().min(48) as f32 * cw + 20.0, 28.0)).collect();
            let key = (rva, nodes.len() as u32, edges.len());
            let id = egui::Id::new(("cgpos", key));
            let pos: Vec<(f32, f32)> = ui.ctx().data_mut(|d| d.get_temp(id)).unwrap_or_else(|| {
                let v = layout(&sizes, edges, 30.0, 60.0);
                ui.ctx().data_mut(|d| d.insert_temp(id, v.clone()));
                v
            });
            let (rect, resp) = ui.allocate_exact_size(ui.available_size(), Sense::click_and_drag());
            // Stashed purely so a headless caller (`headless/cg_shots.rs`) can replicate this
            // frame's exact node screen rects for a real pixel-sampled colour check, the same way
            // `pos` and `(pan, zoom)` already round-trip through egui's own per-frame memory.
            ui.ctx().data_mut(|d| d.insert_temp(egui::Id::new(("cgcanvas", rva)), rect));
            let vid = egui::Id::new(("cgview", rva));
            let (mut pan, mut zoom) = ui.ctx().data_mut(|d| d.get_temp::<(Vec2, f32)>(vid)).unwrap_or_else(|| {
                // open on the function the graph is about, not on the middle of a tree that can be many screens wide
                let i = nodes.iter().position(|n| n.rva == rva).unwrap_or(0);
                let c = pos.get(i).zip(sizes.get(i)).map(|(p, s)| Vec2::new(p.0 + s.0 / 2.0, p.1 + s.1 / 2.0)).unwrap_or_default();
                (rect.size() / 2.0 - c, 1.0)
            });
            if resp.dragged() {
                pan += resp.drag_delta() / zoom;
            }
            if resp.hovered() {
                let s = ui.input(|i| i.smooth_scroll_delta.y);
                let nz = (zoom * (1.0 + s * 0.0015)).clamp(0.2, 2.5);
                if let Some(m) = resp.hover_pos() { pan += (m - rect.min) / nz - (m - rect.min) / zoom; }   // zoom about the pointer
                zoom = nz;
            }
            ui.ctx().data_mut(|d| d.insert_temp(vid, (pan, zoom)));
            let to = |g: (f32, f32)| rect.min + (Vec2::new(g.0, g.1) + pan) * zoom;
            let clip = ui.painter().with_clip_rect(rect);
            // A node that is an endpoint of at least one boundary-crossing edge gets its border
            // highlighted too, so the crossing reads from the node side as well as the edge.
            let mut boundary = vec![false; nodes.len()];
            for &(a, b) in edges {
                if nodes[a].lib != nodes[b].lib {
                    boundary[a] = true;
                    boundary[b] = true;
                }
            }
            for &(a, b) in edges {
                let s = to((pos[a].0 + sizes[a].0 / 2.0, pos[a].1 + sizes[a].1));
                let e = to((pos[b].0 + sizes[b].0 / 2.0, pos[b].1));
                let crosses = nodes[a].lib != nodes[b].lib;
                let (c1, c2) = (s + Vec2::new(0.0, 30.0 * zoom), e - Vec2::new(0.0, 30.0 * zoom));
                // a call of this function itself stands out; the rest of a big graph steps back
                let near = nodes[a].rva == rva || nodes[b].rva == rva;
                let col = if crosses { p.lib } else { p.muted };
                let col = if near || edges.len() < 24 { col } else { col.gamma_multiply(0.35) };
                clip.add(egui::epaint::CubicBezierShape::from_points_stroke([s, c1, c2, e], false, Color32::TRANSPARENT, Stroke::new(if crosses { 2.2 } else { 1.3 }, col)));
                clip.add(egui::Shape::convex_polygon(vec![e, e + Vec2::new(-4.0, -7.0), e + Vec2::new(4.0, -7.0)], col, Stroke::NONE));
                if crosses {
                    // the bezier's own midpoint (t=0.5), not just halfway between the endpoints,
                    // so the marker sits ON the curve the eye is actually following
                    let mid = Pos2::new(0.125 * s.x + 0.375 * c1.x + 0.375 * c2.x + 0.125 * e.x, 0.125 * s.y + 0.375 * c1.y + 0.375 * c2.y + 0.125 * e.y);
                    clip.add(egui::Shape::circle_filled(mid, 3.5, if near || edges.len() < 24 { p.lib } else { p.lib.gamma_multiply(0.5) }));
                }
            }
            for (i, n) in nodes.iter().enumerate() {
                let r = Rect::from_min_max(to(pos[i]), to((pos[i].0 + sizes[i].0, pos[i].1 + sizes[i].1)));
                if !r.intersects(rect) {
                    continue;
                }
                let root = n.rva == rva;
                let fill = if root { p.sel_bg } else { p.surface };
                clip.rect_filled(r, 6.0, fill);
                let (bw, bc) = if root { (2.5, p.accent) } else if boundary[i] { (1.6, p.lib) } else { (1.0, p.border_strong) };
                clip.rect_stroke(r, 6.0, Stroke::new(bw, bc), egui::StrokeKind::Inside);
                // Library identity: the exact same left-edge bar + colour the function list draws
                // for a library row (`funclist.rs::paint_func`); game code (lib 0) draws no bar.
                if let Some(c) = ident_color(n.lib, p.dark) {
                    clip.rect_filled(Rect::from_min_max(r.left_top(), Pos2::new(r.left() + 4.0, r.bottom())), 0.0, c);
                }
                let label: String = if n.name.chars().count() > 48 { n.name.chars().take(47).chain(['\u{2026}']).collect() } else { n.name.clone() };
                clip.text(r.center(), Align2::CENTER_CENTER, label, egui::FontId::monospace(12.0 * zoom), if l.md.find(n.rva).map(|f| f.named).unwrap_or(false) { p.text_strong } else { p.muted });
                // "You are here": a shape-and-text marker above the root, independent of its fill
                // or border colour, so it still reads when the root is ALSO a library function
                // (its own lib colour never has to fight this marker for the same pixels).
                if root {
                    let apex = Pos2::new(r.center().x, r.top());
                    clip.add(egui::Shape::convex_polygon(vec![apex, apex + Vec2::new(-6.0, -10.0), apex + Vec2::new(6.0, -10.0)], p.accent, Stroke::NONE));
                    let g = clip.layout_no_wrap("you are here".into(), egui::FontId::proportional(11.0), p.accent);
                    let at = Rect::from_center_size(Pos2::new(r.center().x, apex.y - 19.0), g.size());
                    clip.rect_filled(at.expand2(Vec2::new(4.0, 0.0)), 3.0, p.panel);   // readable over the callers' edges
                    clip.galley(at.min, g, p.accent);
                }
                if let Some(pp) = resp.interact_pointer_pos() {
                    if r.contains(pp) && resp.double_clicked() {
                        acts.push(Action::OpenTab(crate::app::tabs::TabKind::CallGraph(n.rva)));
                        acts.push(Action::LoadCallGraph(n.rva));
                    } else if r.contains(pp) && resp.clicked() {
                        acts.push(Action::Goto(n.rva));
                    }
                }
                if resp.hover_pos().map(|h| r.contains(h)).unwrap_or(false) {
                    ui.ctx().set_cursor_icon(egui::CursorIcon::PointingHand);
                }
            }
        }
        crate::app::slot::Slot::Loading { .. } => {
            ui.add_space(30.0);
            ui.spinner();
        }
        crate::app::slot::Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
        }
        _ => {}
    }
}
