//! `reverseme-gui --cg-shots DIR --sample M --function NAME_OR_RVA [--depth N]`: offscreen
//! screenshots of one function's call graph (never opens a window), plus a plain-text dump of
//! every node's resolved library and every edge's crossing flag -- the structural ground truth
//! the UI paints from, so a reviewer (or a script) can check the library-boundary colouring
//! without having to read pixels off the PNG. `--function` is an exact name match first, then a
//! bare rva (hex "0x..." or decimal) -- most library members have no real name yet.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::Screen;
use crate::app::extra::CgNode;
use crate::app::tabs::TabKind;
use crate::settings::{Settings, ThemeChoice};

pub fn run(out: &std::path::Path, module: &str, func: &str, depth: u32, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-cg-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-cg-shots").to_string_lossy().into_owned();
    std::fs::remove_dir_all(&s.scratch_dir).ok();
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-cg-shots"), s, (1600, 1000));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.open_path(module.to_string());
    if !h.settle(120, |c| matches!(c.screen, Screen::Main(_))) {
        println!("FAIL: module did not open");
        return 1;
    }
    // library attribution (Func::lib) loads in the background too; the colouring has nothing to
    // show without it.
    h.settle(60, |c| c.loaded().map(|l| l.md.attribution_ready).unwrap_or(false));
    let target = h.core.loaded().and_then(|l| l.md.funcs.iter().find(|f| f.name == func).map(|f| f.rva)).or_else(|| crate::util::parse_num(func));
    let Some(rva) = target else {
        println!("FAIL: function '{func}' not found in {module} (and not a bare rva)");
        return 1;
    };
    println!("call graph of {} (rva {:#x})", h.core.loaded().map(|l| l.md.name_of(rva)).unwrap_or_default(), rva);
    if let Some(l) = h.core.loaded() {
        l.extra.cg.entry(rva).or_default().depth = depth.max(1);
    }
    h.do_actions(vec![Action::OpenTab(TabKind::CallGraph(rva)), Action::LoadCallGraph(rva)]);
    h.settle(60, |c| c.loaded().and_then(|l| l.extra.cg.get(&rva)).map(|g| g.nodes.ready().is_some()).unwrap_or(false));
    recenter_on_root(&mut h, rva);
    print_ground_truth(&mut h, rva);
    h.shot(out, "g01-dark");
    verify_colors(&mut h, rva, true);
    h.core.settings.theme = ThemeChoice::Light;
    h.shot(out, "g02-light");
    0
}

/// This frame's exact node rect, replicated from the same egui per-frame memory `ui/callgraph.rs`
/// itself reads from/writes to (`pos` under id `("cgpos", key)`, `(pan, zoom)` under `("cgview",
/// rva)`, the canvas origin under `("cgcanvas", rva)`) -- not a re-implementation of the layout,
/// the SAME numbers the real paint used this frame.
fn view_state(h: &Harness, rva: u64) -> Option<(egui::Vec2, f32)> {
    h.ctx.data_mut(|d| d.get_temp(egui::Id::new(("cgview", rva))))
}

fn node_rect(h: &Harness, rva: u64, nodes: &[CgNode], edges: &[(usize, usize)], i: usize) -> Option<egui::Rect> {
    let font = egui::FontId::monospace(12.0);
    let cw = crate::ui::theme::char_w(&h.ctx, &font);
    let sizes: Vec<(f32, f32)> = nodes.iter().map(|n| (n.name.chars().count().min(48) as f32 * cw + 20.0, 28.0)).collect();
    let key = (rva, nodes.len() as u32, edges.len());
    let pos: Vec<(f32, f32)> = h.ctx.data_mut(|d| d.get_temp(egui::Id::new(("cgpos", key))))?;
    let (pan, zoom) = view_state(h, rva)?;
    let canvas: egui::Rect = h.ctx.data_mut(|d| d.get_temp(egui::Id::new(("cgcanvas", rva))))?;
    let to = |g: (f32, f32)| canvas.min + (egui::Vec2::new(g.0, g.1) + pan) * zoom;
    Some(egui::Rect::from_min_max(to(pos[i]), to((pos[i].0 + sizes[i].0, pos[i].1 + sizes[i].1))))
}

/// The auto-fit pan on first load centres the WHOLE tree's bounding box, which can leave the
/// root itself scrolled past the edge of a window narrower than the tree is wide (a wide fan-out
/// like an entry point with hundreds of callers easily exceeds any reasonable screenshot width).
/// Recentres the view on the root, the same thing a person would do by dragging, so the colour
/// check below always has real pixels to read regardless of how wide this particular tree is.
fn recenter_on_root(h: &mut Harness, rva: u64) {
    let Some(l) = h.core.loaded() else { return };
    let Some((nodes, edges)) = l.extra.cg.get(&rva).and_then(|g| g.nodes.ready()).cloned() else { return };
    let font = egui::FontId::monospace(12.0);
    let cw = crate::ui::theme::char_w(&h.ctx, &font);
    let sizes: Vec<(f32, f32)> = nodes.iter().map(|n| (n.name.chars().count().min(48) as f32 * cw + 20.0, 28.0)).collect();
    let key = (rva, nodes.len() as u32, edges.len());
    let Some(pos): Option<Vec<(f32, f32)>> = h.ctx.data_mut(|d| d.get_temp(egui::Id::new(("cgpos", key)))) else { return };
    let Some(canvas): Option<egui::Rect> = h.ctx.data_mut(|d| d.get_temp(egui::Id::new(("cgcanvas", rva)))) else { return };
    let root_i = nodes.iter().position(|n| n.rva == rva).unwrap_or(0);
    let (zoom, center) = (1.0f32, egui::vec2(pos[root_i].0 + sizes[root_i].0 / 2.0, pos[root_i].1 + sizes[root_i].1 / 2.0));
    let pan = egui::vec2(canvas.width() / 2.0 / zoom, canvas.height() / 2.0 / zoom) - center;
    h.ctx.data_mut(|d| d.insert_temp(egui::Id::new(("cgview", rva)), (pan, zoom)));
    h.frame(); // repaint with the new pan before anything samples pixels
}

fn close(a: [u8; 4], b: egui::Color32, tol: i32) -> bool {
    [0, 1, 2].iter().all(|&i| (a[i] as i32 - [b.r(), b.g(), b.b()][i] as i32).abs() <= tol)
}

/// Samples the ACTUAL rasterised pixels (not a re-run of `lib_color`/`ident_color` in isolation --
/// a real pixel read of the same frame `g01-dark.png` was saved from) at: the root node's library
/// bar, a game-code node's plain fill, a second library's bar if this graph has one, and a
/// crossing-edge's midpoint marker -- each compared to what the exact same production colour
/// function (`ui::sdk::lib_color`, `ui::theme::pal_for`) computes, printed as RGB tuples so the
/// comparison is a number, not a look.
fn verify_colors(h: &mut Harness, rva: u64, dark: bool) {
    let Some(l) = h.core.loaded() else { return };
    let Some((nodes, edges)) = l.extra.cg.get(&rva).and_then(|g| g.nodes.ready()).cloned() else { return };
    let p = crate::ui::theme::pal_for(dark);
    let root_i = nodes.iter().position(|n| n.rva == rva).unwrap_or(0);
    let check = |h: &Harness, label: &str, pt: egui::Pos2, want: egui::Color32| {
        let got = h.pixel(pt.x.round() as i32, pt.y.round() as i32);
        let ok = close(got, want, 2);
        println!("{}  colour check '{label}': got rgb({},{},{}) want rgb({},{},{})", if ok { "PASS" } else { "FAIL" }, got[0], got[1], got[2], want.r(), want.g(), want.b());
    };
    let Some(root_r) = node_rect(h, rva, &nodes, &edges, root_i) else { return };
    let canvas: Option<egui::Rect> = h.ctx.data_mut(|d| d.get_temp(egui::Id::new(("cgcanvas", rva))));
    check(h, "root's library bar", egui::pos2(root_r.left() + 2.0, root_r.center().y), crate::ui::sdk::lib_color(nodes[root_i].lib, dark));
    // Recentring (above) only guarantees the ROOT is on screen -- in a wide fan-out (hundreds of
    // callers) most other nodes still land off the visible canvas. Among the candidates matching
    // `want`, prefer one directly adjacent to the root (recentring puts those closest by), and of
    // those the one actually on screen and nearest the root -- not just "first in the edge list",
    // which can easily be an outer sibling of a wide fan-out.
    let neighbor = |want: &dyn Fn(&CgNode) -> bool| -> Option<usize> {
        let mut adjacent: Vec<usize> = edges.iter().filter_map(|&(a, b)| if a == root_i && want(&nodes[b]) { Some(b) } else if b == root_i && want(&nodes[a]) { Some(a) } else { None }).collect();
        if adjacent.is_empty() {
            adjacent = nodes.iter().enumerate().filter(|(_, n)| want(n)).map(|(i, _)| i).collect();
        }
        adjacent.into_iter().filter_map(|i| node_rect(h, rva, &nodes, &edges, i).map(|r| (i, r))).filter(|(_, r)| canvas.map(|c| c.intersects(*r)).unwrap_or(true)).min_by(|(_, a), (_, b)| a.center().distance(root_r.center()).total_cmp(&b.center().distance(root_r.center()))).map(|(i, _)| i)
    };
    if let Some(gi) = neighbor(&|n| n.lib == 0) {
        if let Some(r) = node_rect(h, rva, &nodes, &edges, gi) {
            let neutral = crate::ui::theme::pal_for(dark).surface;
            check(h, "game-code node's fill (no bar)", egui::pos2(r.center().x, r.top() + 6.0), neutral);
        }
    }
    if let Some(oi) = neighbor(&|n| n.lib != 0 && n.lib != nodes[root_i].lib) {
        if let Some(r) = node_rect(h, rva, &nodes, &edges, oi) {
            check(h, "a different library's bar (must differ from root's)", egui::pos2(r.left() + 2.0, r.center().y), crate::ui::sdk::lib_color(nodes[oi].lib, dark));
        }
    }
    let mut crossing_edges: Vec<(usize, usize)> = edges.iter().copied().filter(|&(a, b)| (a == root_i || b == root_i) && nodes[a].lib != nodes[b].lib).collect();
    if crossing_edges.is_empty() {
        crossing_edges = edges.iter().copied().filter(|&(a, b)| nodes[a].lib != nodes[b].lib).collect();
    }
    let best_edge = crossing_edges
        .into_iter()
        .filter_map(|(a, b)| Some(((a, b), node_rect(h, rva, &nodes, &edges, a)?, node_rect(h, rva, &nodes, &edges, b)?)))
        .filter(|(_, ra, rb)| canvas.map(|c| c.intersects(*ra) && c.intersects(*rb)).unwrap_or(true))
        .min_by(|(_, ra, rb), (_, ra2, rb2)| (ra.center().distance(root_r.center()) + rb.center().distance(root_r.center())).total_cmp(&(ra2.center().distance(root_r.center()) + rb2.center().distance(root_r.center()))));
    if let Some((a, b)) = best_edge.map(|(e, ..)| e) {
        if let (Some(ra), Some(rb), Some((_, zoom))) = (node_rect(h, rva, &nodes, &edges, a), node_rect(h, rva, &nodes, &edges, b), view_state(h, rva)) {
            let s = egui::pos2(ra.center().x, ra.bottom());
            let e = egui::pos2(rb.center().x, rb.top());
            let (c1, c2) = (egui::pos2(s.x, s.y + 30.0 * zoom), egui::pos2(e.x, e.y - 30.0 * zoom));
            // the bezier's own t=0.5 point, matching ui/callgraph.rs's marker placement exactly
            let mid = egui::pos2(0.125 * s.x + 0.375 * c1.x + 0.375 * c2.x + 0.125 * e.x, 0.125 * s.y + 0.375 * c1.y + 0.375 * c2.y + 0.125 * e.y);
            check(h, "crossing-edge midpoint marker", mid, p.lib);
        }
    }
}

/// Every node's rva/name/lib/up/root and every edge's crossing flag, read off the exact state
/// `ui/callgraph.rs` paints from (not re-derived here), one line each, to stdout.
fn print_ground_truth(h: &mut Harness, rva: u64) {
    let Some(l) = h.core.loaded() else { return };
    let Some((nodes, edges)) = l.extra.cg.get(&rva).and_then(|g| g.nodes.ready()) else {
        println!("FAIL: call graph did not load");
        return;
    };
    let libs = l.md.libs.clone();
    for (i, n) in nodes.iter().enumerate() {
        let lib_name = if n.lib == 0 { "game".to_string() } else { libs.get(n.lib as usize - 1).cloned().unwrap_or_else(|| format!("lib{}", n.lib)) };
        println!("node[{i}] rva={:#x} lib={} ({}) up={} root={} name={}", n.rva, n.lib, lib_name, n.up, n.rva == rva, n.name);
    }
    let mut crossing = 0;
    for &(a, b) in edges {
        let c = nodes[a].lib != nodes[b].lib;
        crossing += c as u32;
        println!("edge {a}->{b} crosses={c}");
    }
    println!("summary: {} node(s), {} edge(s), {} crossing", nodes.len(), edges.len(), crossing);
}
