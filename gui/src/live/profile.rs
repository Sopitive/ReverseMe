//! reverseme-live's Profile tab: a sampling profiler over the live server (src/live/Server.cpp
//! profile_start/status/poll/cancel -> liveperf::Run -> liveprof::Profile). The server symbolizes with
//! the SAME shared resolver the CLI uses (profsym::Resolver: content auto-match + auto-find-PDBs +
//! rmnames), so a game the loader renamed to victory-image-<hash>.dll is named from its real store here
//! exactly as `reverseme profile` names it on the command line.
//!
//! The panel is built NATIVELY from the server's collapsed (Brendan-Gregg folded) stacks -- not from the
//! server's flame SVG -- so it is interactive: hover a frame for its share, click to zoom into its subtree,
//! and a top-N self-time table beside it. On-CPU frames are warm, off-CPU (blocked/waiting) cool.
use super::app::Live;
use crate::ui::theme::pal;
use egui::{Color32, Sense, Stroke, Vec2};
use serde_json::json;
use std::time::Instant;

/// One node of the folded call tree. An arena (Vec) of these, root at index 0 ("all"); `kids` holds
/// child indices. `on`/`off` are sample counts in this node's whole subtree (its flame-rect width).
#[derive(Clone, Default)]
pub struct FNode {
    pub label: String,
    pub on: u64,
    pub off: u64,
    pub kids: Vec<usize>,
    pub depth: u32,
}

impl FNode {
    pub fn count(&self) -> u64 { self.on + self.off }
}

/// One row of the top-N self-time table (a flat per-function view across every call path).
#[derive(Clone, Default)]
pub struct FlatRow {
    pub label: String,
    pub self_on: u64,
    pub self_off: u64,
    pub tot_on: u64,
    pub tot_off: u64,
}
impl FlatRow {
    pub fn self_n(&self) -> u64 { self.self_on + self.self_off }
    pub fn tot_n(&self) -> u64 { self.tot_on + self.tot_off }
}

pub const EVENTS: [(&str, &str); 5] = [
    ("cpu-clock", "CPU time (wall)"),
    ("cycles", "CPU cycles"),
    ("instructions", "Instructions"),
    ("cache-misses", "Cache misses"),
    ("branch-misses", "Branch mispredicts"),
];

#[derive(PartialEq, Clone, Copy)]
pub enum View { Flame, Top }
impl Default for View { fn default() -> Self { View::Flame } }

pub struct ProfileState {
    // ---- controls ----
    pub hz: i32,
    /// Seconds to run; 0 = until Stop.
    pub dur: f32,
    pub event: String,
    pub view: View,
    // ---- running state (from profile_status / profile_poll) ----
    pub running: bool,
    pub samples: u64,
    pub dropped: u64,
    /// The event the server is actually sampling (echoed on start).
    pub active_event: String,
    pub error: String,
    last_poll: Option<Instant>,
    // ---- folded tree, rebuilt from the server's collapsed stacks ----
    pub arena: Vec<FNode>,
    pub flat: Vec<FlatRow>,
    /// Totals of the whole capture (root's on/off).
    pub tot_on: u64,
    pub tot_off: u64,
    /// The node the flame is zoomed into (0 = root / whole capture).
    pub focus: usize,
    /// Set by a top-N row click: focus the flame on this label's largest node next frame.
    pub focus_label: Option<String>,
}

impl Default for ProfileState {
    fn default() -> Self {
        ProfileState {
            hz: 1000, dur: 0.0, event: "cpu-clock".into(), view: View::Flame,
            running: false, samples: 0, dropped: 0, active_event: String::new(), error: String::new(),
            last_poll: None, arena: vec![], flat: vec![], tot_on: 0, tot_off: 0, focus: 0, focus_label: None,
        }
    }
}

impl ProfileState {
    pub fn has_data(&self) -> bool { !self.arena.is_empty() && self.arena[0].count() > 0 }
    pub fn focus_node(&self) -> Option<&FNode> { self.arena.get(self.focus) }
}

/// Parse the server's collapsed stacks (one "a;b;c COUNT" line per distinct stack; off-CPU lines carry a
/// " (off)" marker before the count) into the arena tree + flat rows + totals. Pure and deterministic:
/// the Profile selftest drives this with a canned string, no live target needed.
pub fn parse_collapsed(text: &str) -> ProfileParsed {
    let mut arena: Vec<FNode> = vec![FNode { label: "all".into(), ..Default::default() }];
    // flat per label: (self_on, self_off, tot_on, tot_off)
    let mut flat: std::collections::BTreeMap<String, (u64, u64, u64, u64)> = Default::default();
    let mut tot_on = 0u64;
    let mut tot_off = 0u64;
    for raw in text.lines() {
        let line = raw.trim_end();
        if line.is_empty() { continue; }
        // The count is the last whitespace-delimited token; a label may itself contain spaces, so split once
        // from the right. An off-CPU line ends "... (off) COUNT".
        let Some((rest, cnt_s)) = line.rsplit_once(' ') else { continue };
        let Ok(count) = cnt_s.trim().parse::<u64>() else { continue };
        if count == 0 { continue; }
        let (path_s, off) = match rest.strip_suffix(" (off)") {
            Some(p) => (p, true),
            None => (rest, false),
        };
        let frames: Vec<&str> = path_s.split(';').map(|f| f.trim()).filter(|f| !f.is_empty()).collect();
        if frames.is_empty() { continue; }
        if off { tot_off += count; } else { tot_on += count; }
        // walk / build the path from the root, accumulating subtree counts on every node along it
        arena[0].on += if off { 0 } else { count };
        arena[0].off += if off { count } else { 0 };
        let mut cur = 0usize;
        for (d, f) in frames.iter().enumerate() {
            let kid = arena[cur].kids.iter().copied().find(|&k| arena[k].label == *f);
            let idx = match kid {
                Some(k) => k,
                None => {
                    let k = arena.len();
                    arena.push(FNode { label: (*f).into(), depth: (d + 1) as u32, ..Default::default() });
                    arena[cur].kids.push(k);
                    k
                }
            };
            if off { arena[idx].off += count; } else { arena[idx].on += count; }
            cur = idx;
        }
        // flat: self to the innermost frame; total once per distinct label in the stack
        let inner = *frames.last().unwrap();
        let e = flat.entry(inner.to_string()).or_default();
        if off { e.1 += count; } else { e.0 += count; }
        let mut seen: std::collections::HashSet<&str> = Default::default();
        for f in &frames {
            if seen.insert(*f) {
                let e = flat.entry((*f).to_string()).or_default();
                if off { e.3 += count; } else { e.2 += count; }
            }
        }
    }
    let mut rows: Vec<FlatRow> = flat.into_iter().map(|(label, (so, sf, to, tf))| FlatRow { label, self_on: so, self_off: sf, tot_on: to, tot_off: tf }).collect();
    rows.sort_by(|a, b| b.self_n().cmp(&a.self_n()).then_with(|| b.tot_n().cmp(&a.tot_n())).then_with(|| a.label.cmp(&b.label)));
    ProfileParsed { arena, flat: rows, tot_on, tot_off }
}

pub struct ProfileParsed { pub arena: Vec<FNode>, pub flat: Vec<FlatRow>, pub tot_on: u64, pub tot_off: u64 }

impl Live {
    pub fn profile_start(&mut self) {
        let (hz, event, dur) = (self.prof.hz.clamp(1, 20000), self.prof.event.clone(), self.prof.dur.max(0.0));
        let mut a = json!({ "hz": hz, "event": event });
        if dur > 0.0 { a["dur"] = json!(dur as f64); }
        if let Some(pid) = self.pid { a["pid"] = json!(pid); }
        self.prof.error.clear();
        // a fresh capture: clear the old tree so the panel does not show stale frames
        self.prof = ProfileState { hz: self.prof.hz, dur: self.prof.dur, event: self.prof.event.clone(), view: self.prof.view, ..Default::default() };
        match self.call("profile_start", a) {
            Some(v) => { self.prof.running = true; self.prof.active_event = v["event"].as_str().unwrap_or(&self.prof.event).to_string(); }
            None => { self.prof.error = std::mem::take(&mut self.error); }
        }
    }

    pub fn profile_stop(&mut self) {
        if self.call("profile_cancel", json!({})).is_some() {
            self.prof.running = false;
            self.profile_refresh();   // fold the final samples
        }
    }

    /// Poll status (counts) while running, and refresh the folded tree a couple of times a second.
    pub fn profile_tick(&mut self) {
        if !self.prof.running { return; }
        if let Some(v) = self.call("profile_status", json!({})) {
            self.prof.running = v["running"].as_bool().unwrap_or(false);
            self.prof.samples = v["samples"].as_u64().unwrap_or(0);
            self.prof.dropped = v["dropped"].as_u64().unwrap_or(0);
            let e = v["prof_error"].as_str().unwrap_or("");
            if !e.is_empty() { self.prof.error = e.to_string(); }
        }
        let due = self.prof.last_poll.map(|t| t.elapsed().as_millis() >= 500).unwrap_or(true);
        if due || !self.prof.running {
            self.prof.last_poll = Some(Instant::now());
            self.profile_refresh();
        }
    }

    /// Ask the server for the collapsed stacks folded so far (poll works mid-run too) and rebuild the tree.
    pub fn profile_refresh(&mut self) {
        let Some(v) = self.call("profile_poll", json!({})) else { return };
        self.prof.running = v["running"].as_bool().unwrap_or(self.prof.running);
        self.prof.samples = v["samples"].as_u64().unwrap_or(self.prof.samples);
        self.prof.dropped = v["dropped"].as_u64().unwrap_or(self.prof.dropped);
        let e = v["prof_error"].as_str().unwrap_or("");
        if !e.is_empty() { self.prof.error = e.to_string(); }
        let collapsed = v["collapsed"].as_str().unwrap_or("");
        let p = parse_collapsed(collapsed);
        let keep_focus = self.prof.focus < p.arena.len();
        self.prof.arena = p.arena;
        self.prof.flat = p.flat;
        self.prof.tot_on = p.tot_on;
        self.prof.tot_off = p.tot_off;
        if !keep_focus { self.prof.focus = 0; }
    }
}

// ---- the panel -------------------------------------------------------------------------------------------------

pub fn profile_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    controls(ui, l, &p);
    ui.separator();
    if !l.prof.error.is_empty() { ui.colored_label(p.bad, &l.prof.error); }
    if l.pid.is_none() {
        ui.label(egui::RichText::new("No process. Open or attach to one (toolbar), then Start to sample where its time goes.").color(p.muted));
        return;
    }
    if !l.prof.has_data() {
        let msg = if l.prof.running { "Sampling... frames appear as samples arrive." }
            else { "Start a capture. The live server samples the process in-process (perf), unwinds each stack, and names frames exactly as `reverseme profile` does -- a renamed game image resolves under its real store." };
        ui.label(egui::RichText::new(msg).color(p.muted));
        return;
    }
    match l.prof.view {
        View::Flame => flame(ui, l, &p),
        View::Top => top_table(ui, l, &p),
    }
}

fn controls(ui: &mut egui::Ui, l: &mut Live, p: &crate::ui::theme::Pal) {
    ui.horizontal_wrapped(|ui| {
        let running = l.prof.running;
        if running {
            if ui.button("⏹ Stop").clicked() { l.profile_stop(); }
        } else if ui.add_enabled(l.pid.is_some(), crate::ui::widgets::primary(ui.ctx(), "▶ Start")).clicked() {
            l.profile_start();
        }
        ui.add_space(6.0);
        ui.add_enabled(!running, egui::DragValue::new(&mut l.prof.hz).range(50..=10000).suffix(" Hz").speed(10.0)).on_hover_text("Samples per second per thread.");
        ui.add_enabled(!running, egui::DragValue::new(&mut l.prof.dur).range(0.0..=600.0).suffix(" s").speed(0.5)).on_hover_text("Seconds to sample; 0 = until Stop.");
        egui::ComboBox::from_id_salt("prof-event")
            .selected_text(super::profile::EVENTS.iter().find(|e| e.0 == l.prof.event).map(|e| e.1).unwrap_or("CPU time (wall)"))
            .show_ui(ui, |ui| { for (k, name) in super::profile::EVENTS { ui.add_enabled_ui(!running, |ui| ui.selectable_value(&mut l.prof.event, k.to_string(), name)); } });
        ui.add_space(10.0);
        ui.selectable_value(&mut l.prof.view, View::Flame, "Flame graph");
        ui.selectable_value(&mut l.prof.view, View::Top, "Top functions");
    });
    ui.horizontal(|ui| {
        let total = l.prof.tot_on + l.prof.tot_off;
        let dot = if l.prof.running { "● " } else { "" };
        ui.label(egui::RichText::new(format!("{dot}{} samples", l.prof.samples)).color(if l.prof.running { p.good } else { p.text }));
        if total > 0 && l.prof.tot_off > 0 {
            let offp = 100.0 * l.prof.tot_off as f64 / total as f64;
            ui.label(egui::RichText::new(format!("· {:.0}% on-CPU, {:.0}% off-CPU (waiting)", 100.0 - offp, offp)).color(p.muted));
        }
        if l.prof.dropped > 0 { ui.label(egui::RichText::new(format!("· {} dropped", l.prof.dropped)).color(p.warn)).on_hover_text("Samples the kernel's perf ring buffer lost (raise the ring or lower the Hz)."); }
        if !l.prof.active_event.is_empty() { ui.label(egui::RichText::new(format!("· {}", l.prof.active_event)).color(p.muted)); }
    });
}

const ROW_H: f32 = 18.0;

fn flame(ui: &mut egui::Ui, l: &mut Live, p: &crate::ui::theme::Pal) {
    // breadcrumb + reset when zoomed into a subtree
    if l.prof.focus != 0 {
        ui.horizontal(|ui| {
            if ui.small_button("⟲ Reset zoom").clicked() { l.prof.focus = 0; }
            if let Some(n) = l.prof.focus_node() {
                ui.label(egui::RichText::new(format!("zoomed: {}", n.label)).color(p.muted));
            }
        });
    }
    // a top-N row click asked to focus a label: pick its largest node
    if let Some(lbl) = l.prof.focus_label.take() {
        if let Some((idx, _)) = l.prof.arena.iter().enumerate().filter(|(_, n)| n.label == lbl).max_by_key(|(_, n)| n.count()) {
            l.prof.focus = idx;
            l.prof.view = View::Flame;
        }
    }

    // lay the focus subtree out into pixel rectangles (recompute each frame: cheap, a few hundred nodes)
    let focus = l.prof.focus.min(l.prof.arena.len().saturating_sub(1));
    let ftot = l.prof.arena[focus].count().max(1);
    let full_w = ui.available_width();
    let mut rects: Vec<(usize, f32, f32, u32)> = vec![];   // (arena idx, x0, x1 px, depth-from-focus)
    let mut max_depth = 0u32;
    layout(&l.prof.arena, focus, 0.0, full_w, 0, &mut rects, &mut max_depth);
    let height = (max_depth as f32 + 1.0) * ROW_H;

    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let (resp_rect, resp) = ui.allocate_exact_size(Vec2::new(full_w, height.max(ROW_H)), Sense::click());
        let painter = ui.painter_at(resp_rect);
        let origin = resp_rect.min;
        let grand = (l.prof.tot_on + l.prof.tot_off).max(1);
        // find the frame under the pointer (one hit-test, not thousands of interactables)
        let hover = resp.hover_pos().and_then(|pos| {
            let depth = ((pos.y - origin.y) / ROW_H).floor() as i64;
            if depth < 0 { return None; }
            rects.iter().find(|(_, x0, x1, d)| *d as i64 == depth && pos.x >= origin.x + *x0 && pos.x <= origin.x + *x1).copied()
        });
        for &(idx, x0, x1, depth) in &rects {
            let n = &l.prof.arena[idx];
            let w = x1 - x0;
            if w < 0.5 { continue; }   // sub-pixel: nothing to draw
            let y = origin.y + depth as f32 * ROW_H;
            let rect = egui::Rect::from_min_size(egui::pos2(origin.x + x0, y), Vec2::new(w.max(1.0) - 1.0, ROW_H - 1.0));
            let is_hover = hover.map(|h| h.0 == idx).unwrap_or(false);
            let fill = frame_color(&n.label, n.off, n.count(), is_hover);
            painter.rect_filled(rect, 2.0, fill);
            if w > 32.0 {
                let txt = elide(&n.label, w - 8.0);
                painter.text(egui::pos2(rect.min.x + 4.0, rect.center().y), egui::Align2::LEFT_CENTER, txt,
                    egui::FontId::proportional(11.0), Color32::from_gray(25));
            }
        }
        // border around the whole flame
        painter.rect_stroke(resp_rect, 0.0f32, Stroke::new(1.0f32, p.border), egui::StrokeKind::Inside);

        if let Some((idx, _, _, _)) = hover {
            let n = &l.prof.arena[idx];
            let cnt = n.count();
            egui::show_tooltip_at_pointer(ui.ctx(), ui.layer_id(), egui::Id::new("prof-flame-tip"), |ui| {
                ui.label(egui::RichText::new(&n.label).strong());
                ui.label(format!("{:.2}% of all samples ({} / {})", 100.0 * cnt as f64 / grand as f64, cnt, grand));
                if focus != 0 { ui.label(egui::RichText::new(format!("{:.2}% of this subtree", 100.0 * cnt as f64 / ftot as f64)).color(p.muted)); }
                if n.off > 0 { ui.label(egui::RichText::new(format!("on-CPU {} · off-CPU {} (waiting)", n.on, n.off)).color(p.muted)); }
                ui.label(egui::RichText::new("click to zoom").italics().color(p.muted));
            });
        }
        if resp.clicked() {
            if let Some((idx, _, _, _)) = hover { l.prof.focus = idx; }
        }
    });
}

/// Recursively assign pixel x-ranges to the focus subtree. Children are laid left to right, widest first,
/// each proportional to its subtree's sample count.
fn layout(arena: &[FNode], idx: usize, x0: f32, x1: f32, depth: u32, out: &mut Vec<(usize, f32, f32, u32)>, max_depth: &mut u32) {
    out.push((idx, x0, x1, depth));
    if depth > *max_depth { *max_depth = depth; }
    let total = arena[idx].count();
    if total == 0 { return; }
    let span = x1 - x0;
    let mut kids = arena[idx].kids.clone();
    kids.sort_by(|&a, &b| arena[b].count().cmp(&arena[a].count()).then_with(|| arena[a].label.cmp(&arena[b].label)));
    let mut cx = x0;
    for k in kids {
        let w = span * arena[k].count() as f32 / total as f32;
        if w >= 0.5 { layout(arena, k, cx, cx + w, depth + 1, out, max_depth); }
        cx += w;
    }
}

/// Warm for on-CPU, cool (blue) for off-CPU time; hue jittered by the label so neighbours differ. Readable
/// under both themes: the tile paints its own colour and the text is near-black.
fn frame_color(label: &str, off: u64, total: u64, hover: bool) -> Color32 {
    let off_frac = if total > 0 { off as f32 / total as f32 } else { 0.0 };
    let mut h: u64 = 1469598103934665603;
    for b in label.bytes() { h ^= b as u64; h = h.wrapping_mul(1099511628211); }
    let jitter = (h % 1000) as f32 / 1000.0;   // 0..1
    // warm: hue 0.015..0.095 (red->orange->yellow); cool: hue 0.54..0.62 (blue)
    let warm_h = 0.015 + 0.08 * jitter;
    let cool_h = 0.54 + 0.08 * jitter;
    let hue = warm_h + (cool_h - warm_h) * off_frac;
    let sat = 0.62 - 0.1 * off_frac;
    let val = if hover { 1.0 } else { 0.92 };
    let c = egui::epaint::Hsva::new(hue, sat, val, 1.0f32);
    c.into()
}

fn elide(s: &str, px: f32) -> String {
    let max = (px / 6.2).floor() as usize;   // ~6px per char at 11px proportional
    if s.chars().count() <= max { return s.to_string(); }
    if max <= 1 { return String::new(); }
    let keep: String = s.chars().take(max.saturating_sub(1)).collect();
    format!("{keep}…")
}

fn top_table(ui: &mut egui::Ui, l: &mut Live, p: &crate::ui::theme::Pal) {
    let grand = (l.prof.tot_on + l.prof.tot_off).max(1) as f64;
    let rows = l.prof.flat.clone();
    let mono = egui::TextStyle::Monospace;
    let mut focus: Option<String> = None;
    ui.label(egui::RichText::new("Self = samples whose innermost frame is this function. Total = samples anywhere in its subtree. Click a row to zoom the flame to it.").color(p.muted).size(11.5));
    egui_extras::TableBuilder::new(ui).id_salt("prof-top").striped(true).resizable(true).sense(Sense::click())
        .column(egui_extras::Column::initial(70.0)).column(egui_extras::Column::initial(80.0))
        .column(egui_extras::Column::initial(70.0)).column(egui_extras::Column::initial(80.0))
        .column(egui_extras::Column::remainder())
        .header(20.0, |mut h| { for t in ["Self %", "Self", "Total %", "Total", "Function"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| {
            body.rows(20.0, rows.len(), |mut row| {
                let r = &rows[row.index()];
                let selfp = 100.0 * r.self_n() as f64 / grand;
                let totp = 100.0 * r.tot_n() as f64 / grand;
                let hot = if selfp >= 10.0 { p.bad } else if selfp >= 3.0 { p.warn } else { p.text };
                row.col(|ui| { ui.label(egui::RichText::new(format!("{selfp:.2}%")).text_style(mono.clone()).color(hot)); });
                row.col(|ui| { ui.label(egui::RichText::new(r.self_n().to_string()).text_style(mono.clone()).color(p.muted)); });
                row.col(|ui| { ui.label(egui::RichText::new(format!("{totp:.2}%")).text_style(mono.clone())); });
                row.col(|ui| { ui.label(egui::RichText::new(r.tot_n().to_string()).text_style(mono.clone()).color(p.muted)); });
                row.col(|ui| { ui.add(egui::Label::new(egui::RichText::new(&r.label).text_style(mono.clone()).color(p.func)).truncate()); });
                if row.response().clicked() { focus = Some(r.label.clone()); }
            });
        });
    if let Some(lbl) = focus { l.prof.focus_label = Some(lbl); l.prof.view = View::Flame; }
}
