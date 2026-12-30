//! Reusable text-selection interaction for monospace views drawn row by row (virtualised rows included).
//! Phase 1 `claim` registers one pointer surface over the whole viewport (before any row widget, so buttons in rows win);
//! phase 2 `process` turns pointer input into selection changes using the geometry of the rows just drawn.
use crate::model::textsel::{Pos, SelDoc, Selection};
use egui::{Id, Pos2, Rect, Response, Sense, Ui, Vec2};
use std::ops::Range;

#[derive(Clone, Default)]
struct Mem {
    dragging: bool,
    ctrl_press: bool,
    press_ptr: Option<Pos2>,
    press_pos: Pos,
    last_click: Option<(f64, Pos2, u8)>,
    menu_pos: Option<Pos>,
}

/// Geometry of the rows drawn this frame.
pub struct Geom<'a> {
    /// Document line of each row (rows = what is not folded away).
    pub rows: &'a [usize],
    /// Rows drawn this frame (indices into `rows`).
    pub vis: Range<usize>,
    /// Top of row `vis.start`.
    pub top: f32,
    pub rh: f32,
    /// Left edge of column 0.
    pub x0: f32,
    pub cw: f32,
}

impl Geom<'_> {
    pub fn row_at(&self, y: f32) -> usize {
        if self.vis.is_empty() {
            return 0;
        }
        let r = ((y - self.top) / self.rh).floor();
        let r = if r < 0.0 { 0 } else { r as usize };
        (self.vis.start + r).min(self.vis.end - 1)
    }
    pub fn col_round(&self, x: f32) -> usize {
        (((x - self.x0) / self.cw).round()).max(0.0) as usize
    }
    pub fn col_floor(&self, x: f32) -> usize {
        (((x - self.x0) / self.cw).floor()).max(0.0) as usize
    }
    /// The caret position nearest to a pointer position.
    pub fn pos_at(&self, p: Pos2) -> Pos {
        let line = self.rows.get(self.row_at(p.y)).copied().unwrap_or(0);
        Pos::new(line, self.col_round(p.x))
    }
    /// The character cell under the pointer (for word / token hit tests).
    pub fn cell_at(&self, p: Pos2) -> Pos {
        let line = self.rows.get(self.row_at(p.y)).copied().unwrap_or(0);
        Pos::new(line, self.col_floor(p.x))
    }
}

#[derive(Clone, Copy, Debug)]
#[allow(dead_code)]
pub struct Press {
    pub pos: Pos,
    /// The character cell pressed (floor), for hit tests on tokens.
    pub cell: Pos,
    pub count: u8,
    pub shift: bool,
    pub ctrl: bool,
    pub alt: bool,
}

#[derive(Default)]
pub struct Out {
    pub press: Option<Press>,
    /// Released without dragging (a plain click), at this cell.
    pub clicked: Option<Pos>,
    /// Ctrl+click released at this cell (never starts a selection).
    pub ctrl_clicked: Option<Pos>,
    /// Cell under the pointer when it is over the surface.
    pub hover: Option<Pos>,
    /// The selection changed this frame.
    pub changed: bool,
    /// Cell where the context menu was opened.
    pub menu_pos: Option<Pos>,
}

/// What a view drew last frame (tests and screenshots map (line, col) to pixels with it).
#[derive(Clone, Debug)]
#[allow(dead_code)]
pub struct Published {
    pub x0: f32,
    pub top: f32,
    pub rh: f32,
    pub cw: f32,
    pub first_row: usize,
    /// Document line of each row drawn.
    pub lines: Vec<usize>,
    pub area: Rect,
}

pub fn publish(ui: &Ui, tag: &str, g: &Geom, area: Rect) {
    let lines = g.rows[g.vis.clone()].to_vec();
    ui.ctx().data_mut(|d| d.insert_temp(Id::new(("seltext-published", tag)), Published { x0: g.x0, top: g.top, rh: g.rh, cw: g.cw, first_row: g.vis.start, lines, area }));
}

pub fn published(ctx: &egui::Context, tag: &str) -> Option<Published> {
    ctx.data(|d| d.get_temp(Id::new(("seltext-published", tag))))
}

impl Published {
    /// Pixel position of the middle of column `col` (a character cell) on document line `line`, if that line is drawn.
    pub fn cell_pos(&self, line: usize, col: usize) -> Option<Pos2> {
        let r = self.lines.iter().position(|&l| l == line)?;
        Some(Pos2::new(self.x0 + (col as f32 + 0.5) * self.cw, self.top + (r as f32 + 0.5) * self.rh))
    }
    /// Pixel position of the caret boundary before column `col` (for drags).
    pub fn boundary_pos(&self, line: usize, col: usize) -> Option<Pos2> {
        let r = self.lines.iter().position(|&l| l == line)?;
        Some(Pos2::new(self.x0 + col as f32 * self.cw, self.top + (r as f32 + 0.5) * self.rh))
    }
}

/// Phase 1: the pointer surface. Call before drawing any row widget.
pub fn claim(ui: &mut Ui, id: Id, area: Rect) -> Response {
    ui.ctx().data_mut(|d| {
        let set = d.get_temp_mut_or_default::<Vec<Id>>(Id::new("seltext-surfaces"));
        if !set.contains(&id) {
            set.push(id);
        }
    });
    let resp = ui.interact(area, id, Sense::click_and_drag());
    if resp.has_focus() {
        // while the surface has the keyboard, Tab and the arrows are ours (egui would move focus between widgets)
        ui.memory_mut(|m| m.set_focus_lock_filter(id, egui::EventFilter { tab: true, horizontal_arrows: true, vertical_arrows: true, escape: false }));
    }
    resp
}

/// No tooltips while a menu is open or the button is down (dragging a selection).
pub fn quiet(ctx: &egui::Context) -> bool {
    ctx.memory(|m| m.any_popup_open()) || ctx.input(|i| i.pointer.primary_down())
}

/// True when a text box (anything but one of our selection surfaces) has the keyboard: plain-letter shortcuts must wait.
pub fn typing(ctx: &egui::Context) -> bool {
    match ctx.memory(|m| m.focused()) {
        None => false,
        Some(f) => !ctx.data(|d| d.get_temp::<Vec<Id>>(Id::new("seltext-surfaces"))).map(|v| v.contains(&f)).unwrap_or(false),
    }
}

fn dist(a: Pos2, b: Pos2) -> f32 {
    (a - b).length()
}

/// Phase 2: selection updates from this frame's pointer input.
pub fn process(ui: &mut Ui, resp: &Response, id: Id, sel: &mut Selection, doc: &dyn SelDoc, g: &Geom) -> Out {
    let mut mem: Mem = ui.data(|d| d.get_temp(id)).unwrap_or_default();
    let mut out = Out::default();
    let (ptr, pressed, down, released, sec, mods, now) = ui.input(|i| (i.pointer.latest_pos(), i.pointer.primary_pressed(), i.pointer.primary_down(), i.pointer.primary_released(), i.pointer.secondary_pressed(), i.modifiers, i.time));
    let area = resp.rect;
    if let Some(p) = ptr.filter(|p| resp.hovered() && area.contains(*p)) {
        out.hover = Some(g.cell_at(p));
    }
    if let (true, Some(p), true) = (pressed, ptr, resp.hovered()) {
        let pos = g.pos_at(p);
        let count = match mem.last_click {
            Some((t, lp, c)) if now - t < 0.45 && dist(lp, p) < 5.0 => (c + 1).min(3),
            _ => 1,
        };
        mem.last_click = Some((now, p, count));
        mem.press_ptr = Some(p);
        mem.press_pos = pos;
        mem.ctrl_press = mods.command;
        if !mods.command {
            // a word or a line is picked by the character under the pointer, a caret by the nearest gap between two
            sel.press(doc, if count > 1 { g.cell_at(p) } else { pos }, count, mods.shift);
            mem.dragging = true;
            out.changed = true;
        }
        resp.request_focus();
        out.press = Some(Press { pos, cell: g.cell_at(p), count, shift: mods.shift, ctrl: mods.command, alt: mods.alt });
    }
    if sec && resp.hovered() {
        if let Some(p) = ptr {
            let pos = crate::model::textsel::clamp(doc, g.pos_at(p));
            let inside = sel.range().map(|(a, b)| pos >= a && pos <= b).unwrap_or(false);
            if !inside {
                sel.press(doc, pos, 1, false);
                out.changed = true;
            }
            mem.menu_pos = Some(g.cell_at(p));
        }
    }
    if !down && !released {
        mem.dragging = false; // a release outside the window never arrives
    }
    if mem.dragging && down {
        if let (Some(p), Some(p0)) = (ptr, mem.press_ptr) {
            if dist(p, p0) >= 3.0 || sel.mode != crate::model::textsel::Mode::Char {
                let before = (sel.anchor, sel.head);
                sel.drag(doc, if sel.mode == crate::model::textsel::Mode::Char { g.pos_at(p) } else { g.cell_at(p) });
                out.changed |= before != (sel.anchor, sel.head);
            }
            // keep selecting while the pointer is held past the top / bottom edge
            let (dy, edge) = if p.y < area.top() { (area.top() - p.y, 1.0) } else if p.y > area.bottom() { (area.bottom() - p.y, 1.0) } else { (0.0, 0.0) };
            if edge > 0.0 {
                ui.scroll_with_delta(Vec2::new(0.0, (dy * 0.5).clamp(-60.0, 60.0)));
                ui.ctx().request_repaint();
            }
        }
    }
    if released {
        if mem.dragging {
            mem.dragging = false;
            if let (Some(p), Some(p0)) = (ptr, mem.press_ptr) {
                if dist(p, p0) < 4.0 {
                    out.clicked = Some(g.cell_at(p0));
                }
            }
        }
        if mem.ctrl_press {
            mem.ctrl_press = false;
            if let (Some(p), Some(p0)) = (ptr, mem.press_ptr) {
                if dist(p, p0) < 4.0 {
                    out.ctrl_clicked = Some(g.cell_at(p0));
                }
            }
        }
    }
    out.menu_pos = mem.menu_pos;
    ui.data_mut(|d| d.insert_temp(id, mem));
    out
}
