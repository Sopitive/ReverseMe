//! The app's own small widgets, painted from the theme tokens (`Pal`) so every view shares one look:
//! segmented switches, toggle chips, document tabs with a close glyph, icon buttons, keycaps, badges
//! and section headings. Each returns a normal `Response`, so hover text / keyboard focus work as usual.
use super::theme::{medium, pal, Pal};
use egui::{Align2, Color32, CornerRadius, FontId, Rect, Response, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};

fn text_size(ui: &Ui) -> f32 {
    egui::TextStyle::Button.resolve(ui.style()).size
}

/// A row of mutually exclusive options drawn as one rounded control (view mode, side-panel tab, sort order).
/// Returns the index clicked this frame, if any.
pub fn segmented(ui: &mut Ui, selected: usize, items: &[(&str, &str)]) -> Option<usize> {
    let p = pal(ui.ctx());
    let font = FontId::new(text_size(ui) - 0.5, medium());
    let pad = Vec2::new(12.0, 5.0);
    let galleys: Vec<_> = items.iter().map(|(t, _)| ui.painter().layout_no_wrap(t.to_string(), font.clone(), p.text)).collect();
    let h = galleys.iter().map(|g| g.size().y).fold(0.0, f32::max) + pad.y * 2.0;
    let w: f32 = galleys.iter().map(|g| g.size().x + pad.x * 2.0).sum::<f32>() + 4.0;
    let (outer, _) = ui.allocate_exact_size(Vec2::new(w, h + 4.0), Sense::hover());
    ui.painter().rect(outer, p.r(8), p.surface, Stroke::new(1.0, p.border), StrokeKind::Inside);
    let mut x = outer.left() + 2.0;
    let mut clicked = None;
    for (i, (g, (_, tip))) in galleys.into_iter().zip(items).enumerate() {
        let r = Rect::from_min_size(egui::pos2(x, outer.top() + 2.0), Vec2::new(g.size().x + pad.x * 2.0, h));
        x = r.right();
        let resp = ui.interact(r, ui.id().with(("seg", i, items[0].0)), Sense::click());
        resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, i == selected, items[i].0));
        if resp.has_focus() { ui.painter().rect_stroke(r.expand(1.), 5., Stroke::new(2., p.text_strong), StrokeKind::Outside); }
        let on = i == selected;
        let fill = if on { p.accent } else if resp.hovered() { p.hover_bg } else { Color32::TRANSPARENT };
        ui.painter().rect_filled(r, p.r(6), fill);
        let col = if on { p.accent_text } else if resp.hovered() { p.text_strong } else { p.muted };
        ui.painter().galley_with_override_text_color(r.center() - g.size() / 2.0, g, col);
        let resp = if tip.is_empty() { resp } else { resp.on_hover_text(*tip) };
        if resp.clicked() { clicked = Some(i); }
    }
    clicked
}

/// A pill that toggles a filter on and off; `dot` puts a coloured marker before the text (a library's colour).
pub fn chip(ui: &mut Ui, on: bool, label: &str, dot: Option<Color32>) -> Response {
    let p = pal(ui.ctx());
    let font = FontId::proportional(text_size(ui) - 1.5);
    let g = ui.painter().layout_no_wrap(label.to_string(), font, p.text);
    let dot_w = if dot.is_some() { 12.0 } else { 0.0 };
    let size = Vec2::new(g.size().x + 18.0 + dot_w, g.size().y + 8.0);
    let (r, resp) = ui.allocate_exact_size(size, Sense::click());
    let (fill, stroke, col) = if on {
        (p.accent_soft, Stroke::new(1.0, p.accent), p.text_strong)
    } else if resp.hovered() {
        (p.hover_bg, Stroke::new(1.0, p.border_strong), p.text_strong)
    } else {
        (Color32::TRANSPARENT, Stroke::new(1.0, p.border), p.muted)
    };
    ui.painter().rect(r, CornerRadius::same(255), fill, stroke, StrokeKind::Inside);
    let mut tx = r.left() + 9.0;
    if let Some(d) = dot {
        ui.painter().circle_filled(egui::pos2(tx + 3.5, r.center().y), 3.5, d);
        tx += dot_w;
    }
    ui.painter().galley_with_override_text_color(egui::pos2(tx, r.center().y - g.size().y / 2.0), g, col);
    resp
}

/// What happened to a document tab this frame.
pub struct TabResp {
    pub rect: Rect,
    pub clicked: bool,
    pub close: bool,
    pub hovered: bool,
}

/// A document tab: a title, an accent underline when active, and a close glyph that shows on the active tab
/// and under the pointer (middle-click closes too). `closable` false hides the glyph (the last tab).
pub fn tab(ui: &mut Ui, active: bool, title: &str, closable: bool, tip: &str) -> TabResp {
    let p = pal(ui.ctx());
    let font = FontId::new(text_size(ui) - 0.5, if active { medium() } else { egui::FontFamily::Proportional });
    let g = ui.painter().layout_no_wrap(title.to_string(), font, p.text);
    let close_w = if closable { 18.0 } else { 0.0 };
    let size = Vec2::new(g.size().x + 24.0 + close_w, g.size().y + 14.0);
    let (r, resp) = ui.allocate_exact_size(size, Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, active, title));
    if resp.has_focus() { ui.painter().rect_stroke(r, 4., Stroke::new(2., p.text_strong), StrokeKind::Outside); }
    let hovered = resp.hovered();
    if active {
        ui.painter().rect_filled(r, CornerRadius { nw: p.r8(6), ne: p.r8(6), sw: 0, se: 0 }, p.surface);
        ui.painter().line_segment([r.left_bottom() + Vec2::new(0.0, -1.0), r.right_bottom() + Vec2::new(0.0, -1.0)], Stroke::new(2.0, p.accent));
    } else if hovered {
        ui.painter().rect_filled(r, CornerRadius { nw: p.r8(6), ne: p.r8(6), sw: 0, se: 0 }, p.hover_bg);
    }
    let col = if active { p.text_strong } else if hovered { p.text } else { p.muted };
    ui.painter().galley_with_override_text_color(egui::pos2(r.left() + 12.0, r.center().y - g.size().y / 2.0), g, col);
    let mut out = TabResp { rect: r, clicked: false, close: false, hovered };
    if closable {
        let cr = Rect::from_center_size(egui::pos2(r.right() - 14.0, r.center().y), Vec2::splat(16.0));
        let cresp = ui.interact(cr, resp.id.with("close"), Sense::click());
        cresp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, format!("Close {title}")));
        if active || hovered || cresp.hovered() || cresp.has_focus() {
            if cresp.hovered() { ui.painter().rect_filled(cr, p.r(4), p.raised); }
            paint_icon(ui.painter(), cr.shrink(1.0), Icon::Close, if cresp.hovered() { p.text_strong } else { p.muted });
        }
        let cresp = cresp.on_hover_text("Close (middle-click also closes)");
        out.close = cresp.clicked();
    }
    let resp = if tip.is_empty() { resp } else { resp.on_hover_text(tip) };
    out.clicked = resp.clicked() && !out.close;
    if resp.middle_clicked() && closable { out.close = true; }
    out
}

/// Icons drawn as vector shapes: they look the same at every size and never depend on a font having the glyph.
#[derive(Clone, Copy, PartialEq, Eq)]
pub enum Icon { Back, Forward, Reload, Copy, Search, ChevronDown, Close, Plus, Star, StarFilled, ArrowUp, ArrowDown, PanelLeft, PanelBottom, PanelRight, Focus }

/// Paint `icon` centred in `r` with stroke colour `col`.
pub fn paint_icon(painter: &egui::Painter, r: Rect, icon: Icon, col: Color32) {
    use egui::{pos2, Shape};
    let c = r.center();
    let s = r.width().min(r.height()) * 0.28; // half-extent of the drawing
    let st = Stroke::new(1.6, col);
    match icon {
        // a window with one part of it filled: that part is shown or hidden
        Icon::PanelLeft | Icon::PanelBottom | Icon::PanelRight => {
            let w = Rect::from_center_size(c, egui::vec2(s * 2.5, s * 2.1));
            let part = match icon {
                Icon::PanelLeft => Rect::from_min_max(w.min, pos2(w.left() + w.width() * 0.36, w.bottom())),
                Icon::PanelRight => Rect::from_min_max(pos2(w.right() - w.width() * 0.36, w.top()), w.max),
                _ => Rect::from_min_max(pos2(w.left(), w.bottom() - w.height() * 0.4), w.max),
            };
            painter.rect_filled(part, 1.5, col);
            painter.rect_stroke(w, 2.0, Stroke::new(1.3, col), StrokeKind::Inside);
        }
        // four corners: the document alone
        Icon::Focus => for (x, y) in [(-1.0, -1.0), (1.0, -1.0), (-1.0, 1.0), (1.0, 1.0)] {
            let k = pos2(c.x + x * s * 1.15, c.y + y * s);
            painter.line_segment([k, pos2(k.x - x * s * 0.75, k.y)], st);
            painter.line_segment([k, pos2(k.x, k.y - y * s * 0.75)], st);
        },
        Icon::ArrowUp | Icon::ArrowDown => {
            let d = if icon == Icon::ArrowUp { -1.0 } else { 1.0 };
            painter.line_segment([pos2(c.x, c.y - s * d), pos2(c.x, c.y + s * d)], st);
            painter.line_segment([pos2(c.x, c.y + s * d), pos2(c.x - s * 0.8, c.y + s * d * 0.1)], st);
            painter.line_segment([pos2(c.x, c.y + s * d), pos2(c.x + s * 0.8, c.y + s * d * 0.1)], st);
        }
        Icon::Back | Icon::Forward => {
            let d = if icon == Icon::Back { -1.0 } else { 1.0 };
            painter.line_segment([pos2(c.x - s * d, c.y), pos2(c.x + s * d, c.y)], st);
            painter.line_segment([pos2(c.x + s * d, c.y), pos2(c.x + s * d * 0.1, c.y - s * 0.9)], st);
            painter.line_segment([pos2(c.x + s * d, c.y), pos2(c.x + s * d * 0.1, c.y + s * 0.9)], st);
        }
        Icon::Reload => {
            let pts: Vec<_> = (0..=20).map(|i| { let a = -0.6 + i as f32 / 20.0 * 5.0; pos2(c.x + s * a.cos(), c.y + s * a.sin()) }).collect();
            let end = *pts.last().unwrap();
            painter.add(Shape::line(pts, st));
            painter.add(Shape::convex_polygon(vec![pos2(end.x + s * 0.55, end.y - s * 0.05), pos2(end.x - s * 0.15, end.y - s * 0.6), pos2(end.x - s * 0.25, end.y + s * 0.35)], col, Stroke::NONE));
        }
        Icon::Copy => {
            let a = Rect::from_center_size(pos2(c.x + s * 0.3, c.y - s * 0.3), Vec2::splat(s * 1.4));
            let b = Rect::from_center_size(pos2(c.x - s * 0.3, c.y + s * 0.3), Vec2::splat(s * 1.4));
            painter.rect_stroke(a, CornerRadius::same(2), st, StrokeKind::Middle);
            painter.rect_filled(b, CornerRadius::same(2), pal_bg(painter));
            painter.rect_stroke(b, CornerRadius::same(2), st, StrokeKind::Middle);
        }
        Icon::Search => {
            painter.circle_stroke(pos2(c.x - s * 0.2, c.y - s * 0.2), s * 0.7, st);
            painter.line_segment([pos2(c.x + s * 0.3, c.y + s * 0.3), pos2(c.x + s, c.y + s)], st);
        }
        Icon::ChevronDown => {
            painter.add(Shape::line(vec![pos2(c.x - s * 0.7, c.y - s * 0.3), pos2(c.x, c.y + s * 0.4), pos2(c.x + s * 0.7, c.y - s * 0.3)], st));
        }
        Icon::Close => {
            painter.line_segment([pos2(c.x - s * 0.7, c.y - s * 0.7), pos2(c.x + s * 0.7, c.y + s * 0.7)], st);
            painter.line_segment([pos2(c.x + s * 0.7, c.y - s * 0.7), pos2(c.x - s * 0.7, c.y + s * 0.7)], st);
        }
        Icon::Plus => {
            painter.line_segment([pos2(c.x - s, c.y), pos2(c.x + s, c.y)], st);
            painter.line_segment([pos2(c.x, c.y - s), pos2(c.x, c.y + s)], st);
        }
        Icon::Star | Icon::StarFilled => {
            let pts: Vec<_> = (0..10).map(|i| { let a = -std::f32::consts::FRAC_PI_2 + i as f32 * std::f32::consts::PI / 5.0; let rr = if i % 2 == 0 { s * 1.15 } else { s * 0.5 }; pos2(c.x + rr * a.cos(), c.y + rr * a.sin()) }).collect();
            if icon == Icon::StarFilled {
                // a star is not convex: fill it as five triangles around the centre plus the inner pentagon
                for i in 0..5 { painter.add(Shape::convex_polygon(vec![pts[2 * i], pts[(2 * i + 1) % 10], c, pts[(2 * i + 9) % 10]], col, Stroke::NONE)); }
            } else {
                let mut closed = pts.clone(); closed.push(pts[0]);
                painter.add(Shape::line(closed, st));
            }
        }
    }
}

fn pal_bg(painter: &egui::Painter) -> Color32 {
    pal(painter.ctx()).panel
}

/// Compact tabs for a side panel: text with an accent underline under the selected one and a hairline under the
/// whole strip. Returns the index clicked this frame.
pub fn underline_tabs(ui: &mut Ui, selected: usize, items: &[&str]) -> Option<usize> {
    let p = pal(ui.ctx());
    let mut out = None;
    let top = ui.cursor().top();
    ui.horizontal_wrapped(|ui| {
        ui.spacing_mut().item_spacing.x = 0.0;
        for (i, t) in items.iter().enumerate() {
            let on = i == selected;
            let font = FontId::new(text_size(ui) - 1.0, if on { medium() } else { egui::FontFamily::Proportional });
            let g = ui.painter().layout_no_wrap(t.to_string(), font, p.text);
            let (r, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 16.0, g.size().y + 12.0), Sense::click());
            resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, on, *t));
            if resp.has_focus() { ui.painter().rect_stroke(r, 4., Stroke::new(2., p.accent), StrokeKind::Inside); }
            let col = if on { p.text_strong } else if resp.hovered() { p.text } else { p.muted };
            ui.painter().galley_with_override_text_color(r.center() - g.size() / 2.0, g, col);
            if on { ui.painter().line_segment([r.left_bottom() + Vec2::new(4.0, -1.0), r.right_bottom() + Vec2::new(-4.0, -1.0)], Stroke::new(2.0, p.accent)); }
            if resp.clicked() { out = Some(i); }
        }
    });
    let _ = top;
    let y = ui.cursor().top() - ui.spacing().item_spacing.y + 0.5;
    ui.painter().hline(ui.max_rect().x_range(), y, Stroke::new(1.0, p.border));
    ui.add_space(4.0);
    out
}

/// A borderless square button holding one icon (back, forward, reload, copy, bookmark ...).
pub fn icon_button(ui: &mut Ui, icon: Icon, tip: &str) -> Response {
    icon_button_colored(ui, icon, tip, None)
}

/// `icon_button` with a fixed icon colour (a set bookmark star in the accent colour).
pub fn icon_button_colored(ui: &mut Ui, icon: Icon, tip: &str, color: Option<Color32>) -> Response {
    let p = pal(ui.ctx());
    let s = ui.spacing().interact_size.y;
    let (r, resp) = ui.allocate_exact_size(Vec2::new(s, s), Sense::click());
    if resp.hovered() { ui.painter().rect_filled(r, p.r(6), p.hover_bg); }
    let col = color.unwrap_or(if resp.hovered() { p.text_strong } else { p.muted });
    paint_icon(ui.painter(), r, icon, col);
    resp.widget_info(|| egui::WidgetInfo::labeled(egui::WidgetType::Button, true, tip));
    if resp.has_focus() { ui.painter().rect_stroke(r, 4., Stroke::new(2., p.accent), StrokeKind::Inside); }
    resp.on_hover_text(tip)
}

/// A switch drawn as an icon: lit while `on`.
pub fn icon_toggle(ui: &mut Ui, icon: Icon, on: bool, tip: &str) -> Response {
    let p = pal(ui.ctx());
    let s = ui.spacing().interact_size.y;
    let (r, resp) = ui.allocate_exact_size(Vec2::new(s, s), Sense::click());
    if resp.hovered() { ui.painter().rect_filled(r, p.r(6), p.hover_bg); }
    paint_icon(ui.painter(), r, icon, if on { p.accent } else if resp.hovered() { p.text_strong } else { p.muted });
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::Checkbox, true, on, tip));
    if resp.has_focus() { ui.painter().rect_stroke(r, 4., Stroke::new(2., p.accent), StrokeKind::Inside); }
    resp.on_hover_text(tip)
}

/// A menu button whose label ends with a chevron, the usual sign that it opens a list.
pub fn menu_chevron<R>(ui: &mut Ui, label: &str, add_contents: impl FnOnce(&mut Ui) -> R) -> Response {
    let p = pal(ui.ctx());
    let btn = egui::Button::new(format!("{label}     "));
    let ir = egui::menu::menu_custom_button(ui, btn, add_contents);
    let r = ir.response.rect;
    let ch = Rect::from_center_size(egui::pos2(r.right() - 14.0, r.center().y), Vec2::splat(r.height() * 0.7));
    paint_icon(ui.painter(), ch, Icon::ChevronDown, p.muted);
    ir.response
}

/// The accent-filled `Button` for a dialog's main action, for `ui.add` / `ui.add_enabled`.
pub fn primary(ctx: &egui::Context, text: &str) -> egui::Button<'static> {
    let p = pal(ctx);
    egui::Button::new(RichText::new(text.to_string()).color(p.accent_text).family(medium())).fill(p.accent).corner_radius(p.r(6))
}

/// A primary (accent-filled) button: the one main action of a dialog or screen.
pub fn primary_button(ui: &mut Ui, text: &str) -> Response {
    let p = pal(ui.ctx());
    ui.add(egui::Button::new(RichText::new(text).color(p.accent_text).family(medium())).fill(p.accent).corner_radius(p.r(6)))
}

/// A key drawn as a keycap (status-bar hints, help).
pub fn kbd(ui: &mut Ui, key: &str) {
    let p = pal(ui.ctx());
    let font = FontId::monospace(text_size(ui) - 3.0);
    let g = ui.painter().layout_no_wrap(key.to_string(), font, p.text);
    let (r, _) = ui.allocate_exact_size(Vec2::new(g.size().x + 10.0, g.size().y + 4.0), Sense::hover());
    ui.painter().rect(r, p.r(4), p.raised, Stroke::new(1.0, p.border_strong), StrokeKind::Inside);
    ui.painter().galley_with_override_text_color(r.center() - g.size() / 2.0, g, p.text);
}

/// Keycap hints separated by their meaning: `kbd_hints(ui, &[("N", "rename"), ("G", "go to")])`.
pub fn kbd_hints(ui: &mut Ui, hints: &[(&str, &str)]) {
    let p = pal(ui.ctx());
    for (k, what) in hints {
        kbd(ui, k);
        ui.label(RichText::new(*what).color(p.muted).size(text_size(ui) - 2.0));
        ui.add_space(6.0);
    }
}

/// A small filled label (library name, status) in `color`.
pub fn badge(ui: &mut Ui, text: &str, color: Color32) -> Response {
    let font = FontId::new(text_size(ui) - 2.5, medium());
    let g = ui.painter().layout_no_wrap(text.to_string(), font, color);
    let (r, resp) = ui.allocate_exact_size(Vec2::new(g.size().x + 20.0, g.size().y + 6.0), Sense::hover());
    ui.painter().rect(r, CornerRadius::same((r.height() / 2.0) as u8), color.gamma_multiply(0.16), Stroke::new(1.0, color.gamma_multiply(0.55)), StrokeKind::Inside);
    ui.painter().galley_with_override_text_color(r.center() - g.size() / 2.0, g, color);
    resp
}

/// One line of text cut to `max_w` with an ellipsis (custom-painted rows).
pub fn elided(ui: &Ui, text: &str, font: FontId, color: Color32, max_w: f32) -> std::sync::Arc<egui::Galley> {
    let mut job = egui::text::LayoutJob::simple_singleline(text.to_string(), font, color);
    job.wrap = egui::text::TextWrapping::truncate_at_width(max_w.max(8.0));
    ui.fonts(|f| f.layout_job(job))
}

/// An uppercase section heading in the muted colour (side panels, the start page).
pub fn section(ui: &mut Ui, title: &str) {
    let p = pal(ui.ctx());
    ui.add_space(4.0);
    ui.label(RichText::new(title.to_uppercase()).size(text_size(ui) - 3.0).color(p.faint).family(medium()).extra_letter_spacing(0.8));
    ui.add_space(2.0);
}

/// A key / value row with the key in a fixed-width muted column (Info panel, About).
pub fn kv(ui: &mut Ui, key: &str, value: impl Into<egui::WidgetText>, key_w: f32) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(Vec2::new(key_w, ui.spacing().interact_size.y * 0.8), Sense::hover());
        ui.painter().text(egui::pos2(r.left(), r.center().y), Align2::LEFT_CENTER, key, FontId::proportional(text_size(ui) - 1.5), p.muted);
        ui.label(value);
    });
}

/// A card: a rounded `surface` frame with a hairline border.
pub fn card(p: &Pal) -> egui::Frame {
    egui::Frame::new().fill(p.surface).stroke(Stroke::new(1.0, p.border)).corner_radius(p.r(10)).inner_margin(egui::Margin::same(16))
}

/// Right-click > Number as: the formats of model/numfmt.rs with their keys (H / _ / R / B), and back to the default.
pub fn number_menu(ui: &mut egui::Ui, fn_rva: u64, t: &crate::app::numfmt::NumTarget, acts: &mut Vec<crate::app::action::Action>) {
    use crate::model::numfmt::{format, Fmt};
    ui.menu_button(format!("Number {} as", t.shown), |ui| {
        for (f, key) in [(Fmt::Hex, "H"), (Fmt::Dec, "H"), (Fmt::Signed, "_"), (Fmt::Char, "R"), (Fmt::Bin, "B")] {
            if ui.button(format!("{}   {}   ({})", f.label(), format(t.value, f), key)).clicked() {
                acts.push(crate::app::action::Action::SetNumFmt(fn_rva, t.clone(), Some(f)));
                ui.close_menu();
            }
        }
        if ui.button("Default (as the decompiler prints it)").clicked() {
            acts.push(crate::app::action::Action::SetNumFmt(fn_rva, t.clone(), None));
            ui.close_menu();
        }
    });
}
