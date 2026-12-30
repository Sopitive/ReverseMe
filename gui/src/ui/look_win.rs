//! View > Appearance. Every change shows at once.
use super::look::{color, Corners, Look, COLORS};
use super::theme::{pal, Pal};
use crate::app::core::Core;
use crate::settings::{Settings, ThemeChoice};
use egui::{Context, RichText, Sense, Stroke, StrokeKind, Ui, Vec2};

/// The parts of the settings this window changes.
fn key(s: &Settings) -> (Look, ThemeChoice, u32, bool) { (s.look.clone(), s.theme, s.font_size.to_bits(), s.high_contrast) }

pub fn show(ctx: &Context, core: &mut Core) {
    if !core.dialogs.look { return; }
    let mut open = true;
    let was = key(&core.settings);
    let mut problem = None;
    egui::Window::new("Appearance").open(&mut open).default_width(560.0).default_height(ctx.screen_rect().height() - 150.0).max_height(ctx.screen_rect().height() - 90.0)
        .default_pos([(ctx.screen_rect().right() - 620.0).max(0.0), 76.0]).vscroll(true).show(ctx, |ui| {
        let p = pal(ui.ctx());
        let s = &mut core.settings;
        ui.horizontal(|ui| {
            for (t, label) in [(ThemeChoice::System, "Follow system"), (ThemeChoice::Light, "Light"), (ThemeChoice::Dark, "Dark")] { ui.radio_value(&mut s.theme, t, label); }
        });
        for (dark, title) in [(true, "Dark themes"), (false, "Light themes")] {
            ui.add_space(6.0);
            ui.label(RichText::new(title).small().color(p.muted));
            ui.horizontal_wrapped(|ui| {
                for name in s.look.themes(dark) {
                    let on = s.look.name(dark) == name;
                    if card(ui, &p, &s.look.palette(&name, dark), &name, on, on && p.dark == dark) {
                        if dark { s.look.dark = name; } else { s.look.light = name; }
                        // picked to be seen: a fixed mode moves along
                        if s.theme != ThemeChoice::System { s.theme = if dark { ThemeChoice::Dark } else { ThemeChoice::Light }; }
                    }
                }
            });
        }
        ui.separator();
        ui.horizontal(|ui| {
            ui.label("Corners");
            for (c, label) in Corners::ALL { ui.radio_value(&mut s.look.corners, c, label); }
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut s.look.gaps, "Space between panels");
            ui.checkbox(&mut s.look.compact, "Compact").on_hover_text("Less room around buttons and between rows");
            ui.checkbox(&mut s.high_contrast, "Increase contrast").on_hover_text("Goes over the theme's own background, text and accent");
        });
        ui.add(egui::Slider::new(&mut s.font_size, 9.0..=30.0).text("Text size"));
        ui.separator();
        let dark = p.dark;
        let name = s.look.name(dark).to_string();
        ui.label(RichText::new(format!("Colours of \"{name}\"")).strong());
        let now = s.look.palette(&name, dark);
        for (code, title) in [(false, "Interface"), (true, "Code")] {
            ui.label(RichText::new(title).small().color(p.muted));
            egui::Grid::new(("look-colors", code)).num_columns(3).min_col_width(150.0).spacing([14.0, 4.0]).striped(false).show(ui, |ui| {
                for (i, (k, label, _)) in COLORS.iter().filter(|c| c.2 == code).enumerate() {
                    ui.horizontal(|ui| {
                        let mut c = color(&now, k);
                        if ui.color_edit_button_srgba(&mut c).changed() { s.look.set(dark, k, c.to_opaque()); }
                        ui.label(*label);
                        if s.look.is_changed(dark, k) && ui.small_button("Undo").on_hover_text("The theme's own colour").clicked() {
                            let own = color(&s.look.original(&name, dark), k);
                            s.look.set(dark, k, own);
                        }
                    });
                    if i % 3 == 2 { ui.end_row(); }
                }
            });
        }
        ui.separator();
        ui.horizontal_wrapped(|ui| {
            if ui.add_enabled(s.look.changed.contains_key(&name), egui::Button::new("Undo all colours")).clicked() { s.look.changed.remove(&name); }
            if ui.button("Save as a theme file...").on_hover_text("To share it, or to keep it as a theme of its own").clicked() {
                if let Some(f) = rfd::FileDialog::new().set_file_name(format!("{name}.rmtheme.json")).add_filter("ReverseMe theme", &["json"]).save_file() {
                    let title = f.file_name().map(|n| n.to_string_lossy().trim_end_matches(".json").trim_end_matches(".rmtheme").to_string()).unwrap_or_else(|| name.clone());
                    if let Err(e) = crate::util::write_atomic(&f, s.look.to_file(dark, &title).as_bytes()) { problem = Some(format!("Cannot save the theme: {e}")); }
                }
            }
            if ui.button("Open a theme file...").clicked() {
                if let Some(f) = rfd::FileDialog::new().add_filter("ReverseMe theme", &["json"]).pick_file() {
                    match std::fs::read_to_string(&f).map_err(|e| e.to_string()).and_then(|t| s.look.add_file(&t)) {
                        Ok(d) => if s.theme != ThemeChoice::System { s.theme = if d { ThemeChoice::Dark } else { ThemeChoice::Light }; },
                        Err(e) => problem = Some(e),
                    }
                }
            }
            if s.look.custom.iter().any(|c| c.name == name) && ui.button("Remove this theme").on_hover_text("From the list; the file stays").clicked() { s.look.remove(&name); }
            if ui.add_enabled(s.look != Look { custom: s.look.custom.clone(), ..Look::default() }, egui::Button::new("Standard look")).on_hover_text("Themes, colours, corners and spacing as they were at first").clicked() {
                s.look = Look { custom: std::mem::take(&mut s.look.custom), ..Look::default() };
            }
        });
        if let Some(m) = &core.dialogs.look_problem { ui.label(RichText::new(m).color(p.bad)); }
    });
    if problem.is_some() { core.dialogs.look_problem = problem; }
    if key(&core.settings) != was { core.settings_dirty = true; core.dialogs.look_problem = None; }
    if !open { core.dialogs.look_problem = None; }
    core.dialogs.look = open;
}

/// A theme as a small picture of itself. `on`: chosen for its mode, `live`: on screen now.
fn card(ui: &mut Ui, p: &Pal, t: &Pal, name: &str, on: bool, live: bool) -> bool {
    let (r, resp) = ui.allocate_exact_size(Vec2::new(126.0, 62.0), Sense::click());
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::RadioButton, true, on, name));
    let d = ui.painter();
    let edge = if on { Stroke::new(2.0, p.accent) } else if resp.hovered() || resp.has_focus() { Stroke::new(1.0, p.text) } else { Stroke::new(1.0, p.border_strong) };
    d.rect(r, p.r(6), t.bg, edge, StrokeKind::Inside);
    let f = egui::TextStyle::Small.resolve(ui.style());
    d.with_clip_rect(r.shrink(4.0)).text(r.left_top() + Vec2::new(9.0, 7.0), egui::Align2::LEFT_TOP, name, f, t.text);
    let mut at = r.left_top() + Vec2::new(9.0, 32.0);
    for (row, bars) in [[(t.keyword, 18.0), (t.func, 30.0), (t.local, 22.0)], [(t.typ, 24.0), (t.string, 32.0), (t.number, 12.0)]].iter().enumerate() {
        at.x = r.left() + 9.0 + row as f32 * 8.0;
        for (c, w) in bars { d.rect_filled(egui::Rect::from_min_size(at, Vec2::new(*w, 4.0)), 2.0, *c); at.x += w + 5.0; }
        at.y += 9.0;
    }
    if live { d.circle_filled(r.right_top() + Vec2::new(-12.0, 13.0), 3.5, t.accent); }
    resp.on_hover_text(name).clicked()
}
