//! Reserve a useful reading width before docking tools. Narrow windows borrow a
//! floating panel without changing the user's saved desktop configuration.
use super::layout::UiMem;
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::{Core, FnMode, Screen};
use crate::app::tabs::{TabKind, TableId};
use crate::settings::{Settings, ThemeChoice};
use egui::{Context, RichText, Ui};

#[derive(Default, Debug, Clone, Copy, PartialEq, Eq)]
pub enum Panel {
    #[default]
    Functions,
    Context,
}

#[derive(Default, Clone)]
pub struct Workspace {
    pub focus: bool,
    pub preferred: Panel,
    pub floating: Option<Panel>,
}

#[derive(Default, Debug, PartialEq)]
pub struct Docks {
    pub left: bool,
    pub right: bool,
}

impl Workspace {
    pub fn reveal(&mut self, panel: Panel) {
        self.focus = false;
        self.preferred = panel;
        self.floating = Some(panel);
    }

    fn docks(&self, width: f32, s: &Settings, split: bool) -> Docks {
        if self.focus {
            return Docks::default();
        }
        // arranged by hand: the panels may be anywhere, so the width says nothing about their room
        if !s.layout.is_empty() {
            return Docks { left: s.show_left, right: s.show_right };
        }
        let z = s.font_size.max(13.);
        let reading = z * if split { 60. } else { 43. };
        let room = width - reading;
        let left = s.left_width.clamp(245., 700.);
        let right = s.right_width.clamp(255., 700.);
        if s.show_left && s.show_right && room >= left + right {
            return Docks {
                left: true,
                right: true,
            };
        }
        if room < 255. {
            return Docks::default();
        }
        let right = s.show_right && (!s.show_left || self.preferred == Panel::Context);
        Docks {
            left: s.show_left && !right,
            right,
        }
    }
}

fn panel_button(ui: &mut Ui, title: &str, tip: &str, on: bool) -> bool {
    ui.selectable_label(on, title).on_hover_text(tip).clicked()
}

fn tools(ui: &mut Ui, active: Option<TabKind>, acts: &mut Vec<Action>, compact: bool) {
    for (name, tab, tip) in [
        (
            "Strings",
            TabKind::Table(TableId::Strings),
            "Find text and the code that uses it",
        ),
        ("Imports", TabKind::Table(TableId::Imports), "Browse external functions"),
        (
            "Types",
            TabKind::Table(TableId::Types),
            "Inspect structures and their members",
        ),
        ("Bookmarks", TabKind::Bookmarks, "Return to a saved location"),
    ] {
        if panel_button(ui, name, tip, active == Some(tab)) {
            acts.push(Action::OpenTab(tab));
            if compact {
                ui.close_menu();
            }
        }
    }
}

fn appearance(ui: &mut Ui, core: &mut Core, acts: &mut Vec<Action>) {
    ui.menu_button("Aa", |ui| {
        ui.strong("Reading settings");
        let s = &mut core.settings;
        let old = (s.font_size, s.theme, s.high_contrast);
        ui.add(egui::Slider::new(&mut s.font_size, 9.0..=30.0).text("Text size"));
        ui.horizontal(|ui| {
            for (t, label) in [
                (ThemeChoice::System, "System"),
                (ThemeChoice::Light, "Light"),
                (ThemeChoice::Dark, "Dark"),
            ] {
                ui.selectable_value(&mut s.theme, t, label);
            }
        });
        ui.checkbox(&mut s.high_contrast, "Increase contrast");
        if ui.button("Read as text   Ctrl+Shift+U").clicked() {
            acts.push(Action::ReadText);
            ui.close_menu();
        }
        if ui.button("Appearance...").on_hover_text("Themes, colours, corners and spacing").clicked() {
            core.dialogs.look = true;
            ui.close_menu();
        }
        if ui.button("Reset text size   Ctrl+0").clicked() {
            s.font_size = 13.;
        }
        if old != (s.font_size, s.theme, s.high_contrast) {
            core.settings_dirty = true;
        }
    })
    .response
    .on_hover_text("Text size, contrast and theme");
}

pub fn bar(ctx: &Context, core: &mut Core, mem: &mut UiMem, acts: &mut Vec<Action>) -> Docks {
    let Screen::Main(l) = &core.screen else {
        return Docks::default();
    };
    let active = l.tabs.get(l.active).copied();
    let split = matches!(active, Some(TabKind::Function(r)) if l.fns.get(&r).is_some_and(|f| f.mode == FnMode::Split));
    let width = ctx.available_rect().width();
    let w = &mut mem.workspace;
    let s = &mut core.settings;
    if core.dialogs.focus_filter {
        w.reveal(Panel::Functions);
        s.show_left = true;
    }
    let docks = w.docks(width, s, split);
    let small = width < s.font_size.max(13.) * 73.;
    let tiny = width < s.font_size.max(13.) * 44.;
    let p = pal(ctx);
    let frame = egui::Frame::new()
        .fill(p.panel)
        .inner_margin(egui::Margin::symmetric(8, 4));
    egui::TopBottomPanel::top("workspace")
        .frame(frame)
        .show_separator_line(true)
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                ui.spacing_mut().item_spacing.x = 5.;
                use super::widgets::{icon_button, Icon};
                if icon_button(ui, Icon::Back, "Back (Alt+Left)").clicked() {
                    acts.push(Action::Back);
                }
                if icon_button(ui, Icon::Forward, "Forward (Alt+Right)").clicked() {
                    acts.push(Action::Forward);
                }
                ui.separator();
                let left = docks.left || w.floating == Some(Panel::Functions);
                if panel_button(ui, "Functions", "Toggle function browser · Ctrl+Shift+F to filter", left) {
                    if left {
                        if docks.left {
                            core.settings.show_left = false;
                        }
                        w.floating = None;
                    } else {
                        core.settings.show_left = true;
                        w.reveal(Panel::Functions);
                    }
                    core.settings_dirty = true;
                }
                if small {
                    ui.menu_button("Browse", |ui| tools(ui, active, acts, true));
                } else {
                    tools(ui, active, acts, false);
                }
                ui.separator();
                let right = docks.right || w.floating == Some(Panel::Context);
                if panel_button(
                    ui,
                    "Context",
                    "Show or hide the side panels: info, calls, references, strings, types and notes (View > Panels picks which)",
                    right,
                ) {
                    if right {
                        if docks.right {
                            core.settings.show_right = false;
                        }
                        w.floating = None;
                    } else {
                        core.settings.show_right = true;
                        w.reveal(Panel::Context);
                    }
                    core.settings_dirty = true;
                }
                if panel_button(
                    ui,
                    if w.focus { "Restore" } else { "Focus" },
                    "Hide or restore all panels (F11)",
                    w.focus,
                ) {
                    w.focus = !w.focus;
                    w.floating = None;
                }
                appearance(ui, core, acts);
                if !tiny && ui.available_width() > core.settings.font_size * 17. {
                    ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
                        super::layout::search_field(ui, acts)
                    });
                } else if ui
                    .button(RichText::new("Search").strong())
                    .on_hover_text("Search everything (Ctrl+K)")
                    .clicked()
                {
                    acts.push(Action::Palette);
                }
            });
        });
    let d = w.docks(width, &core.settings, split);
    if d.left || d.right || w.focus {
        w.floating = None;
    }
    d
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reading_width_and_panel_priority() {
        let mut w = Workspace::default();
        let mut s = Settings::default();
        let d = w.docks(1440., &s, true);
        assert!(d.left && d.right);
        assert!(w.docks(1024., &s, false).left);
        w.reveal(Panel::Context);
        let d = w.docks(1024., &s, false);
        assert!(d.right && !d.left);
        s.font_size = 19.;
        assert_eq!(w.docks(1024., &s, false), Docks::default());
        w.focus = true;
        assert_eq!(w.docks(1920., &s, false), Docks::default());
        assert!(s.show_left && s.show_right);
    }
}
