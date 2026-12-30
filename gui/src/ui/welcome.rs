//! The welcome screen and the "indexing" progress screen.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::{Core, Screen};
use egui::{Align, Layout, RichText, Ui};

pub fn sample_path() -> Option<String> {
    let mut c: Vec<std::path::PathBuf> = vec![];
    if let Ok(me) = std::env::current_exe() {
        if let Some(d) = me.parent() {
            c.push(d.join("sample").join("vcruntime140.dll"));
            c.push(d.join("vcruntime140.dll"));
        }
    }
    c.push("/usr/lib/wine/x86_64-windows/vcruntime140.dll".into());
    c.push("C:\\Windows\\System32\\vcruntime140.dll".into());
    c.into_iter().find(|p| p.is_file()).map(|p| p.to_string_lossy().into_owned())
}

pub fn show(ui: &mut Ui, core: &mut Core, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    if let Screen::Opening { path, since, .. } = &core.screen {
        ui.vertical_centered(|ui| {
            ui.add_space(ui.available_height() * 0.3);
            ui.heading(format!("Opening {}", crate::util::file_name(path)));
            ui.add_space(8.0);
            ui.add(egui::ProgressBar::new(0.0).animate(true).desired_width(360.0).text("Analysing (first time only, later opens are instant)"));
            ui.label(RichText::new(format!("{} s", since.elapsed().as_secs())).color(p.muted));
            ui.add_space(8.0);
            if ui.button("Cancel").on_hover_text("Stop and go back").clicked() {
                core.jobs.cancel_all();
                acts.push(Action::CloseModule);
            }
        });
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(200));
        return;
    }
    egui::ScrollArea::vertical().auto_shrink([false, false]).show(ui, |ui| {
        let w = ui.available_width().min(760.0);
        let pad = ((ui.available_width() - w) / 2.0).max(0.0);
        ui.horizontal(|ui| {
            ui.add_space(pad);
            ui.vertical(|ui| {
                ui.set_width(w);
                ui.add_space(48.0);
                hero(ui);
                ui.add_space(24.0);
                drop_zone(ui, core, acts);
                ui.add_space(22.0);
                recent(ui, core, acts);
                steps(ui);
                ui.add_space(18.0);
                footer(ui, core, acts);
                ui.add_space(24.0);
            });
        });
    });
}

/// The icon and the product line.
fn hero(ui: &mut Ui) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        let (r, _) = ui.allocate_exact_size(egui::vec2(64.0, 64.0), egui::Sense::hover());
        let id = egui::Id::new("rm-logo");
        let logo = ui.data(|d| d.get_temp::<egui::TextureHandle>(id)).or_else(|| {
            let i = crate::appicon::GUI.image()?;
            let t = ui.ctx().load_texture("logo", i, egui::TextureOptions { mipmap_mode: Some(egui::TextureFilter::Linear), ..egui::TextureOptions::LINEAR });
            ui.data_mut(|d| d.insert_temp(id, t.clone()));
            Some(t)
        });
        if let Some(t) = logo { ui.painter().image(t.id(), r, egui::Rect::from_min_max(egui::Pos2::ZERO, egui::pos2(1.0, 1.0)), egui::Color32::WHITE); }
        ui.add_space(8.0);
        ui.vertical(|ui| {
            ui.label(RichText::new("ReverseMe").size(30.0).family(super::theme::medium()).color(p.text_strong));
            ui.label(RichText::new("Read a compiled program as C, follow how its functions connect, and make it yours.").size(15.0).color(p.muted));
        });
    });
}

fn footer(ui: &mut Ui, core: &mut Core, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        if ui.link("Built-in help").on_hover_text("Search every command and recipe (F1)").clicked() {
            acts.push(Action::ShowHelp(String::new()));
        }
        ui.label(RichText::new("\u{00B7}").color(p.faint));
        if ui.link("Settings").on_hover_text("Where ReverseMe lives, theme, where names are saved").clicked() {
            core.dialogs.settings = true;
        }
        // asked for, not done silently: it writes to the user's own menu
        let known = egui::Id::new("rm-in-menu");
        let there = ui.data(|d| d.get_temp::<bool>(known)).unwrap_or_else(|| { let v = crate::appicon::in_menu(); ui.data_mut(|d| d.insert_temp(known, v)); v });
        if !there {
            ui.label(RichText::new("\u{00B7}").color(p.faint));
            if ui.link("Add to the app menu").on_hover_text("Also gives the window its icon in the taskbar").clicked() {
                super::layout::add_to_menu(core);
                ui.data_mut(|d| d.insert_temp(known, true));
            }
        }
        ui.label(RichText::new("\u{00B7}").color(p.faint));
        ui.label(RichText::new(if core.cli_version.is_empty() { "ReverseMe command line not found".to_string() } else { core.cli_version.clone() }).color(p.faint).small());
    });
}

fn drop_zone(ui: &mut Ui, core: &mut Core, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let hovering = ui.ctx().input(|i| !i.raw.hovered_files.is_empty());
    let resp = egui::Frame::new().fill(if hovering { p.accent_soft } else { p.surface }).corner_radius(p.r(12)).inner_margin(egui::Margin::symmetric(28, 30)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        ui.vertical_centered(|ui| {
            ui.label(RichText::new(if hovering { "Release to open" } else { "Drop a binary or source file here" }).size(19.0).family(super::theme::medium()).color(p.text_strong));
            ui.add_space(2.0);
            ui.label(RichText::new("Native programs, .NET, JVM classes and JARs, Python, JavaScript and more").color(p.muted).small());
            ui.add_space(14.0);
            ui.horizontal(|ui| {
                ui.add_space((ui.available_width() - 230.0).max(0.0) / 2.0);
                ui.spacing_mut().button_padding = egui::vec2(18.0, 8.0);
                if super::widgets::primary_button(ui, "Open file\u{2026}").on_hover_text("Choose a program or library (Ctrl+O)").clicked() {
                    acts.push(Action::Browse);
                }
                let sample = sample_path();
                let b = ui.add_enabled(sample.is_some(), egui::Button::new("Open sample"));
                let b = if sample.is_some() { b.on_hover_text("A small real library, good for a first look") } else { b.on_disabled_hover_text("No sample file was found next to the program") };
                if b.clicked() {
                    acts.push(Action::OpenFile(sample.unwrap_or_default()));
                }
            });
        });
    });
    // a dashed outline, accent while a file is dragged over the window
    let r = resp.response.rect;
    let col = if hovering { p.accent } else { p.border_strong };
    let pts = [r.left_top(), r.right_top(), r.right_bottom(), r.left_bottom(), r.left_top()];
    ui.painter().extend(egui::Shape::dashed_line(&pts, egui::Stroke::new(if hovering { 2.0 } else { 1.2 }, col), 7.0, 5.0));
    let _ = core;
}

fn steps(ui: &mut Ui) {
    let p = pal(ui.ctx());
    super::widgets::section(ui, "First steps");
    ui.columns(3, |c| {
        let items = [("1", "Pick a function", "The list on the left holds every function. Type in the filter box, or press Ctrl+K to search everything."), ("2", "Read the C", "The middle shows readable code. Click any coloured name to jump to it; Alt+Left comes back."), ("3", "Make it yours", "Press N on a name to rename it, Y to set a type. Your names show everywhere, at once.")];
        for (col, (n, t, d)) in c.iter_mut().zip(items) {
            col.with_layout(Layout::top_down(Align::Min), |ui| {
                super::widgets::card(&p).show(ui, |ui| {
                    ui.set_width(ui.available_width());
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(n).family(super::theme::medium()).color(p.accent));
                        ui.label(RichText::new(t).family(super::theme::medium()).color(p.text_strong));
                    });
                    ui.add_space(2.0);
                    ui.add(egui::Label::new(RichText::new(d).color(p.muted).small()).wrap());
                });
            });
        }
    });
}

fn recent(ui: &mut Ui, core: &mut Core, acts: &mut Vec<Action>) {
    if core.settings.recent.is_empty() {
        return;
    }
    let p = pal(ui.ctx());
    super::widgets::section(ui, "Recent");
    super::widgets::card(&p).inner_margin(egui::Margin::symmetric(6, 6)).show(ui, |ui| {
        ui.set_width(ui.available_width());
        for path in core.settings.recent.clone().into_iter().take(8) {
            let exists = std::path::Path::new(&path).is_file();
            let h = 40.0;
            let (r, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), h), if exists { egui::Sense::click() } else { egui::Sense::hover() });
            if resp.hovered() && exists { ui.painter().rect_filled(r, p.r(6), p.hover_bg); }
            let name_col = if exists { p.text_strong } else { p.faint };
            ui.painter().text(egui::pos2(r.left() + 12.0, r.top() + 12.0), egui::Align2::LEFT_CENTER, crate::util::file_name(&path), egui::FontId::new(14.0, super::theme::medium()), name_col);
            let sub = if exists { path.clone() } else { format!("{path}  (not found)") };
            ui.painter().text(egui::pos2(r.left() + 12.0, r.top() + 29.0), egui::Align2::LEFT_CENTER, sub, egui::FontId::proportional(11.5), p.muted);
            let resp = resp.on_hover_text(if exists { "Open" } else { "This file is no longer there" });
            if resp.clicked() && exists {
                acts.push(Action::OpenFile(path.clone()));
            }
        }
    });
    ui.add_space(18.0);
}
