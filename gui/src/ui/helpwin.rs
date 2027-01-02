//! Built-in help: searchable `reverseme help` / `howto` topics inside the app.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::slot::Slot;
use egui::{Context, RichText};

pub const SHORTCUTS: &[(&str, &str)] = &[
    ("Ctrl+K / Ctrl+P", "Search functions, strings, addresses, commands and help"),
    ("Ctrl+Shift+U", "Read the active function as plain text"),
    ("F11", "Focus on the active view or restore panels"),
    ("Ctrl+0", "Reset text size"),
    ("Ctrl+O", "Open a file"),
    ("G", "Go to an address or name"),
    ("N", "Rename the function under the pointer (or the current one)"),
    ("Y", "Set the type of the variable, argument, return or global under the pointer (C view)"),
    ("Shift+X", "Xrefs to the name / global / string / local under the pointer (IDA keys: X; Settings > Keys)"),
    ("H / _ / R / B", "Show the number under the pointer as hex <-> decimal / signed / character / binary (again: back to the default; Ctrl+Z undoes)"),
    (";", "Comment the instruction / C line at the caret (shown in both views; Ctrl+Z undoes); no caret: the function's note"),
    ("X", "Show who references the current function"),
    ("Space", "Switch between code and graph"),
    ("Alt+Left / Alt+Right", "Back / forward through where you have been"),
    ("Esc", "Clear the selection, close a menu or window, or go back"),
    ("Tab", "Switch between the C and disassembly views at the mapped place"),
    ("Ctrl+C", "Copy the selection"),
    ("Ctrl+Shift+C", "Copy special: bytes, patterns, addresses, listings, C variants (with preview)"),
    ("Ctrl+Alt+C", "Repeat the last special copy"),
    ("Ctrl+A", "Select everything in the focused view"),
    ("Arrows, Home, End, PgUp, PgDn", "Move the caret in the C / disassembly view (Shift selects)"),
    ("Ctrl+click / double-click", "Follow the name or address under the pointer (a plain click only places the caret)"),
    ("F5", "Decompile the current function again"),
    ("Ctrl+Z / Ctrl+Y", "Undo / redo a rename"),
    ("Ctrl+D", "Bookmark the current function"),
    ("Ctrl+F", "Find in the function on screen: code or assembly (in the function list: its filter)"),
    ("F3 / Shift+F3", "Next / previous match"),
    ("F4 / Shift+F4", "Next / previous place in the References list"),
    ("Ctrl+Shift+F", "Filter the function list"),
    ("Ctrl+Wheel, Ctrl+Plus/Minus", "Zoom the text"),
    ("F1", "This help"),
];

pub fn show(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let mut open = core.dialogs.help;
    egui::Window::new("Help").open(&mut open).default_size([900.0, 560.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.horizontal(|ui| {
            ui.label("Search");
            ui.add(egui::TextEdit::singleline(&mut core.help_state.filter).desired_width(260.0).hint_text("a command, a topic, a question..."));
        });
        ui.separator();
        // topics on the left in a third of the window, the text beside them
        let (full, gap) = (ui.available_rect_before_wrap(), 14.0);
        let lw = (full.width() * 0.36).clamp(220.0, 380.0);
        let left = egui::Rect::from_min_max(full.min, egui::pos2(full.left() + lw, full.bottom()));
        let right = egui::Rect::from_min_max(egui::pos2(left.right() + gap, full.top()), full.max);
        ui.allocate_rect(full, egui::Sense::hover());
        let mut c = [ui.new_child(egui::UiBuilder::new().max_rect(left)), ui.new_child(egui::UiBuilder::new().max_rect(right))];
        {
            let f = core.help_state.filter.to_lowercase();
            egui::ScrollArea::vertical().id_salt("helplist").auto_shrink([false, false]).show(&mut c[0], |ui| {
                if ui.selectable_label(core.help_state.current == "shortcuts", "Keyboard shortcuts").clicked() {
                    core.help_state.current = "shortcuts".into();
                }
                match &core.help_state.topics {
                    Slot::Ready(v) => {
                        let mut pick = None;
                        for (k, d) in v.iter().filter(|(k, d)| f.is_empty() || k.to_lowercase().contains(&f) || d.to_lowercase().contains(&f)) {
                            let (kind, id) = k.split_once(':').unwrap_or(("", k));
                            if ui.selectable_label(&core.help_state.current == k, format!("{}  - {}", id, d)).on_hover_text(kind).clicked() {
                                pick = Some(k.clone());
                            }
                        }
                        if let Some(k) = pick {
                            acts.push(Action::ShowHelp(k));
                        }
                    }
                    Slot::Loading { .. } => {
                        ui.spinner();
                    }
                    _ => {}
                }
            });
            egui::ScrollArea::both().id_salt("helpbody").auto_shrink([false, false]).show(&mut c[1], |ui| {
                if core.help_state.current == "shortcuts" || core.help_state.current.is_empty() {
                    let w = ui.available_width();
                    for (i, (k, d)) in SHORTCUTS.iter().enumerate() {
                        let bg = if i % 2 == 0 { ui.visuals().faint_bg_color } else { egui::Color32::TRANSPARENT };
                        egui::Frame::new().fill(bg).inner_margin(egui::Margin::symmetric(6, 3)).show(ui, |ui| {
                            ui.horizontal_top(|ui| {
                                ui.allocate_ui_with_layout(egui::vec2(w * 0.36, 18.0), egui::Layout::left_to_right(egui::Align::Min), |ui| {
                                    ui.set_min_width(w * 0.36);
                                    ui.add(egui::Label::new(RichText::new(*k).monospace().strong()).wrap());
                                });
                                ui.allocate_ui_with_layout(egui::vec2(w * 0.64 - 28.0, 18.0), egui::Layout::left_to_right(egui::Align::Min), |ui| {
                                    ui.set_min_width(w * 0.64 - 28.0);
                                    ui.add(egui::Label::new(*d).wrap());
                                });
                            });
                        });
                    }
                } else {
                    match &core.help_state.body {
                        Slot::Ready(t) => {
                            ui.label(RichText::new(t).monospace().size(12.5));
                        }
                        Slot::Loading { .. } => {
                            ui.spinner();
                        }
                        Slot::Failed(e) => {
                            ui.colored_label(p.bad, &e.message);
                        }
                        Slot::Empty => {}
                    }
                }
            });
        }
    });
    core.dialogs.help = open;
}
