//! Ctrl+Shift+C: choose a Copy special format with a live preview of exactly what will be copied.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::copy::{ASM, CODE};
use crate::app::core::{Core, Pane};
use egui::{Context, Key, RichText};

pub fn show(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(ch) = core.dialogs.copy_chooser.take() else { return };
    let (pane, mut sel) = (ch.pane, ch.sel);
    let kinds = if pane == Pane::Asm { ASM } else { CODE };
    sel = sel.min(kinds.len() - 1);
    let mut keep = true;
    let mut copy = false;
    let mut make_default = false;
    if ctx.input(|i| i.key_pressed(Key::ArrowDown)) {
        sel = (sel + 1).min(kinds.len() - 1);
    }
    if ctx.input(|i| i.key_pressed(Key::ArrowUp)) {
        sel = sel.saturating_sub(1);
    }
    let preview = core.preview(kinds[sel], pane);
    egui::Window::new("Copy special").collapsible(false).default_width(760.0).default_height(420.0).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label(RichText::new(if pane == Pane::Asm { "Copies the selected instructions (no selection: the whole function)." } else { "Copies the selected lines (no selection: the whole function)." }).color(p.muted));
        ui.columns(2, |c| {
            egui::ScrollArea::vertical().id_salt("copy-kinds").max_height(330.0).show(&mut c[0], |ui| {
                for (i, k) in kinds.iter().enumerate() {
                    if ui.selectable_label(i == sel, k.label()).clicked() {
                        sel = i;
                    }
                }
            });
            c[1].label(RichText::new("Preview").strong());
            egui::ScrollArea::both().id_salt("copy-preview").max_height(330.0).show(&mut c[1], |ui| {
                let mut t = preview.clone();
                ui.add(egui::TextEdit::multiline(&mut t).font(egui::TextStyle::Monospace).desired_width(f32::INFINITY).desired_rows(14).interactive(true));
            });
        });
        ui.horizontal(|ui| {
            if ui.button("Copy   (Enter)").clicked() {
                copy = true;
            }
            if ui.button("Use this for Ctrl+C").on_hover_text("Plain Ctrl+C in this view will copy in this format").clicked() {
                make_default = true;
            }
            if ui.button("Close   (Esc)").clicked() {
                keep = false;
            }
        });
    });
    if ctx.input(|i| i.key_pressed(Key::Enter)) && !ctx.wants_keyboard_input() {
        copy = true;
    }
    if ctx.input(|i| i.key_pressed(Key::Escape)) {
        keep = false;
    }
    if copy {
        acts.push(Action::CopySpecial(kinds[sel], pane));
        keep = false;
    }
    if make_default {
        if pane == Pane::Asm {
            core.settings.copy_default_asm = kinds[sel].key();
        } else {
            core.settings.copy_default_code = kinds[sel].key();
        }
        core.settings_dirty = true;
        core.toast(format!("Ctrl+C now copies: {}", kinds[sel].label()));
    }
    if keep {
        core.dialogs.copy_chooser = Some(crate::app::core::CopyChooser { pane, sel });
    }
}
