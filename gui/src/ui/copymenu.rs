//! Menu entries shared by the context menus and the Edit menu: Copy, and the Copy special submenu.
use crate::app::action::Action;
use crate::app::copy::{CopyKind, ASM};
use crate::app::core::Pane;
use crate::model::copy_bytes::{ByteFmt, PatFmt};
use egui::Ui;

fn entry(ui: &mut Ui, k: CopyKind, pane: Pane, acts: &mut Vec<Action>) {
    if ui.button(k.label()).clicked() {
        acts.push(Action::CopySpecial(k, pane));
        ui.close_menu();
    }
}

/// "Copy   Ctrl+C" and a "Copy special" submenu (grouped for the disassembly).
pub fn copy_entries(ui: &mut Ui, pane: Pane, has_selection: bool, kinds: &[CopyKind], acts: &mut Vec<Action>) {
    let _ = has_selection;
    if ui.button("Copy   Ctrl+C").clicked() {
        acts.push(Action::CopyDefault(pane));
        ui.close_menu();
    }
    ui.menu_button("Copy special   Ctrl+Shift+C", |ui| {
        if pane == Pane::Asm {
            asm_groups(ui, pane, acts);
        } else {
            for k in kinds {
                if *k != CopyKind::Text {
                    entry(ui, *k, pane, acts);
                }
            }
        }
        ui.separator();
        if ui.button("Choose a format with a preview...   Ctrl+Shift+C").clicked() {
            acts.push(Action::ShowCopyChooser(pane));
            ui.close_menu();
        }
        if ui.button("Repeat the last special copy   Ctrl+Alt+C").clicked() {
            acts.push(Action::CopyRepeat(pane));
            ui.close_menu();
        }
    });
}

fn asm_groups(ui: &mut Ui, pane: Pane, acts: &mut Vec<Action>) {
    for k in ASM.iter().filter(|k| matches!(k, CopyKind::Bytes(ByteFmt::Spaced) | CopyKind::Bytes(ByteFmt::Compact) | CopyKind::Bytes(ByteFmt::CArray) | CopyKind::Bytes(ByteFmt::Python) | CopyKind::Bytes(ByteFmt::CString))) {
        entry(ui, *k, pane, acts);
    }
    ui.separator();
    ui.menu_button("Copy addresses", |ui| {
        for k in ASM.iter().filter(|k| matches!(k, CopyKind::Addresses(_))) {
            entry(ui, *k, pane, acts);
        }
    });
    for k in [CopyKind::InsnsOnly, CopyKind::Listing, CopyKind::Assembler] {
        entry(ui, k, pane, acts);
    }
    ui.separator();
    ui.menu_button("Copy byte pattern / signature", |ui| {
        for f in [PatFmt::Ida, PatFmt::Braced, PatFmt::CMask] {
            for k in ASM.iter().filter(|k| matches!(k, CopyKind::Pattern(g, _) if *g == f)) {
                entry(ui, *k, pane, acts);
            }
        }
    });
    ui.menu_button("Copy as YARA rule skeleton", |ui| {
        for k in ASM.iter().filter(|k| matches!(k, CopyKind::Yara(_))) {
            entry(ui, *k, pane, acts);
        }
    });
}
