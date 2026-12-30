//! Right-click menu of the disassembly.
use super::copymenu;
use crate::app::action::Action;
use crate::app::copy::{ASM, TokenCopy};
use crate::app::core::{DisasmDoc, FnState, Pane};
use crate::model::disasm::Item;
use crate::model::textsel::Pos;
use crate::model::ModuleData;
use egui::Ui;

pub fn show(ui: &mut Ui, md: &ModuleData, doc: &DisasmDoc, st: &mut FnState, cell: Option<Pos>, acts: &mut Vec<Action>) {
    let insn = cell.and_then(|c| match doc.d.items.get(c.line) {
        Some(Item::Insn(x)) => Some(x.clone()),
        _ => None,
    });
    if let Some(x) = &insn {
        if x.target_va.is_some() && ui.button("Follow jump / call   (double-click / Ctrl+click)").clicked() {
            super::asm::follow(x, md, st, acts);
            ui.close_menu();
        }
        let rva = x.rva;
        if let (Some(c), Some(f)) = (cell, md.containing(rva)) {
            let row = crate::app::seldocs::AsmSel::new(doc, md, st.bytes_on).row(c.line);
            if let Some(nt) = crate::model::numfmt::asm_target(&row, rva, c.col) { super::widgets::number_menu(ui, f.rva, &nt, acts); }
        }
        if ui.button(if md.comments.get(&rva).is_some_and(|c| !c.user.is_empty()) { "Edit comment...   (;)" } else { "Comment...   (;)" }).clicked() {
            acts.push(Action::BeginAddrComment(rva));
            ui.close_menu();
        }
        {
            use crate::app::patches::{covering, PatchAct, PatchMode};
            ui.menu_button("Patch", |ui| {
                let prefill = match x.target_va { Some(va) if x.is_branch || x.is_call => format!("{} 0x{va:X}", x.mnem), _ => format!("{} {}", x.mnem, x.ops).trim().to_string() };
                if ui.button("Assemble...").on_hover_text("Replace this instruction; the rest of the last overwritten instruction is filled with NOPs").clicked() {
                    acts.push(Action::Patch(PatchAct::Begin(rva, PatchMode::Asm, prefill))); ui.close_menu();
                }
                if ui.button("Change bytes...").clicked() { acts.push(Action::Patch(PatchAct::Begin(rva, PatchMode::Bytes, x.bytes.clone()))); ui.close_menu(); }
                if ui.button("NOP this instruction").clicked() { acts.push(Action::Patch(PatchAct::Nop(rva))); ui.close_menu(); }
                if let Some(p) = covering(&md.patches, rva) {
                    ui.separator();
                    if ui.button(format!("Undo the patch here ({} bytes)", p.size)).clicked() { acts.push(Action::Patch(PatchAct::Undo(p.rva))); ui.close_menu(); }
                }
                ui.separator();
                if ui.button("Patches...").clicked() { acts.push(Action::Patch(PatchAct::ShowList)); ui.close_menu(); }
                if !md.patches.is_empty() && ui.button("Apply patches to a file...").clicked() { acts.push(Action::Patch(PatchAct::Apply)); ui.close_menu(); }
            });
        }
        if let Some(f) = md.containing(rva) {
            if ui.button("Generate YARA rule for this function...").clicked() { acts.push(Action::Yara(crate::app::yara::YaraAct::Gen(vec![f.rva]))); ui.close_menu(); }
        }
        ui.menu_button("Copy this address as", |ui| {
            for w in [TokenCopy::Rva, TokenCopy::Va, TokenCopy::ModRva, TokenCopy::FileOffset] {
                if ui.button(w.label()).clicked() {
                    acts.push(Action::CopyToken(w, String::new(), Some(rva)));
                    ui.close_menu();
                }
            }
        });
        if let Some(va) = x.target_va {
            let t = va.wrapping_sub(md.image_base);
            ui.menu_button("Copy the target as", |ui| {
                for w in [TokenCopy::Rva, TokenCopy::Va, TokenCopy::ModRva, TokenCopy::FileOffset] {
                    if ui.button(w.label()).clicked() {
                        acts.push(Action::CopyToken(w, String::new(), Some(t)));
                        ui.close_menu();
                    }
                }
                if let Some(f) = md.containing(t) {
                    for w in [TokenCopy::Name, TokenCopy::Compact] {
                        if ui.button(w.label()).clicked() {
                            acts.push(Action::CopyToken(w, f.name.clone(), Some(f.rva)));
                            ui.close_menu();
                        }
                    }
                }
            });
        }
        ui.separator();
    }
    copymenu::copy_entries(ui, Pane::Asm, st.asm_sel.range().is_some(), ASM, acts);
    ui.separator();
    if ui.button("Select all   Ctrl+A").clicked() {
        acts.push(Action::SelectAll(Pane::Asm));
        ui.close_menu();
    }
    let mut b = st.bytes_pref.unwrap_or(st.bytes_on);
    if ui.checkbox(&mut b, "Show bytes column").changed() {
        st.bytes_pref = Some(b);
    }
    if ui.button("Show in decompile   Tab").clicked() {
        acts.push(Action::ShowInOther(Pane::Asm));
        ui.close_menu();
    }
}
