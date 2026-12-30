//! Right-click menu of the C view: follow / rename, copy and Copy special, select all, show in disassembly.
use super::copymenu;
use crate::app::action::Action;
use crate::app::copy::{TokenCopy, CODE};
use crate::app::core::{DecompDoc, FnState, Pane};
use crate::model::lex::Kind;
use crate::model::textsel::Pos;
use crate::model::ModuleData;
use egui::Ui;

pub fn show(ui: &mut Ui, md: &ModuleData, doc: &DecompDoc, st: &mut FnState, fn_rva: u64, cell: Option<Pos>, acts: &mut Vec<Action>) {
    let tok = cell.and_then(|c| doc.lines.get(c.line).and_then(|l| super::code_draw::token_at_col(l, c.col).map(|t| (c.line, t))));
    if let Some(nt) = tok.and_then(|(li, ti)| crate::model::numfmt::c_target(doc, li, ti)) {
        super::widgets::number_menu(ui, fn_rva, &nt, acts);
    }
    // the line's code address (its primary instruction): comment it
    if let Some(a) = cell.and_then(|c| doc.linemap.as_ref().and_then(|lm| lm.lines.get(c.line)).and_then(|l| l.primary.or_else(|| l.insns.first().copied()))) {
        if ui.button(if md.comments.get(&a).is_some_and(|c| !c.user.is_empty()) { "Edit line comment...   (;)" } else { "Comment this line...   (;)" }).clicked() {
            acts.push(Action::BeginAddrComment(a));
            ui.close_menu();
        }
    }
    if let Some((li, ti)) = tok {
        let t = &doc.lines[li].toks[ti];
        if let Some(tg) = t.target {
            if ui.button("Go to definition   (double-click / Ctrl+click)").clicked() {
                acts.push(Action::Goto(tg));
                ui.close_menu();
            }
            if md.find(tg).is_some() {
                if ui.button("Open to the side").clicked() {
                    acts.push(Action::OpenBeside(tg));
                    ui.close_menu();
                }
                if ui.button("Rename...   (N)").clicked() {
                    acts.push(Action::BeginRename(tg));
                    ui.close_menu();
                }
            } else if matches!(t.kind, Kind::Global | Kind::Number) && ui.button("Rename data...   (N)").clicked() {
                // a named data address (global): rename it in the store; the decompile refreshes to show it
                acts.push(Action::BeginRenameData(tg, t.text.trim_start_matches('&').to_string()));
                ui.close_menu();
            }
            if ui.button("Show call graph").clicked() {
                acts.push(Action::OpenTab(crate::app::tabs::TabKind::CallGraph(tg)));
                acts.push(Action::LoadCallGraph(tg));
                ui.close_menu();
            }
        }
        if let Some(q) = crate::model::xrefs::query_at(doc, fn_rva, li, ti) {
            if ui.button(format!("Xrefs to {}...", short(&q.title()))).clicked() {
                acts.push(Action::ShowXrefs(q));
                ui.close_menu();
            }
        }
        if let Some(tt) = crate::model::settype::target_at(doc, fn_rva, li, ti, |r| md.find(r).is_some()) {
            if ui.button(format!("Set type of {}...   (Y)", short(&tt.name))).clicked() {
                acts.push(Action::BeginSetType(tt));
                ui.close_menu();
            }
        }
        if t.kind == Kind::Local && ui.button("Rename variable...").clicked() {
            // a local / argument (no address): named per (function, current name) via the `localname` verb
            acts.push(Action::BeginRenameLocal(fn_rva, t.text.clone()));
            ui.close_menu();
        }
        ui.menu_button(format!("Copy '{}' as", short(&t.text)), |ui| {
            let mut items: Vec<TokenCopy> = vec![];
            if t.target.is_some() {
                items.extend([TokenCopy::Rva, TokenCopy::Va, TokenCopy::ModRva, TokenCopy::FileOffset]);
            }
            if !matches!(t.kind, Kind::Space | Kind::Punct) {
                items.extend([TokenCopy::Name, TokenCopy::Compact]);
            }
            if t.kind == Kind::Str {
                items.push(TokenCopy::StringValue);
            }
            for w in items {
                if ui.button(w.label()).clicked() {
                    acts.push(Action::CopyToken(w, t.text.clone(), t.target));
                    ui.close_menu();
                }
            }
        });
        ui.separator();
    }
    copymenu::copy_entries(ui, Pane::Code, st.code_sel.range().is_some(), CODE, acts);
    ui.separator();
    if ui.button("Select all   Ctrl+A").clicked() {
        acts.push(Action::SelectAll(Pane::Code));
        ui.close_menu();
    }
    if ui.button("Show in disassembly   Tab").clicked() {
        acts.push(Action::ShowInOther(Pane::Code));
        ui.close_menu();
    }
}

fn short(s: &str) -> String {
    if s.chars().count() > 24 { format!("{}...", s.chars().take(22).collect::<String>()) } else { s.to_string() }
}
