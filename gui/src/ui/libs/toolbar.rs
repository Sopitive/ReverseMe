//! Propose names, filters, bulk accept, undo / redo and the store indicator.
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::lib_state::LibAct;
use crate::app::slot::Slot;
use crate::model::libs::{Col, Decision, GroupKind, Show};
use crate::ui::theme::pal;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &mut Loaded, lib: &str, store: &str, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let md = l.md.clone();
    // What "Propose names" will actually use when the field below is empty: the reference version
    // detection (`sdk detect`) already matched this library against, if it found one. Read before
    // borrowing `l.extra.libs` mutably - a different field of the same struct.
    let auto_ref = l.extra.sdk.runs.ready().and_then(|runs| runs.iter().find(|r| r.sdk == lib)).map(|r| r.version_ref_dir.clone()).unwrap_or_default();
    let ls = &mut l.extra.libs;
    let lp = ls.props.entry(lib.to_string()).or_default();
    ui.horizontal_wrapped(|ui| {
        match &lp.slot {
            Slot::Loading { since, .. } => {
                ui.spinner();
                ui.label(format!("Proposing names... {}s (running `sdk names`; nothing is written)", since.elapsed().as_secs()));
                if ui.button("Cancel").clicked() {
                    acts.push(Action::Lib(LibAct::CancelPropose(lib.to_string())));
                }
            }
            s => {
                let hover = if auto_ref.is_empty() {
                    "Run `sdk names` for this library: names from its own tables, and from a reference build when you give one".to_string()
                } else {
                    format!("Run `sdk names` for this library. No reference given below -> uses the one version detection already matched: {auto_ref}")
                };
                if ui.button(if s.ready().is_some() { "Propose again" } else { "Propose names" }).on_hover_text(hover).clicked() {
                    acts.push(Action::Lib(LibAct::Propose(lib.to_string())));
                }
                ui.label("Reference build");
                let hint = if auto_ref.is_empty() { "optional: a binary with the same library".to_string() } else { format!("auto: {auto_ref}") };
                ui.add(egui::TextEdit::singleline(&mut lp.reference).hint_text(hint).desired_width(210.0)).on_hover_text("A module that embeds the same library with names (passed to `sdk names`). Leave empty to use the reference version detection already found, if any.");
                if let Slot::Ready(v) = s {
                    ui.label(RichText::new(format!("{} proposals", v.len())).color(p.muted));
                }
                if let Slot::Failed(e) = s {
                    ui.colored_label(p.bad, &e.message);
                }
            }
        }
    });
    let mut changed = false;
    ui.horizontal_wrapped(|ui| {
        changed |= ui.add(egui::TextEdit::singleline(&mut ls.q.text).hint_text("Filter by name, address or class").desired_width(190.0)).changed();
        egui::ComboBox::from_id_salt("lib_show").selected_text(match ls.q.show { Show::All => "All functions", Show::Unnamed => "Only unnamed", Show::Proposed => "Only proposed", Show::Named => "Only named" }).show_ui(ui, |ui| {
            for (s, t) in [(Show::All, "All functions"), (Show::Unnamed, "Only unnamed"), (Show::Proposed, "Only proposed"), (Show::Named, "Only named")] {
                changed |= ui.selectable_value(&mut ls.q.show, s, t).changed();
            }
        });
        ui.label("Confidence >=");
        changed |= ui.add(egui::Slider::new(&mut ls.q.min_conf, 0.0..=1.0).step_by(0.05).fixed_decimals(2)).changed();
        let kind = ls.group_kind.get(lib).copied().unwrap_or(GroupKind::Class);
        let tip = match kind {
            GroupKind::Class => "Class from the reflection / RTTI when known, else the name's prefix (EVP_..., hkpWorld::...)",
            GroupKind::SourceFile => "No classes were recovered for this library: grouped by the source file its evidence names instead",
            GroupKind::Region => "No classes or source files were recovered for this library: grouped by address region instead",
        };
        changed |= ui.checkbox(&mut ls.q.group, kind.label()).on_hover_text(tip).changed();
        let _ = Col::Address;
    });
    let sel: Vec<u64> = ls.sel.iter().copied().collect();
    let pend: Vec<(f32, u64)> = lp.by_rva.values().filter(|x| lp.decisions.get(&x.rva) != Some(&Decision::Rejected) && md.find(x.rva).map(|f| !f.named).unwrap_or(false)).map(|x| (x.conf, x.rva)).collect();
    let above = pend.iter().filter(|(c, _)| *c >= ls.accept_min).count();
    ui.horizontal_wrapped(|ui| {
        let busy = ls.saving;
        if ui.add_enabled(!sel.is_empty() && !busy, egui::Button::new(format!("Accept selection ({})", sel.len()))).on_hover_text("Write the proposed names of the selected rows").clicked() {
            acts.push(Action::Lib(LibAct::Accept(lib.to_string(), sel.clone())));
        }
        if ui.add_enabled(!sel.is_empty(), egui::Button::new("Reject selection")).clicked() {
            acts.push(Action::Lib(LibAct::Reject(lib.to_string(), sel.clone())));
        }
        if ui.add_enabled(!sel.is_empty(), egui::Button::new("Restore")).on_hover_text("Take a rejection back").clicked() {
            acts.push(Action::Lib(LibAct::Restore(lib.to_string(), sel.clone())));
        }
        ui.separator();
        ui.add(egui::Slider::new(&mut ls.accept_min, 0.0..=1.0).step_by(0.05).fixed_decimals(2).text("min"));
        if ui.add_enabled(above > 0 && !busy, egui::Button::new(format!("Accept all >= {:.2} ({above})", ls.accept_min))).on_hover_text("One undo step for the whole batch").clicked() {
            acts.push(Action::Lib(LibAct::AcceptAbove(lib.to_string(), ls.accept_min)));
        }
        ui.separator();
        let (u, r) = (ls.undo.last().map(|b| b.label.clone()), ls.redo.last().map(|b| b.label.clone()));
        if ui.add_enabled(u.is_some(), egui::Button::new("Undo")).on_hover_text(u.map(|x| format!("Take back: {x} (Ctrl+Z)")).unwrap_or_default()).clicked() {
            acts.push(Action::Undo);
        }
        if ui.add_enabled(r.is_some(), egui::Button::new("Redo")).on_hover_text(r.map(|x| format!("Do again: {x}")).unwrap_or_default()).clicked() {
            acts.push(Action::Redo);
        }
        ui.label(RichText::new(format!("Saves to the {store}")).color(p.accent).size(11.5));
    });
    if changed {
        ls.dirty = true;
    }
    if !ls.last_note.is_empty() {
        ui.label(RichText::new(&ls.last_note).color(p.muted).size(11.0));
    }
}
