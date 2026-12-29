//! Bottom panel: why a name is proposed (the reference match, its tier, the tables and neighbours that vouch for it).
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::lib_state::LibAct;
use crate::model::libs::hints::source_hint;
use crate::model::libs::Status;
use crate::ui::theme::{mono, pal};
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &mut Loaded, lib: &str, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Some(rva) = l.extra.libs.focus else { return };
    let Some(row) = l.extra.libs.rows.iter().find(|r| r.rva == rva).cloned() else {
        ui.label(RichText::new("That function is filtered out of the table.").color(p.muted));
        return;
    };
    let md = l.md.clone();
    let mem = l.extra.libs.members.get(lib).and_then(|s| s.ready()).and_then(|m| m.iter().find(|x| x.rva == rva).cloned());
    ui.horizontal(|ui| {
        ui.label(RichText::new("Evidence").strong());
        ui.label(RichText::new(md.va(rva)).font(mono(ui.ctx())).color(p.addr));
        ui.label(RichText::new(&row.current).monospace().strong());
        if ui.small_button("close").clicked() {
            l.extra.libs.focus = None;
        }
        if ui.small_button("Open the function").clicked() {
            acts.push(Action::Goto(rva));
        }
        if ui.small_button(format!("Show callers ({})", row.fan_in)).on_hover_text("Open this function and switch the right panel to Calls").clicked() {
            acts.push(Action::ShowCallers(rva));
        }
    });
    ui.columns(2, |c| {
        egui::ScrollArea::vertical().id_salt("ev_a").auto_shrink([false, false]).show(&mut c[0], |ui| proposal(ui, &row, lib, rva, acts));
        egui::ScrollArea::vertical().id_salt("ev_b").auto_shrink([false, false]).show(&mut c[1], |ui| {
            ui.label(RichText::new("Why it is in this library").color(p.muted));
            let Some(m) = &mem else {
                ui.label(RichText::new("(the member list has no entry)").color(p.muted));
                return;
            };
            ui.label(format!("membership confidence {:.2}", m.conf));
            for e in &m.evidence {
                ui.label(format!("- {e}"));
            }
            let texts = m.evidence.iter().map(|s| s.as_str()).chain(row.proposal.iter().map(|p| p.evidence.as_str()));
            if let Some(f) = source_hint(texts) {
                ui.label(RichText::new(format!("source file: {f}")).monospace());
            }
        });
    });
}

fn proposal(ui: &mut Ui, row: &crate::model::libs::Row, lib: &str, rva: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let Some(pr) = &row.proposal else {
        ui.label(RichText::new(if row.named { "Already named; no proposal." } else { "No proposal yet. Use Propose names, or give a reference build." }).color(p.muted));
        return;
    };
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Proposed").color(p.muted));
        ui.label(RichText::new(row.new_name().unwrap_or_else(|| pr.name.clone())).monospace().strong().color(p.accent));
        ui.label(RichText::new(format!(" tier {} ", pr.tier)).background_color(p.sel_bg));
        ui.label(RichText::new(format!("confidence {:.2}", pr.conf)).color(super::table::conf_color(pr.conf, &p)));
        if !pr.kind.is_empty() {
            ui.label(RichText::new(&pr.kind).color(p.muted));
        }
    });
    if !pr.library.is_empty() || !pr.ref_symbol.is_empty() {
        ui.horizontal_wrapped(|ui| {
            ui.label(RichText::new("Matched reference function").color(p.muted));
            ui.label(RichText::new(format!("{}  {}", pr.library, pr.ref_symbol)).monospace());
        });
    }
    ui.label(RichText::new("Why").color(p.muted));
    for part in pr.evidence.split("; ").filter(|s| !s.trim().is_empty()) {
        ui.label(format!("- {part}"));
    }
    if row.locked {
        ui.colored_label(p.bad, "This function already has a name you set. The proposal is shown for reference and is never written.");
    } else if !row.named {
        ui.horizontal(|ui| {
            if row.status == Status::Rejected {
                if ui.button("Restore").clicked() {
                    acts.push(Action::Lib(LibAct::Restore(lib.to_string(), vec![rva])));
                }
            } else {
                if ui.button("Accept").clicked() {
                    acts.push(Action::Lib(LibAct::Accept(lib.to_string(), vec![rva])));
                }
                if ui.button("Reject").clicked() {
                    acts.push(Action::Lib(LibAct::Reject(lib.to_string(), vec![rva])));
                }
            }
        });
    }
}
