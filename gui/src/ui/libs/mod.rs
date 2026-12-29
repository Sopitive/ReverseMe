//! The Libraries tab: every detected library, its member functions with proposed names, and the evidence behind each proposal.
mod detail;
mod evidence;
mod fnhooks;
mod list;
mod table;
mod toolbar;

pub use fnhooks::header as fn_header;
pub use fnhooks::describe as fn_describe;
use super::sdk;
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::lib_state::LibAct;
use crate::app::slot::Slot;
use crate::model::libs::table::{build, Inputs};
use crate::model::libs::{LibMeta, LibStat};
use egui::{RichText, Ui};
use std::collections::HashMap;

pub fn meta_of(l: &Loaded) -> HashMap<String, LibMeta> {
    let mut m = HashMap::new();
    if let Slot::Ready(runs) = &l.extra.sdk.runs {
        for r in runs {
            m.insert(r.sdk.clone(), LibMeta { kind: r.kind.clone(), verdict: r.verdict.clone(), version: r.version.clone(), version_evidence: r.version_evidence.clone(), seeds: r.seeds, stretches: r.runs.len() });
        }
    }
    m
}

/// Rebuild the member table when something it shows changed.
pub fn refresh_rows(l: &mut Loaded) {
    if !l.extra.libs.dirty {
        return;
    }
    l.extra.libs.dirty = false;
    let Some(sel) = l.extra.libs.selected.clone() else { return };
    let Some(Slot::Ready(members)) = l.extra.libs.members.get(&sel) else { return };
    let members = members.clone();
    let none = HashMap::new();
    let none_d = HashMap::new();
    let lp = l.extra.libs.props.get(&sel);
    let (props, decs) = lp.map(|p| (&p.by_rva, &p.decisions)).unwrap_or((&none, &none_d));
    let cs = &l.extra.classes;
    let class_of = |r: u64| -> Option<String> { cs.index.ready().and_then(|ix| ix.class_of(r).map(|(c, _)| c.name.clone())) };
    let kind = crate::model::libs::group_kind(&members, &l.md, props, &class_of);
    let inp = Inputs { md: &l.md, members: &members, proposals: props, decisions: decs, class_of: &class_of };
    let rows = build(&inp, &l.extra.libs.q);
    l.extra.libs.rows = rows;
    l.extra.libs.group_kind.insert(sel.clone(), kind);
    if !l.extra.libs.versions.contains_key(&sel) {
        let ev: Vec<&str> = members.iter().take(400).flat_map(|m| m.evidence.iter().map(|s| s.as_str())).collect();
        let v = crate::model::libs::hints::version_hint(&sel, ev).unwrap_or_default();
        l.extra.libs.versions.insert(sel, v);
    }
}

pub fn show(ui: &mut Ui, l: &mut Loaded, store: &str, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.label(RichText::new("Libraries").heading());
        if ui.button("Reload").on_hover_text("Detect the libraries again").clicked() {
            acts.push(Action::LoadSdk);
        }
    });
    ui.add(egui::Label::new(RichText::new(format!("Names you accept are saved to the {store}, marked with the library they came from. A name you set yourself is never overwritten.")).color(p.muted).size(11.5)).wrap());
    if !sdk::status(ui, l, acts) {
        return;
    }
    if let Slot::Ready(runs) = &l.extra.sdk.runs {
        let runs = runs.clone();
        sdk::runs_bar(ui, l, &runs, 28.0, acts);
    }
    ui.add_space(4.0);
    refresh_rows(l);
    let stats: Vec<LibStat> = crate::model::libs::stats(&l.md, &meta_of(l));
    if l.extra.libs.selected.is_none() {
        if let Some(s) = stats.first() {
            acts.push(Action::Lib(LibAct::Select(s.name.clone())));
        }
    }
    let h = (ui.available_height() * 0.24).clamp(120.0, 220.0);
    egui::TopBottomPanel::top("lib_list").resizable(true).default_height(h).height_range(80.0..=420.0).show_inside(ui, |ui| list::show(ui, l, &stats, acts));
    egui::CentralPanel::default().show_inside(ui, |ui| detail::show(ui, l, &stats, store, acts));
}
