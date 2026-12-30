//! What other views show about a library function: the header line of a function tab.
use crate::app::action::Action;
use crate::app::extra::SdkState;
use crate::app::lib_state::{LibAct, LibsState};
use crate::app::slot::Slot;
use crate::model::libs::hints::source_hint;
use crate::model::{Func, ModuleData};
use crate::ui::theme::pal;
use egui::{RichText, Ui};

/// The library line of a function (`openssl 1.1.1c  crypto/evp/evp_enc.c  (member, confidence 0.86)`), for tooltips.
pub fn describe(md: &ModuleData, f: &Func, ls: &LibsState, sdk: &SdkState) -> String {
    let lib = md.lib_name(f).to_string();
    let ver = ls.versions.get(&lib).filter(|v| !v.is_empty()).cloned().or_else(|| sdk.runs.ready().and_then(|r| r.iter().find(|x| x.sdk == lib)).map(|x| x.version.clone()).filter(|v| !v.is_empty()));
    let mem = ls.members.get(&lib).and_then(|s| s.ready()).and_then(|m| m.iter().find(|x| x.rva == f.rva));
    let ev = mem.iter().flat_map(|m| m.evidence.iter().map(|s| s.as_str()));
    let mut line = lib.clone();
    if let Some(v) = &ver { line.push_str(&format!(" {v}")); }
    if let Some(s) = source_hint(ev) { line.push_str(&format!("\n{s}")); }
    if let Some(m) = mem { line.push_str(&format!("\nmember, confidence {:.2}", m.conf)); }
    line
}

/// `// openssl 1.1.1c  crypto/evp/evp_enc.c  (proposed: EVP_CipherInit_ex, tier T3, conf 0.90)  [Accept]`
pub fn header(ui: &mut Ui, md: &ModuleData, f: &Func, ls: &LibsState, sdk: &SdkState, acts: &mut Vec<Action>) {
    if !f.is_lib() {
        return;
    }
    let p = pal(ui.ctx());
    let lib = md.lib_name(f).to_string();
    let ver = ls.versions.get(&lib).filter(|v| !v.is_empty()).cloned().or_else(|| sdk.runs.ready().and_then(|r| r.iter().find(|x| x.sdk == lib)).map(|x| x.version.clone()).filter(|v| !v.is_empty()));
    let mem = ls.members.get(&lib).and_then(|s| s.ready()).and_then(|m| m.iter().find(|x| x.rva == f.rva));
    let prop = if f.named { None } else { ls.proposed.get(&f.rva) };
    let ev = mem.iter().flat_map(|m| m.evidence.iter().map(|s| s.as_str())).chain(prop.iter().map(|p| p.evidence.as_str()));
    let src = source_hint(ev);
    let mut line = format!("// {lib}");
    if let Some(v) = &ver {
        line.push_str(&format!(" {v}"));
    }
    if let Some(s) = &src {
        line.push_str(&format!("  {s}"));
    }
    if let Some(pr) = prop {
        line.push_str(&format!("  (proposed: {}, tier {}, conf {:.2})", pr.name, pr.tier, pr.conf));
    } else if let Some(m) = mem {
        line.push_str(&format!("  (member, confidence {:.2})", m.conf));
    }
    // Only a pending name proposal needs its own row (it has an Accept button); otherwise the title row's library
    // badge carries this line as its tooltip (`describe`).
    if prop.is_none() {
        if mem.is_none() && matches!(ls.members.get(&lib), None | Some(Slot::Empty)) {
            acts.push(Action::Lib(LibAct::LoadMembers(lib)));
        }
        return;
    }
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new(line).monospace().color(p.comment));
        if prop.is_some() && ui.small_button("Accept").on_hover_text("Write the proposed name (one undo step)").clicked() {
            acts.push(Action::Lib(LibAct::Accept(lib.clone(), vec![f.rva])));
        }
        if ui.small_button("Library").on_hover_text("Open this function in the Libraries tab").clicked() {
            acts.push(Action::Lib(LibAct::Select(lib.clone())));
            acts.push(Action::OpenTab(crate::app::tabs::TabKind::Sdk));
        }
    });
    if mem.is_none() && matches!(ls.members.get(&lib), None | Some(Slot::Empty)) {
        acts.push(Action::Lib(LibAct::LoadMembers(lib)));
    }
}
