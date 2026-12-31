//! The module bar: one tab per open module (click / Alt+1..9 / Ctrl+Tab to switch, x to close), the
//! file being opened next to them, "+" to open another, and the Compare entry when two are open.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::diff::DiffAct;
use egui::RichText;

/// The open modules as tabs inside the top bar (after the menus): click / Alt+1..9 / Ctrl+Tab switches,
/// the close glyph or a middle-click closes, `+` opens another file.
pub fn inline(ui: &mut egui::Ui, core: &mut Core, acts: &mut Vec<Action>) {
    let mods = core.open_modules();
    if mods.is_empty() && core.opening_bg.is_none() {
        return;
    }
    let p = pal(ui.ctx());
    ui.add_space(6.0);
    for (i, (name, active)) in mods.iter().enumerate() {
        let on = *active && !core.show_diff;
        let key = if i < 9 { format!("Alt+{}", i + 1) } else { String::new() };
        let (nfn, path, arch) = module_info(core, name);
        let tip = format!("{path}\n{nfn} functions\n{key}  switch here (Ctrl+Tab next, Ctrl+Shift+Tab previous)\nThis module keeps its tabs, selection and loaded results while you work elsewhere.");
        let r = super::widgets::tab(ui, on, &format!("{name}{arch}"), true, &tip);
        if r.clicked {
            acts.push(Action::Diff(DiffAct::Close));
            acts.push(Action::SwitchModule(i));
        }
        if r.close {
            acts.push(Action::CloseModuleNamed(name.clone()));
        }
    }
    if let Some((path, since)) = &core.opening_bg {
        ui.spinner();
        ui.label(RichText::new(format!("opening {} ({}s)", crate::util::file_name(path), since.elapsed().as_secs())).color(p.muted));
        ui.ctx().request_repaint_after(std::time::Duration::from_millis(500));
    }
    if super::widgets::icon_button(ui, super::widgets::Icon::Plus, "Open another file next to these (Ctrl+O). Already-open files just switch.").clicked() {
        acts.push(Action::Browse);
    }
}

fn module_info(core: &Core, name: &str) -> (usize, String, &'static str) {
    match core.module_data(name) {
        Some(md) => {
            let ppc = crate::app::diff_jobs::is_ppc(&md);
            (md.funcs.len(), if md.open_path.is_empty() { md.path.clone() } else { md.open_path.clone() }, if ppc { "  (PPC)" } else { "" })
        }
        None => (0, String::new(), ""),
    }
}
