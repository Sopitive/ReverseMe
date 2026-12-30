//! Library attribution map: the address space as a bar coloured by library. A stripe selects its library (Libraries tab)
//! and filters the function list to it.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::app::extra::SdkRun;
use crate::app::lib_state::LibAct;
use crate::app::slot::Slot;
use egui::{Color32, Rect, Sense, Stroke, Ui, Vec2};

/// One colour per library, the same everywhere (map, list, badges): by position in `ModuleData::libs` is `idx + 1`.
pub fn color(i: usize, dark: bool) -> Color32 {
    let h = (i as f32 * 0.137 + 0.08) % 1.0;
    // light theme: darker and more saturated, so a library name stays readable as text on white
    egui::epaint::Hsva::new(h, if dark { 0.55 } else { 0.8 }, if dark { 0.82 } else { 0.55 }, 1.0).into()
}

/// The colour of a function's library (`Func::lib`, 1-based).
pub fn lib_color(lib: u8, dark: bool) -> Color32 {
    color((lib as usize).saturating_sub(1), dark)
}

pub fn runs_bar(ui: &mut Ui, l: &Loaded, runs: &[SdkRun], height: f32, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let end = l.md.funcs.last().map(|f| f.rva + f.size as u64).unwrap_or(1).max(1);
    let start = l.md.funcs.first().map(|f| f.rva).unwrap_or(0);
    let (rect, _) = ui.allocate_exact_size(Vec2::new(ui.available_width(), height), Sense::hover());
    ui.painter().rect_filled(rect, 4.0, p.muted.gamma_multiply(0.25));
    let span = (end - start).max(1) as f32;
    for r in runs {
        let i = l.md.libs.iter().position(|x| *x == r.sdk).map(|k| k + 1).unwrap_or(1);
        for &(lo, hi) in &r.runs {
            let x0 = rect.left() + (lo.saturating_sub(start)) as f32 / span * rect.width();
            let x1 = rect.left() + (hi.saturating_sub(start)) as f32 / span * rect.width();
            let rr = Rect::from_min_max(egui::pos2(x0, rect.top()), egui::pos2(x1.max(x0 + 1.5), rect.bottom()));
            ui.painter().rect_filled(rr, 0.0, lib_color(i as u8, p.dark));
            let resp = ui.interact(rr, ui.id().with(("run", &r.sdk, lo)), Sense::click()).on_hover_text(format!("{} ({}): {} functions. Click to list them and filter the function list.", r.sdk, r.kind, r.members));
            if resp.clicked() {
                acts.push(Action::Lib(LibAct::Select(r.sdk.clone())));
                acts.push(Action::Lib(LibAct::FilterList(r.sdk.clone())));
            }
        }
    }
    ui.painter().rect_stroke(rect, 4.0, Stroke::new(1.0, p.muted), egui::StrokeKind::Inside);
}

/// Spinner / error line for the detect call; true when the runs are ready.
pub fn status(ui: &mut Ui, l: &Loaded, acts: &mut Vec<Action>) -> bool {
    let p = pal(ui.ctx());
    if l.extra.sdk.runs.is_empty() {
        acts.push(Action::LoadSdk);
    }
    match &l.extra.sdk.runs {
        Slot::Ready(_) => true,
        Slot::Loading { .. } => {
            ui.horizontal(|ui| {
                ui.spinner();
                ui.label("Detecting libraries...");
            });
            false
        }
        Slot::Failed(e) => {
            ui.colored_label(p.bad, &e.message);
            false
        }
        Slot::Empty => false,
    }
}
