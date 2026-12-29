use crate::app::crash_watch::CrashWatch;
use egui::Context;

pub fn tabs(ctx: &Context, state: &mut CrashWatch) {
    if state.tabs.is_empty() { return; }
    let mut close = None;
    egui::TopBottomPanel::top("crash_tabs").show(ctx, |ui| {
        egui::ScrollArea::horizontal().show(ui, |ui| ui.horizontal(|ui| {
            if ui.selectable_label(state.active.is_none(), "Workspace").clicked() { state.active = None; }
            for (id, r) in &state.tabs {
                let path = r["dump"].as_str().unwrap_or("Crash report");
                ui.push_id(id, |ui| {
                    if ui.selectable_label(state.active == Some(*id), crate::util::file_name(path)).on_hover_text(path).clicked() {
                        state.active = Some(*id);
                    }
                    if ui.small_button("×").on_hover_text("Close crash report").clicked() { close = Some(*id); }
                });
            }
        }));
    });
    if let Some(id) = close { state.close(id); }
}

pub fn show(ctx: &Context, state: &CrashWatch) {
    let Some((id,r)) = state.tabs.iter().find(|(id,_)| Some(*id)==state.active) else { return };
    egui::CentralPanel::default().show(ctx, |ui| {
        egui::ScrollArea::vertical().id_salt(id).show(ui, |ui| {
            ui.heading("Crash report");
            ui.weak(r["dump"].as_str().unwrap_or_default());
            if r["pending"] == true { ui.spinner(); ui.label("Reading the dump and resolving the faulting function…"); return; }
            if let Some(error) = r["error"].as_str() { ui.label(error); return; }
            ui.separator();
            ui.heading("What happened");
            ui.label(r["summary"].as_str().unwrap_or_default());
            if let Some(s) = r["interpretation"].as_str() { ui.label(s); }
            if let Some(context) = r["execution_context"].as_str() {
                ui.heading("How execution reached the fault");
                ui.label(context);
            }
            if let Some(rows) = r["evidence"].as_array() {
                ui.heading("Fault evidence");
                for row in rows { if let Some(s) = row.as_str() { ui.monospace(s); } }
            }
            if let Some(s) = r["related_case"].as_str() { ui.label(format!("Previously diagnosed case: {s}")); }
            ui.heading("Call stack");
            if let Some(stack) = r["stack"].as_array().filter(|f| !f.is_empty()) {
                for (n, frame) in stack.iter().enumerate() {
                    let site = frame.as_str().unwrap_or_default();
                    let detail = &r["route"][n];
                    ui.horizontal_wrapped(|ui| {
                        ui.monospace(format!("{n:02}  {site}"));
                        if detail["site"].as_str() == Some(site) {
                            if let Some(name) = detail["name"].as_str().filter(|s| !s.is_empty()) { ui.strong(name); }
                            if let Some(src) = detail["source"].as_str() { ui.label(src); }
                        }
                    });
                    if detail["site"].as_str() == Some(site) {
                        if let Some(statement) = detail["caller_statement"].as_str() {
                            ui.label("Statement near the return address");
                            ui.code(statement);
                        }
                        if let Some(role) = detail["role"].as_str().filter(|s| !s.is_empty()) {
                            ui.label(format!("{} · {}", role, detail["clue"].as_str().unwrap_or_default()));
                        }
                    }
                }
            } else { ui.label("No caller frames recovered."); }
            if let Some(note) = r["unwind_note"].as_str() { ui.weak(note); }
            if let Some(code) = r["decompiled"]["function"].as_str() {
                ui.heading("Faulting function");
                for line in r["decompiled"]["mapped"].as_array().into_iter().flatten() {
                    if let Some(s) = line.as_str() { ui.label(format!("Mapped statement: {s}")); }
                }
                ui.code(code);
            } else if let Some(note) = r["decompiled"]["note"].as_str() { ui.heading("Faulting function"); ui.label(note); }
        });
    });
}
