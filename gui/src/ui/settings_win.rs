//! Settings and the guided "locate reverseme" dialog. Every option lives here, none in env vars.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::Core;
use crate::settings::{StoreMode, ThemeChoice};
use egui::{Context, RichText};

fn path_row(ui: &mut egui::Ui, label: &str, v: &mut String, folder: bool) {
    ui.horizontal(|ui| {
        ui.label(label);
        ui.add(egui::TextEdit::singleline(v).desired_width(380.0));
        if ui.button("Browse...").clicked() {
            let pick = if folder { rfd::FileDialog::new().pick_folder() } else { rfd::FileDialog::new().pick_file() };
            if let Some(p) = pick {
                *v = p.to_string_lossy().into_owned();
            }
        }
    });
}

pub fn settings(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let mut open = core.dialogs.settings;
    egui::Window::new("Settings").open(&mut open).default_width(640.0).show(ctx, |ui| {
        let p = pal(ui.ctx());
        let s = &mut core.settings;
        ui.label(RichText::new("ReverseMe command line").strong());
        path_row(ui, "Program", &mut s.reverseme_path, false);
        ui.label(RichText::new(if core.cli_version.is_empty() { "Not found yet. Leave empty to search next to this program, in the repo build and on PATH.".to_string() } else { format!("In use: {}", core.cli_version) }).color(if core.cli_version.is_empty() { p.bad } else { p.good }));
        ui.separator();
        ui.label(RichText::new("Where your names and notes are saved").strong());
        ui.horizontal(|ui| {
            ui.radio_value(&mut s.store_mode, StoreMode::Real, "The project store").on_hover_text("Names are kept with the project and shown by every ReverseMe command");
            ui.radio_value(&mut s.store_mode, StoreMode::Scratch, "A scratch folder").on_hover_text("Safe to experiment: your real names are not touched");
        });
        if s.store_mode == StoreMode::Scratch {
            path_row(ui, "Scratch folder", &mut s.scratch_dir, true);
        }
        path_row(ui, "Project folder", &mut s.project_dir, true);
        ui.label(RichText::new("The project folder holds the list of files. Names and saved analysis are shared with the command line (the .reverseme folder nearest the engine), unless you choose another project folder here.").color(p.muted));
        ui.separator();
        ui.label(RichText::new("External tools (optional)").strong());
        ui.label(RichText::new("Only needed for File > Import from a Ghidra project, or an IDA import with idalib. The built-in IDA reader needs neither. Takes effect after a restart.").color(p.muted));
        path_row(ui, "Ghidra folder", &mut s.ghidra_home, true);
        path_row(ui, "IDA folder", &mut s.ida_dir, true);
        path_row(ui, "IDA Python", &mut s.ida_python, false);
        ui.separator();
        ui.label(RichText::new("Look").strong());
        ui.horizontal(|ui| {
            ui.radio_value(&mut s.theme, ThemeChoice::System, "Follow system");
            ui.radio_value(&mut s.theme, ThemeChoice::Light, "Light");
            ui.radio_value(&mut s.theme, ThemeChoice::Dark, "Dark");
        });
        ui.add(egui::Slider::new(&mut s.font_size, 9.0..=30.0).text("Text size"));
        ui.checkbox(&mut s.high_contrast, "Increase contrast");
        if ui.button("Themes, colours and corners...").clicked() { core.dialogs.look = true; }
        ui.separator();
        ui.label(RichText::new("Keys").strong());
        ui.horizontal(|ui| {
            use crate::settings::Keymap;
            ui.radio_value(&mut s.keymap, Keymap::ReverseMe, "ReverseMe");
            ui.radio_value(&mut s.keymap, Keymap::Ida, "IDA Pro");
            ui.radio_value(&mut s.keymap, Keymap::Ghidra, "Ghidra");
        });
        ui.label(RichText::new(crate::ui::keys::summary(s.keymap)).color(p.muted));
        for (label, key, kinds) in [("Ctrl+C in the disassembly copies", 0, crate::app::copy::ASM), ("Ctrl+C in the C code copies", 1, crate::app::copy::CODE)] {
            let cur = if key == 0 { s.copy_default_asm.clone() } else { s.copy_default_code.clone() };
            let shown = crate::app::copy::CopyKind::from_key(&cur).map(|k| k.label()).unwrap_or_else(|| "Copy".into());
            ui.horizontal(|ui| {
                ui.label(label);
                egui::ComboBox::from_id_salt(("copydef", key)).width(380.0).selected_text(shown).show_ui(ui, |ui| {
                    for k in kinds {
                        if ui.selectable_label(k.key() == cur, k.label()).clicked() {
                            if key == 0 { s.copy_default_asm = k.key(); } else { s.copy_default_code = k.key(); }
                        }
                    }
                });
            });
        }
        ui.add(egui::Slider::new(&mut s.call_timeout_secs, 20..=3600).text("Give up on a command after (seconds)"));
        ui.horizontal(|ui| {
            ui.checkbox(&mut s.show_right, "Side panels");
            ui.checkbox(&mut s.show_bottom, "Console");
            ui.checkbox(&mut s.reopen_last, "Reopen the last file at start");
        });
        ui.separator();
        if ui.add(super::widgets::primary(ui.ctx(), "Apply")).on_hover_text("Restarts the background ReverseMe server with these settings").clicked() {
            acts.push(Action::ApplySettings);
        }
    });
    core.dialogs.settings = open;
}

pub fn locate(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    if !core.dialogs.locate {
        return;
    }
    let mut keep = true;
    egui::Window::new("Where is ReverseMe?").collapsible(false).anchor(egui::Align2::CENTER_CENTER, [0.0, 0.0]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.label("This app is a friendly face for the ReverseMe command line, and needs to know where it is.");
        ui.label(RichText::new("I looked here:").color(p.muted));
        for (why, path) in crate::rm::locate::candidates(&core.settings.reverseme_path).into_iter().take(6) {
            ui.label(RichText::new(format!("  {}   ({})", path.display(), why)).monospace().size(11.0).color(p.muted));
        }
        ui.add_space(6.0);
        path_row(ui, "Program", &mut core.settings.reverseme_path, false);
        ui.horizontal(|ui| {
            if ui.button("Use this").clicked() {
                acts.push(Action::ApplySettings);
            }
            if ui.button("Not now").clicked() {
                keep = false;
            }
        });
        ui.label(RichText::new("Don't have it? Build it with ./build.sh in the reverseme folder, or download a release.").color(p.muted));
    });
    core.dialogs.locate = keep && core.jobs.be.is_none();
}
