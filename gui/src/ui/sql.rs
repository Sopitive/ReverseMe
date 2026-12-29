//! SQL console: run queries over the whole analysis, with examples and saved queries.
use super::{tables, theme::pal};
use crate::app::action::Action;
use crate::app::extra::SqlState;
use crate::settings::Settings;
use egui::{RichText, Ui};

pub const EXAMPLES: &[(&str, &str)] = &[
    ("Biggest functions", "SELECT display, size FROM functions ORDER BY size DESC LIMIT 30"),
    ("Unnamed functions with many callers", "SELECT f.display, count(*) AS callers FROM xrefs x JOIN functions f ON f.rva=x.dst WHERE f.name IS NULL AND x.kind='call' GROUP BY f.rva ORDER BY 2 DESC LIMIT 30"),
    ("Strings mentioning 'error'", "SELECT rva, text FROM strings WHERE text LIKE '%error%' LIMIT 100"),
    ("Most-used imports", "SELECT import, count(*) AS uses FROM import_refs GROUP BY import ORDER BY 2 DESC LIMIT 30"),
    ("Functions that write a global", "SELECT g.rva, g.name, count(*) AS writes FROM globals g JOIN xrefs x ON x.dst=g.rva AND x.kind='data_write' GROUP BY g.rva ORDER BY writes DESC LIMIT 30"),
    ("Classes with the most subclasses", "SELECT name, n_derived FROM classes ORDER BY n_derived DESC LIMIT 20"),
    ("Where do names come from?", "SELECT by, count(*) AS n FROM names GROUP BY by ORDER BY n DESC"),
    ("All tables", "SELECT name FROM sqlite_master WHERE type IN ('table','view') ORDER BY name"),
];

pub fn show(ui: &mut Ui, s: &mut SqlState, settings: &mut Settings, image_base: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    ui.horizontal(|ui| {
        ui.label(RichText::new("SQL").heading());
        ui.label(RichText::new("Ask questions about the whole program. Read-only. Ctrl+Enter runs.").color(p.muted));
    });
    let r = ui.add(egui::TextEdit::multiline(&mut s.text).code_editor().desired_rows(4).desired_width(f32::INFINITY).hint_text("SELECT display, size FROM functions ORDER BY size DESC LIMIT 20"));
    let run_key = r.has_focus() && ui.input(|i| i.modifiers.command && i.key_pressed(egui::Key::Enter));
    ui.horizontal_wrapped(|ui| {
        if ui.button("Run").on_hover_text("Ctrl+Enter").clicked() || run_key {
            acts.push(Action::RunSql);
        }
        egui::ComboBox::from_id_salt("sqlex").selected_text("Examples").show_ui(ui, |ui| {
            for (n, q) in EXAMPLES {
                if ui.selectable_label(false, *n).clicked() {
                    s.text = q.to_string();
                }
            }
        });
        egui::ComboBox::from_id_salt("sqlsaved").selected_text("Saved queries").show_ui(ui, |ui| {
            for (n, q) in settings.saved_queries.clone() {
                if ui.selectable_label(false, &n).on_hover_text(&q).clicked() {
                    s.text = q;
                }
            }
            if settings.saved_queries.is_empty() {
                ui.label("none yet");
            }
        });
        ui.add(egui::TextEdit::singleline(&mut s.save_name).hint_text("name").desired_width(110.0));
        if ui.button("Save").on_hover_text("Keep this query under that name").clicked() && !s.save_name.trim().is_empty() {
            settings.saved_queries.retain(|(n, _)| n != s.save_name.trim());
            settings.saved_queries.push((s.save_name.trim().to_string(), s.text.clone()));
            acts.push(Action::SaveSettings);
        }
        egui::ComboBox::from_id_salt("sqlhist").selected_text("History").show_ui(ui, |ui| {
            for q in s.history.iter().rev().take(20) {
                if ui.selectable_label(false, q.lines().next().unwrap_or("")).clicked() {
                    s.text = q.clone();
                }
            }
        });
    });
    ui.horizontal(|ui| {
        ui.add(egui::TextEdit::singleline(&mut s.ts.filter).hint_text("Filter results").desired_width(200.0));
        if let crate::app::slot::Slot::Ready(t) = &s.ts.data {
            ui.label(RichText::new(format!("{} rows in {} ms", t.rows.len(), s.elapsed_ms)).color(p.muted));
            if ui.button("Copy results").clicked() {
                acts.push(Action::Copy(t.to_tsv()));
            }
        }
    });
    ui.separator();
    tables::show_body(ui, None, &mut s.ts, image_base, acts);
}
