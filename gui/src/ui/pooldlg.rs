//! File > Shared names (pool) dialog (state and jobs in app/pool.rs).
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::pool::{visible, PoolAct, PoolShow, PushTo};
use crate::app::slot::Slot;
use egui::{Context, RichText};

pub fn pool(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut d) = core.dialogs.pool.take() else { return };
    let mut open = true;
    let module = core.loaded().map(|l| l.md.name.clone()).unwrap_or_default();
    let default_dir = core.jobs.be.as_ref().map(|b| b.env.root.join(".reverseme").join("pool").to_string_lossy().into_owned()).unwrap_or_default();
    egui::Window::new("Shared names (pool)").open(&mut open).collapsible(false).resizable(true).default_width(720.0).default_height(520.0)
        .anchor(egui::Align2::CENTER_TOP, [0.0, 60.0]).show(ctx, |ui| {
        let p = super::theme::pal(ui.ctx());
        ui.label(RichText::new("Names travel between binaries as code-hash keys (no code is shared): the next patch, another game on the same engine, \
                                any program linking the same library. A pool is a folder - share it through git or a network drive. \
                                Names for the MSVC runtime, the STL and common libraries (zlib, SQLite, Lua...) come with ReverseMe.").color(p.muted).size(11.5));
        ui.add_space(4.0);
        egui::Grid::new("pool-grid").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
            ui.label("Pool folder:");
            ui.horizontal(|ui| {
                ui.add(egui::TextEdit::singleline(&mut d.folder).desired_width(420.0).hint_text(format!("default: {}", default_dir)));
                if ui.button("Browse...").clicked() {
                    if let Some(f) = rfd::FileDialog::new().set_title("Pool folder").pick_folder() { d.folder = f.to_string_lossy().into_owned(); }
                }
            });
            ui.end_row();
            ui.label("Your name:");
            ui.add(egui::TextEdit::singleline(&mut d.as_name).desired_width(200.0).hint_text("optional, recorded in what you push"));
            ui.end_row();
        });
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Push");
            ui.label(RichText::new(format!("{}'s named functions into the pool", if module.is_empty() { "the module" } else { &module })).color(p.muted));
        });
        ui.horizontal(|ui| {
            ui.label("to");
            ui.selectable_value(&mut d.push_to, PushTo::Folder, "the pool folder");
            ui.selectable_value(&mut d.push_to, PushTo::Team, "my team's pool").on_hover_text("Your team server's private pool (Team menu > Connect first). Never leaves your network.");
        });
        ui.horizontal(|ui| {
            ui.checkbox(&mut d.notes, "with tags and notes");
            ui.checkbox(&mut d.push_fuzzy, "with IR fingerprints").on_hover_text("Lets other builds compiled differently match these names (as guesses).\nFingerprints contain this binary's strings and constants: leave off for a pool you share with people who should not see them.\nThe first time fingerprints this module (minutes; cached).");
            if ui.add_enabled(!d.busy && !module.is_empty(), egui::Button::new("Push")).clicked() { acts.push(Action::Pool(PoolAct::Push)); }
        });
        ui.separator();
        ui.horizontal(|ui| {
            ui.strong("Pull");
            ui.checkbox(&mut d.use_team, "team pool").on_hover_text("Also the private pool on your team server");
            ui.checkbox(&mut d.find_fuzzy, "also fuzzy matches (guesses, shown with ?)").on_hover_text("Matches builds compiled differently by IR fingerprint (the pool needs pushes made with fingerprints).\nThe first time fingerprints this module (minutes; cached).");
            if ui.add_enabled(!d.found.is_loading() && !d.busy && !module.is_empty(), super::widgets::primary(ui.ctx(), "Find names")).clicked() { acts.push(Action::Pool(PoolAct::Find)); }
        });
        match &d.found {
            Slot::Empty => { ui.label(RichText::new("Find names looks every function up in the pool and lists what it would name. Nothing is written until Apply.").color(p.muted).size(11.5)); }
            Slot::Loading { since, .. } => { ui.horizontal(|ui| { ui.spinner(); ui.label(format!("Looking up... {:.0}s", since.elapsed().as_secs_f32())); }); }
            Slot::Failed(e) => { ui.colored_label(p.bad, failure_text(e)); }
            Slot::Ready(f) => {
                ui.label(format!("{} build(s) in the pool: {} exact, {} fuzzy match(es). {} new, {} already named the same, {} named differently, {} ambiguous (left alone).",
                    f.pools, f.exact, f.fuzzy, f.new, f.same, f.differs, f.ambiguous));
                ui.horizontal(|ui| {
                    ui.selectable_value(&mut d.show, PoolShow::New, format!("New ({})", f.new));
                    ui.selectable_value(&mut d.show, PoolShow::Differ, format!("Named differently ({})", f.differs))
                        .on_hover_text("Apply keeps the existing name. Worth a look: in tests most were labels the pool's name improves on.");
                    ui.selectable_value(&mut d.show, PoolShow::All, format!("All ({})", f.rows.len()));
                    ui.add(egui::TextEdit::singleline(&mut d.filter).desired_width(160.0).hint_text("filter"));
                });
                let rows = visible(f, d.show, &d.filter);
                let h = (ui.available_height() - 40.0).max(120.0);
                egui::ScrollArea::vertical().max_height(h).auto_shrink([false, false]).show_rows(ui, 18.0, rows.len(), |ui, range| {
                    for r in &rows[range] {
                        ui.horizontal(|ui| {
                            if ui.add_sized([86.0, 16.0], egui::Link::new(RichText::new(crate::util::hex(r.rva)).monospace())).on_hover_text("Go to the function").clicked() { acts.push(Action::Goto(r.rva)); }
                            ui.add_sized([70.0, 16.0], egui::Label::new(RichText::new(&r.how).color(if r.how == "exact" { p.good } else { p.warn }).size(11.5)));
                            ui.label(RichText::new(&r.name).monospace());
                            if r.differs() { ui.label(RichText::new(format!("(now: {} by {})", r.existing, r.existing_by)).color(p.muted).size(11.5)); }
                            if r.sources > 1 { ui.label(RichText::new(format!("{} builds agree", r.sources)).color(p.muted).size(11.5)); }
                        });
                    }
                });
                ui.horizontal(|ui| {
                    if ui.add_enabled(f.new > 0 && !d.busy, super::widgets::primary(ui.ctx(), &format!("Apply {} new name(s)", f.new)))
                        .on_hover_text("Writes them to the store (by=pool:<source>; exact = confidence med, fuzzy = low). Existing names are never replaced, except a guess under an exact match. Undo with `reverseme pool <module> clear`.")
                        .clicked() { acts.push(Action::Pool(PoolAct::Apply)); }
                });
            }
        }
        if !d.status.is_empty() { ui.label(RichText::new(&d.status).color(p.muted).size(11.5)); }
    });
    if !open || super::dialogs::esc(ctx) { acts.push(Action::Pool(PoolAct::Close)); }
    core.dialogs.pool = Some(d);
}

/// What to say when a pool command fails: the CLI's own first error line, or what to do about an old command line.
fn failure_text(e: &crate::rm::RmError) -> String {
    if e.detail.contains("unknown command 'pool'") {
        return "This reverseme command line has no `pool` verb (it is older than the GUI). Point Settings > Command line at a newer reverseme.".into();
    }
    e.detail.lines().map(|l| l.trim()).find(|l| l.starts_with("[ERROR]")).map(|l| l.trim_start_matches("[ERROR]").trim().to_string())
        .unwrap_or_else(|| e.message.clone())
}
