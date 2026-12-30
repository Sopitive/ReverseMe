//! Team menu, Connect window and status-bar badge (state and jobs in app/team.rs).
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::team::TeamAct;
use egui::{Context, RichText};

pub fn menu(ui: &mut egui::Ui, core: &mut Core, acts: &mut Vec<Action>) {
    let connected = core.team.status.is_some();
    let have_module = matches!(core.screen, crate::app::core::Screen::Main(_));
    ui.menu_button("Team", |ui| {
        if ui.button(if connected { "Team server..." } else { "Connect to a team server..." }).clicked() { acts.push(Action::Team(TeamAct::ShowConnect)); ui.close_menu(); }
        ui.separator();
        if ui.add_enabled(connected && have_module, egui::Button::new("Sync now")).on_hover_text("Send your names, comments and number formats for this module; receive the team's").clicked() { acts.push(Action::Team(TeamAct::Sync)); ui.close_menu(); }
        let mut auto = core.team.auto;
        if ui.add_enabled(connected, egui::Checkbox::new(&mut auto, "Sync every minute")).changed() { acts.push(Action::Team(TeamAct::ToggleAuto)); }
        if ui.add_enabled(connected && have_module, egui::Button::new("Who's online")).clicked() { acts.push(Action::Team(TeamAct::Who)); acts.push(Action::Team(TeamAct::ShowConnect)); ui.close_menu(); }
    });
}

pub fn window(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    if !core.team.connect_open { return; }
    let mut open = true;
    let st = &mut core.team;
    egui::Window::new("Team server").open(&mut open).collapsible(false).resizable(false).default_width(520.0)
        .anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).show(ctx, |ui| {
        let p = super::theme::pal(ui.ctx());
        if let Some(s) = st.status.clone() {
            egui::Grid::new("team-grid").num_columns(2).spacing([12.0, 3.0]).show(ui, |ui| {
                ui.label(RichText::new("Server").color(p.muted)); ui.label(&s.server); ui.end_row();
                ui.label(RichText::new("You").color(p.muted)); ui.label(format!("{} ({})", s.user, if s.role.is_empty() { "?" } else { &s.role })); ui.end_row();
                ui.label(RichText::new("State").color(p.muted));
                ui.colored_label(if s.reachable { p.good } else { p.bad }, if s.reachable { "reachable".to_string() } else { s.error.clone() }); ui.end_row();
                if !st.last_summary.is_empty() { ui.label(RichText::new("Last sync").color(p.muted)); ui.label(&st.last_summary); ui.end_row(); }
                if !st.online.is_empty() { ui.label(RichText::new("Online").color(p.muted)); ui.label(st.online.join(", ")); ui.end_row(); }
            });
            ui.separator();
            ui.label(RichText::new("Connect to a different server or as someone else:").color(p.muted).size(11.5));
        } else {
            ui.label(RichText::new("Share names, comments and number formats with your team. Your administrator runs the team server on your network and gives you a token.").color(p.muted).size(11.5));
        }
        egui::Grid::new("team-connect").num_columns(2).spacing([8.0, 4.0]).show(ui, |ui| {
            ui.label("Server:"); ui.add(egui::TextEdit::singleline(&mut st.server).desired_width(320.0).hint_text("http://re-team.example.corp:7778")); ui.end_row();
            ui.label("Token:"); ui.add(egui::TextEdit::singleline(&mut st.token).desired_width(320.0).password(true).hint_text("rmt_...")); ui.end_row();
        });
        ui.horizontal(|ui| {
            if ui.add_enabled(!st.busy, super::widgets::primary(ui.ctx(), "Connect")).clicked() { acts.push(Action::Team(TeamAct::Connect)); }
            if st.busy { ui.spinner(); }
        });
        if !st.message.is_empty() { ui.colored_label(if st.message_bad { p.bad } else { p.good }, &st.message); }
    });
    if !open { acts.push(Action::Team(TeamAct::CloseConnect)); }
}

pub fn badge(ui: &mut egui::Ui, core: &Core, acts: &mut Vec<Action>) {
    let Some(s) = core.team.status.as_ref() else { return };
    let p = super::theme::pal(ui.ctx());
    let when = core.team.last_sync.map(|t| { let s = t.elapsed().as_secs(); if s < 60 { format!("{s}s ago") } else { format!("{} min ago", s / 60) } });
    let text = match (&when, core.team.online.len()) {
        (Some(w), n) if n > 1 => format!("Team: synced {w}, {n} online"),
        (Some(w), _) => format!("Team: synced {w}"),
        (None, _) => "Team".to_string(),
    };
    let col = if !s.reachable || core.team.message_bad { p.bad } else { p.good };
    let tip = format!("{} as {}\n{}\nClick for the team server window.", s.server, s.user, if core.team.last_summary.is_empty() { "Not synced yet." } else { &core.team.last_summary });
    if super::widgets::badge(ui, &text, col).interact(egui::Sense::click()).on_hover_text(tip).clicked() { acts.push(Action::Team(TeamAct::ShowConnect)); }
}
