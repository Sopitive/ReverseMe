//! The AI tab: the opt-in screen, the provider setup, the model picker, Explain for the current function, and the agent
//! chat (state and jobs in app/ai.rs).
use super::theme::pal;
use super::widgets;
use crate::app::action::Action;
use crate::app::ai::{AiAct, Entry};
use crate::app::core::Loaded;
use crate::app::slot::Slot;
use egui::{RichText, Ui};

pub fn show(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    if matches!(l.extra.ai.status, Slot::Empty) { acts.push(Action::Ai(AiAct::Load)); }
    let st = l.extra.ai.status.ready().cloned();
    ui.add_space(6.0);
    ui.horizontal(|ui| {
        ui.label(RichText::new("AI").size(22.0).family(super::theme::medium()).color(p.text_strong));
        ui.label(RichText::new("explain, name and question this binary with the model you choose").color(p.muted));
    });
    ui.add_space(6.0);
    let Some(st) = st else { ui.horizontal(|ui| { ui.spinner(); ui.label("Checking..."); }); return };
    if st["policy_allows"].as_bool() == Some(false) {
        ui.colored_label(p.warn, format!("AI is turned off on this computer by your administrator: {}", st["policy"].as_str().unwrap_or("")));
        return;
    }
    if st["enabled"].as_bool() != Some(true) {
        widgets::card(&p).show(ui, |ui| {
            ui.set_max_width(620.0);
            ui.strong("AI features are off");
            ui.label("When you turn them on, the code you ask about is sent to the model you choose: a function's decompiled C and its facts for Explain; for chat, your messages and the output of the analysis tools the model asks for.");
            ui.label("Use Claude with your own API key, or a model on this computer (Ollama, llama.cpp, LM Studio...), in which case nothing leaves it. ReverseMe has no server in between.");
            ui.label(RichText::new("Administrators can turn AI off for every user with a policy file.").small().color(p.faint));
            ui.add_space(6.0);
            if ui.add(widgets::primary(ui.ctx(), "Turn on AI")).clicked() { acts.push(Action::Ai(AiAct::Enable(true))); }
        });
        return;
    }
    if l.extra.ai.setup || st["ready"].as_bool() == Some(false) {
        setup(ui, l, &st, acts);
        return;
    }
    // model + where it runs
    ui.horizontal(|ui| {
        ui.label("Model");
        let models = l.extra.ai.models.ready().cloned().unwrap_or_default();
        let cur = models.iter().find(|m| m.id == l.extra.ai.model).map(|m| m.label.clone()).unwrap_or_else(|| l.extra.ai.model.clone());
        egui::ComboBox::from_id_salt("ai_model").selected_text(cur).width(220.0).show_ui(ui, |ui| {
            for m in &models {
                let t = match m.price { Some((i, o)) => format!("{}   ${i} in / ${o} out per million tokens", m.label), None => m.label.clone() };
                ui.selectable_value(&mut l.extra.ai.model, m.id.clone(), t).on_hover_text(&m.note);
            }
        });
        let here = st["local"].as_bool() == Some(true);
        let place = if here { "on this computer".to_string() } else { st["endpoint"].as_str().unwrap_or("").trim_start_matches("https://").to_string() };
        ui.label(RichText::new(place).color(if here { p.good } else { p.muted }));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| {
            if ui.button("Set up...").on_hover_text("Provider, endpoint and API key").clicked() { acts.push(Action::Ai(AiAct::ShowSetup(true))); }
            if ui.button("Turn off AI").clicked() { acts.push(Action::Ai(AiAct::Enable(false))); }
        });
    });
    ui.separator();
    // explain the current function
    if let Some(rva) = l.current {
        ui.horizontal(|ui| {
            ui.strong(format!("Current function: {}", l.md.name_of(rva)));
            if ui.add_enabled(!l.extra.ai.explain.is_loading(), widgets::primary(ui.ctx(), "Explain with AI")).clicked() { acts.push(Action::Ai(AiAct::Explain(rva))); }
            if ui.button("Preview what is sent").clicked() { acts.push(Action::Ai(AiAct::Preview(rva))); }
        });
    }
    if let Some(pv) = l.extra.ai.preview.clone() {
        egui::CollapsingHeader::new("What Explain would send (nothing has been sent)").default_open(true).show(ui, |ui| {
            egui::ScrollArea::vertical().max_height(220.0).id_salt("ai_prev").show(ui, |ui| { ui.add(egui::Label::new(RichText::new(pv).monospace().size(11.5)).wrap()); });
        });
    }
    match &l.extra.ai.explain {
        Slot::Loading { .. } => { ui.horizontal(|ui| { ui.spinner(); ui.label("Asking the model..."); }); }
        Slot::Failed(e) => { ui.colored_label(p.bad, e.message.clone()); }
        Slot::Ready(x) => {
            let x = x.clone();
            widgets::card(&p).show(ui, |ui| {
                ui.set_width(ui.available_width());
                ui.horizontal(|ui| {
                    ui.label(RichText::new(&x.name).monospace().strong().size(15.0));
                    widgets::badge(ui, &format!("confidence {}", x.confidence), if x.confidence == "high" { p.good } else if x.confidence == "medium" { p.accent } else { p.warn });
                    ui.label(RichText::new(cost(x.tokens, x.usd)).color(p.faint));
                    if ui.button("Use this name").on_hover_text("Renames the function (you can undo with Ctrl+Z)").clicked() { acts.push(Action::Ai(AiAct::UseName(x.rva, x.name.clone()))); }
                });
                ui.add(egui::Label::new(&x.summary).wrap());
                if !x.variables.is_empty() {
                    ui.add_space(4.0); ui.label(RichText::new("Suggested variable names").color(p.muted));
                    for (o, n, why) in &x.variables { ui.label(RichText::new(format!("  {o} → {n}   {why}")).monospace().size(12.0)); }
                }
                if !x.tags.is_empty() { ui.label(RichText::new(format!("tags: {}", x.tags.join(", "))).color(p.faint)); }
            });
        }
        Slot::Empty => {}
    }
    ui.separator();
    // chat
    ui.horizontal(|ui| {
        ui.strong("Ask about this binary");
        ui.label(RichText::new("The model calls ReverseMe's analysis tools (decompile, xrefs, strings, SQL...); their output is sent to it.").color(p.faint).size(11.5));
        ui.with_layout(egui::Layout::right_to_left(egui::Align::Center), |ui| { if ui.button("New chat").clicked() { acts.push(Action::Ai(AiAct::NewChat)); } });
    });
    let h = (ui.available_height() - 70.0).max(160.0);
    egui::ScrollArea::vertical().max_height(h).stick_to_bottom(true).auto_shrink([false, false]).id_salt("ai_chat").show(ui, |ui| {
        for e in &l.extra.ai.transcript {
            match e {
                Entry::User(t) => { ui.add_space(6.0); ui.label(RichText::new(format!("You: {t}")).strong().color(p.text_strong)); }
                Entry::Text(t) => { ui.add(egui::Label::new(RichText::new(t)).wrap()); }
                Entry::Thinking(t) => { ui.add(egui::Label::new(RichText::new(t).italics().color(p.faint).size(12.0)).wrap()); }
                Entry::ToolCall(n, a) => { ui.label(RichText::new(format!("→ {n} {}", a.chars().take(160).collect::<String>())).monospace().size(11.5).color(p.accent)); }
                Entry::ToolResult(n, t, err, chars) => {
                    egui::CollapsingHeader::new(RichText::new(format!("  {n}: {} characters sent{}", chars, if *err { " (error)" } else { "" })).size(11.5).color(if *err { p.warn } else { p.muted }))
                        .id_salt((n, chars, t.len())).show(ui, |ui| { ui.add(egui::Label::new(RichText::new(t).monospace().size(11.0)).wrap()); });
                }
                Entry::Usage(i, o, usd) => { ui.label(RichText::new(cost(i + o, *usd)).size(11.0).color(p.faint)); }
                Entry::Error(t) => { ui.colored_label(p.bad, t); }
            }
        }
        if l.extra.ai.busy { ui.horizontal(|ui| { ui.spinner(); ui.label("Working: the model is reading the binary..."); }); }
    });
    ui.horizontal(|ui| {
        let r = ui.add(egui::TextEdit::singleline(&mut l.extra.ai.input).desired_width(ui.available_width() - 90.0).hint_text("e.g. What does the function at the cursor do with the network?  Which functions read the config file?"));
        let enter = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        if (ui.add_enabled(!l.extra.ai.busy, widgets::primary(ui.ctx(), "Send")).clicked() || enter) && !l.extra.ai.busy { acts.push(Action::Ai(AiAct::Send)); }
    });
}

fn cost(tokens: f64, usd: Option<f64>) -> String {
    match usd { Some(u) if u > 0.0 => format!("{tokens:.0} tokens \u{00B7} ${u:.4}"), _ => format!("{tokens:.0} tokens") }
}

/// Provider, endpoint, model and key. The key goes to `reverseme ai key` on its standard input and is stored by the CLI.
fn setup(ui: &mut Ui, l: &mut Loaded, st: &serde_json::Value, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let ready = st["ready"].as_bool() == Some(true);
    let ai = &mut l.extra.ai;
    widgets::card(&p).show(ui, |ui| {
        ui.set_max_width(620.0);
        ui.strong("Choose the model");
        ui.add_space(4.0);
        ui.radio_value(&mut ai.form_local, false, "Claude, with my Anthropic API key");
        ui.radio_value(&mut ai.form_local, true, "Another endpoint: a model on this computer, or any OpenAI-compatible service");
        ui.add_space(6.0);
        egui::Grid::new("ai-setup").num_columns(2).spacing([10.0, 6.0]).show(ui, |ui| {
            if ai.form_local {
                ui.label("Address");
                ui.add(egui::TextEdit::singleline(&mut ai.form_url).desired_width(400.0).hint_text("http://127.0.0.1:11434/v1  (Ollama)"));
                ui.end_row();
                ui.label("Model");
                ui.add(egui::TextEdit::singleline(&mut ai.form_model).desired_width(400.0).hint_text("the name the server knows, e.g. qwen3-coder:30b"));
                ui.end_row();
            }
            ui.label("API key");
            let from = st["key_from"].as_str().unwrap_or("");
            let hint = if !from.is_empty() && ready { format!("set ({from}); leave empty to keep it") } else if ai.form_local { "only if the service needs one".into() } else { "sk-ant-...  from platform.claude.com".into() };
            ui.add(egui::TextEdit::singleline(&mut ai.form_key).password(true).desired_width(400.0).hint_text(hint));
            ui.end_row();
        });
        if !ai.form_local { ui.label(RichText::new("The key is saved on this computer, readable only by you. $ANTHROPIC_API_KEY is used when it is set.").small().color(p.muted)); }
        let msg = if ai.form_msg.is_empty() && !ready { st["problem"].as_str().unwrap_or("").to_string() } else { ai.form_msg.clone() };
        if !msg.is_empty() { ui.add(egui::Label::new(RichText::new(msg).color(p.warn)).wrap()); }
        ui.add_space(6.0);
        ui.horizontal(|ui| {
            if ui.add(widgets::primary(ui.ctx(), "Save")).clicked() { acts.push(Action::Ai(AiAct::SaveSetup)); }
            if ready && ui.button("Cancel").clicked() { acts.push(Action::Ai(AiAct::ShowSetup(false))); }
            if !ready && ui.button("Turn off AI").clicked() { acts.push(Action::Ai(AiAct::Enable(false))); }
        });
    });
}
