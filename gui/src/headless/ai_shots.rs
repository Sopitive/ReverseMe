//! `reverseme-gui --ai-shots DIR [--sample MODULE]`: the AI tab offscreen against the real CLI: status,
//! Explain on a function, one chat turn. Run it with a config dir that holds an `ai enable` and a model (XDG_CONFIG_HOME; tests/ai.sh uses a mock server).
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::ai::AiAct;
use crate::app::core::Screen;
use crate::app::slot::Slot;
use crate::app::tabs::TabKind;
use crate::settings::{Settings, ThemeChoice};

pub fn run(out: &std::path::Path, module: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-ai-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-ai-shots").to_string_lossy().into_owned();
    s.font_size = 13.0; s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-ai-shots"), s, (1500, 1000));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.open_path(module.to_string());
    if !h.settle(120, |c| matches!(c.screen, Screen::Main(_))) { println!("FAIL: module did not open"); return 1; }
    let rva = h.core.loaded().and_then(|l| l.md.funcs.iter().find(|f| f.size > 200 && !f.is_lib()).map(|f| f.rva)).unwrap_or(0);
    h.do_actions(vec![Action::Goto(rva), Action::OpenTab(TabKind::Ai)]);
    if !h.settle(60, |c| c.loaded().map(|l| l.extra.ai.status.ready().is_some() && l.extra.ai.models.ready().is_some()).unwrap_or(false)) {
        if let Some(l) = h.core.loaded() {
            let d = |n: &str, f: Option<&crate::rm::RmError>, empty: bool| println!("  {n}: {}", if empty { "not started".to_string() } else { f.map(|e| format!("FAILED {} | {}", e.message, e.detail.lines().take(3).collect::<Vec<_>>().join(" / "))).unwrap_or("loading/ready".into()) });
            let fe = |s: &Slot<serde_json::Value>| if let Slot::Failed(e) = s { Some(e.clone()) } else { None };
            d("status", fe(&l.extra.ai.status).as_ref(), matches!(l.extra.ai.status, Slot::Empty));
            if let Slot::Failed(e) = &l.extra.ai.models { println!("  models: FAILED {} | {}", e.message, e.detail); }
        }
        println!("FAIL: AI status/models did not load"); return 1; }
    let mut fails = 0;
    let model = h.core.loaded().map(|l| l.extra.ai.model.clone()).unwrap_or_default();
    println!("model: {model}");
    h.do_actions(vec![Action::Ai(AiAct::Explain(rva))]);
    if !h.settle(120, |c| c.loaded().map(|l| matches!(l.extra.ai.explain, Slot::Ready(_) | Slot::Failed(_))).unwrap_or(false)) { println!("FAIL: explain never finished"); fails += 1; }
    if let Some(l) = h.core.loaded() { match &l.extra.ai.explain { Slot::Ready(x) => println!("explain: {} ({})", x.name, x.confidence), Slot::Failed(e) => { println!("FAIL explain: {}", e.message); fails += 1; } _ => {} } }
    if let Some(l) = h.core.loaded() { l.extra.ai.input = "Which module is this? please use a tool".into(); }
    h.do_actions(vec![Action::Ai(AiAct::Send)]);
    h.settle(2, |_| false);
    if !h.settle(180, |c| c.loaded().map(|l| !l.extra.ai.busy).unwrap_or(true)) { println!("FAIL: chat never finished"); fails += 1; }
    let n = h.core.loaded().map(|l| l.extra.ai.transcript.len()).unwrap_or(0);
    println!("transcript entries: {n}");
    if n < 3 { fails += 1; println!("FAIL: expected user + reply + tool entries"); }
    h.settle(3, |_| false);
    h.shot(out, "a1-dark-ai");
    h.do_actions(vec![Action::Ai(AiAct::ShowSetup(true))]);
    h.settle(1, |_| false);
    h.shot(out, "a2-dark-ai-setup");
    fails
}
