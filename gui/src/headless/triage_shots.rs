//! `reverseme-gui --triage-shots DIR [--sample MODULE]`: offscreen screenshots of the Triage tab (dark and light)
//! against the real CLI; never opens a window.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::Screen;
use crate::app::slot::Slot;
use crate::app::tabs::TabKind;
use crate::settings::{Settings, ThemeChoice};

pub fn run(out: &std::path::Path, module: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut fails = 0;
    for (theme, tag) in [(ThemeChoice::Dark, "dark"), (ThemeChoice::Light, "light")] {
        let mut s = Settings::default();
        s.project_dir = base.join("proj-triage-shots").to_string_lossy().into_owned();
        s.scratch_dir = base.join("annot-triage-shots").to_string_lossy().into_owned();
        s.font_size = 13.0;
        s.reverseme_path = exe.to_string();
        let mut h = Harness::new(base.join(format!("cfg-triage-shots-{tag}")), s, (1500, 2100));
        h.core.settings.theme = theme;
        h.core.open_path(module.to_string());
        if !h.settle(120, |c| matches!(c.screen, Screen::Main(_))) { println!("FAIL: module did not open"); return 1; }
        h.do_actions(vec![Action::OpenTab(TabKind::Triage)]);
        h.settle(5, |_| false);
        if !h.settle(120, |c| c.loaded().map(|l| matches!(l.extra.triage, Slot::Ready(_) | Slot::Failed(_))).unwrap_or(false)) { println!("FAIL ({tag}): triage never finished"); fails += 1; continue; }
        if let Some(l) = h.core.loaded() { if let Slot::Failed(e) = &l.extra.triage { println!("FAIL ({tag}): {e}"); fails += 1; } }
        h.settle(2, |_| false);
        h.shot(out, &format!("t1-{tag}-triage"));
        if tag == "dark" {
            use crate::app::yara::YaraAct;
            let rules = std::env::var("RM_TRIAGE_SHOT_RULES").unwrap_or_default();
            if !rules.is_empty() {
                h.do_actions(vec![Action::Yara(YaraAct::ScanWith(rules))]);
                if !h.settle(120, |c| c.loaded().map(|l| matches!(l.extra.yara_scan, Slot::Ready(_) | Slot::Failed(_))).unwrap_or(false)) { println!("FAIL: yara scan never finished"); fails += 1; }
                if let Some(l) = h.core.loaded() { match &l.extra.yara_scan { Slot::Ready(j) => println!("yara scan: {} rule(s) matched", j["files"][0]["matches"].as_array().map(|a| a.len()).unwrap_or(0)), Slot::Failed(e) => { println!("FAIL: yara scan: {e}"); fails += 1; } _ => {} } }
            }
            h.do_actions(vec![Action::Yara(YaraAct::Gen(vec![]))]);
            if !h.settle(180, |c| c.loaded().map(|l| matches!(l.extra.yara_gen.rule, Slot::Ready(_) | Slot::Failed(_))).unwrap_or(false)) { println!("FAIL: yara gen never finished"); fails += 1; }
            if let Some(l) = h.core.loaded() { if let Slot::Failed(e) = &l.extra.yara_gen.rule { println!("FAIL: yara gen: {e}"); fails += 1; } }
            h.settle(2, |_| false);
            h.shot(out, "t2-dark-yara-rule");
            h.do_actions(vec![Action::Yara(YaraAct::Close)]);
        }
    }
    if fails == 0 { println!("ok: triage shots in {}", out.display()); }
    fails
}
