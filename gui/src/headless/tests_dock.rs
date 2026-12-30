//! Docking driven with the pointer: drag a tab, close and show panels, two functions side by side, the saved layout.
use super::fixture::{self, FN_RVA, HELPER_RVA};
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::FnMode;
use crate::app::tabs::TabKind;
use crate::settings::Settings;
use crate::ui::dock::{Dock, Pane};
use egui::{pos2, vec2, Key, Modifiers, Pos2, Rect};
use egui_dock::Node;

const INFO: Pane = Pane::Side(crate::ui::side::SideTab::Info);
fn harness() -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let dir = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join("dock");
    s.project_dir = dir.join("proj").to_string_lossy().into_owned();
    s.scratch_dir = dir.join("annot").to_string_lossy().into_owned();
    let mut h = Harness::new(dir.join("cfg"), s, (1500, 850));
    fixture::install(&mut h, FnMode::Code);
    h.core.dialogs.locate = false;
    h.core.settings.show_left = true;
    h.core.settings.show_right = true;
    h.core.settings.show_bottom = true;
    for _ in 0..4 { h.frame(); }
    h
}
fn dock(h: &mut Harness) -> &mut Dock { let m = h.core.loaded().unwrap().md.name.clone(); h.mem.docks.of(&m) }
fn leaf(h: &mut Harness, p: Pane) -> Rect {
    let d = dock(h);
    let (s, n, _) = d.state.find_tab(&p).unwrap_or_else(|| panic!("{p:?} is not shown"));
    match &d.state[s][n] { Node::Leaf { rect, .. } => *rect, _ => unreachable!() }
}
fn tab(h: &mut Harness, p: Pane) -> Pos2 { leaf(h, p).min + vec2(22.0, 12.0) }
fn shot(h: &mut Harness, name: &str) { if let Some(d) = std::env::var_os("RM_SHOT_DIR") { h.shot(std::path::Path::new(&d), name); } }

#[test]
fn a_tab_is_dragged_onto_another_group_and_the_layout_is_kept() {
    let mut h = harness();
    shot(&mut h, "dock-first");
    assert!(h.core.settings.layout.is_empty());
    let (from, to) = (tab(&mut h, Pane::Functions), leaf(&mut h, INFO).center());
    h.mouse_down(from);
    for i in 1..=8 { h.pointer_move(from + (to - from) * (i as f32 / 8.0)); }
    h.frame();
    shot(&mut h, "dock-dragging");
    h.mouse_up(to);
    h.frame();
    assert_eq!(leaf(&mut h, Pane::Functions), leaf(&mut h, INFO), "stacked: {}", dock(&mut h).shape());
    assert!(!h.core.settings.layout.is_empty(), "kept for the next start");
    // a new window with these settings starts like this
    let layout = h.core.settings.layout.clone();
    let shape = dock(&mut h).shape();
    let mut again = harness();
    again.core.settings.layout = layout;
    again.mem = Default::default();
    again.frame();
    assert_eq!(dock(&mut again).shape(), shape);
    // and "Reset window layout" is what an empty setting does
    again.core.settings.layout.clear();
    again.frame();
    assert_ne!(dock(&mut again).shape(), shape);
}

#[test]
fn a_border_is_dragged() {
    let mut h = harness();
    let r = leaf(&mut h, Pane::Functions);
    let a = pos2(r.right() + 0.5, r.center().y);
    h.drag(a, a + vec2(90.0, 0.0));
    h.frame();
    let w = leaf(&mut h, Pane::Functions).width() - r.width();
    assert!((60.0..=110.0).contains(&w), "wider by {w}");
    assert!(!h.core.settings.layout.is_empty());
}

#[test]
fn clicking_in_the_code_or_opening_functions_is_no_rearrangement() {
    let mut h = harness();
    let c = leaf(&mut h, Pane::Doc(TabKind::Function(FN_RVA))).center();
    h.click(c);
    h.do_actions(vec![Action::Goto(HELPER_RVA)]);
    h.frame();
    h.click(c);
    h.frame();
    assert!(h.core.settings.layout.is_empty());
}

#[test]
fn two_functions_side_by_side_and_the_clicked_one_is_active() {
    let mut h = harness();
    h.do_actions(vec![Action::OpenBeside(HELPER_RVA)]);
    h.frame();
    let (a, b) = (Pane::Doc(TabKind::Function(FN_RVA)), Pane::Doc(TabKind::Function(HELPER_RVA)));
    for _ in 0..3 { h.frame(); }
    shot(&mut h, "dock-side-by-side");
    assert_eq!(h.core.loaded().unwrap().in_view.len(), 2);
    for (p, rva) in [(a, FN_RVA), (b, HELPER_RVA), (a, FN_RVA)] {
        let c = leaf(&mut h, p).center();
        h.click(c);
        h.frame();
        let l = h.core.loaded().unwrap();
        assert_eq!((l.tabs[l.active], l.current), (TabKind::Function(rva), Some(rva)));
    }
    // each shows its own text
    let doc = |h: &mut Harness, r: u64| h.core.loaded().unwrap().fns.get(&r).is_some();
    assert!(doc(&mut h, FN_RVA) && doc(&mut h, HELPER_RVA));
}

#[test]
fn the_hex_editor_sits_beside_the_code_and_takes_the_keys_only_when_clicked() {
    let mut h = harness();
    let f = dirs::cache_dir().unwrap().join("reverseme-gui2").join("unit-tests").join("dock").join("x.bin");
    std::fs::create_dir_all(f.parent().unwrap()).unwrap();
    std::fs::write(&f, (0..=255u8).collect::<Vec<_>>()).unwrap();
    h.do_actions(vec![Action::HexEd(crate::app::hexed::HexAct::Open(f))]);
    for _ in 0..2 { h.frame(); }
    let code = Pane::Doc(TabKind::Function(FN_RVA));
    assert!(h.core.hexed.focused && h.core.loaded().unwrap().in_view.is_empty(), "opened in front of the code");
    dock(&mut h).put(Pane::HexEd, code, Some(egui_dock::Split::Below));
    for _ in 0..3 { h.frame(); }
    let g = h.core.hexed.file().unwrap().geo;
    h.click(pos2(g.x + (crate::app::hexed::Geometry::hex_col(4) + 1.0) * g.cw, g.y + g.rh * 0.5));
    for c in ["7", "f"] { h.pending.push(egui::Event::Text(c.into())); h.frame(); }
    h.key(Key::G, Modifiers::NONE);
    shot(&mut h, "dock-hex-below");
    assert!(h.core.hexed.file().unwrap().doc.data()[4] == 0x7F && h.core.dialogs.goto.is_none());
    let c = leaf(&mut h, code).center();
    h.click(c);
    h.frame();
    assert!(!h.core.hexed.focused);
    h.key(Key::G, Modifiers::NONE);
    assert!(h.core.dialogs.goto.is_some(), "the module view's keys are back");
}

#[test]
fn panels_close_and_come_back_and_focus_mode_clears_the_window() {
    let mut h = harness();
    let shape = dock(&mut h).shape();
    h.core.settings.show_bottom = false;
    h.frame();
    assert!(!dock(&mut h).has(Pane::Console));
    h.core.settings.show_bottom = true;
    h.frame();
    assert_eq!(dock(&mut h).shape(), shape);
    h.key(Key::F11, Modifiers::NONE);
    h.frame();
    assert_eq!(dock(&mut h).shape(), "[D];");
    h.key(Key::F11, Modifiers::NONE);
    h.frame();
    assert_eq!(dock(&mut h).shape(), shape);
}

#[test]
fn side_panels_are_chosen_and_placed_one_by_one() {
    use crate::ui::side::SideTab;
    let mut h = harness();
    let xrefs = Pane::Side(SideTab::Xrefs);
    // drag Xrefs under the code
    let g = leaf(&mut h, INFO);
    dock(&mut h).bring(xrefs);
    h.frame();
    dock(&mut h).put(xrefs, Pane::Doc(TabKind::Function(FN_RVA)), Some(egui_dock::Split::Below));
    dock(&mut h).put(Pane::Side(SideTab::Calls), INFO, Some(egui_dock::Split::Below));
    for _ in 0..3 { h.frame(); }
    assert!(leaf(&mut h, xrefs).top() > leaf(&mut h, Pane::Doc(TabKind::Function(FN_RVA))).top() && leaf(&mut h, INFO).left() == g.left());
    shot(&mut h, "dock-side-panels");
    // one off, the others stay; the last one off is the group off, and it is the one that comes back
    h.core.settings.set_side(SideTab::Notes, false);
    h.frame();
    assert!(!dock(&mut h).has(Pane::Side(SideTab::Notes)) && dock(&mut h).has(INFO));
    for t in SideTab::ALL { if t != SideTab::Calls { h.core.settings.set_side(t, false); } }
    h.core.settings.set_side(SideTab::Calls, false);
    h.frame();
    assert!(!h.core.settings.show_right && !dock(&mut h).has(Pane::Side(SideTab::Calls)));
    h.core.settings.show_right = true;
    h.frame();
    assert!(dock(&mut h).has(Pane::Side(SideTab::Calls)) && !dock(&mut h).has(INFO));
    // asked for by the program: shown, in front
    h.core.settings.set_side(SideTab::Calls, false);
    h.show_callers(FN_RVA);
    h.frame();
    assert!(dock(&mut h).has(Pane::Side(SideTab::Calls)));
}
