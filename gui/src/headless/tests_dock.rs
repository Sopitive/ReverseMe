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

#[test]
fn the_look_can_be_changed_and_is_kept() {
    use crate::settings::ThemeChoice;
    use crate::ui::look::{Corners, Look, PRESETS};
    let mut h = harness();
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.settings.look.set(true, "accent", egui::Color32::from_rgb(230, 120, 60));
    h.core.dialogs.look = true;
    for _ in 0..3 { h.frame(); }
    shot(&mut h, "look-window");
    h.core.dialogs.look = false;
    h.core.settings.look = Look::default();
    for t in PRESETS {
        h.core.settings.theme = if t.dark { h.core.settings.look.dark = t.name.into(); ThemeChoice::Dark } else { h.core.settings.look.light = t.name.into(); ThemeChoice::Light };
        for _ in 0..2 { h.frame(); }
        let at = leaf(&mut h, Pane::Console).center();
        let bg = h.core.settings.look.palette(t.name, t.dark).bg;
        let got = h.pixel(at.x as i32, at.y as i32 + 40);   // the software renderer may be off by one
        assert!([bg.r(), bg.g(), bg.b()].iter().zip(got).all(|(a, b)| a.abs_diff(b) <= 1), "{}: {got:?} {bg:?}", t.name);
        shot(&mut h, &format!("look-{}", t.name.to_lowercase().replace(' ', "-")));
    }
    // without gaps the panels meet; every setting survives the file
    h.core.settings.look.gaps = false;
    h.core.settings.look.corners = Corners::Square;
    h.core.settings.look.compact = true;
    for _ in 0..3 { h.frame(); }
    let (a, b) = (leaf(&mut h, Pane::Functions), leaf(&mut h, Pane::Doc(TabKind::Function(FN_RVA))));
    assert!(b.left() - a.right() <= 1.5, "{a:?} {b:?}");
    shot(&mut h, "look-flat");
    let back: crate::settings::Settings = serde_json::from_str(&serde_json::to_string(&h.core.settings).unwrap()).unwrap();
    assert!(back.look == h.core.settings.look && back.look != Look::default());
}

#[test]
fn the_start_screen_shows_the_icon() {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    s.theme = crate::settings::ThemeChoice::Dark;
    let mut h = Harness::new(dirs::cache_dir().unwrap_or_default().join("reverseme-gui2/unit-tests/start/cfg"), s, (1300, 800));
    h.core.dialogs.locate = false;
    for _ in 0..3 { h.frame(); }
    shot(&mut h, "start");
    let blue = (0..800).flat_map(|y| (0..700).map(move |x| (x, y))).filter(|(x, y)| { let c = h.pixel(*x, *y); c[2] > 200 && c[0] < 140 && c[1] < 190 }).count();
    assert!(blue > 300, "{blue}");
}

/// Both messages of the Recompile page open (a finished check, a finished auto-fix) on a small window: everything below them can
/// still be reached with the wheel, and clicked.
#[test]
fn open_messages_leave_the_recompile_page_usable() {
    use crate::app::recomp::{AutoRun, RecompData};
    for (size, ended) in [((1100, 560), true), ((1100, 560), false), ((1500, 850), true)] {
        let mut s = Settings::default();
        s.reverseme_path = "/nonexistent/reverseme".into();
        let dir = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join("recomp-page");
        s.project_dir = dir.join("proj").to_string_lossy().into_owned();
        s.scratch_dir = dir.join("annot").to_string_lossy().into_owned();
        let mut h = Harness::new(dir.join("cfg"), s, size);
        fixture::install(&mut h, FnMode::Code);
        h.core.dialogs.locate = false;
        let md = h.core.loaded().unwrap().md.clone();
        super::shots::recompile_fixture(&dir.join("results"), &md).unwrap();
        h.core.settings.recompile = vec![crate::settings::RecompSrc { module: md.name.clone(), dir: dir.join("results").to_string_lossy().into_owned(), rows: String::new(), equiv: String::new() }];
        h.do_actions(vec![Action::OpenTab(TabKind::Recompile)]);
        // (jobs need a command line: read here)
        let res = dir.join("results");
        let names = |rva: u64| md.find(rva).map(|f| (f.name.clone(), f.size as u64));
        let inp = crate::model::recomp::load(&res, None, md.image_base, &names).unwrap();
        let data = RecompData { dir: res, rows_path: inp.rows_path, equiv_label: None, rows: inp.rows, grades: Default::default(), notes: inp.notes };
        let (mut run, mut auto) = (crate::app::recomp_run::Progress::new(), crate::app::autovar::Progress::default());
        run.log = (0..50).map(|i| format!("check line {i}")).collect();
        run.byte_results = Some([100, 50, 20]);
        run.behavior_results = Some([30, 20, 5, 3, 2]);
        auto.log = (0..50).map(|i| format!("search line {i}")).collect();
        (auto.done, auto.total, auto.matches) = (80, 100, 3);
        if ended {
            run.finished = Some(std::time::Instant::now());
            run.outcome = Some(Ok("done".into()));
            auto.finished = Some(Ok(()));
        }
        let st = &mut h.core.loaded().unwrap().extra.recomp;
        st.data = crate::app::slot::Slot::Ready(data);
        st.view = crate::model::recomp::View::All;
        st.dirty = true;
        st.run = Some((std::sync::Arc::new(std::sync::Mutex::new(run)), Default::default()));
        st.auto = Some(AutoRun { shared: std::sync::Arc::new(std::sync::Mutex::new(auto)), cancel: Default::default(), rva: None, quick: true, review: false, library: false });
        for _ in 0..3 { h.frame(); }
        shot(&mut h, &format!("recomp-messages-{}-{ended}", size.1));
        // over the page's own margin of cards and tiles: the wheel moves the page
        let at = h.texts.iter().find(|(t, _)| t == if ended { "Auto-fix finished" } else { "Quick auto-fix searching\u{2026}" }).expect("the message shows").1.center();
        h.pointer_move(at);
        for _ in 0..12 {
            h.pending.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: vec2(0.0, -200.0), modifiers: Modifiers::NONE });
            h.frame();
        }
        for _ in 0..30 { h.frame(); }
        shot(&mut h, &format!("recomp-messages-{}-{ended}-down", size.1));
        let name = md.funcs.iter().find(|f| f.rva == HELPER_RVA).unwrap().name.clone();
        let row = h.texts.iter().filter(|(t, _)| *t == name).map(|x| x.1).last().expect("the function's row is drawn");
        assert!(row.top() > 0.0 && row.bottom() < size.1 as f32 - 20.0, "the row is on the screen: {row:?} of {size:?}");
        h.click(row.center());
        assert_eq!(h.core.loaded().unwrap().extra.recomp.sel, Some(HELPER_RVA), "and can be clicked");
    }
}

/// A name in the top bar always goes to its view and never takes one away; the icons on the right show and hide.
#[test]
fn names_in_the_bar_go_somewhere_and_icons_switch() {
    use crate::app::tabs::TableId;
    let mut h = harness();
    h.frame();
    let at = |h: &Harness, id: egui::Id| h.ctx.data(|d| d.get_temp::<Rect>(id)).expect("drawn").center();
    let name = |n: &'static str| egui::Id::new(("bar", n));
    let strings = TabKind::Table(TableId::Strings);
    for _ in 0..2 {   // twice: the second click changes nothing
        let p = at(&h, name("Functions")); h.click(p);
        for _ in 0..2 { h.frame(); }
        assert!(h.core.settings.show_left && dock(&mut h).has(Pane::Functions) && h.core.dialogs.list_focused);
    }
    for _ in 0..2 {
        let p = at(&h, name("Strings")); h.click(p);
        for _ in 0..3 { h.frame(); }
        let l = h.core.loaded().unwrap();
        assert!(l.tabs[l.active] == strings && dock(&mut h).has(Pane::Functions) && !h.core.dialogs.list_focused);
    }
    shot(&mut h, "bar");
    let left = egui::Id::new(("bar-panel", true, false));
    for want in [false, true] {
        let p = at(&h, left); h.click(p);
        for _ in 0..2 { h.frame(); }
        assert_eq!(dock(&mut h).has(Pane::Functions), want);
    }
    // hidden, then asked for by name: back
    let p = at(&h, left); h.click(p);
    h.frame();
    let p = at(&h, name("Functions")); h.click(p);
    for _ in 0..2 { h.frame(); }
    assert!(dock(&mut h).has(Pane::Functions));
    let p = at(&h, egui::Id::new("bar-focus")); h.click(p);
    h.frame();
    assert_eq!(dock(&mut h).shape(), "[D];");
    let p = at(&h, name("Functions")); h.click(p);
    for _ in 0..2 { h.frame(); }
    assert!(dock(&mut h).has(Pane::Functions) && dock(&mut h).has(INFO), "asking for the list ends focus mode");
}

/// The wheel over the tabs, not only over the empty part of the bar, moves them sideways; elsewhere it does not.
#[test]
fn the_wheel_moves_the_tabs_sideways() {
    let mut h = harness();
    let more: Vec<TabKind> = (1..30u64).map(|i| TabKind::CallGraph(0x9000 + i)).collect();
    h.core.loaded().unwrap().tabs.extend(more);
    for _ in 0..3 { h.frame(); }
    let doc = Pane::Doc(h.core.loaded().unwrap().tabs[0]);
    let bar = leaf(&mut h, doc);
    let at = |h: &mut Harness| dock(h).state.main_surface().iter().find_map(|n| match n { Node::Leaf { tabs, scroll, .. } if tabs.contains(&doc) => Some(*scroll), _ => None }).unwrap();
    let wheel = |h: &mut Harness, p: Pos2, y: f32| {
        h.pending.push(egui::Event::PointerMoved(p));
        h.frame();
        h.pending.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: vec2(0.0, y), modifiers: Modifiers::NONE });
        for _ in 0..30 { h.frame(); }
    };
    assert_eq!(at(&mut h), 0.0);
    wheel(&mut h, bar.min + vec2(60.0, 12.0), -120.0);
    let a = at(&mut h);
    assert!((-121.0..=-60.0).contains(&a), "once, not twice: {a}");
    shot(&mut h, "dock-wheel");
    wheel(&mut h, bar.min + vec2(60.0, 200.0), -120.0);
    assert_eq!(at(&mut h), a, "over the page it scrolls the page");
    wheel(&mut h, bar.min + vec2(60.0, 12.0), 5000.0);
    assert_eq!(at(&mut h), 0.0, "back to the first and no further");
    wheel(&mut h, bar.min + vec2(60.0, 12.0), -50000.0);
    let end = at(&mut h);
    assert!(end < a && h.texts.iter().any(|(t, r)| t.to_lowercase().contains("901d") && bar.contains(r.center())), "the last one is reached: {end}");
}

/// Many open files: their tabs scroll with the wheel, the one switched to comes into view, and "+" stays where it can be reached.
#[test]
fn the_wheel_moves_the_open_files_sideways() {
    let mut h = harness();
    for i in 0..20 {
        fixture::install(&mut h, FnMode::Code);
        let l = h.core.loaded().unwrap();
        let mut md = (*l.md).clone();
        md.name = format!("module_number_{i}.dll");
        l.md = std::sync::Arc::new(md);
        let crate::app::core::Screen::Main(l) = std::mem::replace(&mut h.core.screen, crate::app::core::Screen::Welcome) else { unreachable!() };
        h.core.parked.push(l);
    }
    fixture::install(&mut h, FnMode::Code);
    h.core.active_slot = 0;
    for _ in 0..4 { h.frame(); }
    let x = |h: &Harness, n: &str| h.texts.iter().filter(|(t, _)| t.trim() == n).map(|(_, r)| r.center()).find(|c| c.y < 40.0);
    let first = x(&h, "module_number_0.dll").expect("the first ones show");
    assert!(x(&h, "module_number_19.dll").is_none_or(|c| c.x > 1500.0), "they do not all fit");
    h.pending.push(egui::Event::PointerMoved(first));
    h.frame();
    h.pending.push(egui::Event::MouseWheel { unit: egui::MouseWheelUnit::Point, delta: vec2(0.0, -100.0), modifiers: Modifiers::NONE });
    for _ in 0..30 { h.frame(); }
    shot(&mut h, "modbar-wheel");
    let now = x(&h, "module_number_1.dll").unwrap();
    assert!(x(&h, "module_number_0.dll").is_none_or(|c| c.x < first.x - 50.0), "{now:?}");
    h.core.active_slot = 20;
    h.core.loaded().unwrap().md = { let mut m = (*h.core.loaded().unwrap().md).clone(); m.name = "the_last.dll".into(); std::sync::Arc::new(m) };
    for _ in 0..60 { h.frame(); }
    shot(&mut h, "modbar-last");
    assert!(x(&h, "the_last.dll").is_some_and(|c| c.x < 1480.0), "the one in front is in view");
}

#[test]
fn references_stay_while_their_places_are_followed() {
    use crate::app::slot::Slot;
    use crate::model::xrefs::{XrefQuery, XrefRow};
    let mut h = harness();
    assert!(!dock(&mut h).has(Pane::Refs));
    let (global, other) = (0x3000u64, 0x3010u64);
    let row = |at: u64, kind: &str, f: u64| XrefRow { at, kind: kind.into(), func: "old_name".into(), func_rva: Some(f), text: format!("insn at {at:X}"), line: None };
    h.do_actions(vec![Action::ShowXrefs(XrefQuery::Addr(global, "g_state".into()))]);
    h.settle(20, |c| !c.loaded().unwrap().extra.refs.lists[0].rows.is_loading());   // there is no engine here: the answer is put in by hand
    h.core.loaded().unwrap().extra.refs.lists[0].rows = Slot::Ready(vec![row(FN_RVA + 3, "read", FN_RVA), row(HELPER_RVA, "write", HELPER_RVA)]);
    for _ in 0..4 { h.frame(); }
    shot(&mut h, "refs-first");
    assert!(dock(&mut h).has(Pane::Refs));
    // follow the second place: another function opens, the list stays and the row is marked
    h.click_text(&format!("insn at {HELPER_RVA:X}"));
    for _ in 0..3 { h.frame(); }
    assert_eq!(h.core.loaded().unwrap().current, Some(HELPER_RVA));
    let d = &h.core.loaded().unwrap().extra.refs.lists[0];
    assert_eq!((d.sel, d.rows.ready().map(|r| r.len())), (Some(1), Some(2)));
    assert!(h.texts.iter().any(|t| t.0 == format!("insn at {:X}", FN_RVA + 3)), "still on screen");
    // F4 goes on, around the end, while the code has the keyboard
    h.key(Key::F4, Modifiers::NONE);
    for _ in 0..3 { h.frame(); }
    assert_eq!(h.core.loaded().unwrap().current, Some(FN_RVA));
    // only the writes
    h.click_text("Writes 1");
    h.frame();
    assert!(!h.texts.iter().any(|t| t.0 == format!("insn at {:X}", FN_RVA + 3)));
    // another question gets its own list; the first is a click away, as it was left
    h.do_actions(vec![Action::ShowXrefs(XrefQuery::Addr(other, "g_other".into()))]);
    h.settle(20, |c| !c.loaded().unwrap().extra.refs.lists[1].rows.is_loading());   // there is no engine here: the answer is put in by hand
    h.core.loaded().unwrap().extra.refs.lists[1].rows = Slot::Ready(vec![row(FN_RVA, "lea", FN_RVA)]);
    for _ in 0..3 { h.frame(); }
    shot(&mut h, "refs-two");
    assert_eq!(h.core.loaded().unwrap().extra.refs.active, 1);
    h.click_text("g_state");
    h.frame();
    let r = &h.core.loaded().unwrap().extra.refs;
    assert_eq!((r.active, r.lists.len(), r.lists[0].only), (0, 2, Some("Writes")));
    // asked again: the same list, not a third one
    h.do_actions(vec![Action::ShowXrefs(XrefQuery::Addr(other, "g_other".into()))]);
    assert_eq!(h.core.loaded().unwrap().extra.refs.lists.len(), 2);
}
