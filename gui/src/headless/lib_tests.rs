//! Headless tests of the Libraries tab: real frames are drawn over a stub module and a stub `sdk names` JSON; no CLI is needed.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::lib_apply::Kind;
use crate::app::lib_state::{BatchItem, LibAct, NameBatch};
use crate::app::slot::Slot;
use crate::app::tabs::TabKind;
use crate::model::libs::*;
use crate::model::{Func, ModuleData};
use crate::settings::Settings;
use serde_json::json;
use std::sync::Arc;

const LIB: &str = "openssl";

fn module() -> ModuleData {
    let funcs: Vec<Func> = (0..12u64)
        .map(|i| {
            let named = i == 3;
            Func { rva: 0x1000 + i * 0x40, size: 0x30 + i as u32, name: if named { "my_own_name".into() } else { format!("sub_{:X}", 0x180001000 + i * 0x40) }, named, fan_in: 1, lib: if i < 9 { 1 } else { 0 } }
        })
        .collect();
    ModuleData { name: "t.dll".into(), path: "/t.dll".into(), image_base: 0x1_8000_0000, image_size: 0x10000, funcs, libs: vec![LIB.into()], attribution_ready: true, ..Default::default() }
}

/// The stub `sdk names --json` in the reference-transfer shape, plus one vtable entry in the older shape.
pub fn stub_names() -> serde_json::Value {
    let mut v: Vec<_> = (0..9u64)
        .filter(|i| *i != 8)
        .map(|i| json!({"rva": 0x1000 + i * 0x40, "proposed_name": format!("EVP_Func{i}"), "tier": if i < 4 { "T3" } else { "T1" }, "confidence": 0.95 - i as f64 * 0.1, "evidence": ["matched reference function EVP_Func by tier T3", "error-string table code 0x6c"], "library": LIB, "ref_symbol": format!("EVP_Func{i}")}))
        .collect();
    v.push(json!({"rva": 0x9000, "name": "x_vtbl", "kind": "vtable", "confidence": "high", "evidence": "vtable", "existing": ""}));
    json!({"module": "t.dll", "sdk": LIB, "names": v})
}

fn harness() -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let mut h = Harness::new(std::env::temp_dir().join("rm-gui-lib-test-cfg"), s, (1300, 760));
    h.core.jobs.be = None;
    h.core.finish_open(module());
    h.core.dialogs.error = None;
    h.core.dialogs.locate = false;
    let l = h.core.loaded().unwrap();
    let members: Vec<Member> = (0..9u64).map(|i| Member { rva: 0x1000 + i * 0x40, size: 0x30, conf: 0.8, evidence: vec!["path: crypto/evp/evp_enc.c".into(), "callers: 2 caller(s), all members".into()] }).collect();
    l.extra.libs.members.insert(LIB.into(), Slot::Ready(Arc::new(members)));
    let lp = l.extra.libs.props.entry(LIB.into()).or_default();
    for p in parse_names(&stub_names()) {
        lp.by_rva.insert(p.rva, p);
    }
    l.extra.libs.refresh_proposed();
    l.extra.libs.selected = Some(LIB.into());
    l.extra.sdk.runs = Slot::Ready(vec![crate::app::extra::SdkRun { sdk: LIB.into(), kind: "sdk".into(), members: 9, bytes: 500, runs: vec![(0x1000, 0x1240)], verdict: "embedded".into(), seeds: 3, version: "unknown".into(), version_evidence: String::new(), version_ref_dir: String::new() }]);
    h.do_actions(vec![Action::OpenTab(TabKind::Sdk)]);
    h
}

fn rvas(h: &mut Harness) -> Vec<u64> {
    h.frame();
    h.core.loaded().unwrap().extra.libs.rows.iter().map(|r| r.rva).collect()
}

#[test]
fn the_table_lists_members_and_filters() {
    let mut h = harness();
    assert_eq!(rvas(&mut h).len(), 9);
    let l = h.core.loaded().unwrap();
    assert_eq!(l.extra.libs.proposed.len(), 9, "8 function proposals + the vtable one");
    l.extra.libs.q.show = Show::Proposed;
    l.extra.libs.dirty = true;
    assert_eq!(rvas(&mut h).len(), 7, "the named function (3) and the one without a proposal (8) are out");
    let l = h.core.loaded().unwrap();
    l.extra.libs.q.min_conf = 0.7;
    l.extra.libs.dirty = true;
    assert!(rvas(&mut h).len() < 7);
    let l = h.core.loaded().unwrap();
    l.extra.libs.q = TableQuery { show: Show::Unnamed, ..Default::default() };
    l.extra.libs.dirty = true;
    assert_eq!(rvas(&mut h).len(), 8);
}

#[test]
fn group_by_class_uses_the_class_index_then_the_name_prefix() {
    let mut h = harness();
    let l = h.core.loaded().unwrap();
    l.extra.libs.q.group = true;
    l.extra.libs.dirty = true;
    h.frame();
    let l = h.core.loaded().unwrap();
    assert!(l.extra.libs.rows.iter().filter(|r| r.proposal.is_some()).all(|r| r.group == "EVP" || r.group == "my"), "{:?}", l.extra.libs.rows.iter().map(|r| &r.group).collect::<Vec<_>>());
    for _ in 0..3 {
        h.frame();
    }
}

#[test]
fn group_by_class_prefers_the_class_index() {
    use crate::model::classes::ClassIndex;
    let mut h = harness();
    let l = h.core.loaded().unwrap();
    l.extra.classes.index = Slot::Ready(Arc::new(ClassIndex::parse(&json!({"classes": [{"name":"hkpBox","kind":"class","source":"reflection","confidence":"high","user":false,"primary_vtable":"0x2000","size":0,"members":1,"virtual":0,"ctors":0,"dtors":0,"derived":0,"bases":[]}],
        "functions": [{"fn": 0x1000, "c": 0, "r": "method", "s": -1, "u": 0, "q": "high", "o": "reflection"}]}))));
    l.extra.libs.q.group = true;
    l.extra.libs.dirty = true;
    h.frame();
    let l = h.core.loaded().unwrap();
    assert_eq!(l.extra.libs.rows.iter().find(|r| r.rva == 0x1000).unwrap().group, "hkpBox");
    // Member 8 (rva 0x1200) has neither a class nor a proposal (`stub_names` skips it), so it now
    // falls to the source file its evidence names instead of the old empty "" group; sorted
    // alphabetically, that group's "c..." label lands before "EVP" and "hkpBox".
    assert_eq!(l.extra.libs.rows.iter().find(|r| r.rva == 0x1200).unwrap().group, "crypto/evp/evp_enc.c");
    assert_eq!(l.extra.libs.rows[0].group, "crypto/evp/evp_enc.c", "groups are alphabetical, 'c...' before 'EVP' and 'hkpBox'");
    assert!(l.extra.libs.rows.iter().any(|r| r.group == "EVP"), "the other members still group by their own proposed name prefix");
}

#[test]
fn reject_restore_and_locked_names() {
    let mut h = harness();
    h.frame();
    h.do_actions(vec![Action::Lib(LibAct::Reject(LIB.into(), vec![0x1000]))]);
    let l = h.core.loaded().unwrap();
    assert!(!l.extra.libs.proposed.contains_key(&0x1000), "a rejected proposal leaves the function list");
    assert_eq!(l.extra.libs.props[LIB].decisions[&0x1000], Decision::Rejected);
    h.do_actions(vec![Action::Lib(LibAct::Restore(LIB.into(), vec![0x1000]))]);
    assert!(h.core.loaded().unwrap().extra.libs.proposed.contains_key(&0x1000));
    // function 3 has a name of the user's: accepting it writes nothing and says why
    h.do_actions(vec![Action::Lib(LibAct::Accept(LIB.into(), vec![0x1000 + 3 * 0x40]))]);
    assert!(h.core.toasts.last().map(|t| t.text.contains("never overwritten")).unwrap_or(false), "{:?}", h.core.toasts.last().map(|t| t.text.clone()));
    let l = h.core.loaded().unwrap();
    assert!(l.extra.libs.undo.is_empty());
    assert_eq!(l.md.find(0x1000 + 3 * 0x40).unwrap().name, "my_own_name");
    let r = l.extra.libs.rows.iter().find(|r| r.rva == 0x1000 + 3 * 0x40).unwrap();
    assert!(r.locked);
}

fn batch(items: &[(u64, &str)]) -> NameBatch {
    NameBatch { lib: LIB.into(), label: format!("{} names", items.len()), items: items.iter().map(|(r, n)| BatchItem { rva: *r, old: format!("sub_{r:X}"), new: n.to_string(), conf: 0.9, evidence: "T3".into() }).collect() }
}

#[test]
fn a_saved_batch_names_the_functions_and_is_one_undo_step() {
    let mut h = harness();
    h.frame();
    let b = batch(&[(0x1000, "EVP_Func0"), (0x1040, "EVP_Func1"), (0x1080, "EVP_Func2")]);
    h.core.batch_done("t.dll".into(), b.clone(), Kind::Fresh, Ok(vec![0, 1, 2]));
    let l = h.core.loaded().unwrap();
    assert_eq!(l.md.find(0x1040).unwrap().name, "EVP_Func1");
    assert!(l.md.find(0x1040).unwrap().named);
    assert_eq!(l.extra.libs.undo.len(), 1, "one step for the batch");
    assert!(!l.extra.libs.proposed.contains_key(&0x1000) || l.md.find(0x1000).unwrap().named);
    // a partial write (cancelled after two) records only what was written
    let b2 = batch(&[(0x1100, "EVP_Func4"), (0x1140, "EVP_Func5")]);
    h.core.batch_done("t.dll".into(), b2, Kind::Fresh, Ok(vec![0]));
    let l = h.core.loaded().unwrap();
    assert!(l.md.find(0x1100).unwrap().named && !l.md.find(0x1140).unwrap().named);
    assert_eq!(l.extra.libs.undo.last().unwrap().items.len(), 1);
    // undoing takes the local names back
    crate::app::lib_apply::revert_local_name(l, 0x1040, "sub_1040");
    assert!(!l.md.find(0x1040).unwrap().named);
    // a rename of the user's between two batches makes plain Ctrl+Z take the rename first
    let l = h.core.loaded().unwrap();
    l.undo.push(crate::app::core::RenameOp { rva: 0x1200, old: "sub_a".into(), new: "mine".into() });
    assert!(!h.core.sdk_undo(), "the newer rename is undone first");
}

#[test]
fn proposed_names_show_in_the_function_list_and_its_filter() {
    let mut h = harness();
    let l = h.core.loaded().unwrap();
    l.list.text = "evp_func2".into();
    l.list.dirty = true;
    h.frame();
    let l = h.core.loaded().unwrap();
    assert_eq!(l.list.visible.len(), 1, "found by the proposed name");
    l.list.text.clear();
    l.list.chips.lib_only = 1;
    l.list.dirty = true;
    h.core.loaded().unwrap().tabs = vec![TabKind::Overview];
    h.frame();
    assert_eq!(h.core.loaded().unwrap().list.visible.len(), 9, "the Library: openssl chip keeps its 9 functions");
    h.core.loaded().unwrap().list.chips.lib_only = 2;
    h.core.loaded().unwrap().list.dirty = true;
    h.frame();
    assert_eq!(h.core.loaded().unwrap().list.visible.len(), 0);
}

#[test]
fn a_library_function_tab_and_the_start_page_draw() {
    let mut h = harness();
    h.core.loaded().unwrap().tabs.push(TabKind::Function(0x1000));
    h.core.loaded().unwrap().active = 1;
    for _ in 0..3 {
        h.frame();
    }
    h.core.loaded().unwrap().active = 0;
    h.core.loaded().unwrap().tabs.insert(0, TabKind::Overview);
    h.core.loaded().unwrap().active = 0;
    for _ in 0..3 {
        h.frame();
    }
    let (lib, named, game, _) = summary(&h.core.loaded().unwrap().md);
    assert_eq!((lib, named, game), (9, 1, 3));
}

/// The low-friction "who calls this" path from a Libraries-tab member row (table.rs's fan-in
/// badge / context menu, evidence.rs's "Show callers" button): `Action::ShowCallers` opens the
/// function, the same navigation a plain Goto does, in one action instead of open-then-switch.
/// The further step of switching the right panel to Calls is `mem.side_tab` -- UI-only state
/// that lives in `ui::layout::draw` outside `Core` (see layout.rs and `Harness::show_callers`,
/// which mirrors it) -- and is exercised for real in `--lib-shots`' l08/l09 screenshots against
/// the live CLI and a real binary, not reproduced as a mock here.
#[test]
fn show_callers_opens_the_function_like_goto() {
    let mut h = harness(); // already on the Libraries tab (Sdk), selected = openssl
    let rva = 0x1000u64; // a library member (unnamed: exactly the row someone wants to investigate)
    h.frame();
    let l = h.core.loaded().unwrap();
    assert!(matches!(l.tabs[l.active], TabKind::Sdk), "still on the Libraries tab before the click");
    h.core.apply(Action::ShowCallers(rva), &h.ctx.clone());
    h.frame();
    let l = h.core.loaded().unwrap();
    assert_eq!(l.current, Some(rva), "ShowCallers navigates exactly like Goto");
    assert!(matches!(l.tabs[l.active], TabKind::Function(r) if r == rva), "and opens it in a tab, leaving the Libraries tab");
}

/// The main function list's "Group by library" mode (funclist.rs): a real frame, over the same
/// 9 openssl + 3 game-code fixture `module()` uses elsewhere in this file, exercises the whole
/// path - sort selection, `refresh`'s `group_by_library` call, the virtualised header+row
/// sequence, and collapsing a section - not just the pure model function's own unit tests.
#[test]
fn group_by_library_clusters_the_main_list_and_collapsing_hides_only_its_rows() {
    use crate::model::funcs::{GroupRow, Sort};
    let mut h = harness();
    let l = h.core.loaded().unwrap();
    l.list.sort = Sort::Library;
    l.list.dirty = true;
    h.frame();
    let l = h.core.loaded().unwrap();
    let headers: Vec<(u8, String, u32)> = l
        .list
        .grouped
        .iter()
        .filter_map(|it| if let GroupRow::Header { lib, name, count } = it { Some((*lib, name.clone(), *count)) } else { None })
        .collect();
    assert_eq!(headers, vec![(0, "Program code".into(), 3), (1, "openssl".into(), 9)], "game code first, then libraries alphabetically, each with its real count");
    let total_before = l.list.grouped.len();
    assert_eq!(total_before, 2 + 3 + 9, "2 headers plus every row, nothing hidden yet");
    l.list.collapsed_libs.insert(1);
    l.list.dirty = true;
    h.frame();
    let l = h.core.loaded().unwrap();
    assert_eq!(l.list.grouped.len(), total_before - 9, "collapsing openssl hides its 9 rows but keeps its header");
    assert!(l.list.grouped.iter().any(|it| matches!(it, GroupRow::Header { lib: 1, count: 9, .. })), "the header still reports the full count");
}

/// Recompile > Library source: a copy given for a library is what the match is told, and it survives closing the window.
#[test]
fn library_sources_are_chosen_per_library() {
    use crate::app::libsrc::{match_args, Fetched, LibWin};
    let mut h = harness();
    let module = h.core.loaded().unwrap().md.name.clone();
    let run = |sdk: &str, members: u64, version: &str| crate::app::extra::SdkRun { sdk: sdk.into(), kind: "sdk".into(), members, bytes: 500, runs: vec![], verdict: "embedded".into(), seeds: 3, version: version.into(), version_evidence: String::new(), version_ref_dir: String::new() };
    h.core.loaded().unwrap().extra.sdk.runs = Slot::Ready(vec![run("openssl", 9290, "1.0.2j (confirmed)"), run("havok", 3051, "unknown"), run("fmod", 1865, "unknown"), run("freetype", 400, "unknown"), run("msvc-crt", 178, "unknown")]);
    let dir = std::env::temp_dir().to_string_lossy().into_owned();
    h.core.settings.library_sources = vec![crate::settings::LibSource { module: "another.dll".into(), lib: "havok".into(), path: dir.clone(), flags: "/O2 /GS-".into(), off: false }];
    h.core.dialogs.library_sources = Some(LibWin { fetched: Some(vec![Fetched { lib: "openssl".into(), title: "OpenSSL".into(), version: "1.0.2j".into(), ..Default::default() }, Fetched { lib: "flac".into(), title: "libFLAC".into(), ..Default::default() }]), origins: std::sync::Arc::new(crate::app::libsrc::origins(&std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("..").join("tools"))), ..Default::default() });
    for _ in 0..4 { h.frame(); std::thread::sleep(std::time::Duration::from_millis(60)); }   // the window takes clicks once it has finished opening
    if let Some(d) = std::env::var_os("RM_SHOT_DIR") { h.shot(std::path::Path::new(&d), "library-source"); }
    assert!(h.core.dialogs.library_sources.is_some());
    assert!(match_args(&h.core.settings.library_sources, &module).is_empty(), "nothing is written down before a match");
    h.click_text("Match");
    h.frame();
    assert_eq!(match_args(&h.core.settings.library_sources, &module), ["--own".to_string(), format!("havok={dir}"), "--flags".into(), "havok=/O2 /GS-".into()]);
    assert!(h.core.dialogs.library_sources.is_none(), "it closes and the progress shows in the tab");
}
