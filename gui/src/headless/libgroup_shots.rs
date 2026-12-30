//! `reverseme-gui --libgroup-shots DIR`: offscreen screenshots of the main function list's new
//! per-row library colour bar and "Group by library" mode, against the real CLI and a real
//! module (never opens a window; see `headless::shots::Harness`). Also re-verifies the Libraries
//! tab's member-table "Group by..." fallback on two real libraries with an EXPLICIT, settled
//! class-index load first (`--lib-shots`'s own l04 shot can race that load - see the comment on
//! `g3_and_g4`), so a library's shot is never mistakenly showing "no classes" just because the
//! index had not finished loading yet.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::class_state::ClassAct;
use crate::app::core::Screen;
use crate::app::lib_state::LibAct;
use crate::app::tabs::TabKind;
use crate::model::funcs::{GroupRow, Sort};
use crate::model::libs::stats;
use crate::settings::{Settings, ThemeChoice};

pub fn run(out: &std::path::Path, module: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-libgroup-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-libgroup-shots").to_string_lossy().into_owned();
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-libgroup-shots"), s, (1500, 900));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.open_path(module.to_string());
    if !h.settle(900, |c| matches!(c.screen, Screen::Main(_))) {
        println!("FAIL: module did not open");
        return 1;
    }
    h.settle(300, |c| c.loaded().map(|l| l.md.attribution_ready).unwrap_or(false));
    h.core.loaded().map(|l| l.active = 0);

    // 1) Flat mode. Rather than gamble on a pixel-perfect scroll offset landing on a mixed
    // stretch, take two deterministic shots: the default top-of-list view (mostly game code -
    // proves the "no bar at all" neutral look), then the SAME list filtered to the single
    // biggest detected library via the existing "Library: <name>" chip (proves the colour bar
    // across many rows of that one library, matching its header's own colour in g2/g3/g4).
    h.shot(out, "g1a-flat-list-top-game-code");
    let biggest_lib = h.core.loaded().map(|l| stats(&l.md, &crate::ui::libs::meta_of(l))).unwrap_or_default().into_iter().max_by_key(|s| s.funcs);
    println!("flat-list filter target (biggest library): {biggest_lib:?}");
    if let Some(s) = &biggest_lib {
        if let Some(l) = h.core.loaded() {
            l.list.chips.lib_only = s.lib;
            l.list.dirty = true;
        }
    }
    h.shot(out, "g1b-flat-list-filtered-to-one-library-colours");
    if let Some(l) = h.core.loaded() {
        l.list.chips.lib_only = 0;
        l.list.dirty = true;
    }
    // Also attempt one scrolled, unfiltered shot at a boundary comfortably past the top (so the
    // centred-scroll math in funclist.rs can't clamp to 0), for a single frame with both kinds
    // of row together.
    let boundary = h.core.loaded().and_then(|l| l.md.funcs.windows(2).enumerate().find(|(i, w)| *i > 300 && w[0].lib != w[1].lib).map(|(_, w)| w[1].rva));
    println!("flat-list scroll target (a boundary past row 300): {boundary:?}");
    if let Some(rva) = boundary {
        h.core.loaded().map(|l| l.list.scroll_to = Some(rva));
    }
    h.shot(out, "g1c-flat-list-scrolled-to-a-boundary");

    // 2) "Group by library": collapse every section but one so the shot shows several collapsed
    // headers and one expanded, at whatever scale the real module gives us.
    if let Some(l) = h.core.loaded() {
        l.list.sort = Sort::Library;
        l.list.dirty = true;
    }
    h.frame();
    let mut libs: Vec<(u8, u32)> = h
        .core
        .loaded()
        .map(|l| l.list.grouped.iter().filter_map(|it| if let GroupRow::Header { lib, count, .. } = it { Some((*lib, *count)) } else { None }).collect())
        .unwrap_or_default();
    libs.sort();
    println!("group-by-library sections: {} (lib id, function count): {libs:?}", libs.len());
    // Collapse every section, including game code, then expand exactly one modest-sized library
    // (not the 25k-row game-code section, which would need scrolling to see anything else) so the
    // shot shows every header at once with one of them visibly expanded beneath it.
    let expand = libs.iter().filter(|(lib, c)| *lib != 0 && *c > 10).min_by_key(|(_, c)| *c).copied();
    println!("expanding: {expand:?}");
    let expand_lib = expand.map(|(lib, _)| lib);
    if let Some(l) = h.core.loaded() {
        for &(lib, _) in &libs {
            if Some(lib) != expand_lib {
                l.list.collapsed_libs.insert(lib);
            }
        }
        l.list.dirty = true;
    }
    h.shot(out, "g2-grouped-by-library");

    // 3) & 4) Libraries tab member table: explicitly load and settle the class index FIRST (a
    // function tab does this as a side effect in normal use, and `--lib-shots` triggers it
    // incidentally via `show_callers`, but neither guarantees it has finished before its own
    // grouped shot - racing that load would make a library with real classes look like it has
    // none). With the index settled, `openssl` (no classes) shows the object-file fallback and
    // `havok` (classes from RTTI) shows real class grouping, side by side, no regression.
    h.do_actions(vec![Action::OpenTab(TabKind::Sdk), Action::LoadSdk]);
    h.settle(120, |c| c.loaded().map(|l| l.extra.sdk.runs.ready().is_some()).unwrap_or(false));
    h.do_actions(vec![Action::Class(ClassAct::LoadIndex)]);
    let indexed = h.settle(120, |c| c.loaded().map(|l| l.extra.classes.index.ready().is_some()).unwrap_or(false));
    println!("class index settled before the Libraries-tab shots: {indexed}");
    let names: Vec<String> = h.core.loaded().map(|l| stats(&l.md, &crate::ui::libs::meta_of(l)).iter().map(|s| s.name.clone()).collect()).unwrap_or_default();
    println!("libraries detected: {names:?}");
    for (lib, shot) in [("openssl", "g3-openssl-fallback-grouping"), ("havok", "g4-havok-class-grouping")] {
        let lib = names.iter().find(|n| n.eq_ignore_ascii_case(lib)).cloned().unwrap_or_else(|| lib.to_string());
        h.do_actions(vec![Action::Lib(LibAct::Select(lib.clone()))]);
        h.settle(300, |c| c.loaded().and_then(|l| l.extra.libs.members.get(&lib)).map(|m| m.ready().is_some()).unwrap_or(false));
        if let Some(l) = h.core.loaded() {
            l.extra.libs.q.group = true;
            l.extra.libs.dirty = true;
        }
        h.frame();
        // Address-range fallback groups all look like "0x..-0x.." and sort first alphabetically
        // (digits before letters), which can hide a library's real class/file groups from a
        // plain first-N sample; report both kinds' counts so neither is invisible in the log.
        let all_groups: std::collections::BTreeSet<String> = h.core.loaded().map(|l| l.extra.libs.rows.iter().map(|r| r.group.clone()).collect()).unwrap_or_default();
        let (regions, named): (Vec<_>, Vec<_>) = all_groups.iter().partition(|g| g.starts_with("0x"));
        let kind = h.core.loaded().and_then(|l| l.extra.libs.group_kind.get(&lib).copied());
        println!("{lib}: group_kind={kind:?}  {} region buckets (e.g. {:?})  {} class/file groups (e.g. {:?})", regions.len(), regions.first(), named.len(), named.first());
        h.shot(out, shot);
        // Region buckets sort first and can fill the whole screen; also filter to one real
        // class/file group so it is visible without scrolling, not just present in the data.
        if let Some(g) = named.first() {
            if let Some(l) = h.core.loaded() {
                l.extra.libs.q.text = g.to_lowercase();
                l.extra.libs.dirty = true;
            }
            h.shot(out, &format!("{shot}-real-group"));
            if let Some(l) = h.core.loaded() {
                l.extra.libs.q.text.clear();
                l.extra.libs.dirty = true;
            }
        }
    }
    0
}
