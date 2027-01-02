//! The self-test's part for the pointer scan and the structure view: `reverseme-live --self-test --data-target <chain>`
//! (tests/live_target/chain.c, a Linux program or a Windows one; `--only-data`: nothing else). Two runs of a program
//! whose value is somewhere else each time.
use super::app::hexv;
use super::cpu::Tab;
use super::selftest::{kill, H};
use serde_json::json;

/// Launches the target and gives the value's address by the known path.
fn start(h: &mut H, target: &str, prefix: &str) -> i64 {
    h.live.pid = None;
    let s = &mut h.live.settings;
    s.launch_exe = target.into(); s.launch_args.clear(); s.launch_wine = target.to_lowercase().ends_with(".exe"); s.launch_prefix = prefix.into();
    s.launch_debug = false; s.launch_break_entry = false;
    h.live.launch();
    h.settle(40.0, |l| l.pid.is_some());
    h.wait(0.5);
    h.live.pid.unwrap_or(0)
}

pub(super) fn run(h: &mut H, check: &mut dyn FnMut(&str, bool, String), shots: &Option<std::path::PathBuf>, target: &str, prefix: &str) {
    let pid = start(h, target, prefix);
    check("data: the target runs", pid != 0, h.live.error.clone());
    if pid == 0 { return; }
    let m = crate::util::file_name(target);
    // the value without knowing the program: hp of the second player is 1338
    h.live.tab = Tab::Scanner;
    h.live.new_scan();
    h.live.form.ty = "4bytes".into(); h.live.form.value = "1338".into();
    h.live.scan(true);
    h.settle(20.0, |l| !l.scan.running);
    // (other 1338s may be around: the one inside stats has the player's name before it)
    let hit = |h: &mut H| -> u64 {
        let rows: Vec<u64> = h.live.scan.rows.iter().map(|r| hexv(&json!(r.addr))).collect();
        rows.into_iter().find(|a| h.live.call("values", json!({ "items": [{ "addr": format!("0x{:X}", a.wrapping_sub(0x24)), "type": "string", "len": 7 }] })).map(|v| v["values"][0]["value"] == "player1").unwrap_or(false)).unwrap_or(0)
    };
    let hp = hit(h);
    check("data: the scanner finds the value", hp != 0, format!("{} results", h.live.scan.count));
    // ---- pointers
    h.live.ptr_for(hp, "4bytes");
    h.live.ptrs.max_off = "zz".into();
    h.live.ptr_start(true);
    check("pointers: a bad offset is refused in the panel", h.live.ptrs.error.contains("not a hex number") && !h.live.ptrs.running, h.live.ptrs.error.clone());
    h.live.ptrs.max_off = "400".into(); h.live.ptrs.depth = 4;
    h.live.ptr_start(true);
    h.settle(30.0, |l| !l.ptrs.running);
    let right = h.live.ptrs.rows.iter().position(|r| r.path.to_lowercase().starts_with(&m.to_lowercase()) && r.path.ends_with("-> +18 -> +48 -> +2C"));
    check("pointers: the right path is in the list and leads to the value", right.map(|i| h.live.ptrs.rows[i].now == hp).unwrap_or(false), format!("{} {:?}", h.live.ptrs.error, h.live.ptrs.rows.iter().take(6).map(|r| r.path.clone()).collect::<Vec<_>>()));
    h.shot(shots, "live-40-pointers");
    let Some(i) = right else { kill(pid); return };
    let (path, expr, before) = (h.live.ptrs.rows[i].path.clone(), h.live.ptrs.rows[i].expr.clone(), h.live.ptrs.count);
    h.live.ptrs.sel = Some(i);
    h.live.ptr_add(i);
    kill(pid);
    h.wait(0.4);
    let pid = start(h, target, prefix);
    h.live.tab = Tab::Scanner;
    h.wait(0.8);
    let e = h.live.entries.last().cloned().unwrap_or_default();
    check("pointers: after a restart the entry added from the path has the value", e.addr == expr && e.value == "1338" && hexv(&json!(e.resolved)) != hp, format!("{e:?}"));
    let now = hexv(&json!(e.resolved));
    h.live.ptr_for(now, "4bytes");
    h.live.ptr_start(false);
    h.settle(30.0, |l| !l.ptrs.running);
    check("pointers: checking the list in the new run drops accidental paths, not the right one", h.live.ptrs.count < before && h.live.ptrs.rows.iter().any(|r| r.path == path && r.now == now), format!("{} of {before} {}", h.live.ptrs.count, h.live.ptrs.error));
    h.shot(shots, "live-41-pointers-checked");

    // ---- structure
    let stats = expr.trim_end_matches("+2C").to_string();   // where the stats are, as an expression
    h.live.struct_at(&stats);
    h.wait(0.3);
    let r = h.live.st.rows.get(1).cloned().unwrap_or_default();
    check("structure: no type, so raw rows: text and integer of the same 8 bytes", h.live.st.rows.len() == 64 && r.kind == "raw" && r.text == "player1.", format!("{} {r:?}", h.live.st.error));
    h.wait(0.6);
    let red: Vec<u64> = h.live.st.rows.iter().filter(|r| h.live.st.changed(r)).map(|r| r.off).collect();
    check("structure: only what changes is marked (the tick counter at +30)", red.contains(&0x30) && !red.contains(&8), format!("{red:X?}"));
    h.shot(shots, "live-42-structure-raw");
    h.live.st.new_name = "s_stats".into(); h.live.st.new_size = "zz".into();
    check("structure: a size that is no number is refused", !h.live.struct_new_type() && h.live.st.error.contains("0x40"), h.live.st.error.clone());
    h.live.st.new_size = "0x38".into();
    let made = h.live.struct_new_type();
    check("structure: create a type: the view changes to it, its bytes have no names yet", made && h.live.st.size == 0x38 && h.live.st.rows.len() == 7 && h.live.st.rows[0].owner == "s_stats", format!("{} {}", h.live.st.error, h.live.st.rows.len()));
    let add = |h: &mut H, row: &str, name: &str, ty: &str| { h.live.struct_select(row); h.live.st.ed_name = name.into(); h.live.st.ed_type = ty.into(); let ok = h.live.struct_apply_field(); (ok, h.live.st.error.clone()) };
    let done = [add(h, "r8", "name", "char[16]"), add(h, "r18", "speed", "float"), add(h, "r1C", "pos", "float[3]"), add(h, "r28", "kind", "uint8_t"), add(h, "r29", "pad", "char[64]")];
    check("structure: add fields; one that is refused says why", done[..4].iter().all(|d| d.0) && !done[4].0 && !done[4].1.is_empty(), format!("{done:?}"));
    h.live.st.error.clear();
    let v = |h: &H, p: &str| h.live.st.row(p).map(|r| (r.name.clone(), r.value.clone())).unwrap_or_default();
    check("structure: the fields have names and live values", v(h, "8") == ("name".into(), "\"player1\"".into()) && v(h, "18") == ("speed".into(), "3.5".into()), format!("{:?} {:?}", v(h, "8"), v(h, "18")));
    h.live.struct_select("18"); h.live.st.ed_name = "velocity".into(); h.live.st.ed_type = "uint32_t".into();
    let ok = h.live.struct_apply_field();
    check("structure: change a field's name and type", ok && v(h, "18") == ("velocity".into(), "1080033280".into()), format!("{:?} {}", v(h, "18"), h.live.st.error));
    h.live.struct_set_value("18", "7");
    check("structure: write a value", v(h, "18").1 == "7", format!("{:?} {}", v(h, "18"), h.live.st.error));
    // the player, whose pointer leads to the stats: opened with real clicks on the arrows (offscreen)
    h.live.st.addr = stats.strip_prefix('[').and_then(|x| x.rsplit_once('+')).map(|x| x.0.to_string()).unwrap_or_default();
    h.live.st.new_name = "s_player".into(); h.live.st.new_size = "0x70".into();
    let made = h.live.struct_new_type();
    let a = add(h, "r48", "stats", "s_stats *"); let b = add(h, "r8", "next", "s_player *");
    check("structure: a second type with pointers", made && a.0 && b.0, format!("{a:?} {b:?} {}", h.live.st.error));
    h.wait(0.3);
    let mut y = 152.0;   // below the column titles
    while y < 500.0 && !h.live.st.open.contains_key("48") { h.click(egui::pos2(168.0, y)); if !h.live.st.open.contains_key("48") && !h.live.st.open.is_empty() { h.live.st.open.clear(); h.live.struct_read(); } y += 8.0; }
    h.wait(0.3);
    check("structure: a click on the pointer's arrow shows the fields it leads to", v(h, "48/18") == ("velocity".into(), "7".into()), format!("{:?} {:?}", h.live.st.open, h.live.st.rows.iter().map(|r| r.path.clone()).collect::<Vec<_>>()));
    h.live.struct_toggle("48/1C");
    h.wait(0.6);
    check("structure: ... and the array in it", v(h, "48/1C/[1]").1 == "-0.5", format!("{:?}", v(h, "48/1C/[1]")));
    h.live.struct_select("48");
    h.shot(shots, "live-43-structure-tree");
    // the address where the program keeps its world: a global, so a type can stay with it
    h.live.st.addr = expr.trim_start_matches('[').split(']').next().unwrap_or("").into(); h.live.st.ty = "s_player **".into();
    h.live.struct_show();
    let kept = h.live.st.global && h.live.struct_apply_global();
    h.live.st.ty.clear();
    h.live.struct_at(&h.live.st.addr.clone());
    check("structure: a type kept for a global comes back with the address", kept && h.live.st.ty.replace(' ', "") == "s_player**", format!("{kept} {:?} {}", h.live.st.ty, h.live.st.error));
    h.live.settings.theme = "dark".into();
    h.shot(shots, "live-44-structure-dark");
    h.live.settings.theme.clear();
    kill(pid);
}

/// `cargo test --lib live::selftest_data -- --ignored`, with RM_TEST_ENGINE and RM_TEST_CHAIN (RM_TEST_PREFIX, RM_TEST_SHOTS).
#[cfg(test)]
#[test]
#[ignore = "needs an engine and the compiled test program"]
fn app_against_chain() {
    let e = |k: &str| std::env::var(k).unwrap_or_default();
    let mut a: Vec<String> = ["--only-data", "--reverseme", &e("RM_TEST_ENGINE"), "--data-target", &e("RM_TEST_CHAIN"), "--prefix", &e("RM_TEST_PREFIX")].map(String::from).to_vec();
    if !e("RM_TEST_SHOTS").is_empty() { a.extend(["--shots".into(), e("RM_TEST_SHOTS")]); }
    assert_eq!(super::selftest::run(&a), 0);
}
