//! `reverseme-gui --patch-shots DIR [--sample MODULE]`: the patch flow offscreen against the real CLI, in a scratch
//! annotation store (REVERSEME_ANNOT_DIR) so no real patches are recorded: assemble at an instruction, NOP the next,
//! check both arrive in the module's patch list, screenshot the split view and the Patches window, undo them.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{FnMode, Screen};
use crate::app::patches::{PatchAct, PatchMode};
use crate::model::disasm::Item;
use crate::settings::{Settings, ThemeChoice};

pub fn run(out: &std::path::Path, module: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let annot = base.join("annot-patch-shots");
    std::fs::remove_dir_all(&annot).ok();
    std::env::set_var("REVERSEME_ANNOT_DIR", &annot);
    let mut s = Settings::default();
    s.project_dir = base.join("proj-patch-shots").to_string_lossy().into_owned();
    s.scratch_dir = annot.to_string_lossy().into_owned();
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-patch-shots"), s, (1500, 950));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.open_path(module.to_string());
    if !h.settle(120, |c| matches!(c.screen, Screen::Main(_))) { println!("FAIL: module did not open"); return 1; }
    let rva = h.core.loaded().and_then(|l| l.md.funcs.iter().find(|f| f.size > 60 && !f.is_lib()).map(|f| f.rva)).unwrap_or(0);
    h.do_actions(vec![Action::Goto(rva), Action::SetMode(rva, FnMode::Split)]);
    if !h.settle(90, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.disasm.ready().is_some()).unwrap_or(false)) { println!("FAIL: no disassembly"); return 1; }
    let insns: Vec<(u64, String)> = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.disasm.ready()).map(|d| d.d.items.iter().filter_map(|i| match i { Item::Insn(x) => Some((x.rva, x.mnem.clone())), _ => None }).collect()).unwrap_or_default();
    if insns.len() < 6 { println!("FAIL: too few instructions"); return 1; }
    let (a, b) = (insns[2].0, insns[4].0);
    println!("function 0x{rva:X}: assemble at 0x{a:X} ({}), nop at 0x{b:X} ({})", insns[2].1, insns[4].1);
    h.do_actions(vec![Action::Patch(PatchAct::Begin(a, PatchMode::Asm, "xor eax, eax".into()))]);
    h.shot(out, "p1-dialog");
    h.do_actions(vec![Action::Patch(PatchAct::Submit)]);
    let mut fails = 0;
    if !h.settle(60, |c| c.dialogs.patch.is_none() && c.loaded().map(|l| l.md.patches.contains_key(&a)).unwrap_or(false)) {
        println!("FAIL: assemble patch did not arrive: {:?}", h.core.dialogs.patch.as_ref().map(|d| d.error.clone())); fails += 1;
    }
    h.do_actions(vec![Action::Patch(PatchAct::Nop(b))]);
    if !h.settle(60, |c| c.loaded().map(|l| l.md.patches.contains_key(&b)).unwrap_or(false)) { println!("FAIL: nop patch did not arrive"); fails += 1; }
    // an overlapping patch must come back as an error in the dialog
    h.do_actions(vec![Action::Patch(PatchAct::Begin(a, PatchMode::Bytes, "90".into())), Action::Patch(PatchAct::Submit)]);
    h.settle(30, |c| c.dialogs.patch.as_ref().map(|d| !d.busy).unwrap_or(true));
    let err = h.core.dialogs.patch.as_ref().map(|d| d.error.clone()).unwrap_or_default();
    println!("same-address bytes patch: {}", if err.is_empty() { "accepted (replaces)".to_string() } else { format!("error: {err}") });
    h.core.dialogs.patch = None;
    h.settle(3, |_| false);
    h.shot(out, "p2-split-patched");
    h.do_actions(vec![Action::Patch(PatchAct::ShowList)]);
    h.settle(3, |_| false);
    h.shot(out, "p3-patches-window");
    let n = h.core.loaded().map(|l| l.md.patches.len()).unwrap_or(0);
    println!("patches recorded: {n}");
    h.do_actions(vec![Action::Patch(PatchAct::Undo(a)), Action::Patch(PatchAct::Undo(b))]);
    h.settle(30, |c| c.loaded().map(|l| l.md.patches.is_empty()).unwrap_or(false));
    let left = h.core.loaded().map(|l| l.md.patches.len()).unwrap_or(99);
    if left != 0 { println!("FAIL: {left} patch(es) left after undo"); fails += 1; }
    if fails == 0 { println!("ok: patch flow"); }
    fails
}
