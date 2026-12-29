//! Screenshots of selection, Copy special and the linked highlight (`--screenshots-select DIR`).
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::{FnMode, Pane, Screen};
use crate::model::disasm::Item;
use crate::settings::{Settings, ThemeChoice};
use crate::ui::seltext::published;

pub fn run(out: &std::path::Path, module: &str, exe: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-shots2").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-shots2").to_string_lossy().into_owned();
    s.reverseme_path = exe.to_string();
    s.font_size = 13.0;
    let mut h = Harness::new(base.join("cfg-shots2"), s, (1400, 860));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.settings.show_right = false;
    h.core.open_path(module.to_string());
    if !h.settle(300, |c| matches!(c.screen, Screen::Main(_))) {
        println!("FAIL: module did not open");
        return 1;
    }
    let rva = h.core.loaded().map(|l| {
        let mut v: Vec<_> = l.md.funcs.iter().filter(|f| f.size >= 120 && f.size <= 500).collect();
        v.sort_by_key(|f| std::cmp::Reverse(f.size));
        v.get(v.len() / 4).map(|f| f.rva).unwrap_or(0)
    }).unwrap_or(0);
    h.do_actions(vec![Action::Goto(rva), Action::SetMode(rva, FnMode::Code)]);
    h.settle(120, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.decomp.ready().is_some() && s.disasm.ready().is_some()).unwrap_or(false));
    h.settle(5, |_| false);
    // 1. a selection across lines and tokens
    let g = |h: &Harness, t: &str| published(&h.ctx, t);
    let nlines = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.decomp.ready().map(|d| d.lines.len())).unwrap_or(0);
    // first statement lines: the first line after the declarations that has a call or an assignment
    let first_stmt = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.decomp.ready().map(|d| d.lines.iter().enumerate().skip(2).position(|(_, l)| l.toks.iter().any(|t| t.text == "=")).map(|p| p + 2).unwrap_or(2))).unwrap_or(2);
    let (l0, l1) = (first_stmt, (first_stmt + 5).min(nlines.saturating_sub(1)));
    // a local variable token to double-click (a word, not a name that would be followed)
    let local = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.decomp.ready().and_then(|d| {
        (l0..d.lines.len()).find_map(|i| {
            let line = &d.lines[i];
            let mut col = line.indent;
            for t in &line.toks {
                if t.kind == crate::model::lex::Kind::Local {
                    return Some((i, col + 1));
                }
                col += t.text.chars().count();
            }
            None
        })
    }));
    if let (Some(a), Some(b)) = (g(&h, "code").and_then(|p| p.boundary_pos(l0, 6)), g(&h, "code").and_then(|p| p.boundary_pos(l1, 14))) {
        h.drag(a, b);
        h.shot(out, "20-code-selection");
    }
    // 2. a double-clicked word highlights just that identifier
    if let Some(p) = local.and_then(|(li, col)| g(&h, "code").and_then(|p| p.cell_pos(li, col))) {
        h.wait(600);
        h.click(p);
        h.click(p);
        h.shot(out, "21-code-word-select");
    }
    // 3. right-click menu of the C view
    if let Some(p) = local.and_then(|(li, col)| g(&h, "code").and_then(|p| p.cell_pos(li, col))) {
        h.right_click(p);
        h.shot(out, "22-code-context-menu");
        h.key(egui::Key::Escape, egui::Modifiers::NONE);
    }
    // 4. disassembly: selected instructions, the menu, the Copy special submenu
    h.do_actions(vec![Action::SetMode(rva, FnMode::Asm)]);
    for _ in 0..4 {
        h.frame();
    }
    let rows: Vec<usize> = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.disasm.ready().map(|d| d.d.items.iter().enumerate().filter(|(_, i)| matches!(i, Item::Insn(_))).map(|(i, _)| i).collect())).unwrap_or_default();
    if rows.len() > 8 {
        if let (Some(a), Some(b)) = (g(&h, "asm").and_then(|p| p.boundary_pos(rows[2], 30)), g(&h, "asm").and_then(|p| p.boundary_pos(rows[6], 50))) {
            h.drag(a, b);
            h.shot(out, "23-asm-selection");
            h.right_click(b);
            h.shot(out, "24-asm-context-menu");
            // walk the pointer down the menu; the Copy special entry opens its submenu on hover
            let mut best = 0usize;
            for k in 0..12 {
                let q = b + egui::vec2(60.0, 8.0 + 24.0 * k as f32);
                h.pointer_move(q);
                h.wait(60);
                let n = h.ink();
                if n > best + 400 {
                    best = n;
                    h.shot(out, "25-copy-special-menu");
                    if k > 3 {
                        break;
                    }
                }
            }
            h.key(egui::Key::Escape, egui::Modifiers::NONE);
        }
        h.do_actions(vec![Action::ShowCopyChooser(Pane::Asm)]);
        h.wait(300);
        h.shot(out, "26-copy-chooser");
        h.core.dialogs.copy_chooser = None;
    }
    // 5. split view: linked highlight both ways
    h.do_actions(vec![Action::SetMode(rva, FnMode::Split)]);
    for _ in 0..4 {
        h.frame();
    }
    let lm_line = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.decomp.ready().and_then(|d| d.linemap.as_ref().and_then(|m| (3..m.lines.len()).find(|&i| m.lines[i].kind == 'm' && m.lines[i].insns.len() >= 2)))).unwrap_or(l0);
    if let Some(p) = g(&h, "code").and_then(|p| p.cell_pos(lm_line, 6)) {
        h.click(p);
        h.settle(3, |_| false);
        h.shot(out, "27-linked-split-from-c");
    }
    let insn_row = h.core.loaded().and_then(|l| l.fns.get(&rva)).and_then(|s| s.disasm.ready().and_then(|d| d.d.items.iter().position(|i| matches!(i, Item::Insn(x) if x.is_call)))).or(rows.get(5).copied());
    if let Some(r) = insn_row {
        if let Some(p) = g(&h, "asm").and_then(|p| p.cell_pos(r, 30)) {
            h.click(p);
            h.settle(3, |_| false);
            h.shot(out, "28-linked-split-from-asm");
        }
    }
    // 6. read-only text in the side panel is selectable too
    h.core.settings.show_right = true;
    h.do_actions(vec![Action::SetMode(rva, FnMode::Code)]);
    for _ in 0..4 {
        h.frame();
    }
    h.drag(egui::pos2(1090.0, 163.0), egui::pos2(1250.0, 163.0));
    h.shot(out, "29-info-panel-selection");
    println!("screenshots written to {}", out.display());
    0
}
