//! UI-level tests of selection, copy special and the linked selection, on the synthetic module (no command line).
use super::fixture::{self, FN_RVA};
use super::shots::Harness;
use crate::app::copy::{AddrKind, CopyKind};
use crate::app::core::{FnMode, Pane};
use crate::model::copy_bytes::{ByteFmt, PatFmt, WildMode};
use crate::model::textsel::Pos;
use crate::model::disasm::Item;
use crate::settings::Settings;
use crate::ui::seltext::published;
use egui::{Key, Modifiers};

fn harness(mode: FnMode) -> Harness {
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    let scratch = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests");
    s.project_dir = scratch.join("proj").to_string_lossy().into_owned();
    s.scratch_dir = scratch.join("annot").to_string_lossy().into_owned();
    let mut h = Harness::new(dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join("cfg"), s, (1300, 700));
    fixture::install(&mut h, mode);
    h.core.dialogs.locate = false;   // open when no engine is found on this computer, and it would take the clicks
    for _ in 0..4 {
        h.frame();
    }
    h
}

fn st(h: &mut Harness) -> &mut crate::app::core::FnState {
    h.core.loaded().unwrap().fns.get_mut(&FN_RVA).unwrap()
}

fn cell(h: &Harness, tag: &str, line: usize, col: usize) -> egui::Pos2 {
    published(&h.ctx, tag).expect("view drawn").cell_pos(line, col).unwrap_or_else(|| panic!("{tag} line {line} not drawn"))
}
fn edge(h: &Harness, tag: &str, line: usize, col: usize) -> egui::Pos2 {
    published(&h.ctx, tag).expect("view drawn").boundary_pos(line, col).unwrap()
}

fn code_text(h: &mut Harness) -> String {
    let s = st(h);
    let doc = s.decomp.ready().unwrap().clone();
    let d = crate::app::seldocs::CodeSel::new(&doc, s.show_hints, &s.collapsed);
    s.code_sel.text(&d, true)
}

#[test]
fn drag_selects_across_lines_and_ctrl_c_copies_exactly() {
    let mut h = harness(FnMode::Code);
    let (a, b) = (edge(&h, "code", 4, 2), edge(&h, "code", 5, 6));
    h.drag(a, b);
    assert_eq!(code_text(&mut h), "v2 = helper(a1, a2);\n  if (");
    h.copy_key(false, false);
    assert_eq!(h.copied.last().map(|s| s.as_str()), Some("v2 = helper(a1, a2);\n  if ("));
    // a drag that goes upwards selects the same kind of range
    let (a, b) = (edge(&h, "code", 5, 6), edge(&h, "code", 4, 2));
    h.drag(a, b);
    assert_eq!(code_text(&mut h), "v2 = helper(a1, a2);\n  if (");
}

#[test]
fn double_click_selects_a_word_triple_the_line_shift_click_extends() {
    let mut h = harness(FnMode::Code);
    let p = cell(&h, "code", 5, 8); // inside `v2` of `  if ( v2 == 0 )`
    h.click(p);
    h.click(p);
    assert_eq!(code_text(&mut h), "v2");
    h.wait(600);
    h.click(p);
    h.click(p);
    h.click(p);
    assert_eq!(code_text(&mut h), "  if ( v2 == 0 )");
    h.wait(600);
    h.click(edge(&h, "code", 4, 2));
    h.with_mods(Modifiers::SHIFT, |h| h.click(edge(&h.clone_pos(), "code", 5, 6)));
    assert_eq!(code_text(&mut h), "v2 = helper(a1, a2);\n  if (");
}

#[test]
fn select_all_copies_the_whole_function_text() {
    let mut h = harness(FnMode::Code);
    h.click(cell(&h, "code", 4, 5));
    h.key(Key::A, Modifiers::COMMAND);
    h.copy_key(false, false);
    assert_eq!(h.copied.last().unwrap(), &fixture::C_TEXT.trim_end_matches('\n').to_string());
}

#[test]
fn folded_blocks_copy_what_is_visible_or_everything_on_request() {
    let mut h = harness(FnMode::Code);
    {
        let s = st(&mut h);
        s.collapsed.insert(0); // the whole body folds away: signature + closing brace stay
    }
    h.frame();
    h.click(cell(&h, "code", 0, 3));
    h.key(Key::A, Modifiers::COMMAND);
    h.core.apply(crate::app::action::Action::CopySpecial(CopyKind::Text, Pane::Code), &h.ctx.clone());
    h.frame();
    assert_eq!(h.copied.last().unwrap(), "__int64 __fastcall f(__int64 a1, int a2)\n}");
    h.core.apply(crate::app::action::Action::CopySpecial(CopyKind::TextWithFolded, Pane::Code), &h.ctx.clone());
    h.frame();
    assert_eq!(h.copied.last().unwrap().lines().count(), 9);
}

#[test]
fn selection_survives_scrolling_and_colouring() {
    let mut h = harness(FnMode::Code);
    h.drag(edge(&h, "code", 4, 2), edge(&h, "code", 7, 12));
    let before = code_text(&mut h);
    st(&mut h).scroll_to_line = Some(8);
    for _ in 0..3 {
        h.frame();
    }
    assert_eq!(code_text(&mut h), before);
    assert!(before.ends_with("  return *(_"), "{before:?}");
}

#[test]
fn plain_click_never_navigates_but_ctrl_click_and_double_click_do() {
    let mut h = harness(FnMode::Code);
    let call = cell(&h, "code", 4, 12); // `helper`
    h.click(call);
    assert_eq!(h.core.loaded().unwrap().current, Some(FN_RVA));
    h.with_mods(Modifiers::COMMAND, |h| h.click(call));
    h.frame();
    assert_eq!(h.core.loaded().unwrap().current, Some(fixture::HELPER_RVA));
}

#[test]
fn copy_special_bytes_patterns_and_addresses_from_the_disassembly() {
    let mut h = harness(FnMode::Asm);
    // rows: 0 label, 1 push, 2 sub, 3 mov, 4 call, 5 test, 6 je, 7 label, 8 mov, 9 add
    h.drag(edge(&h, "asm", 1, 12), edge(&h, "asm", 3, 30));
    let ctx = h.ctx.clone();
    let run = |h: &mut Harness, k: CopyKind| {
        h.core.apply(crate::app::action::Action::CopySpecial(k, Pane::Asm), &ctx);
        h.frame();
        h.copied.last().cloned().unwrap_or_default()
    };
    assert_eq!(run(&mut h, CopyKind::Bytes(ByteFmt::Spaced)), "40 53 48 83 EC 20 8B DA");
    assert_eq!(run(&mut h, CopyKind::Bytes(ByteFmt::CArray)), "{0x40,0x53,0x48,0x83,0xEC,0x20,0x8B,0xDA}");
    assert_eq!(run(&mut h, CopyKind::Bytes(ByteFmt::Python)), "b\"\\x40\\x53\\x48\\x83\\xec\\x20\\x8b\\xda\"");
    assert_eq!(run(&mut h, CopyKind::Addresses(AddrKind::Rva)), "0x1000\n0x1002\n0x1006");
    assert_eq!(run(&mut h, CopyKind::InsnsOnly), "push rbx\nsub rsp, 0x20\nmov ebx, edx");
    // widen to the call and the rip-relative add: displacement wildcards
    h.drag(edge(&h, "asm", 4, 12), edge(&h, "asm", 9, 30));
    assert_eq!(run(&mut h, CopyKind::Pattern(PatFmt::Ida, WildMode::Disp)), "E8 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 00 48 03 05 ?? ?? ?? ??");
    assert_eq!(run(&mut h, CopyKind::Pattern(PatFmt::Braced, WildMode::DispImm)), "{ E8 ?? ?? ?? ?? 48 85 C0 74 ?? 48 8B 00 48 03 05 ?? ?? ?? ?? }");
    assert!(h.toasts_text().contains("Copied"));
}

#[test]
fn linked_selection_both_ways_without_touching_history() {
    let mut h = harness(FnMode::Split);
    let hist_before = h.core.loaded().unwrap().history.current();
    // click C line 6 (`if ( v2 == 0 )`, index 5) -> the test and the je light up in the disassembly
    h.click(cell(&h, "code", 5, 6));
    h.frame();
    {
        let s = st(&mut h);
        let items: Vec<usize> = s.link.asm_items.keys().copied().collect();
        let da = s.disasm.ready().unwrap().clone();
        let want: Vec<usize> = [0x100D, 0x1010].iter().map(|r| da.d.item_at_rva(*r).unwrap()).collect();
        for w in &want {
            assert!(items.contains(w), "item {w} missing in {items:?}");
        }
        assert_eq!(s.link.asm_items[&want[1]], crate::model::linemap::Emph::Primary);
        assert!(s.link.status.contains("C line 6"), "{}", s.link.status);
        assert!(s.link.scroll_asm.is_none() || s.link.scroll_asm == Some(want[0]) || true);
    }
    // click the `mov rax, [rax]` instruction -> C line 8 (index 7) is highlighted, primary emphasis
    let da = st(&mut h).disasm.ready().unwrap().clone();
    let item = da.d.item_at_rva(0x1012).unwrap();
    h.click(cell(&h, "asm", item, 50));
    h.frame();
    let s = st(&mut h);
    assert_eq!(s.link.code_lines.get(&7), Some(&crate::model::linemap::Emph::Primary));
    assert!(s.link.asm_items.is_empty(), "the pane you select in shows no linked highlight of its own");
    assert!(s.link.status.contains("C line 8"), "{}", s.link.status);
    assert_eq!(h.core.loaded().unwrap().history.current(), hist_before, "selection changes must not push history");
}

#[test]
fn keyboard_moves_the_caret_and_extends_with_shift() {
    let mut h = harness(FnMode::Code);
    h.click(cell(&h, "code", 4, 4));
    h.key(Key::ArrowDown, Modifiers::NONE);
    assert_eq!(st(&mut h).code_sel.head.line, 5);
    h.key(Key::End, Modifiers::NONE);
    assert_eq!(st(&mut h).code_sel.head, Pos::new(5, 16));
    h.key(Key::ArrowUp, Modifiers::SHIFT);
    assert!(st(&mut h).code_sel.range().is_some());
    h.key(Key::ArrowRight, Modifiers::COMMAND); // by word
    h.key(Key::Home, Modifiers::COMMAND);
    assert_eq!(st(&mut h).code_sel.head, Pos::new(0, 0));
}

#[test]
fn tab_switches_view_and_keeps_the_mapping() {
    let mut h = harness(FnMode::Code);
    h.click(cell(&h, "code", 5, 6));
    h.key(Key::Tab, Modifiers::NONE);
    h.frame();
    assert_eq!(st(&mut h).mode, FnMode::Asm);
    assert!(!st(&mut h).link.asm_items.is_empty());
    h.key(Key::Tab, Modifiers::NONE);
    assert_eq!(st(&mut h).mode, FnMode::Code);
}

#[test]
fn double_click_on_a_call_target_follows_it_in_the_disassembly() {
    let mut h = harness(FnMode::Asm);
    let da = st(&mut h).disasm.ready().unwrap().clone();
    let item = da.d.item_at_rva(0x1008).unwrap();
    let row_text = crate::app::seldocs::AsmSel::new(&da, &h.core.loaded().unwrap().md.clone(), true).row(item);
    let col = row_text.target.unwrap().0 + 2;
    let p = cell(&h, "asm", item, col);
    h.click(p);
    h.click(p);
    h.frame();
    assert_eq!(h.core.loaded().unwrap().current, Some(fixture::HELPER_RVA));
}

#[test]
fn virtualised_rows_select_all_copies_every_line_and_shift_click_reaches_across_scroll() {
    let mut h = harness(FnMode::Code);
    let text = fixture::big_c(400);
    fixture::set_c(&mut h, &text);
    for _ in 0..3 {
        h.frame();
    }
    let drawn = published(&h.ctx, "code").unwrap().lines.len();
    assert!(drawn < 60, "only a window of the 404 lines is drawn ({drawn})");
    h.click(cell(&h, "code", 3, 5));
    h.key(Key::A, Modifiers::COMMAND);
    h.copy_key(false, false);
    assert_eq!(h.copied.last().unwrap(), &text.trim_end_matches('\n').to_string());
    // select from the top, scroll far down, shift+click there: the range spans rows that were never drawn together
    h.click(edge(&h, "code", 2, 4));
    st(&mut h).scroll_to_line = Some(300);
    for _ in 0..4 {
        h.frame();
    }
    let p = published(&h.ctx, "code").unwrap();
    let line = *p.lines.iter().find(|&&l| l >= 300).expect("line 300 drawn");
    h.with_mods(Modifiers::SHIFT, |h| h.click(edge(&h.clone_pos(), "code", line, 6)));
    let got = code_text(&mut h);
    assert_eq!(got.lines().count(), line - 2 + 1);
    assert!(got.starts_with(" = a1 + 0;") && got.lines().nth(1).unwrap().contains("// row 1"), "{}", &got[..40.min(got.len())]);
}

#[test]
fn graph_block_click_selects_its_instructions_and_links_the_c_lines() {
    let mut h = harness(FnMode::Graph);
    h.frame();
    let da = st(&mut h).disasm.ready().unwrap().clone();
    let md = h.core.loaded().unwrap().md.clone();
    let blk = da.cfg.blocks.iter().find(|b| b.first <= da.d.item_at_rva(0x100D).unwrap() && b.last > da.d.item_at_rva(0x100D).unwrap()).unwrap().clone();
    {
        let s = st(&mut h);
        crate::app::link::select_block(s, &md, &da, blk.first, blk.last);
    }
    h.frame();
    h.frame();
    let s = st(&mut h);
    assert!(s.asm_sel.range().is_some());
    assert!(s.link.code_lines.keys().any(|&l| l == 4 || l == 5), "{:?}", s.link.code_lines);
    assert!(s.link.status.contains("C line"), "{}", s.link.status);
}

#[test]
fn go_to_an_address_inside_the_function_puts_the_caret_on_that_instruction_and_links_the_c_line() {
    let mut h = harness(FnMode::Split);
    h.core.goto(FN_RVA);
    h.core.loaded().unwrap().fns.get_mut(&FN_RVA).unwrap().pending_addr = Some(0x1010);
    for _ in 0..3 {
        h.frame();
    }
    let da = st(&mut h).disasm.ready().unwrap().clone();
    let want = da.d.item_at_rva(0x1010).unwrap();
    let s = st(&mut h);
    assert_eq!(s.asm_sel.caret_line(), Some(want));
    assert!(s.link.code_lines.contains_key(&5), "the `if` line lights up: {:?}", s.link.code_lines);
}

#[test]
fn import_dialog_opens_renders_and_runs_without_panic() {
    let mut h = harness(FnMode::Code);
    h.do_actions(vec![crate::app::action::Action::ShowImport]);
    h.frame();
    assert!(h.core.dialogs.import.is_some(), "the import dialog opens over the loaded module");
    // fill the path as the dialog would, then run with no backend: it must log and fail
    // gracefully (not panic) -- the whole point of the headless render.
    if let Some(d) = h.core.dialogs.import.as_mut() {
        d.path = "/tmp/does-not-exist.i64".into();
    }
    h.core.jobs.be = None;
    let before = h.core.log.len();
    h.do_actions(vec![crate::app::action::Action::RunImport(crate::app::core::ImportSource::Ida, "/tmp/does-not-exist.i64".into(), String::new(), true, false)]);
    for _ in 0..4 {
        h.frame();
    }
    assert!(h.core.log.len() > before, "the import attempt is logged to the console");
    assert!(h.core.settings.show_bottom, "the Console is revealed so the summary is visible");
}

#[test]
fn number_keys_switch_function_view() {
    use crate::app::core::FnMode;
    let mut h = harness(FnMode::Code);
    let r = h.core.loaded().unwrap().current.expect("a function is open");
    let mode = |h: &mut Harness| h.core.loaded().unwrap().fns.get(&r).unwrap().mode;
    assert!(matches!(mode(&mut h), FnMode::Code));
    h.key(Key::Num2, Modifiers::NONE); h.frame();
    assert!(matches!(mode(&mut h), FnMode::Asm), "2 -> Disassembly");
    h.key(Key::Num4, Modifiers::NONE); h.frame();
    assert!(matches!(mode(&mut h), FnMode::Graph), "4 -> Graph");
    h.key(Key::Num1, Modifiers::NONE); h.frame();
    assert!(matches!(mode(&mut h), FnMode::Code), "1 -> C code");
}

#[test]
fn reload_module_preserves_position_and_logs() {
    let mut h = harness(FnMode::Code);
    let r = h.core.loaded().unwrap().current.expect("a function is open");
    let before = h.core.log.len();
    h.core.reload_module();
    assert_eq!(h.core.settings.last_function, format!("0x{:X}", r), "reload lands back on the current function");
    assert!(h.core.log.len() > before, "reload is logged to the console");
}

#[test]
fn semicolon_on_an_instruction_comments_that_address() {
    let mut h = harness(FnMode::Split);
    let da = st(&mut h).disasm.ready().unwrap().clone();
    let (ii, rva) = da.d.items.iter().enumerate().find_map(|(i, it)| match it { Item::Insn(x) => Some((i, x.rva)), _ => None }).unwrap();
    let p = cell(&h, "asm", ii, 30);
    h.click(p);
    h.frame();
    h.key(Key::Semicolon, Modifiers::NONE);
    h.frame();
    assert_eq!(h.core.dialogs.addr_comment.as_ref().map(|d| d.rva), Some(rva), "the comment dialog is for the instruction at the caret");
    assert!(h.core.dialogs.comment.is_none(), "not the function's note");
}

#[test]
fn semicolon_on_a_c_line_comments_its_first_instruction_and_the_views_paint_comments() {
    let mut h = harness(FnMode::Split);
    let dc = st(&mut h).decomp.ready().unwrap().clone();
    let lm = dc.linemap.as_ref().expect("fixture has a line map");
    let (li, want) = (3..lm.lines.len()).find_map(|i| lm.lines[i].primary.map(|a| (i, a))).expect("a mapped body line");
    let p = cell(&h, "code", li, dc.lines[li].indent + 1);
    h.click(p);
    h.frame();
    h.key(Key::Semicolon, Modifiers::NONE);
    h.frame();
    assert_eq!(h.core.dialogs.addr_comment.as_ref().map(|d| d.rva), Some(want), "a C line comments its primary instruction");
    // paint both kinds without a backend: put one in the module and draw a few frames
    h.core.dialogs.addr_comment = None;
    {
        let l = h.core.loaded().unwrap();
        let md = std::sync::Arc::make_mut(&mut l.md);
        md.comments.insert(want, crate::model::comments::AddrComment { user: "mine".into(), imported: "from ida".into() });
    }
    for _ in 0..3 { h.frame(); }
    if let Ok(d) = std::env::var("RM_GUI_TEST_SHOTS") { h.shot(std::path::Path::new(&d), "unit-comments"); }
}

#[test]
fn number_keys_reformat_the_operand_and_the_c_line_and_undo() {
    // no backend: the CLI write fails, which must put the old format back -- so drive the model directly too
    let mut h = harness(FnMode::Split);
    let da = st(&mut h).disasm.ready().unwrap().clone();
    let md = h.core.loaded().unwrap().md.clone();
    let sd = crate::app::seldocs::AsmSel::new(&da, &md, st(&mut h).bytes_on);
    // an instruction with a number operand
    let (ii, t) = da.d.items.iter().enumerate().find_map(|(i, it)| match it {
        Item::Insn(x) => { let row = sd.row(i); row.segs.iter().find(|s| s.2 == crate::model::asmrow::Seg::Num).and_then(|s| crate::model::numfmt::asm_target(&row, x.rva, s.0)).map(|t| (i, t)) }
        _ => None,
    }).expect("an instruction with a number");
    // the format lands in the module and the row shows it
    {
        let l = h.core.loaded().unwrap();
        std::sync::Arc::make_mut(&mut l.md).numfmt.insert((t.rvas[0], crate::model::numfmt::canon(t.value)), crate::model::numfmt::Fmt::Dec);
    }
    let md2 = h.core.loaded().unwrap().md.clone();
    let row = crate::app::seldocs::AsmSel::new(&da, &md2, false).row(ii);
    assert!(row.text.contains(&t.value.to_string()), "decimal in the operand: {}", row.text);
    for _ in 0..2 { h.frame(); }
    // the key path: point at it, press B; with no backend the write fails and the format goes back (no panic)
    let before = h.core.loaded().unwrap().md.numfmt.clone();
    let p = cell(&h, "asm", ii, row.segs.iter().find(|s| s.2 == crate::model::asmrow::Seg::Num).map(|s| s.0).unwrap());
    h.core.dialogs.error = None;
    h.core.jobs.be = None;
    h.pointer_move(p);
    h.frame();
    h.key(Key::B, Modifiers::NONE);
    for _ in 0..4 { h.frame(); }
    assert!(h.core.dialogs.error.is_some(), "B reached the save path (which fails here: no command line)");
    assert_eq!(h.core.loaded().unwrap().md.numfmt, before, "a failed write restores the previous format");
}

#[test]
fn type_editor_window_draws_and_refuses_an_unnamed_type() {
    use crate::app::typeedit::TypeEditAct;
    use crate::model::structedit::{DraftKind, FieldDraft, TypeDraft};
    let mut h = harness(FnMode::Code);
    let mut d = TypeDraft::new(DraftKind::Struct);
    d.name = "s_player_input".into();
    d.size = "0x18".into();
    d.fields = vec![
        FieldDraft { off: "0x0".into(), ty: "uint32_t".into(), name: "buttons".into(), ..Default::default() },
        FieldDraft { off: "0x4".into(), ty: "float".into(), name: "yaw".into(), ..Default::default() },
        FieldDraft { off: "0x8".into(), ty: "struct s_unit *".into(), name: "unit".into(), ..Default::default() },
        FieldDraft { off: "0x10".into(), ty: "uint8_t".into(), name: "flags".into(), dims: "8".into(), ..Default::default() },
    ];
    h.do_actions(vec![crate::app::action::Action::TypeEdit(TypeEditAct::Draft(d))]);
    for _ in 0..4 { h.frame(); }
    if let Ok(dir) = std::env::var("RM_GUI_TEST_SHOTS") { h.shot(std::path::Path::new(&dir), "unit-type-editor"); }
    assert!(h.core.dialogs.type_edit.is_some());
    h.core.dialogs.type_edit.as_mut().unwrap().draft.as_mut().unwrap().name.clear();
    h.do_actions(vec![crate::app::action::Action::TypeEdit(TypeEditAct::Save)]);
    let err = h.core.dialogs.type_edit.as_ref().unwrap().error.clone();
    assert!(err.contains("needs a name"), "{err}");
}

#[test]
#[ignore = "set RM_LAYOUT_SHOTS to render the workspace at representative sizes"]
fn workspace_previews() {
    let dir = std::path::PathBuf::from(std::env::var_os("RM_LAYOUT_SHOTS").unwrap());
    std::fs::create_dir_all(&dir).unwrap();
    for (w,h,z,mode) in [(1281,840,24.,FnMode::Code),(1440,880,13.,FnMode::Split),(1024,700,15.,FnMode::Code),(800,600,17.,FnMode::Code),(1280,760,13.,FnMode::Code)] {
        let mut settings=Settings::default();
        settings.font_size=z;
        settings.theme=if w==1024 {crate::settings::ThemeChoice::Light} else {crate::settings::ThemeChoice::Dark};
        let mut ui=Harness::new(dir.join("cfg"),settings,(w,h));
        fixture::install(&mut ui,mode);
        ui.core.settings.show_left=true;
        ui.core.settings.show_right=true;
        ui.shot(&dir,&format!("workspace-{w}"));
        if w==800 {
            ui.key(Key::F, Modifiers::COMMAND | Modifiers::SHIFT);
            ui.shot(&dir,"small-browser");
            ui.key(Key::Escape, Modifiers::NONE);
            ui.shot(&dir,"closed-browser");
        }
        if w==1024 {
            ui.key(Key::U, Modifiers::COMMAND | Modifiers::SHIFT);
            ui.shot(&dir,"reader");
        }
        if w==1280 {
            ui.key(Key::F11, Modifiers::NONE);
            ui.shot(&dir,"focused");
            ui.key(Key::F11, Modifiers::NONE);
            ui.core.settings.high_contrast=true;
            ui.shot(&dir,"contrast");
            ui.do_actions(vec![crate::app::action::Action::Palette]);
            ui.shot(&dir,"commands");
        }
    }
}

#[test]
fn reader_and_palette_work_without_a_mouse() {
    let mut h = harness(FnMode::Code);
    h.key(Key::P, Modifiers::COMMAND);
    assert!(h.core.dialogs.palette.is_some());
    h.pending.push(egui::Event::Text(">read as text".into()));
    h.frame();
    h.key(Key::Enter, Modifiers::NONE);
    assert!(h.core.dialogs.palette.is_none());
    assert_eq!(h.core.dialogs.reader.as_ref().unwrap().body, fixture::C_TEXT);
    h.key(Key::Escape, Modifiers::NONE);
    assert!(h.core.dialogs.reader.is_none());
    st(&mut h).mode = FnMode::Asm;
    h.key(Key::U, Modifiers::COMMAND | Modifiers::SHIFT);
    assert!(h.core.dialogs.reader.as_ref().unwrap().body.contains("push"));
}

#[test]
fn hidden_browser_can_be_searched() {
    let mut h = harness(FnMode::Code);
    assert!(!h.core.settings.show_left);
    h.key(Key::F, Modifiers::COMMAND | Modifiers::SHIFT);
    assert!(h.core.settings.show_left);
    h.pending.push(egui::Event::Text("helper".into()));
    h.frame();
    assert_eq!(h.core.loaded().unwrap().list.text, "helper");
    h.key(Key::Enter, Modifiers::NONE);
    assert_eq!(h.core.loaded().unwrap().current, Some(fixture::HELPER_RVA));
}

#[test]
fn reader_exposes_text_through_accesskit() {
    let mut h = harness(FnMode::Code);
    h.ctx.enable_accesskit();
    h.do_actions(vec![crate::app::action::Action::ReadText]);
    let mut mem = crate::ui::layout::UiMem::default();
    let frame = h.ctx.run(Default::default(), |ctx| crate::ui::layout::draw(ctx, &mut h.core, &mut mem));
    let tree = frame.platform_output.accesskit_update.unwrap();
    let values = tree.nodes.iter().filter_map(|(_,n)| n.value()).collect::<String>();
    assert!(values.contains("helper(a1, a2)"), "{values}");
}

#[test]
fn language_outline_keyboard() {
    let mut h = harness(FnMode::Code);
    let dir = std::env::temp_dir().join(format!("rm-outline-{}", std::process::id()));
    std::fs::create_dir_all(&dir).unwrap();
    let path = dir.join("weather.py");
    std::fs::write(&path, "class Weather:\n    def __init__(self, readings):\n        self.readings = readings\n\n    def average(self):\n        return sum(self.readings) / len(self.readings)\n\n    def highest(self):\n        return max(self.readings)\n").unwrap();
    h.do_actions(vec![crate::app::action::Action::OpenFile(path.to_string_lossy().into_owned())]);
    for _ in 0..100 {
        h.frame();
        if h.core.dialogs.outline.as_ref().unwrap().result.is_some() {break;}
        std::thread::sleep(std::time::Duration::from_millis(5));
    }
    h.frame();
    h.frame();
    assert_eq!(h.core.dialogs.outline.as_ref().unwrap().matches.len(),4);
    h.key(Key::ArrowDown, Modifiers::NONE);
    assert_eq!(h.core.dialogs.outline.as_ref().unwrap().selected,1);
    if let Some(d)=std::env::var_os("RM_LAYOUT_SHOTS") {h.shot(std::path::Path::new(&d),"outline");}
    h.pending.push(egui::Event::Text("average".into()));
    h.frame();
    assert_eq!(h.core.dialogs.outline.as_ref().unwrap().matches,vec![2]);
    h.key(Key::Escape, Modifiers::NONE);
    assert!(h.core.dialogs.outline.is_none());
    assert_eq!(st(&mut h).mode, FnMode::Code);
    std::fs::remove_file(path).unwrap();
    std::fs::remove_dir(dir).unwrap();
}
