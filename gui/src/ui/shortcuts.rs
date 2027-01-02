//! Global keyboard shortcuts. Plain letters only fire when no text box has focus.
use crate::app::action::Action;
use crate::app::core::Core;
use crate::app::tabs::TabKind;
use egui::{Context, Key, Modifiers};

pub fn handle(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    if core.dialogs.reader.is_some() || core.dialogs.outline.is_some() { return; }
    let typing = super::seltext::typing(ctx);
    let modal = core.dialogs.goto.is_some() || core.dialogs.rename.is_some() || core.dialogs.rename_local.is_some() || core.dialogs.set_type.is_some() || core.dialogs.comment.is_some() || core.dialogs.palette.is_some() || core.dialogs.copy_chooser.is_some() || core.dialogs.pool.is_some() || core.dialogs.addr_comment.is_some() || core.dialogs.type_edit.is_some();
    let (cmd, alt) = (Modifiers::COMMAND, Modifiers::ALT);
    let k = |key, m| ctx.input_mut(|i| i.consume_key(m, key));
    // several open modules: Ctrl+Tab / Ctrl+Shift+Tab cycle, Alt+1..9 jump (checked before the plain
    // 1-4 view keys below, which would otherwise also match Alt+digit), Ctrl+Shift+D toggles Compare.
    if !modal {
        if k(Key::Tab, cmd | Modifiers::SHIFT) { acts.push(Action::Diff(crate::app::diff::DiffAct::Close)); acts.push(Action::CycleModule(-1)); }
        if k(Key::Tab, cmd) { acts.push(Action::Diff(crate::app::diff::DiffAct::Close)); acts.push(Action::CycleModule(1)); }
        if k(Key::D, cmd | Modifiers::SHIFT) { acts.push(Action::Diff(crate::app::diff::DiffAct::Toggle)); }
        let digits = [Key::Num1, Key::Num2, Key::Num3, Key::Num4, Key::Num5, Key::Num6, Key::Num7, Key::Num8, Key::Num9];
        for (i, d) in digits.iter().enumerate() {
            if ctx.input(|inp| inp.modifiers.alt && !inp.modifiers.command) && k(*d, alt) { acts.push(Action::Diff(crate::app::diff::DiffAct::Close)); acts.push(Action::SwitchModule(i)); }
        }
    }
    if !modal && k(Key::U, cmd | Modifiers::SHIFT) { acts.push(Action::ReadText); }
    if !modal && (k(Key::K, cmd) || k(Key::P, cmd)) { acts.push(Action::Palette); }
    if k(Key::O, cmd) { acts.push(Action::Browse); }
    if k(Key::R, cmd) { acts.push(Action::ReloadModule); }
    if k(Key::F1, Modifiers::NONE) { acts.push(Action::ShowHelp("shortcuts".into())); }
    if k(Key::ArrowLeft, alt) { acts.push(Action::Back); }
    if k(Key::ArrowRight, alt) { acts.push(Action::Forward); }
    if k(Key::Z, cmd) && !typing { acts.push(Action::Undo); }
    if k(Key::Y, cmd) && !typing { acts.push(Action::Redo); }
    // Ctrl+F searches what you are reading; the function list has its filter when it is the one in use (or on Ctrl+Shift+F)
    if !modal && !core.show_diff {
        let list = core.dialogs.list_focused;
        if core.settings.keymap != crate::settings::Keymap::Ghidra && k(Key::F, cmd | Modifiers::SHIFT) { core.dialogs.focus_filter = true; }
        if !ctx.input(|i| i.modifiers.shift) && k(Key::F, cmd) {
            let f = core.loaded().and_then(|l| match l.tabs.get(l.active) { Some(TabKind::Function(r)) if !list => Some(*r), _ => None });
            match (f, core.loaded()) {
                (Some(r), Some(l)) => { let md = l.md.clone(); if let Some(st) = l.fns.get_mut(&r) { crate::app::find::open(&mut l.find, st, &md); } }
                _ => core.dialogs.focus_filter = true,
            }
        }
        if let Some(l) = core.loaded() {
            let back = k(Key::F3, Modifiers::SHIFT);
            if (back || k(Key::F3, Modifiers::NONE)) && !l.find.q.text.is_empty() {
                let md = l.md.clone(); l.find.open = true;
                if let Some(st) = l.current.and_then(|r| l.fns.get_mut(&r)) { crate::app::find::refresh(&l.find, st, &md); crate::app::find::step(st, &md, back, false); }
            }
        }
    }
    if !modal {
        let back = k(Key::F4, Modifiers::SHIFT);
        if back || k(Key::F4, Modifiers::NONE) { if let Some(l) = core.loaded() { crate::app::refs::step(l, back, acts); } }
    }
    if !typing && !modal && k(Key::Num0, cmd) { core.settings.font_size = 13.; core.settings_dirty = true; }
    if !typing {   // IDA's search keys
        if k(Key::B, alt) { acts.push(Action::OpenSearch(crate::model::search::Mode::Bytes)); }
        if k(Key::I, alt) { acts.push(Action::OpenSearch(crate::model::search::Mode::Immediate)); }
        if k(Key::T, alt) { acts.push(Action::OpenSearch(crate::model::search::Mode::Strings)); }
    }
    if k(Key::Plus, cmd) || k(Key::Equals, cmd) { core.settings.font_size = (core.settings.font_size + 1.0).min(30.0); core.settings_dirty = true; }
    if k(Key::Minus, cmd) { core.settings.font_size = (core.settings.font_size - 1.0).max(9.0); core.settings_dirty = true; }
    let wheel = ctx.input(|i| if i.modifiers.command { i.raw_scroll_delta.y } else { 0.0 });
    if wheel != 0.0 { core.settings.font_size = (core.settings.font_size + wheel.signum()).clamp(9.0, 30.0); core.settings_dirty = true; }
    if typing || modal || core.show_diff { return; }   // the Compare view has its own keys (ui/diff.rs)
    let cur = core.loaded().and_then(|l| l.current);
    let hover: Option<u64> = ctx.data(|d| d.get_temp(egui::Id::new(super::code::HOVER_KEY))).flatten();
    if k(Key::G, Modifiers::NONE) { core.dialogs.goto = Some(String::new()); }
    use super::keys::{binding, Cmd};
    let km = core.settings.keymap;
    let kb = |c: Cmd| { let (key, m) = binding(km, c); ctx.input_mut(|i| i.consume_key(m, key)) };
    if kb(Cmd::Rename) {
        // N renames the token under the cursor: a function (or the current one) through BeginRename, a data
        // global through BeginRenameData. (The key path has no token text, so the data dialog starts empty;
        // the right-click "Rename data..." entry seeds the current name.)
        if let Some(r) = hover {
            if core.loaded().map(|l| l.md.find(r).is_some()).unwrap_or(false) { acts.push(Action::BeginRename(r)); }
            else { acts.push(Action::BeginRenameData(r, String::new())); }
        } else if let Some(r) = cur {
            acts.push(Action::BeginRename(r));
        }
    }
    // in the data view the xrefs key means the row clicked there, not the function opened before
    if let Some(l) = core.loaded().filter(|l| l.tabs.get(l.active) == Some(&TabKind::Hex)) {
        if let Some(q) = super::listing::query_at_cursor(l) { if kb(Cmd::Xrefs) { acts.push(Action::ShowXrefs(q)); } }
    }
    if let Some(r) = cur {
        if k(Key::Semicolon, Modifiers::NONE) {
            // the address at the caret (an instruction, a C line's code) gets the comment; no caret: the function's note
            match core.loaded().and_then(|l| l.fns.get(&r)).and_then(crate::app::comments::caret_addr) {
                Some(a) => acts.push(Action::BeginAddrComment(a)),
                None => acts.push(Action::BeginComment(r)),
            }
        }
        if k(Key::A, Modifiers::NONE) { let multi: Vec<u64> = core.loaded().map(|l| l.extra.classes.multi.iter().copied().collect()).unwrap_or_default(); acts.push(Action::Class(crate::app::class_state::ClassAct::BeginAssign(if multi.is_empty() { vec![r] } else { multi }))); }
        if k(Key::F5, Modifiers::NONE) { acts.push(Action::Reload(r)); }
        // IDA's number keys on the number under the pointer: H hex <-> decimal, _ signed, R character, B binary
        {
            use crate::model::numfmt::Fmt;
            let pick = |key: &str| -> Option<crate::app::numfmt::NumTarget> { ctx.data(|d| d.get_temp(egui::Id::new(key))).flatten() };
            let num = pick(crate::app::numfmt::NUM_KEY_ASM).map(|t| (t, true)).or_else(|| pick(crate::app::numfmt::NUM_KEY_C).map(|t| (t, false)));
            // consumed: a view republishes it each frame it is drawn, so one that is no longer shown cannot leave a stale number
            ctx.data_mut(|d| { for key in [crate::app::numfmt::NUM_KEY_ASM, crate::app::numfmt::NUM_KEY_C] { d.remove::<Option<crate::app::numfmt::NumTarget>>(egui::Id::new(key)); } });
            let want = if k(Key::H, Modifiers::NONE) { Some(None) }
                else if k(Key::Minus, Modifiers::SHIFT) { Some(Some(Fmt::Signed)) }
                else if k(Key::R, Modifiers::NONE) { Some(Some(Fmt::Char)) }
                else if k(Key::B, Modifiers::NONE) { Some(Some(Fmt::Bin)) } else { None };
            match (want, num) {
                (Some(f), Some((t, in_asm))) => {
                    // H: decimal when it shows as hex now, else hex
                    let f = f.unwrap_or(if t.shown.starts_with("0x") || t.shown.starts_with("0X") || t.shown.ends_with('h') { Fmt::Dec } else { Fmt::Hex });
                    let owner = if in_asm { core.loaded().and_then(|l| l.md.containing(t.rvas[0]).map(|x| x.rva)).unwrap_or(r) } else { r };
                    acts.push(Action::SetNumFmt(owner, t, Some(f)));
                }
                (Some(_), None) => core.toast("Number format: point at a number first (H hex/decimal, _ signed, R character, B binary)"),
                _ => {}
            }
        }
        if k(Key::D, cmd) { acts.push(Action::ToggleBookmark(r)); }
        if kb(Cmd::CallGraph) { acts.push(Action::OpenTab(TabKind::CallGraph(r))); acts.push(Action::LoadCallGraph(r)); }
        if kb(Cmd::Xrefs) {
            // the token under the pointer / at the caret in the C view, else the address under the pointer, else this function
            let q: Option<crate::model::xrefs::XrefQuery> = ctx.data(|d| d.get_temp(egui::Id::new(super::code::XREF_KEY))).flatten();
            let q = q.or_else(|| hover.map(|a| crate::model::xrefs::XrefQuery::Addr(a, core.loaded().and_then(|l| l.md.find(a).map(|f| f.name.clone())).unwrap_or_else(|| crate::util::hex(a)))))
                .unwrap_or_else(|| crate::model::xrefs::XrefQuery::Addr(r, core.loaded().and_then(|l| l.md.find(r).map(|f| f.name.clone())).unwrap_or_default()));
            acts.push(Action::ShowXrefs(q));
        }
        if k(Key::Space, Modifiers::NONE) {
            if let Some(st) = core.loaded().and_then(|l| l.fns.get(&r)) {
                use crate::app::core::FnMode::*;
                acts.push(Action::SetMode(r, if st.mode == Graph { Code } else { Graph }));
            }
        }
    }
    let on_fn = matches!(core.tab_of_active(), Some(TabKind::Function(_)));
    if let (Some(r), true) = (cur, on_fn) {
        let mode = core.loaded().and_then(|l| l.fns.get(&r)).map(|s| (s.mode, s.focus));
        if let Some((m, focus)) = mode {
            use crate::app::core::FnMode::*;
            // 1/2/3/4 switch the view directly (also on the mode-bar tooltips).
            if k(Key::Num1, Modifiers::NONE) { acts.push(Action::SetMode(r, Code)); }
            if k(Key::Num2, Modifiers::NONE) { acts.push(Action::SetMode(r, Asm)); }
            if k(Key::Num3, Modifiers::NONE) { acts.push(Action::SetMode(r, Split)); }
            if k(Key::Num4, Modifiers::NONE) { acts.push(Action::SetMode(r, Graph)); }
            if matches!(m, Code | Asm | Split) && k(Key::Tab, Modifiers::NONE) { acts.push(Action::ShowInOther(focus)); }
            // Y (IDA): set the type of the local / argument / return / global under the pointer (else at the caret)
            if matches!(m, Code | Split) && kb(Cmd::SetType) {
                let tt: Option<crate::model::settype::TypeTarget> = ctx.data(|d| d.get_temp(egui::Id::new(super::code::TYPE_KEY))).flatten();
                match tt {
                    Some(t) => acts.push(Action::BeginSetType(t)),
                    None => core.toast("Set type: point at a variable, an argument, the function name or a global first"),
                }
            }
            if matches!(m, Code | Asm | Split) {
                match super::seltext_paint::copy_key(ctx) {
                    Some(super::seltext_paint::CopyKey::Plain) => acts.push(Action::CopyDefault(focus)),
                    Some(super::seltext_paint::CopyKey::Chooser) => acts.push(Action::ShowCopyChooser(focus)),
                    Some(super::seltext_paint::CopyKey::Repeat) => acts.push(Action::CopyRepeat(focus)),
                    None => {}
                }
            }
        }
    }
    if on_fn && !ctx.memory(|m| m.any_popup_open()) && core.loaded().is_some_and(|l| l.find.open) && k(Key::Escape, Modifiers::NONE) { if let Some(l) = core.loaded() { l.find.open = false; } return; }
    let had_sel = cur.filter(|_| on_fn).and_then(|r| core.loaded().and_then(|l| l.fns.get_mut(&r))).map(|st| {
        if !st.code_sel.is_empty() || !st.asm_sel.is_empty() {
            if ctx.input(|i| i.key_pressed(Key::Escape)) && !ctx.memory(|m| m.any_popup_open()) {
                st.code_sel.clear();
                st.asm_sel.clear();
                st.link.code_lines.clear();
                st.link.asm_items.clear();
                st.link.status.clear();
                return true;
            }
        }
        false
    }).unwrap_or(false);
    let popup = ctx.memory(|m| m.any_popup_open());
    if !had_sel && !popup && k(Key::Escape, Modifiers::NONE) { acts.push(Action::Back); }
}
