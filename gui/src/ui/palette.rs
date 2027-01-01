//! Ctrl+K: search functions, addresses, strings, commands and help in one box.
use super::theme::pal;
use crate::app::action::Action;
use crate::app::core::{Core, Screen};
use crate::app::slot::Slot;
use crate::app::tabs::{TabKind, TableId};
use egui::{Context, Key, RichText};

struct Item {
    label: String,
    detail: String,
    acts: Vec<Action>,
}

fn item(label: impl Into<String>, detail: impl Into<String>, acts: Vec<Action>) -> Item {
    Item { label: label.into(), detail: detail.into(), acts }
}

fn commands() -> Vec<Item> {
    let mut v = vec![
        item("Open file...", "Ctrl+O", vec![Action::Browse]),
        item("Settings", "where names are saved, theme, text size", vec![Action::ShowSettings]),
        item("Help", "F1", vec![Action::ShowHelp(String::new())]),
        item("AI", "Explain this function, name functions, ask questions about the binary", vec![Action::OpenTab(TabKind::Ai)]),
        item("Triage", "Hashes, imphash, signature, entropy, packer / compiler, overlay, anomalies", vec![Action::OpenTab(TabKind::Triage)]),
        item("Libraries", "SDK members and name proposals (Havok, OpenSSL, CRT...)", vec![Action::OpenTab(TabKind::Sdk), Action::LoadSdk]),
        item("SQL console", "ask your own questions", vec![Action::OpenTab(TabKind::Sql)]),
        item("Data listing", "data items, pointers named", vec![Action::OpenTab(TabKind::Hex), Action::SetDataView(crate::app::extra::DataView::Listing)]),
        item("Hex view", "raw bytes", vec![Action::OpenTab(TabKind::Hex), Action::SetDataView(crate::app::extra::DataView::Hex)]),
        item("Hex editor: open a file", "look at and change the bytes of any file", vec![Action::HexEd(crate::app::hexed::HexAct::Browse)]),
        item("Hex editor: this module's file", "change its bytes; a .bak copy is kept", vec![Action::HexEd(crate::app::hexed::HexAct::OpenModule)]),
        item("Bookmarks", "", vec![Action::OpenTab(TabKind::Bookmarks)]),
        item("Search bytes", "Alt+B: a hex pattern, ?? = any byte", vec![Action::OpenSearch(crate::model::search::Mode::Bytes)]),
        item("Search immediate value", "Alt+I: the instructions that use a constant", vec![Action::OpenSearch(crate::model::search::Mode::Immediate)]),
        item("Search text in strings", "Alt+T", vec![Action::OpenSearch(crate::model::search::Mode::Strings)]),
        item("Overview", "start page for this file", vec![Action::OpenTab(TabKind::Overview)]),
    ];
    for id in TableId::ALL {
        v.push(item(format!("Open {}", id.title()), id.help(), vec![Action::OpenTab(TabKind::Table(id))]));
    }
    v
}

fn results(core: &mut Core, text: &str) -> Vec<Item> {
    let trimmed = text.trim();
    let commands_only = trimmed.starts_with('>');
    let t = trimmed.trim_start_matches('>').trim();
    let tl = t.to_lowercase();
    let mut out: Vec<Item> = vec![];
    let verbs: Vec<String> = { let mut v: Vec<String> = core.verbs.iter().cloned().collect(); v.sort(); v };
    let topics: Vec<(String, String)> = core.help_state.topics.ready().cloned().unwrap_or_default();
    if let Screen::Main(l) = &core.screen {
        if let Some(TabKind::Function(r)) = l.tabs.get(l.active).copied() {
            use crate::app::core::FnMode;
            use super::keys::{label, Cmd};
            let km = core.settings.keymap;
            for it in [
                item("Read as text", "Ctrl+Shift+U · plain text reader", vec![Action::ReadText]),
                item("Show callers", "Who calls this function?", vec![Action::ShowCallers(r)]),
                item("Call graph", label(km, Cmd::CallGraph), vec![Action::OpenTab(TabKind::CallGraph(r)), Action::LoadCallGraph(r)]),
                item("Rename function", label(km, Cmd::Rename), vec![Action::BeginRename(r)]),
                item("Add function note", "Comment", vec![Action::BeginComment(r)]),
                item("Toggle bookmark", "Ctrl+D", vec![Action::ToggleBookmark(r)]),
                item("Split code and assembly", "3 · side by side", vec![Action::SetMode(r, FnMode::Split)]),
                item("Show code", "1 · decompiler", vec![Action::SetMode(r, FnMode::Code)]),
                item("Show assembly", "2 · disassembly", vec![Action::SetMode(r, FnMode::Asm)]),
                item("Control flow graph", "4 · CFG", vec![Action::SetMode(r, FnMode::Graph)]),
            ] {
                if it.label.to_lowercase().contains(&tl) || it.detail.to_lowercase().contains(&tl) { out.push(it); }
            }
        }
        if let Some(a) = crate::util::parse_num(t).filter(|_| !t.is_empty() && !commands_only) {
            let rva = if a >= l.md.image_base { a - l.md.image_base } else { a };
            out.push(item(format!("Go to address {}", l.md.va(rva)), l.md.containing(rva).map(|f| format!("inside {}", f.name)).unwrap_or("data".into()), vec![Action::GotoAddr(rva)]));
        }
        if !commands_only && !tl.is_empty() {
            let mut n = 0;
            for f in l.md.funcs.iter().filter(|f| f.name.to_lowercase().contains(&tl)) {
                out.push(item(f.name.clone(), format!("function  {}  {} bytes", l.md.va(f.rva), f.size), vec![Action::Goto(f.rva)]));
                n += 1;
                if n >= 12 {
                    break;
                }
            }
            if let Some(Slot::Ready(tbl)) = l.tables.get(&TableId::Strings).map(|s| &s.data) {
                let ti = tbl.cols.iter().position(|c| c == "text").unwrap_or(1);
                for r in tbl.rows.iter().filter(|r| r.get(ti).is_some_and(|text| text.to_lowercase().contains(&tl))).take(6) {
                    let rva = tbl.addr_col.and_then(|c| r.get(c)).and_then(|v| crate::util::parse_num(v)).unwrap_or(0);
                    out.push(item(format!("\"{}\"", r[ti].chars().take(70).collect::<String>()), "string", vec![Action::GotoAddr(rva)]));
                }
            }
        }
        if tl.is_empty() || "import from ida ghidra database unity il2cpp".contains(tl.as_str()) || tl.contains("import") {
            out.push(item("Import symbols (IDA / Ghidra / PDB / map / Unity)...", "names, types, prototypes and comments from a database, PDB or linker map", vec![Action::ShowImport]));
            out.push(item("Shared names (pool)...", "push names to a pool folder, or take the names a pool has for this module's code (like Lumina)", vec![Action::Pool(crate::app::pool::PoolAct::Show)]));
        }
        if tl.is_empty() || "reload from disk sync refresh".contains(tl.as_str()) {
            out.push(item("Reload from disk", "Ctrl+R - pick up command-line changes to names / types / comments", vec![Action::ReloadModule]));
        }
    }
    // the other open modules and Compare (discoverable from Ctrl+K, not only the module bar)
    let mods = core.open_modules();
    for (i, (n, a)) in mods.iter().enumerate() {
        let label = format!("Switch to module {n}");
        if !*a && (tl.is_empty() || label.to_lowercase().contains(&tl) || "module switch".contains(tl.as_str())) {
            out.push(item(label, if i < 9 { format!("Alt+{}   (Ctrl+Tab cycles)", i + 1) } else { "Ctrl+Tab cycles".into() }, vec![Action::Diff(crate::app::diff::DiffAct::Close), Action::SwitchModule(i)]));
        }
    }
    let compare_q = tl.is_empty() || "compare versions diff builddiff xmatch port names".contains(tl.as_str()) || tl.contains("compare") || tl.contains("diff") || tl.contains("version");
    if compare_q {
        out.push(item("Compare two versions (choose files)...", "pick any two builds on disk, open them and match them with builddiff", vec![Action::Diff(crate::app::diff::DiffAct::ShowSetup)]));
    }
    if mods.len() >= 2 && compare_q {
        out.push(item("Compare two open modules", "Ctrl+Shift+D: matched functions, side-by-side C, calls, equivalence, port names", vec![Action::Diff(crate::app::diff::DiffAct::Open)]));
    }
    for c in commands().into_iter().filter(|c| tl.is_empty() || c.label.to_lowercase().contains(&tl) || c.detail.to_lowercase().contains(&tl)) {
        out.push(c);
    }
    if !tl.is_empty() && !commands_only {
        for v in verbs.iter().filter(|v| v.contains(&tl)).take(6) {
            out.push(item(format!("Help: {}", v), "reverseme command", vec![Action::ShowHelp(format!("verb:{}", v))]));
        }
        for (k, d) in topics.iter().filter(|(k, d)| k.to_lowercase().contains(&tl) || d.to_lowercase().contains(&tl)).take(6) {
            out.push(item(format!("Help: {}", k.split_once(':').map(|x| x.1).unwrap_or(k)), d.clone(), vec![Action::ShowHelp(k.clone())]));
        }
    }
    if !tl.is_empty() {
        // An exact function name or command should win over incidental matches in help.
        out.sort_by_key(|it| {
            let name = it.label.to_lowercase();
            let short = name.strip_prefix("open ").unwrap_or(&name);
            // at the same closeness: this program's functions first, strings and help pages last
            let kind = if it.detail.starts_with("function  ") { 0 } else if name.starts_with("help: ") { 3 } else if it.detail == "string" { 2 } else { 1 };
            let near = if name == tl || short == tl { 0 }
            else if name.starts_with(&tl) || short.starts_with(&tl) || name.starts_with("go to address ") { 1 }
            else if name.contains(&tl) { 2 } else { 3 };
            (near, kind)
        });
    }
    out.truncate(40);
    out
}

pub fn show(ctx: &Context, core: &mut Core, acts: &mut Vec<Action>) {
    let Some(mut st) = core.dialogs.palette.take() else { return };
    if core.help_state.topics.is_empty() {
        core.load_help_topics();
    }
    let width = (ctx.screen_rect().width() - 58.).clamp(250., 720.);
    let mut close = false;
    egui::Window::new("palette").title_bar(false).collapsible(false).resizable(false).anchor(egui::Align2::CENTER_TOP, [0.0, 70.0]).fixed_size([width, (ctx.screen_rect().height()-140.).clamp(170., 540.)]).show(ctx, |ui| {
        let p = pal(ui.ctx());
        ui.horizontal_wrapped(|ui| {
            ui.strong("Search everywhere");
            ui.label(RichText::new("Type > for commands only").small().color(p.muted));
        });
        let r = ui.add(egui::TextEdit::singleline(&mut st.text).hint_text("Function, address, string or command").desired_width(f32::INFINITY));
        let items = results(core, &st.text);
        st.selected = st.selected.min(items.len().saturating_sub(1));
        r.request_focus();
        if r.changed() {
            st.selected = 0;
        }
        let (down, up, enter, esc) = ui.input(|i| (i.key_pressed(Key::ArrowDown), i.key_pressed(Key::ArrowUp), i.key_pressed(Key::Enter), i.key_pressed(Key::Escape)));
        if down {
            st.selected = (st.selected + 1).min(items.len().saturating_sub(1));
        }
        if up {
            st.selected = st.selected.saturating_sub(1);
        }
        if esc {
            close = true;
        }
        ui.separator();
        let row_height = ui.text_style_height(&egui::TextStyle::Body) + ui.text_style_height(&egui::TextStyle::Small) + 10.;
        egui::ScrollArea::vertical().max_height((ui.available_height()-42.).clamp(75., 425.)).show(ui, |ui| {
            for (i, it) in items.iter().enumerate() {
                let sel = i == st.selected;
                let (rect, resp) = ui.allocate_exact_size(egui::vec2(ui.available_width(), row_height), egui::Sense::click());
                if sel {
                    ui.painter().rect_filled(rect, 4.0, p.sel_bg);
                    if down || up || r.changed() { resp.scroll_to_me(None); }
                } else if resp.hovered() {
                    ui.painter().rect_filled(rect, 4.0, p.hover_bg);
                }
                resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, sel, &it.label));
                let row = rect.shrink2(egui::vec2(10., 3.));
                let painter = ui.painter().with_clip_rect(row.intersect(ui.clip_rect()));
                painter.text(row.left_top(), egui::Align2::LEFT_TOP, &it.label, egui::TextStyle::Body.resolve(ui.style()), p.text_strong);
                painter.text(row.left_bottom(), egui::Align2::LEFT_BOTTOM, &it.detail, egui::TextStyle::Small.resolve(ui.style()), if sel {p.text} else {p.muted});
                let resp = resp.on_hover_text(format!("{}\n{}", it.label, it.detail));
                if resp.clicked() || (sel && enter) {
                    acts.extend(it.acts.iter().cloned());
                    close = true;
                }
            }
            if items.is_empty() {
                ui.label(RichText::new("No matches").color(p.muted));
            }
        });
        ui.separator();
        ui.label(RichText::new("↑ ↓   Navigate      Enter   Open      Esc   Close").small().color(p.muted));
    });
    if !close {
        core.dialogs.palette = Some(st);
    }
}

/// Expose the complete text through egui's accessible multiline control,
/// including rows outside the custom renderer's viewport.
pub fn reader(ctx: &Context, core: &mut Core) {
    let Some(r) = &mut core.dialogs.reader else { return };
    let mut open = true;
    let mut close = ctx.input_mut(|i| i.consume_key(egui::Modifiers::NONE, Key::Escape));
    let size = ctx.screen_rect().size();
    egui::Window::new("Read as text").default_pos(egui::pos2((size.x - size.x.min(960.) * 0.85) * 0.5 - 14., size.y * 0.10)).open(&mut open).collapsible(false)
        .default_size([size.x.min(960.) * 0.85, size.y * 0.70])
        .show(ctx, |ui| {
            ui.horizontal_wrapped(|ui| {
                if ui.button("Copy all").clicked() { ctx.copy_text(r.body.clone()); }
                if ui.button("Close   Esc").clicked() { close = true; }
                ui.label(&r.title);
            });
            ui.separator();
            egui::ScrollArea::vertical().auto_shrink([false,false]).show(ui, |ui| {
                let mut text = r.body.as_str();
                let resp = ui.add(egui::TextEdit::multiline(&mut text).font(egui::TextStyle::Monospace)
                    .frame(false).desired_width(f32::INFINITY).id_salt(("reader", &r.title)));
                if std::mem::take(&mut r.focus) { resp.request_focus(); }
            });
        });
    if !open || close { core.dialogs.reader = None; }
}
