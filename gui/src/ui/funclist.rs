//! LEFT pane: the virtualised function list with filter, chips and sorting.
use super::theme::{mono, pal, Pal};
use crate::app::action::Action;
use crate::app::core::Loaded;
use crate::model::filter::{apply, group_by_library, group_by_namespace, Query};
use crate::model::funcs::{GroupRow, Sort};
use egui::{Align2, Sense, Ui, Vec2};

pub fn refresh(l: &mut Loaded, hide_library: bool) {
    if !l.list.dirty {
        return;
    }
    let q = Query { text: &l.list.text, chips: &l.list.chips, hide_library, sort: l.list.sort, descending: l.list.desc, proposed: Some(&l.extra.libs.proposed) };
    l.list.visible = apply(&l.md, &q);
    super::classes::post_filter(l);
    l.list.grouped = match l.list.sort {
        Sort::Library => group_by_library(&l.md, &l.list.visible, &l.list.collapsed_libs),
        Sort::Namespace => group_by_namespace(&l.md, &l.list.visible, &l.list.collapsed_ns),
        _ => Vec::new(),
    };
    l.list.dirty = false;
}

pub fn show(ui: &mut Ui, l: &mut Loaded, hide_library: &mut bool, focus: &mut bool, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let mut changed = false;
    let filter_id = ui.id().with("function-search");
    let cursor_id = filter_id.with("cursor");
    let filtering = ui.memory(|m| m.has_focus(filter_id));
    let mut take = false;
    let mut step = 0_isize;
    if filtering {
        ui.input_mut(|i| {
            let key = |i: &mut egui::InputState, k| i.consume_key(egui::Modifiers::NONE, k);
            take = key(i, egui::Key::Enter);
            if key(i, egui::Key::ArrowDown) { step = 1; }
            if key(i, egui::Key::ArrowUp) { step = -1; }
        });
    }
    ui.horizontal(|ui| {
        let r = ui.add(egui::TextEdit::singleline(&mut l.list.text).id(filter_id).hint_text("Filter by name or address   Ctrl+F").margin(egui::Margin::symmetric(8, 5)).desired_width(ui.available_width() - 4.0));
        if *focus {
            r.request_focus();
            *focus = false;
        }
        changed |= r.changed();
        r.on_hover_text("Filter functions (Ctrl+F). Use Up and Down to select, Enter to open.");

    });
    // one quiet row: the filters menu, the sort order and its direction
    let stats = if l.md.attribution_ready { crate::model::libs::stats(&l.md, &Default::default()) } else { vec![] };
    let n_active = active_filters(l, *hide_library, &stats).len();
    ui.horizontal_wrapped(|ui| {
        let label = if n_active > 0 { format!("Filters ({n_active})") } else { "Filters".to_string() };
        super::widgets::menu_chevron(ui, &label, |ui| {
            ui.set_min_width(250.0);
            super::widgets::section(ui, "Show");
            ui.horizontal_wrapped(|ui| {
                let c = &mut l.list.chips;
                let mut chip = |ui: &mut Ui, v: &mut bool, t: &str, tip: &str| {
                    if super::widgets::chip(ui, *v, t, None).on_hover_text(tip).clicked() { *v = !*v; true } else { false }
                };
                changed |= chip(ui, &mut c.named, "Named", "Only functions that have a real name");
                changed |= chip(ui, &mut c.unnamed, "Unnamed", "Only sub_XXXX functions that still need a name");
                changed |= chip(ui, &mut c.game, "Program code", "Hide compiler/library code (needs library detection to finish)");
                changed |= chip(ui, &mut c.library, "Library", "Only CRT / STL / SDK code");
                changed |= chip(ui, &mut c.has_xrefs, "Has xrefs", "Only functions something calls");
                changed |= chip(ui, &mut c.big, "Big", "Functions of 512 bytes or more");
            });
            changed |= ui.checkbox(hide_library, "Hide library code").on_hover_text("Focus on the program's own code using `sdk residual`. Library code is whatever the CRT, STL or an embedded SDK contributed.").changed();
            if !stats.is_empty() {
                super::widgets::section(ui, "Library");
                ui.horizontal_wrapped(|ui| {
                    for s in &stats {
                        let on = l.list.chips.lib_only == s.lib;
                        let dot = super::sdk::lib_color(s.lib, p.dark);
                        if super::widgets::chip(ui, on, &format!("{} {}", s.name, fmt(s.funcs)), Some(dot)).on_hover_text(format!("Only the {} functions ({}% named). Double-check them in the Libraries tab.", s.name, s.pct_named() as u32)).clicked() {
                            l.list.chips.lib_only = if on { 0 } else { s.lib };
                            changed = true;
                        }
                    }
                });
            }
            if matches!(l.extra.classes.index, crate::app::slot::Slot::Ready(_)) {
                super::widgets::section(ui, "Class");
                super::classes::chips(ui, &mut l.extra.classes, &mut changed, acts);
            }
            if n_active > 0 {
                ui.add_space(6.0);
                if ui.button("Clear all filters").clicked() {
                    l.list.chips = Default::default();
                    *hide_library = false;
                    l.extra.classes.list_in_class = 0;
                    changed = true;
                }
            }
        });
        if ui.available_width() > 203. { ui.label(egui::RichText::new("Sort").color(p.muted)); }
        let cur = l.list.sort;
        egui::ComboBox::from_id_salt("sort").width(110.0).selected_text(match cur { Sort::Address => "Address", Sort::Size => "Size", Sort::Name => "Name", Sort::FanIn => "Callers", Sort::Library => "Library", Sort::Namespace => "Class" }).show_ui(ui, |ui| {
            for (s, t) in [(Sort::Address, "Address"), (Sort::Size, "Size"), (Sort::Name, "Name"), (Sort::FanIn, "Callers"), (Sort::Library, "Library (grouped)"), (Sort::Namespace, "Class / namespace (grouped)")] {
                if ui.selectable_value(&mut l.list.sort, s, t).on_hover_text_at_pointer("Library and Class cluster the whole list into collapsible sections").changed() {
                    changed = true;
                }
            }
        });
        if !matches!(cur, Sort::Library | Sort::Namespace) {
            use super::widgets::Icon;
            let (icon, tip) = if l.list.desc { (Icon::ArrowDown, "High to low: click to reverse") } else { (Icon::ArrowUp, "Low to high: click to reverse") };
            if super::widgets::icon_button(ui, icon, tip).clicked() {
                l.list.desc = !l.list.desc;
                changed = true;
            }
        }
    });
    // whatever is filtering the list right now, each removable with one click
    let act = active_filters(l, *hide_library, &stats);
    if !act.is_empty() {
        ui.horizontal_wrapped(|ui| {
            for (label, which) in act {
                if super::widgets::chip(ui, true, &format!("{label}  \u{00D7}"), None).on_hover_text("Remove this filter").clicked() {
                    clear_filter(l, hide_library, which);
                    changed = true;
                }
            }
        });
    }
    if changed {
        l.list.dirty = true;
    }
    refresh(l, *hide_library);
    let mut cursor = None;
    if filtering || ui.memory(|m| m.has_focus(filter_id)) {
        let mut index = ui.data(|d| d.get_temp::<usize>(cursor_id)).unwrap_or_default();
        if changed { index = 0; }
        let grouped = matches!(l.list.sort, Sort::Library | Sort::Namespace);
        let at = |i: usize| if grouped {
            match l.list.grouped.get(i) { Some(GroupRow::Row(ix)) => Some(*ix), _ => None }
        } else { l.list.visible.get(i).copied() };
        let len = if grouped { l.list.grouped.len() } else { l.list.visible.len() };
        index = index.min(len.saturating_sub(1));
        if step != 0 {
            let mut next = index;
            while let Some(i) = next.checked_add_signed(step).filter(|i| *i < len) {
                next = i;
                if at(i).is_some() { index = i; break; }
            }
        }
        if at(index).is_none() { index = (0..len).find(|&i| at(i).is_some()).unwrap_or(0); }
        let target = at(index).map(|ix| l.md.funcs[ix as usize].rva);
        ui.data_mut(|d| d.insert_temp(cursor_id, index));
        cursor = target;
        if take {
            if let Some(rva) = target {
                acts.push(Action::Goto(rva));
                ui.memory_mut(|m| m.surrender_focus(filter_id));
            }
        } else if changed || step != 0 || !filtering {
            l.list.scroll_to = target;
        }
    }
    let total = l.md.funcs.len();
    let n = l.list.visible.len();
    ui.label(egui::RichText::new(format!("{} of {} functions{}", fmt(n), fmt(total), if l.md.attribution_ready { "" } else { "  \u{00B7}  detecting libraries\u{2026}" })).color(p.faint).small());
    ui.add_space(2.0);
    rows(ui, l, acts, cursor);
}

/// Which filter an active-filter chip removes.
#[derive(Clone, Copy)]
enum Which { Named, Unnamed, Game, Library, HasXrefs, Big, HideLib, LibOnly, InClass, NoClass }

fn active_filters(l: &Loaded, hide_library: bool, stats: &[crate::model::libs::LibStat]) -> Vec<(String, Which)> {
    let c = &l.list.chips;
    let mut v = vec![];
    for (on, t, w) in [(c.named, "Named", Which::Named), (c.unnamed, "Unnamed", Which::Unnamed), (c.game, "Game code", Which::Game), (c.library, "Library", Which::Library), (c.has_xrefs, "Has xrefs", Which::HasXrefs), (c.big, "Big", Which::Big), (hide_library, "No library code", Which::HideLib)] {
        if on { v.push((t.to_string(), w)); }
    }
    if c.lib_only != 0 {
        let name = stats.iter().find(|s| s.lib == c.lib_only).map(|s| s.name.clone()).unwrap_or_else(|| "one library".into());
        v.push((name, Which::LibOnly));
    }
    match l.extra.classes.list_in_class { 1 => v.push(("In a class".into(), Which::InClass)), 2 => v.push(("No class".into(), Which::NoClass)), _ => {} }
    v
}

fn clear_filter(l: &mut Loaded, hide_library: &mut bool, w: Which) {
    let c = &mut l.list.chips;
    match w {
        Which::Named => c.named = false,
        Which::Unnamed => c.unnamed = false,
        Which::Game => c.game = false,
        Which::Library => c.library = false,
        Which::HasXrefs => c.has_xrefs = false,
        Which::Big => c.big = false,
        Which::HideLib => *hide_library = false,
        Which::LibOnly => c.lib_only = 0,
        Which::InClass | Which::NoClass => l.extra.classes.list_in_class = 0,
    }
}

fn fmt(n: usize) -> String {
    let s = n.to_string();
    let mut o = String::new();
    for (i, c) in s.chars().rev().enumerate() {
        if i > 0 && i % 3 == 0 {
            o.push(',');
        }
        o.push(c);
    }
    o.chars().rev().collect()
}

fn rows(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>, cursor: Option<u64>) {
    let p = pal(ui.ctx());
    let font = mono(ui.ctx());
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 6.0;
    if matches!(l.list.sort, Sort::Library | Sort::Namespace) {
        grouped_rows(ui, l, acts, rh, &p, &font, cursor);
    } else {
        flat_rows(ui, l, acts, rh, &p, &font, cursor);
    }
}

fn flat_rows(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>, rh: f32, p: &Pal, font: &egui::FontId, cursor: Option<u64>) {
    // A distinct id from grouped_rows' area: switching Sort::Library on or off reorders the
    // whole list, so the two must never inherit each other's pixel scroll offset.
    let mut area = egui::ScrollArea::vertical().id_salt("funclist_flat").auto_shrink([false, false]);
    if let Some(rva) = l.list.scroll_to.take() {
        if let Some(i) = l.list.visible.iter().position(|&ix| l.md.funcs[ix as usize].rva == rva) {
            if !l.list.last_range.contains(&i) {   // already on screen: select without re-centering
                // whole rows, at the pitch show_rows uses, so the top row is never cut
                let step = rh + ui.spacing().item_spacing.y;
                let above = (ui.available_height() / step / 2.0).floor();
                let off = ((i as f32 - above).max(0.0)) * step;
                area = area.vertical_scroll_offset(off);
            }
        }
    }
    let n = l.list.visible.len();
    area.show_rows(ui, rh, n, |ui, range| {
        l.list.last_range = range.clone();
        for row in range {
            let fidx = l.list.visible[row] as usize;
            let (_, resp) = paint_func(ui, l, acts, fidx, rh, p, font, cursor);
            if resp.clicked() {
                let m = ui.input(|i| i.modifiers);
                let f_rva = l.md.funcs[fidx].rva;
                let range_rvas = m.shift.then(|| {
                    let anchor = l.extra.classes.multi_anchor.or(l.current);
                    let a = anchor.and_then(|a| l.list.visible.iter().position(|&ix| l.md.funcs[ix as usize].rva == a)).unwrap_or(row);
                    (a.min(row)..=a.max(row)).map(|k| l.md.funcs[l.list.visible[k] as usize].rva).collect::<Vec<_>>()
                });
                select_on_click(l, acts, f_rva, m.command, range_rvas);
            }
        }
    });
}

/// "Group by library" view: the virtualised sequence is `l.list.grouped` (headers + rows, built
/// by `refresh`); a collapsed library's header stays but its rows are already absent from it, so
/// this stays exactly as fast as the flat list at the same scale.
fn grouped_rows(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>, rh: f32, p: &Pal, font: &egui::FontId, cursor: Option<u64>) {
    let items = std::mem::take(&mut l.list.grouped);
    let mut area = egui::ScrollArea::vertical().id_salt("funclist_grouped").auto_shrink([false, false]);
    if let Some(rva) = l.list.scroll_to.take() {
        if let Some(i) = items.iter().position(|it| matches!(it, GroupRow::Row(ix) if l.md.funcs[*ix as usize].rva == rva)) {
            if !l.list.last_range.contains(&i) {   // already on screen: select without re-centering
                // whole rows, at the pitch show_rows uses, so the top row is never cut
                let step = rh + ui.spacing().item_spacing.y;
                let above = (ui.available_height() / step / 2.0).floor();
                let off = ((i as f32 - above).max(0.0)) * step;
                area = area.vertical_scroll_offset(off);
            }
        }
    }
    area.show_rows(ui, rh, items.len(), |ui, range| {
        l.list.last_range = range.clone();
        for row in range {
            match &items[row] {
                GroupRow::Header { lib, name, count } => {
                    if paint_group_header(ui, l, rh, p, *lib, name, *count) {
                        // namespace sections collapse by name (many groups, no u8 id); library sections by lib id
                        if l.list.sort == Sort::Namespace {
                            if !l.list.collapsed_ns.remove(name) { l.list.collapsed_ns.insert(name.clone()); }
                        } else if !l.list.collapsed_libs.remove(lib) {
                            l.list.collapsed_libs.insert(*lib);
                        }
                        l.list.dirty = true;
                    }
                }
                GroupRow::Row(ix) => {
                    let fidx = *ix as usize;
                    let (_, resp) = paint_func(ui, l, acts, fidx, rh, p, font, cursor);
                    if resp.clicked() {
                        let m = ui.input(|i| i.modifiers);
                        let f_rva = l.md.funcs[fidx].rva;
                        let range_rvas = m.shift.then(|| {
                            let anchor = l.extra.classes.multi_anchor.or(l.current);
                            let a = anchor
                                .and_then(|a| items.iter().position(|it| matches!(it, GroupRow::Row(jx) if l.md.funcs[*jx as usize].rva == a)))
                                .unwrap_or(row);
                            (a.min(row)..=a.max(row)).filter_map(|k| if let GroupRow::Row(jx) = &items[k] { Some(l.md.funcs[*jx as usize].rva) } else { None }).collect::<Vec<_>>()
                        });
                        select_on_click(l, acts, f_rva, m.command, range_rvas);
                    }
                }
            }
        }
    });
    l.list.grouped = items;
}

/// Shared click handling for a function row (flat or grouped): plain click opens it; Ctrl toggles
/// it in the multi-selection; Shift selects the run between the anchor and this row (the caller
/// resolves that run to RVAs itself, since flat and grouped order their rows differently). Keeps
/// the fan-in badge / rename / class / caller actions identical in both modes.
fn select_on_click(l: &mut Loaded, acts: &mut Vec<Action>, f_rva: u64, ctrl: bool, shift_range: Option<Vec<u64>>) {
    if let Some(rvas) = shift_range {
        for rv in rvas {
            l.extra.classes.multi.insert(rv);
        }
    } else if ctrl {
        if !l.extra.classes.multi.remove(&f_rva) {
            l.extra.classes.multi.insert(f_rva);
            l.extra.classes.multi_anchor = Some(f_rva);
        }
    } else {
        acts.push(Action::Goto(f_rva));
    }
}

/// One "Group by library" section header: the same per-library colour swatch as `paint_func`'s
/// row bar (blank for game code), its name, its function count, and a collapse arrow. Returns
/// true when clicked; the caller flips `collapsed_libs` and marks the list dirty so `l.list.grouped`
/// is rebuilt (headers never disappear, only their rows do).
fn paint_group_header(ui: &mut Ui, l: &Loaded, rh: f32, p: &Pal, lib: u8, name: &str, count: u32) -> bool {
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), rh + 4.0), Sense::click());
    ui.painter().rect_filled(rect, 0.0, p.hover_bg);
    let cy = rect.center().y;
    if lib != 0 {
        let b = egui::Rect::from_center_size(egui::pos2(rect.left() + 12.0, cy), Vec2::new(10.0, 10.0));
        ui.painter().rect_filled(b, 2.0, super::sdk::lib_color(lib, p.dark));
    }
    let arrow = if l.list.collapsed_libs.contains(&lib) { "\u{25B8}" } else { "\u{25BE}" };
    ui.painter().text(egui::pos2(rect.left() + 26.0, cy), Align2::LEFT_CENTER, format!("{arrow} {name}"), egui::FontId::proportional(13.0), p.text);
    ui.painter().text(egui::pos2(rect.right() - 10.0, cy), Align2::RIGHT_CENTER, format!("{count}"), egui::FontId::proportional(12.0), p.muted);
    resp.on_hover_text(if l.list.collapsed_libs.contains(&lib) { "Click to expand" } else { "Click to collapse" }).clicked()
}

/// Paints one function row's content (library colour bar, name, size/fan-in, class tag, hover
/// tooltip, context menu) at the list's current row height. Shared by the flat and the
/// "group by library" views so they stay identical once rendered, including the low-friction
/// caller / class / rename actions in the context menu. Selection is the caller's job (see
/// `select_on_click`), since flat and grouped order their rows differently.
fn paint_func(ui: &mut Ui, l: &mut Loaded, acts: &mut Vec<Action>, fidx: usize, rh: f32, p: &Pal, font: &egui::FontId, cursor: Option<u64>) -> (egui::Rect, egui::Response) {
    let md = &l.md;
    let f = &md.funcs[fidx];
    let (rect, resp) = ui.allocate_exact_size(Vec2::new(ui.available_width(), rh), Sense::click());
    let sel = l.current == Some(f.rva);
    resp.widget_info(|| egui::WidgetInfo::selected(egui::WidgetType::SelectableLabel, true, sel,
        format!("{}, {}, {} bytes", f.name, md.va(f.rva), f.size)));
    if resp.has_focus() {
        ui.painter().rect_stroke(rect, 3., egui::Stroke::new(2.0_f32, p.accent), egui::StrokeKind::Outside);
    }
    let multi_sel = l.extra.classes.multi.contains(&f.rva);
    if sel || multi_sel {
        ui.painter().rect_filled(rect, 3.0, p.sel_bg);
    } else if resp.hovered() {
        ui.painter().rect_filled(rect, 3.0, p.hover_bg);
    }
    if cursor == Some(f.rva) {
        ui.painter().rect_stroke(rect, 3., egui::Stroke::new(1.5_f32, p.accent), egui::StrokeKind::Inside);
    }
    let cy = rect.center().y;
    // Per-library identity (fix A): a thin colour bar in the EXACT colour the Libraries tab's
    // legend and the Start-page chips already use for this library (`super::sdk::lib_color`,
    // the one shared mapping - no second palette). Game code draws no bar at all: its absence of
    // colour is what should read as "the code you're actually here to look at".
    if f.is_lib() {
        let bar = egui::Rect::from_min_max(rect.left_top(), egui::pos2(rect.left() + 4.0, rect.bottom()));
        ui.painter().rect_filled(bar, 0.0, super::sdk::lib_color(f.lib, p.dark));
    }
    let prop = if f.named { None } else { l.extra.libs.proposed.get(&f.rva) };
    let col = if f.named { p.text } else if prop.is_some() { p.accent.gamma_multiply(0.8) } else { p.muted };
    let shown = match prop {
        Some(pr) => format!("{} (proposed)", pr.name),
        None => f.name.clone(),
    };
    let name_clip = egui::Rect::from_min_max(rect.min, egui::pos2(rect.right() - 62.0, rect.bottom()));
    let g = super::widgets::elided(ui, &shown, font.clone(), col, name_clip.right() - rect.left() - 10.0);
    let nrect = egui::Rect::from_min_size(egui::pos2(rect.left() + 10.0, cy - g.size().y / 2.0), g.size());
    ui.painter().galley(nrect.min, g, col);
    let meta = if f.fan_in > 0 { format!("{}  x{}", f.size, f.fan_in) } else { format!("{}", f.size) };
    let mrect = ui.painter().text(egui::pos2(rect.right() - 4.0, cy), Align2::RIGHT_CENTER, meta, egui::FontId::proportional(11.0), p.addr);
    if let Some((tag, user)) = super::classes::row_tag(&l.extra.classes, f.rva) {
        let room = mrect.left() - 10.0 - (nrect.right() + 10.0); // what the name and the numbers leave free
        let max_chars = (room / 5.6).max(0.0) as usize;
        if max_chars >= 6 {
            let t = if tag.chars().count() > max_chars { tag.chars().take(max_chars - 1).collect::<String>() + "~" } else { tag };
            ui.painter().text(egui::pos2(mrect.left() - 8.0, cy), Align2::RIGHT_CENTER, t, egui::FontId::proportional(10.5), if user { p.accent } else { p.hint });
        }
    }
    let resp = resp.on_hover_ui(|ui| {
        ui.label(egui::RichText::new(&f.name).strong());
        if let Some(pr) = prop {
            ui.label(format!("Proposed name: {}  (tier {}, confidence {:.2}). Not written yet: accept it in the Libraries tab.", pr.name, pr.tier, pr.conf));
        }
        ui.label(format!("Address {}   Size {} bytes   Called from {} place(s)", md.va(f.rva), f.size, f.fan_in));
        if f.is_lib() {
            ui.label(format!("Library code: {}", md.lib_name(f)));
        }
    });
    resp.context_menu(|ui| {
        if ui.button("Open to the side").on_hover_text("In a tab of its own beside the active one, to read both").clicked() {
            acts.push(Action::OpenBeside(f.rva));
            ui.close_menu();
        }
        if ui.button("Rename   (N)").clicked() {
            acts.push(Action::Goto(f.rva));
            acts.push(Action::BeginRename(f.rva));
            ui.close_menu();
        }
        if let (Some(pr), Some(lib)) = (prop, l.extra.libs.owner_of(f.rva)) {
            if ui.button(format!("Accept proposed name {}", pr.name)).clicked() {
                acts.push(Action::Lib(crate::app::lib_state::LibAct::Accept(lib.clone(), vec![f.rva])));
                ui.close_menu();
            }
        }
        if f.is_lib() && ui.button("Show in the Libraries tab").clicked() {
            acts.push(Action::Lib(crate::app::lib_state::LibAct::Select(md.lib_name(f).to_string())));
            acts.push(Action::OpenTab(crate::app::tabs::TabKind::Sdk));
            acts.push(Action::LoadSdk);
            ui.close_menu();
        }
        if ui.button("Assign to class...   (A)").clicked() {
            let set: Vec<u64> = if l.extra.classes.multi.contains(&f.rva) { l.extra.classes.multi.iter().copied().collect() } else { vec![f.rva] };
            acts.push(Action::Class(crate::app::class_state::ClassAct::BeginAssign(set)));
            ui.close_menu();
        }
        if super::classes::row_tag(&l.extra.classes, f.rva).is_some() && ui.button("Remove from its class").clicked() {
            acts.push(Action::Class(crate::app::class_state::ClassAct::Unassign(vec![f.rva], None)));
            ui.close_menu();
        }
        if ui.button("Explain with AI").on_hover_text("Opens the AI tab and asks the model about this function").clicked() {
            acts.push(Action::Goto(f.rva)); acts.push(Action::OpenTab(crate::app::tabs::TabKind::Ai)); acts.push(Action::Ai(crate::app::ai::AiAct::Explain(f.rva)));
            ui.close_menu();
        }
        if ui.button("Generate YARA rule...").on_hover_text("This function's bytes with addresses and call targets wildcarded; selected functions together").clicked() {
            let set: Vec<u64> = if l.extra.classes.multi.contains(&f.rva) { l.extra.classes.multi.iter().copied().collect() } else { vec![f.rva] };
            acts.push(Action::Yara(crate::app::yara::YaraAct::Gen(set)));
            ui.close_menu();
        }
        if ui.button("Copy name").clicked() {
            acts.push(Action::Copy(f.name.clone()));
            ui.close_menu();
        }
        if ui.button("Copy address").clicked() {
            acts.push(Action::Copy(md.va(f.rva)));
            ui.close_menu();
        }
        if ui.button("Show call graph").clicked() {
            acts.push(Action::OpenTab(crate::app::tabs::TabKind::CallGraph(f.rva)));
            acts.push(Action::LoadCallGraph(f.rva));
            ui.close_menu();
        }
    });
    (rect, resp)
}
