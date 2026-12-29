//! The Types tab: one table of inferred + imported types, and the selected type's members beside it.
use crate::app::action::Action;
use crate::app::slot::Slot;
use crate::app::tabs::{TableId, TableState};
use crate::model::tables::typecat::{Members, TypeCatalog, TypeInfo};
use crate::ui::theme::{pal, Pal};
use egui::{RichText, Ui};
use std::sync::Arc;

/// egui memory key: a row the table should scroll to on the next frame (set by a member-type link).
pub fn scroll_key() -> egui::Id {
    egui::Id::new("types-view-scroll-to")
}
fn back_key() -> egui::Id {
    egui::Id::new("types-view-back")
}

const KINDS: [&str; 5] = ["all", "struct", "union", "enum", "typedef"];
const ORIGINS: [&str; 4] = ["all", "imported", "inferred", "rtti"];

/// Replace (or drop, for "all") a `col:value` token in the filter text, keeping the rest.
fn set_token(filter: &mut String, col: &str, val: &str) {
    let pre = format!("{col}:");
    let mut parts: Vec<String> = filter.split_whitespace().filter(|w| !w.to_lowercase().starts_with(&pre)).map(String::from).collect();
    if val != "all" {
        parts.insert(0, format!("{pre}{val}"));
    }
    *filter = parts.join(" ");
}

fn token<'a>(filter: &'a str, col: &str) -> &'a str {
    let pre = format!("{col}:");
    filter.split_whitespace().find_map(|w| w.strip_prefix(pre.as_str())).unwrap_or("all")
}

pub fn show(ui: &mut Ui, ts: &mut TableState, image_base: u64, acts: &mut Vec<Action>) {
    let p = pal(ui.ctx());
    let id = TableId::Types;
    let cat: Option<Arc<TypeCatalog>> = ts.data.ready().and_then(|t| t.types.clone());
    ui.horizontal(|ui| {
        ui.label(RichText::new(id.title()).heading());
        ui.add(egui::TextEdit::singleline(&mut ts.filter).hint_text("Filter by name, or kind:enum origin:imported ...").desired_width(260.0));
        if ui.button("Reload").on_hover_text("Read the types again (after an import or a Set type)").clicked() {
            acts.push(Action::LoadTable(id));
        }
        ui.menu_button("New", |ui| {
            use crate::model::structedit::DraftKind;
            for k in [DraftKind::Struct, DraftKind::Union, DraftKind::Enum] {
                if ui.button(format!("{}...", k.label())).clicked() {
                    acts.push(Action::TypeEdit(crate::app::typeedit::TypeEditAct::New(k)));
                    ui.close_menu();
                }
            }
        });
        if let Slot::Ready(t) = &ts.data {
            ui.label(RichText::new(format!("{} of {} types", ts.view.len(), t.rows.len())).color(p.muted));
            if ui.button("Copy as table").on_hover_text("Copy the rows as tab-separated text").clicked() {
                acts.push(Action::Copy(t.to_tsv()));
            }
        }
    });
    ui.horizontal_wrapped(|ui| {
        ui.label(RichText::new("Kind").color(p.muted));
        let cur = token(&ts.filter, "kind").to_string();
        for k in KINDS {
            if ui.selectable_label(cur == k, k).clicked() {
                set_token(&mut ts.filter, "kind", k);
            }
        }
        ui.add_space(12.0);
        ui.label(RichText::new("Origin").color(p.muted));
        let cur = token(&ts.filter, "origin").to_string();
        for o in ORIGINS {
            if ui.selectable_label(cur == o, o).on_hover_text(origin_help(o)).clicked() {
                set_token(&mut ts.filter, "origin", o);
            }
        }
    });
    ui.label(RichText::new("Every type the analysis inferred plus the structs, unions, enums and typedefs an import (File > Import symbols) brought in. Click a row to see its members.").color(p.muted));
    if let Some(c) = &cat {
        if !c.note.is_empty() {
            ui.colored_label(p.bad, &c.note);
        }
    }
    ui.separator();
    if let Some(cat) = cat {
        egui::SidePanel::right("types_detail").resizable(true).default_width(380.0).width_range(260.0..=1000.0).show_inside(ui, |ui| detail(ui, &p, &cat, ts, acts));
    }
    // the rest of the tab, clipped, so a wide table never draws under the detail pane
    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| {
        ui.set_clip_rect(ui.max_rect());
        super::show_body(ui, Some(id), ts, image_base, acts);
    });
}

fn origin_help(o: &str) -> &'static str {
    match o {
        "imported" => "From an IDA / Ghidra / PDB import or a header you imported (real names)",
        "inferred" => "Laid out by the analysis from how the code uses memory (field_XX names)",
        "rtti" => "C++ classes found through run-time type information",
        _ => "Every type",
    }
}

fn select(ts: &mut TableState, ui: &Ui, to: usize) {
    if let Some(cur) = ts.selected {
        ui.ctx().data_mut(|d| d.get_temp_mut_or_default::<Vec<usize>>(back_key()).push(cur));
    }
    ts.selected = Some(to);
    if !ts.view.contains(&(to as u32)) {
        ts.filter.clear(); // the target is filtered out: show everything so it can be seen
    }
    ui.ctx().data_mut(|d| d.insert_temp(scroll_key(), to));
}

fn detail(ui: &mut Ui, p: &Pal, cat: &TypeCatalog, ts: &mut TableState, acts: &mut Vec<Action>) {
    let Some(t) = ts.selected.and_then(|i| cat.items.get(i)) else {
        ui.add_space(12.0);
        ui.label(RichText::new("Pick a type to see its members.").color(p.muted));
        return;
    };
    let mut jump: Option<usize> = None;
    ui.horizontal_wrapped(|ui| {
        let back: Vec<usize> = ui.ctx().data(|d| d.get_temp::<Vec<usize>>(back_key())).unwrap_or_default();
        if ui.add_enabled(!back.is_empty(), egui::Button::new("<")).on_hover_text("Back to the previous type").clicked() {
            let mut b = back.clone();
            if let Some(prev) = b.pop() {
                ui.ctx().data_mut(|d| d.insert_temp(back_key(), b));
                ts.selected = Some(prev);
                ui.ctx().data_mut(|d| d.insert_temp(scroll_key(), prev));
            }
        }
        ui.label(RichText::new(&t.name).monospace().strong().size(15.0));
    });
    egui::Grid::new("type_head").num_columns(2).show(ui, |ui| {
        let mut row = |k: &str, v: String| {
            ui.label(RichText::new(k).color(p.muted));
            ui.label(v);
            ui.end_row();
        };
        row("Kind", if t.forward { format!("{} (declared only, no layout)", t.kind) } else { t.kind.to_string() });
        if let Some(s) = t.size {
            row("Size", format!("0x{:X} ({} bytes)", s, s));
        }
        row("Origin", t.origin.clone());
        if !t.orig.is_empty() {
            row("Original name", t.orig.clone());
        }
        if let Some(n) = t.n_funcs {
            row("Used by", format!("{} function(s)", n));
        }
    });
    ui.horizontal(|ui| {
        if ui.button("Copy as C").on_hover_text("Copy this type as a C declaration").clicked() {
            acts.push(Action::CopyLabeled(t.to_c(), "type".into()));
        }
        if ui.button("Copy name").clicked() {
            acts.push(Action::CopyLabeled(t.name.clone(), "name".into()));
        }
        use crate::app::typeedit::TypeEditAct;
        let editable = matches!(t.kind, "struct" | "union" | "enum");
        if editable && t.origin == "imported" {
            if ui.button("Edit...").on_hover_text("Change its name, size, fields (or enum values); Ctrl+Z undoes a save").clicked() {
                acts.push(Action::TypeEdit(TypeEditAct::Edit(t.name.clone(), t.kind == "enum")));
            }
        } else if editable {
            if ui.button("Edit as user type...").on_hover_text("Start a user type from this layout: name the fields, fix the types; the decompile prints it once applied to a variable (Y)").clicked() {
                acts.push(Action::TypeEdit(TypeEditAct::Draft(draft_of(t))));
            }
        }
    });
    ui.separator();
    members(ui, p, cat, t, &mut jump);
    if let Some(j) = jump {
        select(ts, ui, j);
    }
}

fn type_link(ui: &mut Ui, p: &Pal, cat: &TypeCatalog, ty: &str, self_name: &str, jump: &mut Option<usize>) {
    match cat.lookup(ty).filter(|&i| cat.items[i].name != self_name) {
        Some(i) => {
            let tip = { let k = &cat.items[i]; format!("{} {} - click to open", k.kind, k.name) };
            if ui.link(RichText::new(ty).monospace().color(p.typ)).on_hover_text(tip).clicked() {
                *jump = Some(i);
            }
        }
        None => {
            ui.label(RichText::new(ty).monospace().color(p.typ));
        }
    }
}

fn members(ui: &mut Ui, p: &Pal, cat: &TypeCatalog, t: &TypeInfo, jump: &mut Option<usize>) {
    let rh = ui.text_style_height(&egui::TextStyle::Monospace) + 6.0;
    match &t.members {
        Members::Typedef(target) => {
            ui.horizontal(|ui| {
                ui.label(RichText::new("typedef").monospace().color(p.keyword));
                type_link(ui, p, cat, target, &t.name, jump);
                ui.label(RichText::new(format!("{};", t.name)).monospace());
            });
        }
        Members::Enum(v) => {
            ui.label(RichText::new(format!("{} value(s)", v.len())).strong());
            egui::ScrollArea::vertical().id_salt("enum_vals").auto_shrink([false, false]).show_rows(ui, rh, v.len(), |ui, range| {
                for e in &v[range] {
                    ui.horizontal(|ui| {
                        ui.label(RichText::new(&e.name).monospace());
                        ui.label(RichText::new("=").monospace().color(p.punct));
                        let hexv = e.value.parse::<i128>().ok().filter(|n| *n >= 10 || *n < 0).map(|n| if n < 0 { format!("  (-0x{:X})", -n) } else { format!("  (0x{:X})", n) }).unwrap_or_default();
                        ui.label(RichText::new(format!("{}{}", e.value, hexv)).monospace().color(p.number));
                    });
                }
            });
        }
        Members::Fields(f) => {
            if f.is_empty() {
                ui.label(RichText::new(if t.forward { "Declared only: the source had no layout for it." } else { "No members recorded." }).color(p.muted));
                return;
            }
            ui.label(RichText::new(format!("{} member(s)", f.len())).strong());
            ui.horizontal(|ui| {
                ui.add_sized([70.0, rh], egui::Label::new(RichText::new("offset").color(p.muted)));
                ui.add_sized([44.0, rh], egui::Label::new(RichText::new("size").color(p.muted)));
                ui.label(RichText::new("type / name").color(p.muted));
            });
            egui::ScrollArea::vertical().id_salt("type_members").auto_shrink([false, false]).show_rows(ui, rh, f.len(), |ui, range| {
                for m in &f[range] {
                    ui.horizontal(|ui| {
                        ui.add_sized([70.0, rh], egui::Label::new(RichText::new(format!("+0x{:X}", m.off)).monospace().color(p.addr)));
                        ui.add_sized([44.0, rh], egui::Label::new(RichText::new(m.size.map(|s| s.to_string()).unwrap_or_default()).monospace().color(p.muted)));
                        type_link(ui, p, cat, &m.ty, &t.name, jump);
                        ui.label(RichText::new(format!("{}{}", m.name, m.dims)).monospace());
                    });
                }
            });
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn filter_tokens() {
        let mut f = String::from("foo");
        set_token(&mut f, "kind", "enum");
        assert_eq!(f, "kind:enum foo");
        assert_eq!(token(&f, "kind"), "enum");
        set_token(&mut f, "kind", "struct");
        assert_eq!(f, "kind:struct foo");
        set_token(&mut f, "kind", "all");
        assert_eq!(f, "foo");
        assert_eq!(token(&f, "kind"), "all");
    }
}

/// Offscreen screenshots of the Types tab and the Info panel against a real imported module
/// (halo3.dll + a copy of its annotation store). Run by hand:
/// `cargo test -j4 types_view_shots -- --ignored --nocapture`; PNGs land in ~/.cache/reverseme-gui/types-shots.
#[cfg(test)]
mod shots {
    use crate::app::action::Action;
    use crate::app::core::Screen;
    use crate::app::slot::Slot;
    use crate::app::tabs::{TabKind, TableId};
    use crate::headless::shots::Harness;
    use crate::settings::{Settings, ThemeChoice};

    #[test]
    #[ignore]
    fn types_view_shots() {
        let home = dirs::home_dir().unwrap();
        let base = dirs::cache_dir().unwrap().join("reverseme-gui");
        let out = base.join("types-shots");
        std::fs::create_dir_all(&out).ok();
        let mut s = Settings::default();
        s.project_dir = base.join("proj-types-shots").to_string_lossy().into_owned();
        s.scratch_dir = base.join("annot-types-shots").to_string_lossy().into_owned();
        s.font_size = 13.0;
        s.reverseme_path = home.join("repos/reverseme/build/reverseme").to_string_lossy().into_owned();
        let mut h = Harness::new(base.join("cfg-types-shots"), s, (1500, 900));
        h.core.settings.theme = ThemeChoice::Dark;
        h.core.open_path("/path/to/SteamLibrary/steamapps/common/Halo The Master Chief Collection/halo3/halo3.dll".into());
        assert!(h.settle(300, |c| matches!(c.screen, Screen::Main(_))), "module did not open");
        h.do_actions(vec![Action::OpenTab(TabKind::Table(TableId::Types))]);
        let t0 = std::time::Instant::now();
        assert!(h.settle(300, |c| c.loaded().and_then(|l| l.tables.get(&TableId::Types)).map(|t| !t.data.is_loading() && !t.data.is_empty()).unwrap_or(false)), "types did not load");
        println!("types loaded in {:?}", t0.elapsed());
        let pick = |h: &mut Harness, name: &str, filter: &str| {
            let l = h.core.loaded().unwrap();
            let ts = l.tables.get_mut(&TableId::Types).unwrap();
            if let Slot::Failed(e) = &ts.data {
                panic!("{}: {}", e.message, e.detail);
            }
            let t = ts.data.ready().unwrap();
            let cat = t.types.clone().unwrap();
            let i = cat.by_name[name];
            println!("{} rows; {} -> {:?} ({} members)", t.rows.len(), name, t.rows[i], cat.items[i].n_members());
            ts.selected = Some(i);
            ts.filter = filter.into();
        };
        pick(&mut h, "_SLIST_HEADER", "_SLIST");
        h.shot(&out, "t01-union");
        pick(&mut h, "_GUID", "origin:imported");
        h.shot(&out, "t02-imported-struct");
        pick(&mut h, "ABI_Windows_Foundation_Diagnostics_RoErrorReportingFlags", "kind:enum");
        h.shot(&out, "t03-enum");
        pick(&mut h, "ABI_Windows_Foundation_Diagnostics_RoErrorReportingFlags", "kind:typedef RoError");
        let l = h.core.loaded().unwrap();
        let ts = l.tables.get_mut(&TableId::Types).unwrap();
        let cat = ts.data.ready().unwrap().types.clone().unwrap();
        let td = cat.items.iter().position(|t| t.kind == "typedef").unwrap();
        ts.selected = Some(td);
        h.shot(&out, "t04-typedef");
        let mut by_origin = std::collections::BTreeMap::<String, usize>::new();
        for t in &cat.items {
            *by_origin.entry(format!("{}/{}", t.origin, t.kind)).or_default() += 1;
        }
        println!("by origin/kind: {by_origin:?}");
        // inferred types exist only once the analysis built them (`types <m> extract`) in this project
        if let Some(inf) = cat.items.iter().position(|t| t.origin != "imported" && t.n_members() > 3) {
            let l = h.core.loaded().unwrap();
            let ts = l.tables.get_mut(&TableId::Types).unwrap();
            ts.selected = Some(inf);
            ts.filter = format!("origin:{}", cat.items[inf].origin);
            h.shot(&out, "t05-analysis-type");
        }
        h.do_actions(vec![Action::Goto(0x37E4)]);
        h.settle(60, |c| c.loaded().and_then(|l| l.fns.get(&0x37E4)).map(|s| !s.annot.is_loading() && !s.annot.is_empty()).unwrap_or(false));
        h.shot(&out, "t06-info-imported");
    }
}

/// A user-type draft from a type the analysis laid out (fields as it named them), not yet in the store.
fn draft_of(t: &TypeInfo) -> crate::model::structedit::TypeDraft {
    use crate::model::structedit::{DraftKind, FieldDraft, TypeDraft};
    let kind = match t.kind { "union" => DraftKind::Union, "enum" => DraftKind::Enum, _ => DraftKind::Struct };
    let mut d = TypeDraft::new(kind);
    d.name = t.name.clone();
    if let Some(s) = t.size { d.size = format!("0x{s:X}"); }
    match &t.members {
        Members::Fields(f) => d.fields = f.iter().map(|m| FieldDraft { off: format!("0x{:X}", m.off), ty: m.ty.clone(), name: m.name.clone(), dims: m.dims.trim_matches(|c| c == '[' || c == ']').replace("][", ", "), raw: None }).collect(),
        Members::Enum(v) => d.values = v.iter().map(|e| (e.name.clone(), e.value.clone())).collect(),
        Members::Typedef(_) => {}
    }
    d
}
