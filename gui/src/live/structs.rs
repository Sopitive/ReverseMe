//! The structure view: memory at an address as a tree of named fields, live (src/live/StructView.h). The types are the
//! user types of the module, the ones the decompiler prints with: a field named here has that name in the C view too.
//! Without a type: 8 bytes a row, as integer, float, pointer and text.
use super::app::{hexv, Live};
use crate::ui::theme::pal;
use egui::{Color32, RichText};
use serde_json::{json, Value};
use std::collections::{BTreeMap, HashMap};
use std::time::{Duration, Instant};

#[derive(Clone, Default, Debug)]
pub struct StRow {
    pub kind: String, pub path: String, pub depth: usize, pub addr: u64, pub off: u64, pub nth: u64,
    pub name: String, pub ty: String, pub value: String, pub hex: String, pub leads: String, pub scan: String, pub owner: String,
    pub expandable: bool, pub open: bool, pub more: u64, pub floats: String, pub text: String,
}

#[derive(Default)]
pub struct StructState {
    pub addr: String,
    /// "" = raw.
    pub ty: String,
    /// Whose types: "" = the program's own.
    pub module: String,
    /// The view that is shown (address, type): the boxes may hold something not entered yet.
    pub shown: Option<(String, String)>,
    pub at: String,
    pub size: u64,
    pub rows: Vec<StRow>,
    pub open: BTreeMap<String, u64>,
    pub sel: Option<String>,
    pub error: String,
    pub note: String,
    /// Known types of the module: (name, size); how many there are.
    pub types: Vec<(String, u64)>,
    pub types_all: u64,
    types_for: Option<(String, String)>,
    /// The address is inside a module: a type can be applied to it as a global.
    pub global: bool,
    // the edit boxes, filled from the selected row
    pub ed_name: String,
    pub ed_type: String,
    pub ed_replace: bool,
    pub new_name: String,
    pub new_size: String,
    /// A value being edited: (row path, text).
    pub editing: Option<(String, String)>,
    seen: HashMap<(String, u64), (String, Option<Instant>)>,
    last: Option<Instant>,
}

impl StructState {
    pub fn row(&self, path: &str) -> Option<&StRow> { self.rows.iter().find(|r| r.path == path) }
    /// Did the bytes of this row change a moment ago?
    pub fn changed(&self, r: &StRow) -> bool { self.seen.get(&(r.path.clone(), r.addr)).and_then(|s| s.1).map(|t| t.elapsed() < Duration::from_millis(1500)).unwrap_or(false) }
}

/// "0x40" or "64".
fn number(s: &str) -> Option<u64> { let t = s.trim(); match t.strip_prefix("0x") { Some(h) => u64::from_str_radix(h, 16).ok(), None => t.parse().ok() } }

impl Live {
    fn st_call(&mut self, cmd: &str, a: Value) -> Option<Value> {
        let r = self.call(cmd, a);
        if r.is_none() { self.st.error = std::mem::take(&mut self.error); }
        r
    }

    /// The Structure tab at an address. A global with a type (`types <module> set-global`) shows with it.
    pub fn struct_at(&mut self, addr: &str) {
        self.st.addr = addr.into();
        self.st.ty.clear();
        self.tab = super::cpu::Tab::Structure;
        if let Some(v) = self.st_call("struct_at", json!({ "addr": addr })) {
            if let Some(t) = v["type"].as_str() { self.st.ty = t.into(); self.st.module = v["module"].as_str().unwrap_or("").into(); }
        }
        self.struct_show();
    }

    /// Show what the address and type boxes say.
    pub fn struct_show(&mut self) {
        let want = (self.st.addr.trim().to_string(), self.st.ty.trim().to_string());
        self.st.error.clear(); self.st.note.clear();
        if want.0.is_empty() { self.st.error = "Type an address first: 0x1F2C000, game.exe+3010, [game.exe+3010]+18".into(); return; }
        if self.st.shown.as_ref() != Some(&want) { self.st.open.clear(); self.st.sel = None; self.st.seen.clear(); self.st.editing = None; }
        self.st.shown = Some(want.clone());
        self.struct_read();
        self.st.global = self.call("struct_at", json!({ "addr": want.0 })).map(|v| v["rva"].is_string()).unwrap_or(false);
        self.error.clear();
    }

    pub fn struct_read(&mut self) {
        let Some((addr, ty)) = self.st.shown.clone() else { return };
        self.st.last = Some(Instant::now());
        let Some(v) = self.st_call("struct_view", json!({ "addr": addr, "type": ty, "module": self.st.module, "open": self.st.open })) else { self.st.rows.clear(); return };
        let s = |r: &Value, k: &str| r[k].as_str().unwrap_or("").to_string();
        let n = |r: &Value, k: &str| r[k].as_u64().unwrap_or(0);
        let st = &mut self.st;
        st.error.clear();
        st.at = s(&v, "at"); st.size = n(&v, "size");
        st.rows = v["rows"].as_array().map(|a| a.iter().map(|r| {
            let (a32, b32, f64_) = (s(r, "f32a"), s(r, "f32b"), s(r, "f64"));
            StRow { kind: s(r, "kind"), path: s(r, "path"), depth: n(r, "depth") as usize, addr: hexv(&r["addr"]), off: n(r, "off"), nth: n(r, "nth"), name: s(r, "name"), ty: s(r, "type"), value: s(r, "value"), hex: s(r, "hex"),
                leads: s(r, "leads"), scan: s(r, "scan"), owner: s(r, "owner"), expandable: r["expandable"] == true, open: r["open"] == true, more: n(r, "more"), text: s(r, "text"),
                floats: if b32.is_empty() { a32 } else { format!("{a32}, {b32}  |  {f64_}") } }
        }).collect()).unwrap_or_default();
        let (now, mut seen) = (Instant::now(), HashMap::with_capacity(st.rows.len()));
        for r in st.rows.iter().filter(|r| r.kind != "note") {
            let k = (r.path.clone(), r.addr);
            let was = st.seen.remove(&k);
            let at = match was { Some((h, at)) => if h != r.hex { Some(now) } else { at }, None => None };
            seen.insert(k, (r.hex.clone(), at));
        }
        st.seen = seen;
    }

    pub fn struct_tick(&mut self) {
        if self.tab != super::cpu::Tab::Structure || self.st.shown.is_none() || self.st.last.map(|t| t.elapsed() < Duration::from_millis(250)).unwrap_or(false) { return; }
        self.struct_read();
    }

    pub fn struct_toggle(&mut self, path: &str) {
        if self.st.open.remove(path).is_none() { self.st.open.insert(path.into(), 0); }
        self.struct_read();
    }
    /// More of a long array or gap.
    pub fn struct_more(&mut self, path: &str) {
        let n = self.st.open.get(path).copied().unwrap_or(0).max(32) * 4;
        self.st.open.insert(path.into(), n);
        self.struct_read();
    }

    pub fn struct_select(&mut self, path: &str) {
        let Some(r) = self.st.row(path).cloned() else { return };
        self.st.sel = Some(path.into());
        self.st.ed_name = if r.kind == "raw" { String::new() } else { r.name };
        self.st.ed_type = r.ty;
        self.st.ed_replace = false;
    }

    fn struct_edit(&mut self, mut a: Value) -> bool {
        a["module"] = json!(self.st.module);
        self.st.note.clear(); self.st.error.clear();
        let Some(v) = self.st_call("struct_edit", a) else { return false };
        let note = v["note"].as_str().unwrap_or("").to_string();
        self.st.types_for = None;
        self.struct_read();
        self.st.note = note;
        true
    }

    /// The name and type in the edit boxes, for the selected field (or a new one on an unnamed row).
    pub fn struct_apply_field(&mut self) -> bool {
        let Some(r) = self.st.sel.clone().and_then(|p| self.st.row(&p).cloned()) else { return false };
        let raw = r.kind == "raw";
        let (name, ty) = (self.st.ed_name.trim().to_string(), self.st.ed_type.trim().to_string());
        let mut a = json!({ "op": "set", "owner": r.owner, "off": r.off, "nth": r.nth, "replace": self.st.ed_replace, "was_name": if raw { "" } else { &r.name }, "was_type": r.ty });
        if name != r.name { a["name"] = json!(name); }
        if ty != r.ty { a["type"] = json!(ty); }
        if !self.struct_edit(a) { return false; }
        // an unnamed row is a field now: its path has no r in front of the offset
        let cut = r.path.rfind('/').map(|i| i + 1).unwrap_or(0);
        let path = if raw { format!("{}{:X}", &r.path[..cut], r.off) } else { r.path };
        self.struct_select(&path);
        true
    }
    pub fn struct_delete_field(&mut self) -> bool {
        let Some(r) = self.st.sel.clone().and_then(|p| self.st.row(&p).cloned()) else { return false };
        let ok = self.struct_edit(json!({ "op": "delete", "owner": r.owner, "off": r.off, "nth": r.nth, "was_name": r.name, "was_type": r.ty }));
        if ok { self.st.sel = None; }
        ok
    }
    /// A new type with the name and size in the boxes; the view changes to it.
    pub fn struct_new_type(&mut self) -> bool {
        let name = self.st.new_name.trim().to_string();
        let Some(size) = number(&self.st.new_size) else { self.st.error = format!("Size: '{}' is not a number such as 0x40 or 64", self.st.new_size); return false };
        if !self.struct_edit(json!({ "op": "new", "owner": name, "size": size })) { return false; }
        self.st.ty = name; self.st.new_name.clear();
        self.struct_show();
        true
    }
    pub fn struct_resize(&mut self) -> bool {
        let Some((_, ty)) = self.st.shown.clone() else { return false };
        let Some(size) = number(&self.st.new_size) else { self.st.error = format!("Size: '{}' is not a number such as 0x40 or 64", self.st.new_size); return false };
        self.struct_edit(json!({ "op": "resize", "owner": ty, "size": size }))
    }
    /// Keep the shown type for the global at this address (`types <module> set-global`).
    pub fn struct_apply_global(&mut self) -> bool {
        let Some((addr, ty)) = self.st.shown.clone() else { return false };
        self.st.note.clear(); self.st.error.clear();
        let ok = self.st_call("struct_apply", json!({ "addr": addr, "type": ty })).is_some();
        if ok { self.st.note = "The global has this type now, here and in the decompiler".into(); }
        ok
    }
    pub fn struct_set_value(&mut self, path: &str, text: &str) {
        let Some(r) = self.st.row(path).cloned() else { return };
        let _ = self.st_call("set_value", json!({ "addr": format!("0x{:X}", r.addr), "type": r.scan, "value": text.trim() }));
        let e = std::mem::take(&mut self.st.error);
        self.struct_read();
        if !e.is_empty() { self.st.error = e; }
    }

    pub fn struct_types(&mut self) {
        let want = (self.st.module.clone(), self.st.ty.trim().to_string());
        if self.st.types_for.as_ref() == Some(&want) { return; }
        // the whole name is in the box: show all, not only that one
        let filter = if self.st.types.iter().any(|t| t.0 == want.1) { "" } else { want.1.trim_end_matches(['*', ' ']) };
        if let Some(v) = self.st_call("struct_types", json!({ "module": want.0, "filter": filter, "limit": 300 })) {
            self.st.types = v["types"].as_array().map(|a| a.iter().map(|t| (t["name"].as_str().unwrap_or("").to_string(), t["size"].as_u64().unwrap_or(0))).collect()).unwrap_or_default();
            self.st.types_all = v["all"].as_u64().unwrap_or(0);
        }
        self.st.types_for = Some(want);
    }
}

pub fn structure_tab(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    if l.pid.is_none() { ui.label(RichText::new("Open or attach to a process first (File menu).").color(p.muted)); return; }
    let mono = egui::TextStyle::Monospace;
    let mut show = false;
    ui.horizontal(|ui| {
        let enter = |ui: &egui::Ui, r: &egui::Response| r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
        ui.label("Address:");
        let r = ui.add(egui::TextEdit::singleline(&mut l.st.addr).hint_text("[game.exe+3010]+18").desired_width(230.0).font(mono.clone())); show |= enter(ui, &r);
        ui.label("Type:");
        let r = ui.add(egui::TextEdit::singleline(&mut l.st.ty).hint_text("none: raw bytes").desired_width(170.0).font(mono.clone())); show |= enter(ui, &r);
        ui.menu_button("Types", |ui| {
            l.struct_types();
            if l.st.types.is_empty() { ui.label(RichText::new(if l.st.types_all == 0 { "No types yet: create one below, or import a header with `reverseme types <module> import`" } else { "No type has this in its name: empty the box to see all" }).color(p.muted)); }
            egui::ScrollArea::vertical().max_height(380.0).show(ui, |ui| for (n, size) in l.st.types.clone() {
                if ui.button(RichText::new(format!("{n}   0x{size:X}")).monospace()).clicked() { l.st.ty = n; show = true; ui.close_menu(); }
            });
            if (l.st.types.len() as u64) < l.st.types_all { ui.label(RichText::new(format!("{} of {}: type a part of the name in the box", l.st.types.len(), l.st.types_all)).color(p.muted)); }
        });
        ui.label("of:");
        let mods: Vec<String> = l.modules.iter().map(|m| m.0.clone()).collect();
        let was = l.st.module.clone();
        egui::ComboBox::from_id_salt("st-mod").selected_text(if was.is_empty() { "the program" } else { &was }).show_ui(ui, |ui| { ui.selectable_value(&mut l.st.module, String::new(), "the program"); for m in &mods { ui.selectable_value(&mut l.st.module, m.clone(), m); } });
        if l.st.module != was { l.st.types.clear(); if l.st.shown.is_some() { show = true; } }
        if ui.add(crate::ui::widgets::primary(ui.ctx(), "Show")).clicked() { show = true; }
        if ui.button("Raw").clicked() { l.st.ty.clear(); show = true; }
        ui.label(RichText::new("(?)").color(p.muted)).on_hover_text("Click an arrow to open a struct, an array or what a pointer leads to. Values that changed are red for a moment; double-click a value to write another one. Select a row to change its name and type below: the types are the module's user types, so the decompiler uses them too. Rows without a name are bytes no field covers: the same 8 bytes as integer, two floats | one double, text and pointer. Those are readings, not facts.");
    });
    if show { l.struct_show(); }
    if !l.st.error.is_empty() { ui.add(egui::Label::new(RichText::new(&l.st.error).color(p.bad)).wrap()); }
    if !l.st.note.is_empty() { ui.add(egui::Label::new(RichText::new(&l.st.note).color(p.warn)).wrap()); }

    egui::TopBottomPanel::bottom("st-edit").show_inside(ui, |ui| edit_panel(ui, l));

    let rows = l.st.rows.clone();
    let (mut toggle, mut more, mut sel, mut write, mut mem): (Option<String>, Option<String>, Option<String>, Option<(String, String)>, Option<u64>) = Default::default();
    // in its own area: the lines between the columns would go on through the edit boxes
    egui::CentralPanel::default().frame(egui::Frame::NONE).show_inside(ui, |ui| egui_extras::TableBuilder::new(ui).id_salt("live-struct").striped(true).resizable(true).sense(egui::Sense::click())
        .column(egui_extras::Column::initial(140.0)).column(egui_extras::Column::initial(230.0).clip(true)).column(egui_extras::Column::initial(140.0).clip(true)).column(egui_extras::Column::initial(190.0).clip(true))
        .column(egui_extras::Column::initial(190.0).clip(true)).column(egui_extras::Column::initial(80.0)).column(egui_extras::Column::initial(140.0).clip(true)).column(egui_extras::Column::remainder().clip(true))
        .header(20.0, |mut h| { for t in ["Address", "Name", "Type", "Value", "Floats | double", "Text", "Bytes", "Leads to"] { h.col(|ui| { ui.strong(t); }); } })
        .body(|body| body.rows(20.0, rows.len(), |mut row| {
            let r = &rows[row.index()];
            let note = r.kind == "note";
            let cell = |ui: &mut egui::Ui, t: &str, c: Color32| { ui.add(egui::Label::new(RichText::new(t).text_style(mono.clone()).color(c)).truncate()); };
            row.set_selected(!note && l.st.sel.as_ref() == Some(&r.path));
            row.col(|ui| if !note { cell(ui, &format!("{:X}", r.addr), p.addr) });
            row.col(|ui| { ui.spacing_mut().interact_size.y = 18.0; ui.horizontal(|ui| {
                ui.add_space(r.depth as f32 * 14.0);
                if note {
                    if r.more > 0 { if ui.small_button(format!("Show more ({} left)", r.more)).clicked() { more = Some(r.path.clone()); } } else { cell(ui, &r.value, p.muted); }
                    return;
                }
                if r.expandable { if ui.add(egui::Button::new(if r.open { "▼" } else { "▶" }).small().frame(false)).clicked() { toggle = Some(r.path.clone()); } } else { ui.add_space(18.0); }
                cell(ui, if r.name.is_empty() { "(value)" } else { &r.name }, if r.kind == "raw" { p.faint } else { p.text_strong });
            }); });
            row.col(|ui| cell(ui, &r.ty, p.typ));
            row.col(|ui| {
                if note { return; }
                if let Some((_, t)) = l.st.editing.as_mut().filter(|e| e.0 == r.path) {
                    let e = ui.add(egui::TextEdit::singleline(t).font(mono.clone())); e.request_focus();
                    if ui.input(|i| i.key_pressed(egui::Key::Enter)) { write = Some((r.path.clone(), t.clone())); }
                    if ui.input(|i| i.key_pressed(egui::Key::Escape)) { write = Some((String::new(), String::new())); }
                    return;
                }
                let c = if l.st.changed(r) { Color32::from_rgb(230, 80, 80) } else if r.value == "??" { p.muted } else { p.text };
                let lab = ui.add(egui::Label::new(RichText::new(&r.value).text_style(mono.clone()).color(c)).truncate().sense(egui::Sense::click()));
                if lab.clicked() { sel = Some(r.path.clone()); }
                if lab.double_clicked() && !r.scan.is_empty() { let v = r.value.split("  ").next().unwrap_or("").to_string(); l.st.editing = Some((r.path.clone(), if r.leads.is_empty() || v == "0" { v } else { format!("0x{v}") })); }
            });
            row.col(|ui| cell(ui, &r.floats, p.number));
            row.col(|ui| cell(ui, &r.text, p.string));
            row.col(|ui| cell(ui, &r.hex, p.muted));
            row.col(|ui| cell(ui, &r.leads, p.func));
            let resp = row.response();
            if resp.clicked() && !note { sel = Some(r.path.clone()); }
            if !note { resp.context_menu(|ui| {
                super::addr::copy_menu(ui, l, r.addr);
                if ui.button("Browse this memory").clicked() { mem = Some(r.addr); ui.close_menu(); }
            }); }
        })));
    if let Some(x) = sel { l.struct_select(&x); }
    if let Some(x) = toggle { l.struct_toggle(&x); }
    if let Some(x) = more { l.struct_more(&x); }
    if let Some(a) = mem { l.open_mem(&format!("0x{a:X}")); }
    if let Some((x, t)) = write { l.st.editing = None; if !x.is_empty() { l.struct_set_value(&x, &t); } }
}

/// The selected field's name and type, and the type itself. Always there; what cannot be used is greyed.
fn edit_panel(ui: &mut egui::Ui, l: &mut Live) {
    let p = pal(ui.ctx());
    let row = l.st.sel.clone().and_then(|s| l.st.row(&s).cloned());
    let can = row.as_ref().map(|r| !r.owner.is_empty()).unwrap_or(false);
    let raw = row.as_ref().map(|r| r.kind == "raw").unwrap_or(false);
    let mono = egui::TextStyle::Monospace;
    ui.add_space(4.0);
    ui.horizontal(|ui| {
        ui.add_enabled_ui(can, |ui| {
            ui.label("Field name:"); ui.add(egui::TextEdit::singleline(&mut l.st.ed_name).desired_width(150.0).font(mono.clone()));
            ui.label("Type:"); let r = ui.add(egui::TextEdit::singleline(&mut l.st.ed_type).hint_text("float, s_node *, char[16]").desired_width(170.0).font(mono.clone()));
            let go = r.lost_focus() && ui.input(|i| i.key_pressed(egui::Key::Enter));
            ui.checkbox(&mut l.st.ed_replace, "Replace fields it covers");
            if ui.button(if raw { "Add field" } else { "Change field" }).clicked() || go { l.struct_apply_field(); }
            if ui.add_enabled(!raw, egui::Button::new("Delete field")).clicked() { l.struct_delete_field(); }
        });
        let hint = match &row { None => "Select a row to change its name and type".to_string(), Some(_) if !can => "This row is in no struct: create a type and show it to name these bytes".into(), Some(r) => format!("{} +{:X}", r.owner.split('@').next().unwrap_or(""), r.off) };
        ui.label(RichText::new(hint).color(p.muted));
    });
    ui.horizontal(|ui| {
        ui.label("Type name:"); ui.add(egui::TextEdit::singleline(&mut l.st.new_name).hint_text("s_player").desired_width(150.0).font(mono.clone()));
        ui.label("Size:"); ui.add(egui::TextEdit::singleline(&mut l.st.new_size).hint_text("0x40").desired_width(70.0).font(mono.clone()));
        if ui.add_enabled(!l.st.new_name.trim().is_empty(), egui::Button::new("Create type")).clicked() { l.struct_new_type(); }
        let named = l.st.size > 0 && l.st.shown.as_ref().map(|s| !s.1.is_empty()).unwrap_or(false);
        let shown = l.st.shown.as_ref().map(|s| s.1.clone()).unwrap_or_default();
        if ui.add_enabled(named && !l.st.new_size.trim().is_empty(), egui::Button::new(if named { format!("Set the size of {shown}") } else { "Set size".into() })).clicked() { l.struct_resize(); }
        if ui.add_enabled(l.st.global && !shown.is_empty(), egui::Button::new("Keep this type for the global")).clicked() { l.struct_apply_global(); }
        if named { ui.label(RichText::new(format!("{shown}: 0x{:X} bytes at {}", l.st.size, l.st.at)).color(p.muted)); }
    });
    ui.add_space(2.0);
}
