//! The hex editor's state: the open files, and what its buttons and keys do (ui/hexedit.rs draws it).
//! Works on any file, with or without a module open.
use super::core::Core;
use crate::model::hexdoc::{parse_hex, HexDoc, SaveError};
use crate::model::hexlayout::{Layout, Typed, Types};
use crate::model::tables::typecat::TypeCatalog;
use std::path::PathBuf;
use std::sync::Arc;

/// Where the bytes were drawn last (for clicks, and for tests).
#[derive(Clone, Copy, Default, Debug)]
pub struct Geometry { pub x: f32, pub y: f32, pub cw: f32, pub rh: f32, pub rows: usize }

pub const HEX_AT: f32 = 12.0;
pub const TEXT_AT: f32 = HEX_AT + 50.0;

impl Geometry {
    /// Character column of a byte in the hex part: a gap after the eighth.
    pub fn hex_col(i: usize) -> f32 { HEX_AT + i as f32 * 3.0 + if i >= 8 { 1.0 } else { 0.0 } }
    /// The byte (0..16) of a character column, and whether it is in the text part.
    pub fn at(col: f32) -> (usize, bool) {
        if col >= TEXT_AT - 1.0 { return (((col - TEXT_AT).floor().max(0.0)) as usize, true); }
        let c = (col - HEX_AT + 0.5).max(0.0);
        let c = if c >= 24.5 { c - 1.0 } else { c.min(23.9) };
        (((c / 3.0) as usize).min(15), false)
    }
}

pub struct HexFile {
    pub doc: HexDoc,
    /// The first row on screen.
    pub top: usize,
    pub scroll_to_caret: bool,
    pub geo: Geometry,
    /// The structure laid over the file, where it starts, and the field that is picked.
    pub layout: Option<Layout>,
    pub layout_at: usize,
    pub field: Option<usize>,
}

impl HexFile {
    pub fn new(doc: HexDoc) -> HexFile { HexFile { doc, top: 0, scroll_to_caret: false, geo: Geometry::default(), layout: None, layout_at: 0, field: None } }
    pub fn title(&self) -> String { self.doc.path.file_name().map(|n| n.to_string_lossy().into_owned()).unwrap_or_else(|| "untitled".into()) }
}

/// A question that has to be answered first.
#[derive(Clone, PartialEq, Debug)]
pub enum Ask { Close(usize), Overwrite(usize), Quit }

#[derive(Default)]
pub struct HexEd {
    pub show: bool,
    /// It has the keyboard: the module view's keys are off.
    pub focused: bool,
    /// Just opened: to be brought to the front.
    pub raise: bool,
    pub files: Vec<HexFile>,
    pub active: usize,
    pub goto_text: String,
    pub find_text: String,
    /// The find box holds text, not hex bytes.
    pub find_as_text: bool,
    pub focus_find: bool,
    pub focus_goto: bool,
    pub message: String,
    pub ask: Option<Ask>,
    pub quit_anyway: bool,
    // the structure panel
    pub structs: bool,
    pub filter: String,
    pub typed_src: String,
    pub catalog: Option<Arc<TypeCatalog>>,
}

#[derive(Clone, Debug)]
pub enum HexAct {
    Browse,
    Open(PathBuf),
    /// The module's own file.
    OpenModule,
    Show(bool),
    Save(usize),
    SaveAs(usize),
    /// Close a file; asks first when it has unsaved changes.
    Close(usize),
    Discard(usize),
    Overwrite(usize),
    Goto,
    Find { back: bool },
    /// Lay the structure of this name (None = what is typed in) at the caret.
    Place(Option<String>),
    ClearLayout,
}

impl HexEd {
    pub fn file(&mut self) -> Option<&mut HexFile> { self.files.get_mut(self.active) }
    pub fn unsaved(&self) -> usize { self.files.iter().filter(|f| f.doc.dirty()).count() }

    pub fn open(&mut self, path: PathBuf) -> Result<(), String> {
        let path = crate::util::real_path(&path).unwrap_or(path);
        if let Some(i) = self.files.iter().position(|f| f.doc.path == path) { self.active = i; self.show = true; self.raise = true; return Ok(()); }
        self.files.push(HexFile::new(HexDoc::open(&path)?));
        self.active = self.files.len() - 1;
        self.show = true;
        self.raise = true;
        self.message.clear();
        Ok(())
    }

    fn close(&mut self, i: usize) {
        if i >= self.files.len() { return; }
        self.files.remove(i);
        if self.active > i || self.active == self.files.len() { self.active = self.active.saturating_sub(1); }
        if self.files.is_empty() { self.show = false; }
    }

    fn save(&mut self, i: usize, to: Option<PathBuf>, force: bool) {
        let Some(f) = self.files.get_mut(i) else { return };
        let to = to.unwrap_or_else(|| f.doc.path.clone());
        self.message = match f.doc.save(&to, force) {
            Ok(()) => format!("Saved {}", to.display()),
            Err(SaveError::ChangedOnDisk) => { self.ask = Some(Ask::Overwrite(i)); String::new() }
            Err(SaveError::Io(e)) => format!("Not saved. {e}"),
        };
    }

    pub fn goto(&mut self) {
        let t = self.goto_text.trim().to_string();
        let Some(f) = self.files.get_mut(self.active) else { return };
        // +10 / -10: from the caret. Plain digits are hex here, like every other number in this view.
        let (sign, digits) = match t.chars().next() { Some(c @ ('+' | '-')) => (Some(c), t[1..].trim()), _ => (None, t.as_str()) };
        let Ok(v) = u64::from_str_radix(digits.trim_start_matches("0x").trim_start_matches("0X").trim_end_matches(['h', 'H']), 16) else { self.message = "Type an offset in hex, such as 1A30, or +10 from here.".into(); return };
        let c = f.doc.caret as u64;
        let to = match sign { Some('+') => c.saturating_add(v), Some(_) => c.saturating_sub(v), None => v };
        if to > f.doc.len() as u64 { self.message = format!("{to:X} is past the end of the file ({:X}).", f.doc.len()); return; }
        f.doc.go(to as usize, false);
        f.scroll_to_caret = true;
        self.message.clear();
    }

    pub fn find(&mut self, back: bool) {
        let pat = if self.find_as_text { Ok(self.find_text.bytes().map(Some).collect::<Vec<_>>()) } else { parse_hex(&self.find_text) };
        let Some(f) = self.files.get_mut(self.active) else { return };
        self.message = match pat {
            Err(e) => e,
            Ok(p) if p.is_empty() => "Type what to look for.".into(),
            Ok(p) => if f.doc.find(&p, back) { f.scroll_to_caret = true; String::new() } else { "Not found.".into() },
        };
    }

    pub fn place(&mut self, name: Option<&str>) {
        let cat = self.catalog.clone();
        let Some(f) = self.files.get_mut(self.active) else { return };
        let r = match name {
            Some(n) => Types { typed: &Typed::default(), catalog: cat.as_deref() }.layout(n),
            None => Typed::parse(&self.typed_src, cat.as_deref()).and_then(|t| { let n = t.last().unwrap_or("").to_string(); Types { typed: &t, catalog: cat.as_deref() }.layout(&n) }),
        };
        match r {
            Ok(l) => { f.layout_at = f.doc.selection().start; f.layout = Some(l); f.field = None; self.message.clear(); }
            Err(e) => self.message = e,
        }
    }
}

impl Core {
    pub fn hex_act(&mut self, a: HexAct) {
        let h = &mut self.hexed;
        match a {
            HexAct::Browse => if let Some(p) = rfd::FileDialog::new().set_title("Open a file in the hex editor").pick_file() { self.hex_act(HexAct::Open(p)); },
            HexAct::Open(p) => if let Err(e) = { self.show_diff = false; h.open(p) } { self.toasts.push(super::core::Toast { text: e, at: std::time::Instant::now(), bad: true }); },
            HexAct::OpenModule => {
                let Some(l) = self.loaded() else { return };
                let p = PathBuf::from(&l.md.open_path);
                self.hex_act(HexAct::Open(p));
            }
            HexAct::Show(on) => if on && h.files.is_empty() { self.hex_act(HexAct::Browse); } else { h.show = on; h.raise = on; },
            HexAct::Save(i) => h.save(i, None, false),
            HexAct::Overwrite(i) => { h.ask = None; h.save(i, None, true); }
            HexAct::SaveAs(i) => {
                let Some(f) = h.files.get(i) else { return };
                let mut d = rfd::FileDialog::new().set_title("Save as").set_file_name(f.title());
                if let Some(dir) = f.doc.path.parent() { d = d.set_directory(dir); }
                if let Some(to) = d.save_file() { h.save(i, Some(to), true); }
            }
            HexAct::Close(i) => if h.files.get(i).is_some_and(|f| f.doc.dirty()) { h.ask = Some(Ask::Close(i)); } else { h.close(i); },
            HexAct::Discard(i) => { h.ask = None; h.close(i); }
            HexAct::Goto => h.goto(),
            HexAct::Find { back } => h.find(back),
            HexAct::Place(n) => h.place(n.as_deref()),
            HexAct::ClearLayout => if let Some(f) = h.file() { f.layout = None; f.field = None; },
        }
    }
}

/// For a PE file: the section and address (RVA) a file offset is loaded at.
pub fn pe_place(b: &[u8], off: usize) -> Option<(String, u64)> {
    let u32_at = |o: usize| b.get(o..o + 4).map(|s| u32::from_le_bytes(s.try_into().unwrap()) as usize);
    let u16_at = |o: usize| b.get(o..o + 2).map(|s| u16::from_le_bytes([s[0], s[1]]) as usize);
    if b.get(..2)? != b"MZ" { return None; }
    let pe = u32_at(0x3C)?;
    if b.get(pe..pe.checked_add(4)?)? != b"PE\0\0" { return None; }
    let (n, opt) = (u16_at(pe + 6)?, u16_at(pe + 20)?);
    if off < u32_at(pe + 24 + 60)? { return Some(("headers".into(), off as u64)); }
    (0..n).find_map(|i| {
        let s = pe + 24 + opt + i * 40;
        let (rva, size, raw) = (u32_at(s + 12)?, u32_at(s + 16)?, u32_at(s + 20)?);
        (off >= raw && off - raw < size).then(|| (String::from_utf8_lossy(&b[s..s + 8]).trim_end_matches('\0').to_string(), (rva + off - raw) as u64))
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn a_click_lands_on_the_byte_that_is_drawn_there() {
        for i in 0..16 {
            for d in [0.0, 0.5, 1.5] { assert_eq!(Geometry::at(Geometry::hex_col(i) + d), (i, false), "hex byte {i}+{d}"); }
            assert_eq!(Geometry::at(TEXT_AT + i as f32 + 0.5), (i, true));
        }
    }

    #[test]
    fn goto_is_hex_and_can_be_relative() {
        let mut h = HexEd::default();
        h.files.push(HexFile::new(HexDoc::from_bytes(vec![0; 0x100])));
        for (t, to) in [("10", 0x10), ("+0x20", 0x30), ("-8", 0x28), ("0xFF", 0xFF), ("100", 0x100), ("101", 0x100), ("zz", 0x100)] {
            h.goto_text = t.into();
            h.goto();
            assert_eq!(h.files[0].doc.caret, to, "{t}");
        }
    }

    #[test]
    fn closing_asks_only_when_something_would_be_lost() {
        let mut h = HexEd { show: true, ..Default::default() };
        for _ in 0..3 { h.files.push(HexFile::new(HexDoc::from_bytes(vec![0; 4]))); }
        h.active = 2;
        h.close(0);
        assert_eq!((h.active, h.files.len()), (1, 2));
        h.files[1].doc.overwrite(0, &[1]);
        assert_eq!(h.unsaved(), 1);
        h.close(1);
        h.close(0);
        assert!(!h.show);
    }
}
