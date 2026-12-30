//! The hex editor's document: the bytes of a file, the caret and selection, edits with undo, find, save.
//! No drawing here (ui/hexedit.rs).
use std::ops::Range;
use std::path::{Path, PathBuf};
use std::time::SystemTime;

pub const MAX_SIZE: u64 = 1 << 30;

/// Which column the keyboard types into.
#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Column { #[default] Hex, Text }

struct Edit {
    at: usize,
    old: Vec<u8>,
    old_marks: Vec<bool>,
    new: Vec<u8>,
    /// Caret before the edit, to go back to.
    caret: usize,
}

#[derive(Default)]
pub struct HexDoc {
    pub path: PathBuf,
    data: Vec<u8>,
    /// Per byte: changed since the file was opened or saved.
    marks: Vec<bool>,
    undo: Vec<Edit>,
    redo: Vec<Edit>,
    /// undo.len() when the file was last saved; None = that state can no longer be reached.
    saved_at: Option<usize>,
    stamp: Option<SystemTime>,
    /// The caret: a byte index, `data.len()` = after the last byte.
    pub caret: usize,
    pub anchor: usize,
    /// The first digit of the byte at the caret has been typed.
    pub half: bool,
    pub column: Column,
    /// Typing inserts instead of replacing.
    pub insert: bool,
}

impl HexDoc {
    pub fn from_bytes(data: Vec<u8>) -> HexDoc {
        HexDoc { marks: vec![false; data.len()], data, saved_at: Some(0), ..Default::default() }
    }

    pub fn open(path: &Path) -> Result<HexDoc, String> {
        let m = std::fs::metadata(path).map_err(|e| format!("{}: {e}", path.display()))?;
        if !m.is_file() { return Err(format!("{} is not a file.", path.display())); }
        if m.len() > MAX_SIZE { return Err(format!("{} is larger than 1 GB, which this editor does not open.", path.display())); }
        let mut d = HexDoc::from_bytes(std::fs::read(path).map_err(|e| format!("{}: {e}", path.display()))?);
        d.path = path.into();
        d.stamp = m.modified().ok();
        Ok(d)
    }

    pub fn data(&self) -> &[u8] { &self.data }
    pub fn len(&self) -> usize { self.data.len() }
    pub fn is_empty(&self) -> bool { self.data.is_empty() }
    pub fn changed(&self, i: usize) -> bool { self.marks.get(i).copied().unwrap_or(false) }
    pub fn dirty(&self) -> bool { self.saved_at != Some(self.undo.len()) }
    pub fn can_undo(&self) -> bool { !self.undo.is_empty() }
    pub fn can_redo(&self) -> bool { !self.redo.is_empty() }

    /// The selected bytes; the one under the caret when nothing more is selected.
    pub fn selection(&self) -> Range<usize> {
        let (a, z) = (self.anchor.min(self.caret), self.anchor.max(self.caret));
        a.min(self.len())..(z + 1).min(self.len())
    }
    pub fn has_range(&self) -> bool { self.anchor != self.caret }

    /// Move the caret; `extend` keeps the other end of the selection.
    pub fn go(&mut self, to: usize, extend: bool) {
        self.caret = to.min(self.len());
        if !extend { self.anchor = self.caret; }
        self.half = false;
    }

    fn splice(&mut self, r: Range<usize>, new: Vec<u8>) {
        let r = r.start.min(self.len())..r.end.min(self.len());
        if r.is_empty() && new.is_empty() { return; }
        // an edit after an undo: the saved state was in the part that is thrown away
        if !self.redo.is_empty() { self.redo.clear(); }
        if self.saved_at.is_some_and(|s| s > self.undo.len()) { self.saved_at = None; }
        let marks: Vec<bool> = new.iter().enumerate().map(|(i, b)| {
            let same_place = r.start + i < r.end;
            !(same_place && self.data[r.start + i] == *b && !self.marks[r.start + i])
        }).collect();
        let e = Edit { at: r.start, old: self.data[r.clone()].to_vec(), old_marks: self.marks[r.clone()].to_vec(), new: new.clone(), caret: self.caret };
        self.data.splice(r.clone(), new);
        self.marks.splice(r, marks);
        self.undo.push(e);
    }

    /// Replace the bytes from `at` on (never past the end), as one step.
    pub fn overwrite(&mut self, at: usize, b: &[u8]) {
        let n = b.len().min(self.len().saturating_sub(at));
        self.splice(at..at + n, b[..n].to_vec());
    }

    /// One hex digit typed at the caret.
    pub fn type_digit(&mut self, v: u8) {
        let at = self.start_typing();
        if self.half {
            let b = (self.data[at] & 0xF0) | v;
            self.splice(at..at + 1, vec![b]);
            // both digits are one step
            let second = self.undo.pop().unwrap();
            if let Some(first) = self.undo.last_mut() { first.new = second.new; }
            self.go(at + 1, false);
        } else {
            if self.insert || at == self.len() { self.splice(at..at, vec![v << 4]); } else { let b = (v << 4) | (self.data[at] & 0x0F); self.splice(at..at + 1, vec![b]); }
            self.go(at, false);
            self.half = true;
        }
    }

    /// One character typed into the text column.
    pub fn type_char(&mut self, c: u8) {
        let at = self.start_typing();
        if self.insert || at == self.len() { self.splice(at..at, vec![c]); } else { self.splice(at..at + 1, vec![c]); }
        self.go(at + 1, false);
    }

    fn start_typing(&mut self) -> usize {
        if self.has_range() { let s = self.selection().start; self.go(s, false); }
        self.caret
    }

    /// Paste: over the bytes at the caret, or in between them in insert mode.
    pub fn paste(&mut self, b: &[u8]) {
        if b.is_empty() { return; }
        let at = self.start_typing();
        let end = if self.insert { at } else { (at + b.len()).min(self.len()) };
        self.splice(at..end, b.to_vec());
        self.go(at + b.len(), false);
    }

    /// Delete the selection (changes the file's length).
    pub fn delete(&mut self) {
        let r = self.selection();
        let at = r.start;
        self.splice(r, vec![]);
        self.go(at, false);
    }

    /// Set every selected byte to `v`.
    pub fn fill(&mut self, v: u8) {
        let r = self.selection();
        let n = r.len();
        self.splice(r, vec![v; n]);
    }

    pub fn undo(&mut self) {
        let Some(e) = self.undo.pop() else { return };
        let end = e.at + e.new.len();
        self.data.splice(e.at..end, e.old.iter().copied());
        let marks: Vec<bool> = self.marks.splice(e.at..end, e.old_marks.iter().copied()).collect();
        self.go(e.caret, false);
        // `old_marks` holds the marks to restore: on the redo side those are the edited ones
        self.redo.push(Edit { old_marks: marks, ..e });
    }

    pub fn redo(&mut self) {
        let Some(e) = self.redo.pop() else { return };
        let end = e.at + e.old.len();
        self.data.splice(e.at..end, e.new.iter().copied());
        let marks: Vec<bool> = self.marks.splice(e.at..end, e.old_marks.iter().copied()).collect();
        self.go(e.at + e.new.len(), false);
        self.undo.push(Edit { old_marks: marks, ..e });
    }

    /// The next match after the caret (or the one before it), going round at the end. Selects it.
    pub fn find(&mut self, pat: &[Option<u8>], back: bool) -> bool {
        let n = self.len();
        if pat.is_empty() || pat.len() > n { return false; }
        let last = n - pat.len();
        let at = |i: usize| pat.iter().zip(&self.data[i..]).all(|(p, b)| p.is_none_or(|p| p == *b));
        let start = self.selection().start.min(last);
        let hit = if back { (0..start).rev().chain((start..=last).rev()).find(|&i| at(i)) } else { (start + 1..=last).chain(0..=start).find(|&i| at(i)) };
        let Some(i) = hit else { return false };
        self.go(i, false);
        self.anchor = i + pat.len() - 1;
        std::mem::swap(&mut self.caret, &mut self.anchor);
        true
    }

    /// Write the file. The version that was there is kept as `<name>.bak` (the first one is never replaced).
    /// `force`: also when another program changed the file since it was opened.
    pub fn save(&mut self, to: &Path, force: bool) -> Result<(), SaveError> {
        let io = |e: std::io::Error| SaveError::Io(format!("{}: {e}", to.display()));
        if to == self.path && !force {
            let now = std::fs::metadata(to).and_then(|m| m.modified()).ok();
            if now.is_some() && now != self.stamp { return Err(SaveError::ChangedOnDisk); }
        }
        if to.is_file() {
            let mut bak = to.as_os_str().to_owned();
            bak.push(".bak");
            let bak = PathBuf::from(bak);
            if !bak.exists() { std::fs::copy(to, &bak).map_err(|e| SaveError::Io(format!("cannot keep a copy as {}: {e}", bak.display())))?; }
        }
        std::fs::write(to, &self.data).map_err(io)?;
        self.path = to.into();
        self.stamp = std::fs::metadata(to).and_then(|m| m.modified()).ok();
        self.half = false;   // a digit typed next starts a new step
        self.saved_at = Some(self.undo.len());
        self.marks.iter_mut().for_each(|m| *m = false);
        for e in self.undo.iter_mut().chain(&mut self.redo) { e.old_marks.iter_mut().for_each(|m| *m = true); }
        Ok(())
    }
}

#[derive(Debug, PartialEq)]
pub enum SaveError { ChangedOnDisk, Io(String) }

/// "48 8B ?? 05", "488b??05", "0x48, 0x8B": bytes, `??` = any.
pub fn parse_hex(s: &str) -> Result<Vec<Option<u8>>, String> {
    let s = s.replace("0x", " ").replace("0X", " ").replace("\\x", " ").replace([',', ';'], " ");
    let mut v = vec![];
    for w in s.split_whitespace() {
        if w == "?" { v.push(None); continue; }
        if !w.is_ascii() || w.len() % 2 != 0 { return Err(format!("\"{w}\" is not whole bytes: two hex digits each")); }
        for i in (0..w.len()).step_by(2) {
            let b = &w[i..i + 2];
            v.push(if b == "??" { None } else { Some(u8::from_str_radix(b, 16).map_err(|_| format!("\"{b}\" is not a hex byte"))?) });
        }
    }
    if v.is_empty() { Err("Type some bytes, such as 48 8B ?? 05".into()) } else { Ok(v) }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn text(d: &HexDoc) -> String { d.data().iter().map(|b| format!("{b:02X}")).collect::<Vec<_>>().join(" ") }

    #[test]
    fn typing_two_digits_is_one_byte_and_one_undo_step() {
        let mut d = HexDoc::from_bytes(vec![0x11, 0x22, 0x33]);
        d.go(1, false);
        d.type_digit(0xA);
        assert_eq!((text(&d).as_str(), d.caret, d.half), ("11 A2 33", 1, true));
        d.type_digit(0xB);
        assert_eq!((text(&d).as_str(), d.caret, d.half), ("11 AB 33", 2, false));
        assert!(d.changed(1) && !d.changed(0) && !d.changed(2) && d.dirty());
        d.undo();
        assert_eq!((text(&d).as_str(), d.caret), ("11 22 33", 1));
        assert!(!d.changed(1) && !d.dirty() && !d.can_undo());
        d.redo();
        assert_eq!(text(&d), "11 AB 33");
        assert!(d.changed(1) && d.dirty());
    }

    #[test]
    fn typing_the_same_value_marks_nothing() {
        let mut d = HexDoc::from_bytes(b"abc".to_vec());
        d.type_char(b'a');
        assert!(!d.changed(0));
        d.type_char(b'X');
        assert!(d.changed(1));
    }

    #[test]
    fn insert_append_and_delete_change_the_length() {
        let mut d = HexDoc::from_bytes(vec![1, 2]);
        d.insert = true;
        d.go(1, false);
        d.type_digit(0xF);
        d.type_digit(0xE);
        assert_eq!(text(&d), "01 FE 02");
        d.insert = false;
        d.go(3, false);
        d.type_digit(9);
        d.type_digit(9);
        assert_eq!(text(&d), "01 FE 02 99", "typing at the end appends");
        d.go(0, false);
        d.go(1, true);
        d.delete();
        assert_eq!((text(&d).as_str(), d.caret), ("02 99", 0));
        while d.can_undo() { d.undo(); }
        assert_eq!(text(&d), "01 02");
        while d.can_redo() { d.redo(); }
        assert_eq!(text(&d), "02 99");
        assert!(!d.changed(0) && d.changed(1));
    }

    #[test]
    fn paste_replaces_or_inserts_and_may_pass_the_end() {
        let mut d = HexDoc::from_bytes(vec![1, 2, 3]);
        d.go(2, false);
        d.paste(&[8, 9]);
        assert_eq!(text(&d), "01 02 08 09");
        d.insert = true;
        d.go(0, false);
        d.paste(&[7]);
        assert_eq!(text(&d), "07 01 02 08 09");
        d.go(1, false);
        d.go(3, true);
        d.fill(0);
        assert_eq!(text(&d), "07 00 00 00 09");
    }

    #[test]
    fn a_save_that_an_undo_and_an_edit_leave_behind_is_not_clean_again() {
        let f = std::env::temp_dir().join(format!("rm-hexdoc-{}", std::process::id()));
        let mut bak = f.clone().into_os_string();
        bak.push(".bak");
        let _ = std::fs::remove_file(&bak);
        std::fs::write(&f, [1, 2, 3]).unwrap();
        let mut d = HexDoc::open(&f).unwrap();
        d.overwrite(0, &[5]);
        d.save(&f.clone(), false).unwrap();
        assert!(!d.dirty() && !d.changed(0));
        assert_eq!(std::fs::read(&f).unwrap(), [5, 2, 3]);
        assert_eq!(std::fs::read(&bak).unwrap(), [1, 2, 3], "the first version is kept");
        d.undo();
        assert!(d.dirty() && d.changed(0), "differs from the file again");
        d.overwrite(1, &[6]);
        assert!(d.dirty());
        d.undo();
        assert!(d.dirty(), "one edit back is not the saved state");
        d.save(&f.clone(), false).unwrap();
        assert_eq!(std::fs::read(&bak).unwrap(), [1, 2, 3], "and is not replaced by a later save");
        // someone else writes the file
        std::fs::write(&f, [9, 9, 9, 9]).unwrap();
        let t = std::fs::File::options().write(true).open(&f).unwrap();
        t.set_modified(SystemTime::now() + std::time::Duration::from_secs(5)).unwrap();
        d.overwrite(0, &[4]);
        assert_eq!(d.save(&f.clone(), false), Err(SaveError::ChangedOnDisk));
        assert_eq!(std::fs::read(&f).unwrap(), [9, 9, 9, 9]);
        d.save(&f.clone(), true).unwrap();
        assert_eq!(std::fs::read(&f).unwrap()[0], 4);
        let _ = std::fs::remove_file(&f);
        let _ = std::fs::remove_file(&bak);
    }

    #[test]
    fn saving_between_two_digits_ends_the_step() {
        let f = std::env::temp_dir().join(format!("rm-hexdoc-half-{}", std::process::id()));
        let mut d = HexDoc::from_bytes(vec![0x11, 0x22]);
        d.type_digit(0xA);
        d.save(&f, false).unwrap();
        d.type_digit(0xB);
        assert_eq!(text(&d), "B1 22");
        assert!(d.dirty(), "typed after the save");
        let _ = std::fs::remove_file(&f);
    }

    #[test]
    fn find_goes_round_both_ways_and_takes_wildcards() {
        let mut d = HexDoc::from_bytes(vec![0x48, 0x8B, 1, 5, 0, 0x48, 0x8B, 2, 5]);
        let p = parse_hex("48 8b ?? 05").unwrap();
        assert!(d.find(&p, false));
        assert_eq!(d.selection(), 5..9);
        assert!(d.find(&p, false));
        assert_eq!(d.selection(), 0..4);
        assert!(d.find(&p, true));
        assert_eq!(d.selection(), 5..9);
        assert!(!d.find(&parse_hex("FF").unwrap(), false));
        assert_eq!(parse_hex("0x48, 0x8B").unwrap(), vec![Some(0x48), Some(0x8B)]);
        assert!(parse_hex("4").is_err() && parse_hex("zz").is_err() && parse_hex(" ").is_err());
    }
}
