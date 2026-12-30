//! Text selection model for monospace views, independent of any drawing: positions are (line, column in chars).
//! A view supplies its lines through [`SelDoc`]; this module owns click / drag / word / line / extend logic.
use std::borrow::Cow;

#[derive(Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Debug, Default)]
pub struct Pos {
    pub line: usize,
    pub col: usize,
}

impl Pos {
    pub fn new(line: usize, col: usize) -> Pos {
        Pos { line, col }
    }
}

/// The lines of a view, as painted (a gutter or arrows are not part of the text).
pub trait SelDoc {
    fn line_count(&self) -> usize;
    fn line(&self, i: usize) -> Cow<'_, str>;
    /// A line folded away (not drawn): skipped by `Selection::text` unless folded text is asked for.
    fn hidden(&self, _i: usize) -> bool {
        false
    }
    fn line_len(&self, i: usize) -> usize {
        self.line(i).chars().count()
    }
}

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum Mode {
    #[default]
    Char,
    Word,
    Line,
}

#[derive(Clone, Debug, Default)]
pub struct Selection {
    /// The end that stays put while dragging.
    pub anchor: Pos,
    /// The moving end; also the caret for keyboard movement.
    pub head: Pos,
    /// There is a caret (set by the first click).
    pub active: bool,
    pub mode: Mode,
    /// Word / Line mode: the unit that was first selected.
    pub base: (Pos, Pos),
    /// Vertical movement remembers the column it started from.
    pub goal_col: Option<usize>,
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum Class {
    Ident,
    Space,
    Other,
}

fn class(c: char) -> Class {
    if c.is_alphanumeric() || matches!(c, '_' | '$' | '@' | '?') {
        Class::Ident
    } else if c.is_whitespace() {
        Class::Space
    } else {
        Class::Other
    }
}

/// The word around column `col` of `line`: a run of identifier characters, a run of blanks, or one punctuation mark.
pub fn word_bounds(line: &str, col: usize) -> (usize, usize) {
    let cs: Vec<char> = line.chars().collect();
    if cs.is_empty() {
        return (0, 0);
    }
    let i = col.min(cs.len() - 1);
    let k = class(cs[i]);
    if k == Class::Other {
        return (i, i + 1);
    }
    let (mut s, mut e) = (i, i + 1);
    while s > 0 && class(cs[s - 1]) == k {
        s -= 1;
    }
    while e < cs.len() && class(cs[e]) == k {
        e += 1;
    }
    (s, e)
}

impl Selection {
    pub fn clear(&mut self) {
        *self = Selection::default();
    }

    pub fn is_empty(&self) -> bool {
        !self.active || self.anchor == self.head
    }

    /// The selected range, ordered. None when only a caret.
    pub fn range(&self) -> Option<(Pos, Pos)> {
        (!self.is_empty()).then(|| (self.anchor.min(self.head), self.anchor.max(self.head)))
    }

    /// The caret line (also with a range: the line of the moving end).
    pub fn caret_line(&self) -> Option<usize> {
        self.active.then_some(self.head.line)
    }

    /// Lines the selection touches, ordered (the caret line alone when it is only a caret).
    pub fn lines(&self) -> std::ops::RangeInclusive<usize> {
        match self.range() {
            Some((a, b)) => a.line..=b.line,
            None => self.head.line..=self.head.line,
        }
    }

    /// A mouse press. `count` is the click count (1, 2, 3...), `shift` extends from the existing anchor.
    pub fn press(&mut self, doc: &dyn SelDoc, pos: Pos, count: u8, shift: bool) {
        let pos = clamp(doc, pos);
        self.goal_col = None;
        if shift && self.active {
            self.head = pos;
            self.mode = Mode::Char;
            return;
        }
        self.active = true;
        match count {
            0 | 1 => {
                self.anchor = pos;
                self.head = pos;
                self.mode = Mode::Char;
            }
            2 => {
                let (s, e) = word_bounds(&doc.line(pos.line), pos.col);
                self.anchor = Pos::new(pos.line, s);
                self.head = Pos::new(pos.line, e);
                self.base = (self.anchor, self.head);
                self.mode = Mode::Word;
            }
            _ => {
                self.anchor = Pos::new(pos.line, 0);
                self.head = Pos::new(pos.line, doc.line_len(pos.line));
                self.base = (self.anchor, self.head);
                self.mode = Mode::Line;
            }
        }
    }

    /// The pointer moved with the button down.
    pub fn drag(&mut self, doc: &dyn SelDoc, pos: Pos) {
        if !self.active {
            return;
        }
        let pos = clamp(doc, pos);
        match self.mode {
            Mode::Char => self.head = pos,
            Mode::Word => {
                let (s, e) = word_bounds(&doc.line(pos.line), pos.col);
                let (ws, we) = (Pos::new(pos.line, s), Pos::new(pos.line, e));
                if ws < self.base.0 {
                    self.anchor = self.base.1;
                    self.head = ws;
                } else {
                    self.anchor = self.base.0;
                    self.head = we;
                }
            }
            Mode::Line => {
                if pos.line < self.base.0.line {
                    self.anchor = self.base.1;
                    self.head = Pos::new(pos.line, 0);
                } else {
                    self.anchor = self.base.0;
                    self.head = Pos::new(pos.line, doc.line_len(pos.line));
                }
            }
        }
    }

    pub fn select_all(&mut self, doc: &dyn SelDoc) {
        let n = doc.line_count();
        if n == 0 {
            return;
        }
        self.active = true;
        self.mode = Mode::Char;
        self.anchor = Pos::new(0, 0);
        self.head = Pos::new(n - 1, doc.line_len(n - 1));
        self.goal_col = None;
    }

    /// Select exactly these whole lines (first..=last), as a click on a line number would.
    pub fn select_lines(&mut self, doc: &dyn SelDoc, first: usize, last: usize) {
        let n = doc.line_count();
        if n == 0 {
            return;
        }
        let (a, b) = (first.min(n - 1), last.min(n - 1));
        self.active = true;
        self.mode = Mode::Char;
        self.anchor = Pos::new(a, 0);
        self.head = Pos::new(b, doc.line_len(b));
        self.goal_col = None;
    }

    /// Selection span on `line` (columns), if any. `len` = the line's length in chars.
    pub fn span_in_line(&self, line: usize, len: usize) -> Option<(usize, usize)> {
        let (a, b) = self.range()?;
        if line < a.line || line > b.line {
            return None;
        }
        let s = if line == a.line { a.col } else { 0 };
        let e = if line == b.line { b.col } else { len };
        (s < e || (line < b.line && s <= len)).then_some((s.min(len), e.min(len)))
    }

    /// True when the selection continues past the end of `line` (draw a little extra to show the line break).
    pub fn spans_break(&self, line: usize) -> bool {
        self.range().map(|(_, b)| line < b.line && line >= self.range().unwrap().0.line).unwrap_or(false)
    }
}

pub fn clamp(doc: &dyn SelDoc, p: Pos) -> Pos {
    let n = doc.line_count();
    if n == 0 {
        return Pos::default();
    }
    let line = p.line.min(n - 1);
    Pos::new(line, p.col.min(doc.line_len(line)))
}
