//! Keyboard movement of the caret / selection head.
use super::textsel::{clamp, word_bounds, Pos, SelDoc, Selection};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Move {
    Left,
    Right,
    Up,
    Down,
    WordLeft,
    WordRight,
    Home,
    End,
    DocStart,
    DocEnd,
    PageUp(usize),
    PageDown(usize),
}

fn next_visible(doc: &dyn SelDoc, mut i: usize, up: bool) -> Option<usize> {
    loop {
        if up {
            i = i.checked_sub(1)?;
        } else {
            i += 1;
            if i >= doc.line_count() {
                return None;
            }
        }
        if !doc.hidden(i) {
            return Some(i);
        }
    }
}

fn word_left(line: &str, col: usize) -> usize {
    let cs: Vec<char> = line.chars().collect();
    let mut c = col.min(cs.len());
    while c > 0 && cs[c - 1].is_whitespace() {
        c -= 1;
    }
    if c == 0 {
        return 0;
    }
    word_bounds(line, c - 1).0
}

fn word_right(line: &str, col: usize) -> usize {
    let n = line.chars().count();
    if col >= n {
        return n;
    }
    let e = word_bounds(line, col).1;
    let cs: Vec<char> = line.chars().collect();
    let mut c = e;
    while c < n && cs[c].is_whitespace() {
        c += 1;
    }
    c
}

impl Selection {
    /// Move the caret. `extend` (shift) keeps the anchor; otherwise the selection collapses to the new caret.
    pub fn move_caret(&mut self, doc: &dyn SelDoc, m: Move, extend: bool) {
        if doc.line_count() == 0 {
            return;
        }
        if !self.active {
            self.active = true;
            self.anchor = Pos::default();
            self.head = Pos::default();
        }
        let h = clamp(doc, self.head);
        let len = doc.line_len(h.line);
        let mut keep_goal = false;
        let np = match m {
            Move::Left => match self.range() {
                Some((a, _)) if !extend => a,
                _ if h.col > 0 => Pos::new(h.line, h.col - 1),
                _ => match next_visible(doc, h.line, true) {
                    Some(l) => Pos::new(l, doc.line_len(l)),
                    None => h,
                },
            },
            Move::Right => match self.range() {
                Some((_, b)) if !extend => b,
                _ if h.col < len => Pos::new(h.line, h.col + 1),
                _ => match next_visible(doc, h.line, false) {
                    Some(l) => Pos::new(l, 0),
                    None => h,
                },
            },
            Move::WordLeft => {
                if h.col == 0 {
                    match next_visible(doc, h.line, true) {
                        Some(l) => Pos::new(l, doc.line_len(l)),
                        None => h,
                    }
                } else {
                    Pos::new(h.line, word_left(&doc.line(h.line), h.col))
                }
            }
            Move::WordRight => {
                if h.col >= len {
                    match next_visible(doc, h.line, false) {
                        Some(l) => Pos::new(l, 0),
                        None => h,
                    }
                } else {
                    Pos::new(h.line, word_right(&doc.line(h.line), h.col))
                }
            }
            Move::Up | Move::Down | Move::PageUp(_) | Move::PageDown(_) => {
                let goal = *self.goal_col.get_or_insert(h.col);
                keep_goal = true;
                let (up, steps) = match m {
                    Move::Up => (true, 1),
                    Move::Down => (false, 1),
                    Move::PageUp(n) => (true, n.max(1)),
                    Move::PageDown(n) => (false, n.max(1)),
                    _ => unreachable!(),
                };
                let mut l = h.line;
                for _ in 0..steps {
                    match next_visible(doc, l, up) {
                        Some(x) => l = x,
                        None => break,
                    }
                }
                Pos::new(l, goal.min(doc.line_len(l)))
            }
            Move::Home => {
                let first = doc.line(h.line).chars().take_while(|c| c.is_whitespace()).count();
                Pos::new(h.line, if h.col == first || first >= len { 0 } else { first })
            }
            Move::End => Pos::new(h.line, len),
            Move::DocStart => Pos::default(),
            Move::DocEnd => {
                let l = doc.line_count() - 1;
                Pos::new(l, doc.line_len(l))
            }
        };
        if !keep_goal {
            self.goal_col = None;
        }
        self.head = np;
        if !extend {
            self.anchor = np;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::textsel_text::Lines;

    fn d() -> Vec<String> {
        ["  alpha beta", "", "gamma_1 = (x);"].iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn word_and_line_moves() {
        let v = d();
        let ld = Lines(&v);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(0, 0), 1, false);
        s.move_caret(&ld, Move::WordRight, false);
        assert_eq!(s.head, Pos::new(0, 2)); // end of the leading blanks
        s.move_caret(&ld, Move::WordRight, false);
        assert_eq!(s.head, Pos::new(0, 8));
        s.move_caret(&ld, Move::WordLeft, false);
        assert_eq!(s.head, Pos::new(0, 2));
        s.move_caret(&ld, Move::End, false);
        assert_eq!(s.head, Pos::new(0, 12));
        s.move_caret(&ld, Move::Home, false);
        assert_eq!(s.head, Pos::new(0, 2)); // first non-blank, then column 0
        s.move_caret(&ld, Move::Home, false);
        assert_eq!(s.head, Pos::new(0, 0));
    }

    #[test]
    fn vertical_moves_remember_the_column_and_extend() {
        let v = d();
        let ld = Lines(&v);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(0, 9), 1, false);
        s.move_caret(&ld, Move::Down, false);
        assert_eq!(s.head, Pos::new(1, 0)); // the empty line
        s.move_caret(&ld, Move::Down, false);
        assert_eq!(s.head, Pos::new(2, 9)); // the remembered column comes back
        s.move_caret(&ld, Move::Up, true);
        s.move_caret(&ld, Move::Up, true);
        assert_eq!(s.range(), Some((Pos::new(0, 9), Pos::new(2, 9))));
        s.move_caret(&ld, Move::Left, false); // collapses to the start
        assert_eq!(s.head, Pos::new(0, 9));
        assert!(s.range().is_none());
    }

    #[test]
    fn page_and_doc_moves_stop_at_the_ends() {
        let v = d();
        let ld = Lines(&v);
        let mut s = Selection::default();
        s.move_caret(&ld, Move::PageDown(10), false);
        assert_eq!(s.head.line, 2);
        s.move_caret(&ld, Move::DocStart, false);
        assert_eq!(s.head, Pos::new(0, 0));
        s.move_caret(&ld, Move::DocEnd, true);
        assert_eq!(s.range().unwrap().1, Pos::new(2, 14));
    }
}
