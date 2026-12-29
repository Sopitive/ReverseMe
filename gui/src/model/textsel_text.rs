//! Turning a selection into text (what Ctrl+C copies) and the row of a caret.
use super::textsel::{Pos, SelDoc, Selection};

fn char_slice(s: &str, from: usize, to: usize) -> String {
    s.chars().skip(from).take(to.saturating_sub(from)).collect()
}

impl Selection {
    /// The selected text. Lines folded away are left out unless `with_folded`. No selection: the empty string.
    pub fn text(&self, doc: &dyn SelDoc, with_folded: bool) -> String {
        let Some((a, b)) = self.range() else { return String::new() };
        text_between(doc, a, b, with_folded)
    }

    /// The selection, or (only a caret) the caret's whole line.
    pub fn text_or_line(&self, doc: &dyn SelDoc, with_folded: bool) -> String {
        if self.range().is_some() {
            self.text(doc, with_folded)
        } else if self.active && self.head.line < doc.line_count() {
            doc.line(self.head.line).into_owned()
        } else {
            String::new()
        }
    }

    /// Distinct visible lines the selection touches (not folded away), in order.
    pub fn visible_lines(&self, doc: &dyn SelDoc) -> Vec<usize> {
        self.lines().filter(|&i| i < doc.line_count() && !doc.hidden(i)).collect()
    }
}

pub fn text_between(doc: &dyn SelDoc, a: Pos, b: Pos, with_folded: bool) -> String {
    let mut out: Vec<String> = vec![];
    for i in a.line..=b.line.min(doc.line_count().saturating_sub(1)) {
        if !with_folded && doc.hidden(i) {
            continue;
        }
        let l = doc.line(i);
        let n = l.chars().count();
        let s = if i == a.line { a.col.min(n) } else { 0 };
        let e = if i == b.line { b.col.min(n) } else { n };
        out.push(char_slice(&l, s, e));
    }
    out.join("\n")
}

/// A plain list of strings as a document (tests, info panels).
#[allow(dead_code)]
pub struct Lines<'a>(pub &'a [String]);

impl SelDoc for Lines<'_> {
    fn line_count(&self) -> usize {
        self.0.len()
    }
    fn line(&self, i: usize) -> std::borrow::Cow<'_, str> {
        std::borrow::Cow::Borrowed(self.0[i].as_str())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::textsel::word_bounds;

    fn doc() -> Vec<String> {
        ["int f(int a1)", "{", "  if ( a1 == 0x10 )", "    return sub_180001000(a1);", "}"].iter().map(|s| s.to_string()).collect()
    }

    #[test]
    fn drag_selects_across_lines_exactly() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(0, 4), 1, false);
        s.drag(&ld, Pos::new(2, 8));
        assert_eq!(s.text(&ld, true), "f(int a1)\n{\n  if ( a");
        s.drag(&ld, Pos::new(0, 8)); // back on the first line
        assert_eq!(s.text(&ld, true), "f(in");
        assert!(s.is_empty() == false);
    }

    #[test]
    fn reversed_drag_orders_the_range() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(3, 11), 1, false);
        s.drag(&ld, Pos::new(3, 4));
        assert_eq!(s.text(&ld, true), "return ");
    }

    #[test]
    fn double_click_word_and_drag_by_words() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(3, 14), 2, false);
        assert_eq!(s.text(&ld, true), "sub_180001000");
        s.drag(&ld, Pos::new(3, 4)); // into "return": the base word stays selected
        assert_eq!(s.text(&ld, true), "return sub_180001000");
        assert_eq!(word_bounds("a1 == 0x10", 6), (6, 10));
        assert_eq!(word_bounds("a(b)", 1), (1, 2));
        assert_eq!(word_bounds("", 3), (0, 0));
    }

    #[test]
    fn triple_click_selects_the_line_and_shift_extends() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(2, 5), 3, false);
        assert_eq!(s.text(&ld, true), "  if ( a1 == 0x10 )");
        s.drag(&ld, Pos::new(3, 2));
        assert_eq!(s.text(&ld, true), "  if ( a1 == 0x10 )\n    return sub_180001000(a1);");
        let mut t = Selection::default();
        t.press(&ld, Pos::new(0, 4), 1, false);
        t.press(&ld, Pos::new(1, 1), 1, true);
        assert_eq!(t.text(&ld, true), "f(int a1)\n{");
    }

    #[test]
    fn select_all_and_clamping() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.select_all(&ld);
        assert_eq!(s.text(&ld, true), d.join("\n"));
        s.press(&ld, Pos::new(99, 99), 1, false); // beyond the end clamps
        assert_eq!(s.head, Pos::new(4, 1));
    }

    struct Folded(Vec<String>, Vec<bool>);
    impl SelDoc for Folded {
        fn line_count(&self) -> usize {
            self.0.len()
        }
        fn line(&self, i: usize) -> std::borrow::Cow<'_, str> {
            std::borrow::Cow::Borrowed(&self.0[i])
        }
        fn hidden(&self, i: usize) -> bool {
            self.1[i]
        }
    }

    #[test]
    fn folded_lines_are_skipped_unless_asked_for() {
        let d = Folded(doc(), vec![false, true, true, true, false]);
        let mut s = Selection::default();
        s.select_all(&d);
        assert_eq!(s.text(&d, false), "int f(int a1)\n}");
        assert_eq!(s.text(&d, true).lines().count(), 5);
        assert_eq!(s.visible_lines(&d), vec![0, 4]);
    }

    #[test]
    fn span_in_line_covers_inner_lines_fully() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(0, 4), 1, false);
        s.drag(&ld, Pos::new(3, 6));
        assert_eq!(s.span_in_line(0, 13), Some((4, 13)));
        assert_eq!(s.span_in_line(2, 20), Some((0, 20)));
        assert_eq!(s.span_in_line(3, 28), Some((0, 6)));
        assert_eq!(s.span_in_line(4, 1), None);
    }

    #[test]
    fn caret_only_copies_its_line() {
        let d = doc();
        let ld = Lines(&d);
        let mut s = Selection::default();
        s.press(&ld, Pos::new(1, 0), 1, false);
        assert_eq!(s.text(&ld, true), "");
        assert_eq!(s.text_or_line(&ld, true), "{");
    }
}
