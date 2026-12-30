//! Find text in the lines of a view (Ctrl+F): plain text, ignoring case unless asked, whole words when asked.
use super::textsel::Pos;

#[derive(Clone, Debug, Default, PartialEq, Eq)]
pub struct Query { pub text: String, pub case: bool, pub word: bool }

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Hit { pub line: usize, pub from: usize, pub to: usize }

impl Hit {
    pub fn start(&self) -> Pos { Pos::new(self.line, self.from) }
    pub fn end(&self) -> Pos { Pos::new(self.line, self.to) }
}

fn low(c: char) -> char { c.to_lowercase().next().unwrap_or(c) }
fn ident(c: char) -> bool { c.is_alphanumeric() || c == '_' }

/// The hits of one line, left to right, not overlapping; columns are characters.
pub fn in_line(q: &Query, line: usize, text: &str, out: &mut Vec<Hit>) {
    let same = |c: char| if q.case { c } else { low(c) };
    let want: Vec<char> = q.text.chars().map(same).collect();
    if want.is_empty() { return; }
    let have: Vec<char> = text.chars().map(same).collect();
    let mut i = 0;
    while i + want.len() <= have.len() {
        let end = i + want.len();
        let whole = || (i == 0 || !ident(have[i - 1]) || !ident(want[0])) && (end == have.len() || !ident(have[end]) || !ident(want[want.len() - 1]));
        if have[i..end] == want[..] && (!q.word || whole()) { out.push(Hit { line, from: i, to: end }); i = end; } else { i += 1; }
    }
}

/// Which hit is selected (1-based), when the selection is exactly one.
pub fn current(hits: &[Hit], sel: Option<(Pos, Pos)>) -> Option<usize> {
    let (a, b) = sel?;
    hits.iter().position(|h| h.start() == a && h.end() == b).map(|i| i + 1)
}

/// The hit to go to from `at`, round the end. `stay`: one that starts at `at` counts (while typing).
pub fn next(hits: &[Hit], at: Pos, back: bool, stay: bool) -> Option<Hit> {
    if back { return hits.iter().rev().find(|h| h.start() < at).or(hits.last()).copied(); }
    hits.iter().find(|h| h.start() > at || (stay && h.start() == at)).or(hits.first()).copied()
}

/// The hits on `line` (hits are in line order).
pub fn on_line(hits: &[Hit], line: usize) -> &[Hit] {
    let a = hits.partition_point(|h| h.line < line);
    &hits[a..a + hits[a..].iter().take_while(|h| h.line == line).count()]
}

#[cfg(test)]
mod tests {
    use super::*;
    fn all(q: &Query, t: &[&str]) -> Vec<Hit> { let mut v = vec![]; for (i, l) in t.iter().enumerate() { in_line(q, i, l, &mut v); } v }

    #[test]
    fn finds_ignoring_case_whole_words_and_goes_round() {
        let t = ["  v1 = V1x + v1;", "", "\u{e9}\u{e9} v1"];
        let mut q = Query { text: "v1".into(), ..Default::default() };
        let v = all(&q, &t);
        assert_eq!(v.iter().map(|h| (h.line, h.from)).collect::<Vec<_>>(), [(0, 2), (0, 7), (0, 13), (2, 3)]);
        q.word = true;
        assert_eq!(all(&q, &t).len(), 3);
        q = Query { text: "V1".into(), case: true, word: false };
        assert_eq!(all(&q, &t).len(), 1);
        assert_eq!(next(&v, Pos::new(0, 7), false, false), Some(v[2]));
        assert_eq!(next(&v, Pos::new(0, 7), false, true), Some(v[1]));
        assert_eq!(next(&v, Pos::new(2, 3), false, false), Some(v[0]), "round the end");
        assert_eq!(next(&v, Pos::new(0, 2), true, false), Some(v[3]), "and the start");
        assert_eq!((current(&v, Some((Pos::new(0, 13), Pos::new(0, 15)))), current(&v, None)), (Some(3), None));
        assert_eq!((on_line(&v, 0).len(), on_line(&v, 1).len(), on_line(&v, 2).len()), (3, 0, 1));
        assert!(all(&Query { text: "**".into(), case: false, word: true }, &["a ** b"]).len() == 1 && all(&Query::default(), &t).is_empty());
        assert_eq!(next(&[], Pos::new(0, 0), false, true), None);
    }
}
