//! Approximate linking between pseudo-C lines and instructions (by call targets).
use crate::model::lex::{Line, Tok};

/// RVAs a decompiled line refers to (calls, globals, address constants).
pub fn targets_of_line(line: &Line) -> Vec<u64> {
    let mut v: Vec<u64> = line.toks.iter().filter_map(|t: &Tok| t.target).collect();
    v.sort_unstable();
    v.dedup();
    v
}

/// Lines of the decompiled text that mention `rva`.
pub fn lines_for_target(lines: &[Line], rva: u64) -> Vec<usize> {
    lines.iter().enumerate().filter(|(_, l)| l.toks.iter().any(|t| t.target == Some(rva))).map(|(i, _)| i).collect()
}
