//! The decompiler's line map (`func --linemap`): which instructions each printed line came from, and back.
//! Addresses are RVAs here (the CLI prints VAs). Kinds: 'e' one instruction, 'm' merged, 's' synthesised,
//! '-' structural; in the reverse index 'n' = attached to the nearest line (approximate).
use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct MapLine {
    pub text: String,
    pub kind: char,
    pub primary: Option<u64>,
    pub insns: Vec<u64>,
    /// The part of the line each instruction computes: (first column, end column, instruction RVA), byte columns of
    /// `text` (decompiler line maps that record them; empty otherwise).
    pub spans: Vec<(usize, usize, u64)>,
}

#[derive(Clone, Debug, Default)]
pub struct RevEntry {
    /// 0-based line index of the primary line.
    pub primary: usize,
    pub lines: Vec<usize>,
    pub kind: char,
}

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct Stats {
    pub code_lines: usize,
    pub mapped_lines: usize,
    pub insns: usize,
    pub insns_mapped: usize,
}

/// A printed variable and where its value is: for instructions in [from, to) (RVAs), a register or `[rsp+38]`.
#[derive(Clone, Debug, Default)]
pub struct MapVar { pub name: String, pub ty: String, pub size: usize, pub float: bool, pub param: bool, pub mem: bool, pub at: Vec<(u64, u64, String, usize)> }

impl MapVar {
    /// Where it is at an instruction, and how many of its low bytes are there (0: all).
    pub fn place(&self, rva: u64) -> Option<(&str, usize)> { self.at.iter().find(|a| rva >= a.0 && rva < a.1).map(|a| (a.2.as_str(), a.3)) }
}

#[derive(Clone, Debug, Default)]
pub struct LineMap {
    pub vars: Vec<MapVar>,
    pub lines: Vec<MapLine>,
    pub rev: HashMap<u64, RevEntry>,
    /// Sorted keys of `rev`, for nearest-address lookups.
    pub keys: Vec<u64>,
    pub ranges: Vec<(u64, u64)>,
    pub stats: Stats,
}

/// A local-variable declaration or the like: `  int v1;` before the first statement. (The signature is line 0.)
pub fn is_declaration(text: &str, line: usize) -> bool {
    let t = text.trim();
    let decl = t.split_once(" __attribute__((aligned(").map_or(t, |(head, _)| head);
    line > 0 && (t.is_empty() || (t.ends_with(';') && !t.contains('=') && !decl.contains('(') && !t.starts_with("return") && !t.starts_with("goto") && !t.starts_with("break") && !t.starts_with("continue")) || t == "{")
}

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Emph {
    Primary,
    Secondary,
}

fn hexv(v: &Value) -> Option<u64> {
    crate::util::jnum(v)
}

/// Parse the JSON lines of one function. `image_base` turns the CLI's VAs into RVAs.
pub fn parse(text: &str, image_base: u64) -> Result<LineMap, String> {
    let mut m = LineMap::default();
    let mut seen_fn = false;
    for l in text.lines() {
        if !l.starts_with('{') {
            continue;
        }
        let v: Value = serde_json::from_str(l).map_err(|e| format!("bad linemap line: {e}"))?;
        match v["t"].as_str() {
            Some("fn") if !seen_fn => {
                seen_fn = true;
                m.ranges = v["ranges"].as_array().map(|a| a.iter().filter_map(|r| Some((hexv(&r[0])?.wrapping_sub(image_base), hexv(&r[1])?.wrapping_sub(image_base)))).collect()).unwrap_or_default();
                let s = &v["stats"];
                let g = |k: &str| s[k].as_u64().unwrap_or(0) as usize;
                m.stats = Stats { code_lines: g("code_lines"), mapped_lines: g("mapped_lines"), insns: g("insns"), insns_mapped: g("insns_mapped") };
            }
            Some("line") => {
                let insns: Vec<u64> = v["insns"].as_array().map(|a| a.iter().filter_map(|x| hexv(x).map(|x| x.wrapping_sub(image_base))).collect()).unwrap_or_default();
                m.lines.push(MapLine {
                    text: v["text"].as_str().unwrap_or("").to_string(),
                    kind: v["kind"].as_str().and_then(|k| k.chars().next()).filter(|c| *c != '-').unwrap_or('-'),
                    primary: hexv(&v["primary"]).map(|x| x.wrapping_sub(image_base)),
                    insns,
                    spans: v["sp"].as_array().map(|a| a.iter().filter_map(|x| Some((x[0].as_u64()? as usize, x[1].as_u64()? as usize, hexv(&x[2])?.wrapping_sub(image_base)))).collect()).unwrap_or_default(),
                });
            }
            Some("rev") => {
                for e in v["map"].as_array().cloned().unwrap_or_default() {
                    let Some(va) = hexv(&e["va"]) else { continue };
                    let lines: Vec<usize> = e["l"].as_array().map(|a| a.iter().filter_map(|x| x.as_u64().map(|x| x as usize - 1)).collect()).unwrap_or_default();
                    let primary = e["p"].as_u64().map(|x| x as usize - 1).unwrap_or_else(|| lines.first().copied().unwrap_or(0));
                    m.rev.insert(va.wrapping_sub(image_base), RevEntry { primary, lines, kind: e["k"].as_str().and_then(|k| k.chars().next()).unwrap_or('m') });
                }
            }
            Some("vars") => {
                for x in v["vars"].as_array().into_iter().flatten() {
                    m.vars.push(MapVar {
                        name: x["name"].as_str().unwrap_or("").into(), ty: x["type"].as_str().unwrap_or("").into(), size: x["size"].as_u64().unwrap_or(0) as usize,
                        float: x["float"].as_bool().unwrap_or(false), param: x["param"].as_bool().unwrap_or(false), mem: x["mem"].as_bool().unwrap_or(false),
                        at: x["at"].as_array().map(|a| a.iter().filter_map(|r| Some((hexv(&r[0])?.wrapping_sub(image_base), hexv(&r[1])?.wrapping_sub(image_base), r[2].as_str()?.to_string(), r[3].as_u64().unwrap_or(0) as usize))).collect()).unwrap_or_default(),
                    });
                }
            }
            _ => {}
        }
    }
    if !seen_fn || m.lines.is_empty() {
        return Err("no line map in the output".into());
    }
    m.keys = m.rev.keys().copied().collect();
    m.keys.sort_unstable();
    Ok(m)
}

#[allow(dead_code)]
impl LineMap {
    pub fn text(&self) -> String {
        let mut s = String::new();
        for l in &self.lines {
            s.push_str(&l.text);
            s.push('\n');
        }
        s
    }

    /// True when the mapping of this line is a judgement, not a single instruction (draw a hollow marker).
    pub fn approximate(&self, line: usize) -> bool {
        self.lines.get(line).map(|l| l.kind != 'e').unwrap_or(true)
    }

    /// The nearest line (searching up first, then down) that names at least one instruction.
    pub fn nearest_mapped_line(&self, line: usize) -> Option<usize> {
        let has = |i: usize| self.lines.get(i).map(|l| !l.insns.is_empty() && i != 0).unwrap_or(false);
        if has(line) {
            return Some(line);
        }
        if self.lines.get(line).map(|l| is_declaration(&l.text, line)).unwrap_or(false) {
            return None; // a declaration stands for no instruction
        }
        let up = (1..line).rev().find(|&i| has(i));
        let down = (line + 1..self.lines.len()).find(|&i| has(i));
        match (up, down) {
            (Some(u), Some(d)) => Some(if line - u <= d - line { u } else { d }),
            (a, b) => a.or(b),
        }
    }

    /// Instructions behind the given lines. A structural line borrows the nearest mapped line. `true` = the instruction's
    /// primary line is one of the lines (emphasise), `false` = it only feeds them.
    pub fn insns_of_lines(&self, lines: &[usize]) -> Vec<(u64, bool)> {
        let mut out: Vec<(u64, bool)> = vec![];
        let mut seen: HashMap<u64, usize> = HashMap::new();
        for &li in lines {
            let Some(src) = self.nearest_mapped_line(li) else { continue };
            for &a in &self.lines[src].insns {
                let prim = self.rev.get(&a).map(|r| r.primary == src).unwrap_or(true);
                match seen.get(&a) {
                    Some(&i) => out[i].1 |= prim,
                    None => {
                        seen.insert(a, out.len());
                        out.push((a, prim));
                    }
                }
            }
        }
        out.sort_unstable_by_key(|x| x.0);
        out
    }

    /// Lines behind the given instructions (an unknown address borrows the nearest known one).
    pub fn lines_of_insns(&self, rvas: &[u64]) -> Vec<(usize, Emph)> {
        let mut m: HashMap<usize, Emph> = HashMap::new();
        for &a in rvas {
            let key = if self.rev.contains_key(&a) { Some(a) } else { self.nearest_key(a) };
            let Some(e) = key.and_then(|k| self.rev.get(&k)) else { continue };
            for &l in &e.lines {
                let em = if l == e.primary { Emph::Primary } else { Emph::Secondary };
                let slot = m.entry(l).or_insert(em);
                if em == Emph::Primary {
                    *slot = Emph::Primary;
                }
            }
        }
        let mut v: Vec<(usize, Emph)> = m.into_iter().collect();
        v.sort_unstable_by_key(|x| x.0);
        v
    }

    /// The closest address the map knows about.
    pub fn nearest_key(&self, a: u64) -> Option<u64> {
        let i = self.keys.partition_point(|&k| k < a);
        let lo = i.checked_sub(1).map(|j| self.keys[j]);
        let hi = self.keys.get(i).copied();
        match (lo, hi) {
            (Some(l), Some(h)) => Some(if a - l <= h - a { l } else { h }),
            (x, y) => x.or(y),
        }
    }

    /// (lowest, highest instruction address, count) of what the lines map to - the status bar text.
    pub fn span_of_lines(&self, lines: &[usize]) -> Option<(u64, u64, usize)> {
        let v = self.insns_of_lines(lines);
        let (lo, hi) = (v.first()?.0, v.last()?.0);
        Some((lo, hi, v.len()))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    pub fn sample() -> String {
        [
            r#"{"t":"fn","module":"m.dll","rva":"0x1000","va":"0x180001000","lines":6,"offset":0,"ranges":[["0x180001000","0x180001020"]],"stats":{"code_lines":3,"mapped_lines":3,"exact_lines":1,"insns":8,"insns_mapped":6,"insns_near":2}}"#,
            r#"{"t":"line","n":1,"text":"int f(int a1)","kind":"s","primary":"0x180001000","insns":["0x180001000"]}"#,
            r#"{"t":"line","n":2,"text":"{","kind":"-"}"#,
            r#"{"t":"line","n":3,"text":"  if ( a1 == 0 )","kind":"m","primary":"0x180001006","insns":["0x180001004","0x180001006"]}"#,
            r#"{"t":"line","n":4,"text":"    return 0;","kind":"e","primary":"0x18000100A","insns":["0x18000100A"]}"#,
            r#"{"t":"line","n":5,"text":"  return a1;","kind":"m","primary":"0x180001010","insns":["0x18000100C","0x180001010"]}"#,
            r#"{"t":"line","n":6,"text":"}","kind":"-"}"#,
            r#"{"t":"rev","map":[{"va":"0x180001004","p":3,"l":[3],"k":"m"},{"va":"0x180001006","p":3,"l":[3],"k":"m"},{"va":"0x18000100A","p":4,"l":[4],"k":"e"},{"va":"0x18000100C","p":5,"l":[5],"k":"m"},{"va":"0x180001010","p":5,"l":[5,4],"k":"m"},{"va":"0x180001002","p":1,"l":[1],"k":"n"}]}"#,
        ]
        .join("\n")
    }

    #[test]
    fn parses_lines_and_reverse_index() {
        let m = parse(&sample(), 0x180000000).unwrap();
        assert_eq!(m.lines.len(), 6);
        assert_eq!(m.lines[2].insns, vec![0x1004, 0x1006]);
        assert_eq!(m.lines[2].primary, Some(0x1006));
        assert_eq!(m.rev[&0x1010].lines, vec![4, 3]);
        assert_eq!(m.ranges, vec![(0x1000, 0x1020)]);
        assert_eq!(m.text().lines().count(), 6);
    }

    #[test]
    fn lines_to_instructions_with_emphasis() {
        let m = parse(&sample(), 0x180000000).unwrap();
        let v = m.insns_of_lines(&[4]); // "return a1;" (0-based 4)
        assert_eq!(v, vec![(0x100C, true), (0x1010, true)]);
        // the line "return 0;" is also fed by 0x1010 but not its primary
        let w = m.insns_of_lines(&[3]);
        assert_eq!(w, vec![(0x100A, true)]);
        // a structural line borrows the nearest mapped line
        assert_eq!(m.nearest_mapped_line(5), Some(4));
        assert_eq!(m.nearest_mapped_line(1), None); // `{` and declarations stand for nothing
        assert_eq!(m.nearest_mapped_line(5), Some(4)); // the closing brace borrows the last statement
        assert_eq!(m.span_of_lines(&[2]), Some((0x1004, 0x1006, 2)));
    }

    #[test]
    fn instructions_to_lines_and_unknown_addresses() {
        let m = parse(&sample(), 0x180000000).unwrap();
        let l = m.lines_of_insns(&[0x1010]);
        assert_eq!(l, vec![(3, Emph::Secondary), (4, Emph::Primary)]);
        let n = m.lines_of_insns(&[0x1005]); // between two known: nearest wins
        assert_eq!(n.len(), 1);
        assert_eq!(n[0].0, 2);
        assert!(m.approximate(2) && !m.approximate(3));
    }
}

#[test]
fn aligned_locals_are_declarations() {
    assert!(is_declaration("  _BYTE v61[256] __attribute__((aligned(16)));", 61));
    assert!(!is_declaration("  consume(v61);", 62));
    assert!(!is_declaration("  v61 = load();", 63));
}
