//! Per-library numbers for the Libraries tab and the Start page strip, counted from the function table.
use crate::model::ModuleData;
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
pub struct LibMeta {
    pub kind: String,
    pub verdict: String,
    pub version: String,
    pub version_evidence: String,
    pub seeds: u64,
    pub stretches: usize,
}

#[derive(Clone, Debug, Default, PartialEq)]
pub struct LibStat {
    pub name: String,
    /// 1 + index into `ModuleData::libs`.
    pub lib: u8,
    pub kind: String,
    pub verdict: String,
    pub version: String,
    pub version_evidence: String,
    pub seeds: u64,
    pub stretches: usize,
    pub funcs: usize,
    pub bytes: u64,
    pub named: usize,
    /// Share of the module's function bytes, 0..100.
    pub pct_code: f32,
}

impl LibStat {
    pub fn pct_named(&self) -> f32 {
        if self.funcs == 0 { 0.0 } else { self.named as f32 * 100.0 / self.funcs as f32 }
    }
}

pub fn stats(md: &ModuleData, meta: &HashMap<String, LibMeta>) -> Vec<LibStat> {
    let mut out: Vec<LibStat> = md
        .libs
        .iter()
        .enumerate()
        .map(|(i, n)| {
            let m = meta.get(n).cloned().unwrap_or_default();
            LibStat { name: n.clone(), lib: (i + 1) as u8, kind: m.kind, verdict: m.verdict, version: m.version, version_evidence: m.version_evidence, seeds: m.seeds, stretches: m.stretches, ..Default::default() }
        })
        .collect();
    let mut total = 0u64;
    for f in &md.funcs {
        total += f.size as u64;
        if f.lib != 0 {
            if let Some(s) = out.get_mut(f.lib as usize - 1) {
                s.funcs += 1;
                s.bytes += f.size as u64;
                s.named += f.named as usize;
            }
        }
    }
    for s in &mut out {
        s.pct_code = if total == 0 { 0.0 } else { s.bytes as f32 * 100.0 / total as f32 };
    }
    out.retain(|s| s.funcs > 0);
    out.sort_by(|a, b| b.funcs.cmp(&a.funcs).then(a.name.cmp(&b.name)));
    out
}

/// (library functions, of them named, game code functions, game code named)
pub fn summary(md: &ModuleData) -> (usize, usize, usize, usize) {
    let (mut l, mut ln, mut g, mut gn) = (0, 0, 0, 0);
    for f in &md.funcs {
        if f.lib != 0 {
            l += 1;
            ln += f.named as usize;
        } else {
            g += 1;
            gn += f.named as usize;
        }
    }
    (l, ln, g, gn)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::Func;
    #[test]
    fn counts() {
        let f = |rva, size, named, lib| Func { rva, size, name: "n".into(), named, fan_in: 0, lib };
        let md = ModuleData { funcs: vec![f(1, 100, true, 0), f(2, 100, false, 2), f(3, 200, true, 2), f(4, 100, false, 1)], libs: vec!["library".into(), "zlib".into()], ..Default::default() };
        let s = stats(&md, &HashMap::new());
        assert_eq!(s.len(), 2);
        assert_eq!((s[0].name.as_str(), s[0].funcs, s[0].bytes, s[0].named), ("zlib", 2, 300, 1));
        assert!((s[0].pct_code - 60.0).abs() < 0.01 && (s[0].pct_named() - 50.0).abs() < 0.01);
        assert_eq!(summary(&md), (3, 1, 1, 1));
    }
}
