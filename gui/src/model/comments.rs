//! Address comments (`comments <m> --json`): yours and the ones an IDA / Ghidra import brought in. The views paint
//! them beside the instruction (`; text`) and at the end of the C line the address maps to (`// text`).
use std::collections::BTreeMap;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct AddrComment {
    /// Yours (`comment`, the `;` key): one per address.
    pub user: String,
    /// Imported (IDA / Ghidra), possibly several, joined with " | ".
    pub imported: String,
}

impl AddrComment {
    /// What the views show: yours, else the imported text, on one line.
    pub fn shown(&self) -> String {
        let t = if self.user.is_empty() { &self.imported } else { &self.user };
        t.replace('\n', " ")
    }
    pub fn is_empty(&self) -> bool { self.user.is_empty() && self.imported.is_empty() }
}

pub type Comments = BTreeMap<u64, AddrComment>;

pub fn parse(json: &str) -> Result<Comments, String> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).map_err(|e| format!("comments: unexpected output ({e})"))?;
    let mut out = Comments::new();
    for c in v.get("comments").and_then(|x| x.as_array()).map(|a| a.as_slice()).unwrap_or(&[]) {
        let Some(rva) = c.get("rva").and_then(|x| x.as_str()).and_then(crate::util::parse_num) else { continue };
        let text = c.get("text").and_then(|x| x.as_str()).unwrap_or("").to_string();
        if text.is_empty() { continue; }
        let e = out.entry(rva).or_default();
        if c.get("source").and_then(|x| x.as_str()) == Some("user") { e.user = text; }
        else if !e.imported.split(" | ").any(|t| t == text) {
            if !e.imported.is_empty() { e.imported += " | "; }
            e.imported += &text;
        }
    }
    Ok(out)
}

/// The comments of one function's extent [lo, hi).
pub fn in_range(c: &Comments, lo: u64, hi: u64) -> impl Iterator<Item = (&u64, &AddrComment)> {
    c.range(lo..hi.max(lo + 1))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn user_wins_and_imported_join() {
        let j = r#"{"module":"m","count":4,"comments":[
            {"rva":"0x10","text":"Line","source":"import:ida","kind":"comment"},
            {"rva":"0x10","text":"mine","source":"user","kind":"comment"},
            {"rva":"0x20","text":"a\nb","source":"import:ida","kind":"anterior comment"},
            {"rva":"0x20","text":"c","source":"import:ghidra","kind":"comment"}]}"#;
        let c = parse(j).unwrap();
        assert_eq!(c[&0x10].shown(), "mine");
        assert_eq!(c[&0x10].imported, "Line");
        assert_eq!(c[&0x20].shown(), "a b | c");
        assert_eq!(in_range(&c, 0x11, 0x30).count(), 1);
    }
}
