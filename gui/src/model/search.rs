//! Search (IDA Alt+B / Alt+I / Alt+T, Ghidra Search > Memory / Scalars / Strings): byte patterns, an immediate value,
//! text in strings. Each runs the CLI verb that already answers it: `bytesearch --json`, `digest --where imm:<v>
//! --sites --list`, `strsearch --json`. Results are one table: address, where, what.
use serde_json::Value;

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum Mode {
    /// hex bytes, `??` any byte (`48 8B 05 ?? ?? ?? ??`)
    Bytes,
    /// a number an instruction uses (`0x77656170`, `1000`)
    Immediate,
    /// text in the program's strings (ASCII and UTF-16)
    Strings,
}

impl Mode {
    pub const ALL: [Mode; 3] = [Mode::Bytes, Mode::Immediate, Mode::Strings];
    pub fn label(self) -> &'static str { match self { Mode::Bytes => "Bytes", Mode::Immediate => "Immediate value", Mode::Strings => "Text in strings" } }
    pub fn hint(self) -> &'static str {
        match self {
            Mode::Bytes => "hex bytes, ?? = any byte: 48 8B 05 ?? ?? ?? ??",
            Mode::Immediate => "a constant the code uses: 0x77656170 or 1000",
            Mode::Strings => "part of a string: custom games",
        }
    }
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct Hit {
    pub at: u64,
    /// the function the hit is in, or the section of a data hit
    pub place: String,
    /// the instruction, the string, or "code" / "data"
    pub text: String,
}

/// The CLI arguments for a query; Err with a plain sentence when the query cannot be one.
pub fn args(mode: Mode, module: &str, q: &str) -> Result<Vec<String>, String> {
    let q = q.trim();
    if q.is_empty() { return Err("Type something to search for.".into()); }
    match mode {
        Mode::Bytes => {
            let toks: Vec<&str> = q.split_whitespace().collect();
            let ok = toks.iter().all(|t| t.len() == 2 && t.chars().all(|c| c.is_ascii_hexdigit() || c == '?'));
            if !ok { return Err("Bytes are two hex digits each, separated by spaces (?? for any byte).".into()); }
            let mut a = vec!["bytesearch".to_string(), module.to_string()];
            a.extend(toks.iter().map(|t| t.to_string()));
            a.push("--json".into());
            Ok(a)
        }
        Mode::Immediate => {
            let v = crate::util::parse_num(q).or_else(|| q.parse::<i64>().ok().map(|x| x as u64)).ok_or("Not a number (write 0x for hex).")?;
            Ok(vec!["digest".into(), module.into(), "--where".into(), format!("imm:0x{:X}", v), "--sites".into(), "--list".into()])
        }
        Mode::Strings => Ok(vec!["strsearch".into(), module.into(), q.into(), "--json".into(), "--max".into(), "2000".into()]),
    }
}

/// `bytesearch --json`: {results: [{rva, section, code}]}
pub fn parse_bytes(j: &Value) -> Vec<Hit> {
    j.get("results").and_then(|x| x.as_array()).into_iter().flatten().filter_map(|e| {
        let at = e.get("rva").and_then(|x| x.as_str()).and_then(crate::util::parse_num)?;
        let sec = e.get("section").and_then(|x| x.as_str()).unwrap_or("").to_string();
        let code = e.get("code").and_then(|x| x.as_bool()).unwrap_or(false);
        Some(Hit { at, place: sec, text: if code { "code".into() } else { "data".into() } })
    }).collect()
}

/// `strsearch --json`: {results: [{rva, section, text, encoding}]}
pub fn parse_strings(j: &Value) -> Vec<Hit> {
    j.get("results").and_then(|x| x.as_array()).into_iter().flatten().filter_map(|e| {
        let at = e.get("rva").and_then(|x| x.as_str()).and_then(crate::util::parse_num)?;
        let s = |k: &str| e.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
        let enc = s("encoding");
        Some(Hit { at, place: s("section"), text: format!("{}{:?}", if enc == "ascii" || enc.is_empty() { "" } else { "L" }, s("text")) })
    }).collect()
}

/// `digest --where imm:V --sites --list` text: a function line `//   mod+0xRVA   NAME   N bytes`, then its sites
/// `//        +0xRVA   insn` (an absolute RVA despite the `+`).
pub fn parse_imm(text: &str) -> Vec<Hit> {
    let mut out = vec![];
    let mut func = String::new();
    for l in text.lines() {
        let Some(body) = l.strip_prefix("//") else { continue };
        let t = body.trim_start();
        if let Some(rest) = t.strip_prefix('+') {
            // a site
            let (a, insn) = rest.split_once(char::is_whitespace).unwrap_or((rest, ""));
            if let Some(at) = crate::util::parse_num(a) { out.push(Hit { at, place: func.clone(), text: insn.trim().to_string() }); }
        } else if let Some(p) = t.find("+0x") {
            // a function header `mod+0xRVA   NAME   N bytes`
            let after = &t[p + 1..];
            let mut it = after.split_whitespace();
            if let (Some(_rva), Some(name)) = (it.next(), it.next()) {
                if t[..p].ends_with(|c: char| c.is_alphanumeric() || c == '.' || c == '_') { func = name.to_string(); }
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn query_args() {
        assert_eq!(args(Mode::Bytes, "m", "48 8b ??").unwrap(), vec!["bytesearch", "m", "48", "8b", "??", "--json"]);
        assert!(args(Mode::Bytes, "m", "488b").is_err());
        assert_eq!(args(Mode::Immediate, "m", "1000").unwrap()[3], "imm:0x3E8");
        assert_eq!(args(Mode::Immediate, "m", "0x77656170").unwrap()[3], "imm:0x77656170");
        assert!(args(Mode::Strings, "m", "  ").is_err());
    }

    #[test]
    fn parses() {
        let b: Value = serde_json::from_str(r#"{"results":[{"rva":"0xD746","va":"0x18000D746","section":".text","code":true}]}"#).unwrap();
        assert_eq!(parse_bytes(&b), vec![Hit { at: 0xD746, place: ".text".into(), text: "code".into() }]);
        let s: Value = serde_json::from_str(r#"{"results":[{"encoding":"ascii","rva":"0xA47138","section":".rdata","text":"custom games are disabled"}]}"#).unwrap();
        assert_eq!(parse_strings(&s)[0].text, "\"custom games are disabled\"");
        let t = "// digest --where imm:0x77656170: 17 of 33559 function(s) match\n//   haloreach.orig.dll+0x3B19EC   Unit_ApplyNetworkStateBulkData                        2315 bytes\n//        +0x3B1DC6   mov ecx, 0x77656170\n";
        assert_eq!(parse_imm(t), vec![Hit { at: 0x3B1DC6, place: "Unit_ApplyNetworkStateBulkData".into(), text: "mov ecx, 0x77656170".into() }]);
    }
}
