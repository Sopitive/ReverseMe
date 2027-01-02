//! Xrefs to anything (IDA `X`): every place that refers to a function, a global / string, or a local, as one list.
//! Functions come from `xref <m> <fn> --json --all` (call / jmp sites, indirect edges, address-taken code),
//! globals from `ripxref <m> <addr> --json --all` (rip-relative read / write / lea) plus `dataxref <m> <addr> --json`
//! (pointers to it stored in data), locals from the function's own text (no CLI call).
use serde_json::Value;

/// What the list is about: an address (`name` is what was clicked) or a local of a function.
#[derive(Clone, Debug, PartialEq, Eq)]
pub enum XrefQuery { Addr(u64, String), Local(u64, String) }

impl XrefQuery {
    pub fn title(&self) -> String { match self { XrefQuery::Addr(_, n) | XrefQuery::Local(_, n) => n.clone() } }
}

/// What Xrefs to means for the C-view token at (line, tok): a name with an address, or a local declared here.
pub fn query_at(doc: &crate::app::core::DecompDoc, fn_rva: u64, line: usize, tok: usize) -> Option<XrefQuery> {
    let t = doc.lines.get(line)?.toks.get(tok)?;
    let name = t.text.trim_start_matches('&').to_string();
    if let Some(tg) = t.target { return Some(XrefQuery::Addr(tg, name)); }
    if matches!(t.kind, super::lex::Kind::Local) || !super::settype::declared_type(doc, &name).is_empty() {
        return (!name.is_empty()).then(|| XrefQuery::Local(fn_rva, name));
    }
    None
}

/// Every reference to an address: `xref` for a function start, else `ripxref` + `dataxref` (a global, a string).
pub fn load(be: &crate::rm::backend::Backend, module: &str, rva: u64, is_function: bool, c: &crate::rm::Cancel) -> Result<Vec<XrefRow>, crate::rm::RmError> {
    let a = crate::util::hex(rva);
    if is_function {
        let j = be.cli_json(&["xref", module, &a, "--json", "--all", "--max", "0"], c)?;
        return Ok(parse_fn(&j));
    }
    let rip = be.cli_json(&["ripxref", module, &a, "--json", "--all"], c)?;
    let data = be.cli_json(&["dataxref", module, &a, "--json"], c).ok();   // a pointer table cell is a bonus, not required
    Ok(parse_data(&rip, data.as_ref()))
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct XrefRow {
    /// the referring site (RVA): an instruction, or a data cell for a pointer stored in data
    pub at: u64,
    /// call / jmp / read / write / lea / data / vtable ... as the CLI names it; `use` for a local
    pub kind: String,
    /// the function the site is in ("" for a data cell)
    pub func: String,
    pub func_rva: Option<u64>,
    /// the instruction, the indirect edge's label, or the C line for a local
    pub text: String,
    /// a local's line number in the C view (Enter jumps there instead of to an address)
    pub line: Option<usize>,
}

fn num(v: &Value, k: &str) -> Option<u64> { v.get(k).and_then(|x| x.as_str()).and_then(crate::util::parse_num) }
fn s(v: &Value, k: &str) -> String { v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string() }

/// `xref --json`: direct sites, then the indirect edges (vtable slots, virtual calls, tables, address-taken).
pub fn parse_fn(j: &Value) -> Vec<XrefRow> {
    let mut out = vec![];
    for e in j.get("sites").and_then(|x| x.as_array()).into_iter().flatten() {
        let Some(at) = num(e, "site") else { continue };
        out.push(XrefRow { at, kind: s(e, "kind"), func: s(e, "in"), func_rva: num(e, "in_rva"), text: s(e, "text"), line: None });
    }
    for key in ["indirect", "address_taken"] {
        for e in j.get(key).and_then(|x| x.as_array()).into_iter().flatten() {
            let at = num(e, "site").or_else(|| num(e, "at")).or_else(|| num(e, "addr"));
            let Some(at) = at else { continue };
            let kind = { let k = s(e, "kind"); if k.is_empty() { key.replace('_', "-") } else { k } };
            let text = { let t = s(e, "label"); if t.is_empty() { s(e, "text") } else { t } };
            // an indirect edge names its function `name` / `rva` (null for a data table cell), a code site `in` / `in_rva`
            let func = { let f = s(e, "in"); if f.is_empty() { s(e, "name") } else { f } };
            out.push(XrefRow { at, kind, func, func_rva: num(e, "in_rva").or_else(|| num(e, "rva")), text, line: None });
        }
    }
    out
}

/// `ripxref --json` (code that reads / writes / takes the address) then `dataxref --json` (pointers stored in data).
pub fn parse_data(rip: &Value, data: Option<&Value>) -> Vec<XrefRow> {
    let mut out = vec![];
    for e in rip.get("sites").and_then(|x| x.as_array()).into_iter().flatten() {
        let Some(at) = num(e, "at") else { continue };
        out.push(XrefRow { at, kind: s(e, "kind"), func: s(e, "in"), func_rva: num(e, "in_rva"), text: s(e, "text"), line: None });
    }
    for e in data.and_then(|d| d.get("entries")).and_then(|x| x.as_array()).into_iter().flatten() {
        let Some(at) = num(e, "at") else { continue };
        if s(e, "section") == ".reloc" { continue; }   // a relocation block's page number that happens to look like the address
        out.push(XrefRow { at, kind: "data".into(), func: String::new(), func_rva: None, text: format!("{} in {}", s(e, "entry"), s(e, "section")), line: None });
    }
    out
}

/// Every line of the function's C that names the local (whole identifier), with its text.
pub fn local_uses(plain: &[String], name: &str) -> Vec<XrefRow> {
    let ident = |c: char| c.is_alphanumeric() || c == '_';
    plain.iter().enumerate().filter_map(|(i, l)| {
        let hit = l.match_indices(name).any(|(p, _)| {
            let before = l[..p].chars().next_back().map_or(true, |c| !ident(c));
            let after = l[p + name.len()..].chars().next().map_or(true, |c| !ident(c));
            before && after
        });
        hit.then(|| {
            let t = l.trim();
            let kind = if t.starts_with(&format!("{} =", name)) || t.contains(&format!(" {} =", name)) { "write" } else { "use" };
            XrefRow { at: 0, kind: kind.into(), func: String::new(), func_rva: None, text: t.to_string(), line: Some(i) }
        })
    }).collect()
}

/// Function + offset as IDA prints it (`EngineStartup+28F`), or the bare address for a data cell.
pub fn place(r: &XrefRow, va: impl Fn(u64) -> String) -> String {
    match (r.func.is_empty(), r.func_rva) {
        (false, Some(f)) if r.at >= f => format!("{}+{:X}", r.func, r.at - f),
        (false, _) => r.func.clone(),
        _ => va(r.at),
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn function_sites() {
        let j: Value = serde_json::from_str(r#"{"sites":[{"site":"0x15E68E","kind":"call","text":"call 0x18015e78c","in":"sub_18015E604","in_rva":"0x15E604"}],"indirect":[],"counts":{}}"#).unwrap();
        let r = parse_fn(&j);
        assert_eq!(r.len(), 1);
        assert_eq!((r[0].at, r[0].kind.as_str(), r[0].func_rva), (0x15E68E, "call", Some(0x15E604)));
        assert_eq!(place(&r[0], |_| String::new()), "sub_18015E604+8A");
    }

    #[test]
    fn data_sites() {
        let rip: Value = serde_json::from_str(r#"{"sites":[{"at":"0xC61F","kind":"read","in":"EngineStartup","in_rva":"0xC390","text":"mov r15d, dword ptr [rip + 0xc0b4f2]"}]}"#).unwrap();
        let dx: Value = serde_json::from_str(r#"{"entries":[{"at":"0xA997C8","entry":"qword","section":".rdata"}]}"#).unwrap();
        let r = parse_data(&rip, Some(&dx));
        assert_eq!(r.len(), 2);
        assert_eq!((r[0].kind.as_str(), place(&r[0], |_| String::new())), ("read", "EngineStartup+28F".to_string()));
        assert_eq!((r[1].kind.as_str(), r[1].at, place(&r[1], |a| format!("0x{:X}", a))), ("data", 0xA997C8, "0xA997C8".to_string()));
    }

    #[test]
    fn locals() {
        let plain: Vec<String> = ["  __int64 v1;", "  v1 = a1 + 2;", "  v10 = v1;", "  return xv1;"].iter().map(|s| s.to_string()).collect();
        let r = local_uses(&plain, "v1");
        assert_eq!(r.iter().map(|x| (x.line.unwrap(), x.kind.as_str())).collect::<Vec<_>>(), vec![(0, "use"), (1, "write"), (2, "use")]);
    }
}
