//! Per-function detail loaders (callers, xrefs, strings, notes, rename).
use super::tables::Table;
use crate::rm::{Backend, Cancel, RmError};
use crate::util::{hex, jnum};
use serde_json::{json, Value};

#[derive(Clone, Debug, Default)]
pub struct Related {
    pub rva: u64,
    pub name: String,
    pub size: u64,
    pub kind: String,
}

fn rel_list(v: &Value, key: &str, kind: &str, out: &mut Vec<Related>) {
    for r in v[key].as_array().cloned().unwrap_or_default() {
        if let Some(rva) = jnum(&r["rva"]) {
            let k = r["label"].as_str().unwrap_or(kind).to_string();
            out.push(Related { rva, name: r["name"].as_str().unwrap_or("").to_string(), size: jnum(&r["size"]).unwrap_or(0), kind: k });
        }
    }
}

pub fn related(be: &Backend, module: &str, rva: u64, callers: bool, cancel: &Cancel) -> Result<Vec<Related>, RmError> {
    let t = hex(rva);
    let v = be.run_json(if callers { "callers" } else { "callees" }, &[module, &t], cancel)?;
    let key = if callers { "callers" } else { "callees" };
    let mut out = vec![];
    rel_list(&v, key, "call", &mut out);
    rel_list(&v, "indirect", "indirect", &mut out);
    rel_list(&v, "inlined", "inlined", &mut out); // pasted in by the compiler or linker: no call to follow
    Ok(out)
}

pub fn xrefs_to(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<Table, RmError> {
    let q = format!(
        "SELECT x.src_rva AS site, x.kind, COALESCE(f.display,'') AS in_function, COALESCE(x.src_func,0) AS func FROM xrefs x LEFT JOIN functions f ON f.rva=x.src_func WHERE x.dst={} ORDER BY x.src_rva LIMIT 2000",
        rva
    );
    Ok(Table::from_rows(&be.sql(module, &q, cancel)?))
}

pub fn strings_used(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<Table, RmError> {
    let q = format!(
        "SELECT s.rva AS rva, s.text AS text FROM string_refs r JOIN strings s ON s.rva=r.string_rva WHERE r.func={} GROUP BY s.rva ORDER BY min(r.rva)",
        rva
    );
    Ok(Table::from_rows(&be.sql(module, &q, cancel)?))
}

#[derive(Clone, Debug, Default)]
pub struct Annotation {
    pub name: String,
    pub tags: Vec<String>,
    pub note: String,
    pub by: String,
    pub confidence: String,
}

pub fn annotation(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<Option<Annotation>, RmError> {
    let t = hex(rva);
    let v = be.run_json("show", &[module, &t], cancel)?;
    if v["found"].as_bool() != Some(true) {
        return Ok(None);
    }
    let s = |k: &str| v[k].as_str().unwrap_or("").to_string();
    Ok(Some(Annotation {
        name: s("name"),
        tags: v["tags"].as_array().map(|a| a.iter().filter_map(|t| t.as_str().map(String::from)).collect()).unwrap_or_default(),
        note: s("note"),
        by: s("by"),
        confidence: s("confidence"),
    }))
}

/// Writes the name through `names_set`; returns the store's confirmation JSON.
pub fn rename(be: &Backend, module: &str, rva: u64, name: &str, cancel: &Cancel) -> Result<Value, RmError> {
    be.tool_json("names_set", json!({"module": module, "target": hex(rva), "name": name, "confidence": "high"}), cancel)
}

/// Replace the function's note (the "comment").
pub fn set_note(be: &Backend, module: &str, rva: u64, note: &str, cancel: &Cancel) -> Result<(), RmError> {
    let t = hex(rva);
    be.run("tag", &[module, &t, "--note", note, "--replace-note", "--by", "gui"], false, cancel).map(|_| ())
}

pub fn types_text(be: &Backend, module: &str, rva: u64, cancel: &Cancel) -> Result<String, RmError> {
    let t = hex(rva);
    Ok(be.run("types", &[module, "show", &t], false, cancel)?.text)
}

pub fn sql_table(be: &Backend, module: &str, query: &str, cancel: &Cancel) -> Result<Table, RmError> {
    Ok(Table::from_rows(&be.sql(module, query, cancel)?))
}
