//! Where each table tab gets its rows from: SQL over the analysis, or a `--json` verb.
use super::tabs::TableId;
use crate::model::tables::Table;
use crate::rm::{Backend, Cancel, RmError};
use serde_json::{json, Value};

fn sql(be: &Backend, m: &str, q: &str, c: &Cancel) -> Result<Table, RmError> {
    crate::model::detail::sql_table(be, m, q, c)
}

/// The first non-empty array of objects in a verb's JSON, as a table.
pub fn first_array(v: &Value, prefer: &[&str]) -> Table {
    for k in prefer {
        if let Some(a) = v.get(*k).and_then(|a| a.as_array()) {
            if !a.is_empty() {
                return Table::from_rows(a);
            }
        }
    }
    if let Value::Object(o) = v {
        for (_, x) in o {
            if let Value::Array(a) = x {
                if a.first().map(|e| e.is_object()).unwrap_or(false) {
                    return Table::from_rows(a);
                }
            }
        }
    }
    Table::default()
}

/// Scalars of a JSON object as key/value rows (for summaries).
pub fn key_values(v: &Value) -> Table {
    let mut t = Table { cols: vec!["key".into(), "value".into()], ..Default::default() };
    if let Value::Object(o) = v {
        for (k, x) in o {
            if !matches!(x, Value::Array(_) | Value::Object(_)) {
                t.rows.push(vec![k.clone(), crate::model::tables::cell(x)]);
            } else if let Value::Object(inner) = x {
                for (k2, y) in inner {
                    if !matches!(y, Value::Array(_) | Value::Object(_)) {
                        t.rows.push(vec![format!("{k}.{k2}"), crate::model::tables::cell(y)]);
                    }
                }
            }
        }
    }
    t
}

pub fn load(be: &Backend, m: &str, id: TableId, c: &Cancel) -> Result<Table, RmError> {
    Ok(match id {
        TableId::Strings => sql(be, m, "SELECT s.rva AS rva, s.text AS text, COALESCE(r.n,0) AS refs, COALESCE(r.f,0) AS func, s.encoding, s.section FROM strings s LEFT JOIN (SELECT string_rva, count(*) n, min(func) f FROM string_refs GROUP BY string_rva) r ON r.string_rva=s.rva ORDER BY s.rva", c)?,
        TableId::Imports => sql(be, m, "SELECT i.iat_rva AS rva, i.dll, COALESCE(i.name,'#'||i.ordinal) AS name, COALESCE(r.n,0) AS call_sites FROM imports i LEFT JOIN (SELECT iat_rva, count(*) n FROM import_refs GROUP BY iat_rva) r ON r.iat_rva=i.iat_rva ORDER BY i.dll, i.name", c)?,
        TableId::Exports => sql(be, m, "SELECT rva, ordinal, name, forwarder FROM exports ORDER BY ordinal", c)?,
        // v.rva stays NULL (not COALESCEd to 0) for a class with no RTTI vtable --
        // 0 is not a real address here, and row_target()'s addr_col fallback used
        // to have no zero-guard, so a coalesced 0 silently navigated to the image
        // header instead of showing "no vtable" (fixed defense-in-depth too, see
        // tables.rs).
        TableId::Classes => sql(be, m, "SELECT v.rva AS rva, c.name, c.kind, c.n_vtables, c.n_bases, c.n_derived FROM classes c LEFT JOIN (SELECT class, min(rva) rva FROM vtables GROUP BY class) v ON v.class=c.name ORDER BY c.n_derived DESC, c.name", c)?,
        // inferred (SQL types/fields) + imported (the user type store: structs, unions, enums, typedefs)
        TableId::Types => crate::model::tables::typecat::load(be, m, c)?,
        TableId::Segments => sql(be, m, "SELECT name, rva, vsize, raw_size, CASE WHEN exec=1 THEN 'X' ELSE '-' END AS exec, CASE WHEN write=1 THEN 'W' ELSE '-' END AS write FROM sections ORDER BY rva", c)?,
        TableId::Names => sql(be, m, "SELECT rva, name, source, by, confidence FROM names ORDER BY rva", c)?,
        TableId::Templates => sql(be, m, "SELECT id, scope, name, arity, n_instances, min_size, max_size FROM templates ORDER BY n_instances DESC", c)?,
        TableId::Resources => {
            let v = be.run_json("resources", &[m, "list"], c)?;
            first_array(&v, &["resources"])
        }
        TableId::Inlines => {
            let v = be.run_json("inlines", &[m, "--limit", "5000"], c)?;
            first_array(&v, &["sites"])
        }
        TableId::Devirt => {
            let v = be.run_json("devirt", &[m, "--limit", "5000"], c)?;
            let mut t = first_array(&v, &["sites"]);
            t.cols.retain(|c| c != "candidates");
            // from_rows's addr_col picks the first recognized column by position, and
            // "site" (the call instruction) comes before "target" (the resolved callee)
            // in field order -- override so a double-click goes to the actually useful
            // address, the resolved target, not the call site (null for an unresolved
            // row, which row_target already treats as "nothing to go to").
            t.addr_col = t.cols.iter().position(|c| c == "target");
            t
        }
        TableId::Etw => {
            let v = be.run_json("etw", &[m], c)?;
            let mut t = first_array(&v, &["manifest_providers"]);
            if t.rows.is_empty() {
                t = key_values(&v["tracelogging"]);
            }
            t
        }
        TableId::Driver => key_values(&be.run_json("driver", &[m], c)?),
        TableId::Rpc => {
            let v = be.run_json("rpc", &[m, "--summary"], c)?;
            first_array(&v, &["interfaces"])
        }
        TableId::Hermes => {
            let r = be.tool("run", json!({"verb": "hermes", "args": [m], "json": false}), c)?;
            Table { cols: vec!["output".into()], rows: r.text.lines().map(|l| vec![l.to_string()]).collect(), addr_col: None, types: None }
        }
    })
}
