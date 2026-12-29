//! A generic table (columns + text rows) used by every list-like view.
use serde_json::Value;

pub mod typecat;

#[derive(Clone, Debug, Default)]
pub struct Table {
    pub cols: Vec<String>,
    pub rows: Vec<Vec<String>>,
    /// Column holding an address the row can jump to.
    pub addr_col: Option<usize>,
    /// The Types tab's per-row type details (members, kind); row i = items[i].
    pub types: Option<std::sync::Arc<typecat::TypeCatalog>>,
}

pub fn cell(v: &Value) -> String {
    match v {
        Value::Null => String::new(),
        Value::String(s) => s.clone(),
        Value::Bool(b) => b.to_string(),
        Value::Number(n) => n.to_string(),
        other => other.to_string(),
    }
}

impl Table {
    /// Build from an array of JSON objects; column order = first row's key order.
    pub fn from_rows(rows: &[Value]) -> Table {
        let mut t = Table::default();
        if let Some(Value::Object(o)) = rows.first() {
            t.cols = o.keys().cloned().collect();
        }
        for r in rows {
            if let Value::Object(o) = r {
                for k in o.keys() {
                    if !t.cols.contains(k) {
                        t.cols.push(k.clone());
                    }
                }
            }
        }
        for r in rows {
            let row = t.cols.iter().map(|c| r.get(c).map(cell).unwrap_or_default()).collect();
            t.rows.push(row);
        }
        t.addr_col = t.cols.iter().position(|c| matches!(c.as_str(), "rva" | "va" | "address" | "func" | "src_rva" | "iat_rva" | "start" | "site" | "target" | "dst"));
        t
    }
    pub fn to_tsv(&self) -> String {
        let mut s = self.cols.join("\t");
        for r in &self.rows {
            s.push('\n');
            s.push_str(&r.join("\t"));
        }
        s
    }
}
