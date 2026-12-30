//! Name proposals for a library, from `sdk names <module> <sdk> --json`. One tolerant reader for the shape in use today
//! (`name`, `confidence: high|med|low`, `evidence` text) and the reference-transfer shape (`proposed_name`, `tier`, numeric
//! `confidence`, `library`, `ref_symbol`, `evidence` list).
use crate::util::jnum;
use serde_json::Value;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Proposal {
    pub rva: u64,
    pub name: String,
    pub kind: String,
    /// Match tier (T1..T4 for reference transfer), or the kind of table the name came from.
    pub tier: String,
    /// 0..1.
    pub conf: f32,
    pub evidence: String,
    pub library: String,
    pub ref_symbol: String,
    /// A name already in effect: the proposal never overwrites it.
    pub existing: String,
}

pub fn conf_of(v: &Value) -> f32 {
    match v {
        Value::Number(n) => n.as_f64().unwrap_or(0.0) as f32,
        Value::String(s) => match s.as_str() {
            "high" => 0.9,
            "med" | "medium" => 0.6,
            "low" => 0.3,
            o => o.parse().unwrap_or(0.0),
        },
        _ => 0.0,
    }
}

fn text(v: &Value) -> String {
    match v {
        Value::String(s) => s.clone(),
        Value::Array(a) => a.iter().map(text).collect::<Vec<_>>().join("; "),
        Value::Null => String::new(),
        o => o.to_string(),
    }
}

fn s(v: &Value, k: &str) -> String {
    v[k].as_str().unwrap_or("").to_string()
}

pub fn parse_names(v: &Value) -> Vec<Proposal> {
    let Some(a) = v["names"].as_array() else { return vec![] };
    a.iter()
        .filter_map(|p| {
            let name = p["proposed_name"].as_str().or_else(|| p["name"].as_str())?.to_string();
            let tier = p["tier"].as_str().map(String::from).unwrap_or_else(|| s(p, "kind"));
            Some(Proposal {
                rva: jnum(&p["rva"])?,
                name,
                kind: s(p, "kind"),
                tier,
                conf: conf_of(&p["confidence"]),
                evidence: text(&p["evidence"]),
                library: s(p, "library"),
                ref_symbol: s(p, "ref_symbol"),
                existing: s(p, "existing"),
            })
        })
        .collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;
    #[test]
    fn both_shapes() {
        let old = json!({"names":[{"rva":76072,"name":"x_vtbl","kind":"vtable","confidence":"high","evidence":"vtable of x","existing":""}]});
        let p = parse_names(&old);
        assert_eq!((p[0].rva, p[0].name.as_str(), p[0].tier.as_str(), p[0].conf), (76072, "x_vtbl", "vtable", 0.9));
        let new = json!({"names":[{"rva":"0x100","proposed_name":"EVP_CipherInit_ex","tier":"T3","confidence":0.85,"evidence":["a","b"],"library":"openssl","ref_symbol":"EVP_CipherInit_ex"}]});
        let p = parse_names(&new);
        assert_eq!((p[0].rva, p[0].tier.as_str(), p[0].evidence.as_str(), p[0].library.as_str()), (0x100, "T3", "a; b", "openssl"));
        assert!((p[0].conf - 0.85).abs() < 1e-6);
    }
}
