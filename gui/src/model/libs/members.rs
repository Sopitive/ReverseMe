//! `sdk members <module> <sdk> --json`: the functions one library owns, each with its confidence and evidence.
use crate::util::jnum;
use serde_json::Value;

#[derive(Clone, Debug, Default, PartialEq)]
pub struct Member {
    pub rva: u64,
    pub size: u32,
    pub conf: f32,
    /// One line per piece of evidence: `kind: detail`.
    pub evidence: Vec<String>,
}

impl Member {
    pub fn parse_all(v: &Value) -> Vec<Member> {
        v["functions"]
            .as_array()
            .map(|a| {
                a.iter()
                    .filter_map(|f| {
                        let evidence = f["evidence"]
                            .as_array()
                            .map(|e| e.iter().map(|x| format!("{}: {}", x["kind"].as_str().unwrap_or("?"), x["detail"].as_str().unwrap_or(""))).collect())
                            .unwrap_or_default();
                        Some(Member { rva: jnum(&f["rva"])?, size: jnum(&f["size"]).unwrap_or(0) as u32, conf: f["conf"].as_f64().unwrap_or(0.0) as f32, evidence })
                    })
                    .collect()
            })
            .unwrap_or_default()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses_members() {
        let v = serde_json::json!({"functions":[{"rva":4112,"size":64,"conf":0.755,"name":"sub_x","evidence":[{"kind":"callers","w":0.65,"detail":"3 caller(s)"}]},{"size":1}]});
        let m = Member::parse_all(&v);
        assert_eq!(m.len(), 1);
        assert_eq!(m[0].rva, 4112);
        assert_eq!(m[0].evidence, vec!["callers: 3 caller(s)".to_string()]);
    }
}
