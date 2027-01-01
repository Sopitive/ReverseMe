//! `func <m> <fn> --raw --json`: every instruction with the encoding facts byte patterns need.
use serde_json::Value;
use std::collections::HashMap;

#[derive(Clone, Debug, Default)]
#[allow(dead_code)]
pub struct InsnRec {
    pub va: u64,
    pub rva: u64,
    /// Offset from the function start.
    pub off: u64,
    pub bytes: Vec<u8>,
    pub mnem: String,
    pub ops: String,
    /// The listing text (instruction as shown), without bytes or comment.
    pub text: String,
    pub comment: String,
    pub disp_off: u8,
    pub disp_len: u8,
    pub imm_off: u8,
    pub imm_len: u8,
    pub rip_rel: bool,
    pub reloc_offs: Vec<u8>,
    /// Direct call / jump target (VA).
    pub target: Option<u64>,
}

#[allow(dead_code)]
impl InsnRec {
    pub fn len(&self) -> usize {
        self.bytes.len()
    }
    pub fn is_reloc(&self) -> bool {
        !self.reloc_offs.is_empty()
    }
    pub fn is_branch(&self) -> bool {
        let m = self.mnem.as_str();
        matches!(m, "call" | "bl" | "blr" | "blx") || m.starts_with('j') || m.starts_with("loop") || super::disasm::arm_branch(m)
    }
}

#[derive(Clone, Debug, Default)]
pub struct InsnTable {
    pub module: String,
    pub fn_rva: u64,
    pub image_base: u64,
    pub insns: Vec<InsnRec>,
    pub labels: Vec<(String, u64)>,
    /// The functions in the table (the first is `fn_rva`).
    pub fns: Vec<u64>,
    index: HashMap<u64, usize>,
}

fn hexs(s: &str) -> Vec<u8> {
    s.split_whitespace().filter_map(|b| u8::from_str_radix(b, 16).ok()).collect()
}

pub fn parse(text: &str) -> Result<InsnTable, String> {
    let mut t = InsnTable::default();
    for l in text.lines() {
        if !l.starts_with('{') {
            continue;
        }
        let v: Value = serde_json::from_str(l).map_err(|e| format!("bad instruction line: {e}"))?;
        let num = |k: &str| crate::util::jnum(&v[k]);
        match v["t"].as_str() {
            Some("fn") => {
                t.module = v["module"].as_str().unwrap_or("").to_string();
                t.fn_rva = num("rva").unwrap_or(0);
                t.image_base = num("va").unwrap_or(0).wrapping_sub(t.fn_rva);
            }
            Some("label") => t.labels.push((v["name"].as_str().unwrap_or("").to_string(), num("rva").unwrap_or(0))),
            Some("insn") => {
                let u = |k: &str| v[k].as_u64().unwrap_or(0) as u8;
                t.insns.push(InsnRec {
                    va: num("va").unwrap_or(0),
                    rva: num("rva").unwrap_or(0),
                    off: v["off"].as_u64().unwrap_or(0),
                    bytes: hexs(v["bytes"].as_str().unwrap_or("")),
                    mnem: v["mnem"].as_str().unwrap_or("").to_string(),
                    ops: v["ops"].as_str().unwrap_or("").to_string(),
                    text: v["text"].as_str().unwrap_or("").to_string(),
                    comment: v["comment"].as_str().unwrap_or("").to_string(),
                    disp_off: u("disp_off"),
                    disp_len: u("disp_len"),
                    imm_off: u("imm_off"),
                    imm_len: u("imm_len"),
                    rip_rel: v["rip_rel"].as_bool().unwrap_or(false),
                    reloc_offs: v["reloc_offs"].as_array().map(|a| a.iter().filter_map(|x| x.as_u64().map(|x| x as u8)).collect()).unwrap_or_default(),
                    target: num("target"),
                });
            }
            _ => {}
        }
    }
    if t.insns.is_empty() {
        return Err("no instructions in the output".into());
    }
    t.fns = vec![t.fn_rva];
    t.index = t.insns.iter().enumerate().map(|(i, x)| (x.rva, i)).collect();
    Ok(t)
}

impl InsnTable {
    /// Add another function's instructions.
    pub fn join(&mut self, o: InsnTable) {
        let k = self.insns.len();
        self.index.extend(o.index.iter().map(|(r, i)| (*r, i + k)));
        self.insns.extend(o.insns);
        self.labels.extend(o.labels);
        self.fns.extend(o.fns);
    }
    pub fn get(&self, rva: u64) -> Option<&InsnRec> {
        self.index.get(&rva).map(|&i| &self.insns[i])
    }
    /// The instructions at these RVAs, in address order, skipping unknown ones.
    pub fn select(&self, rvas: &[u64]) -> Vec<&InsnRec> {
        let mut v: Vec<&InsnRec> = rvas.iter().filter_map(|r| self.get(*r)).collect();
        v.sort_by_key(|x| x.rva);
        v.dedup_by_key(|x| x.rva);
        v
    }
}

#[cfg(test)]
pub mod tests {
    use super::*;

    /// push rbx / mov rax,[rip+0x1234] / call 0x180002000 / mov rcx, imm64(reloc) / ret
    pub fn sample() -> String {
        [
            r#"{"t":"fn","module":"m.dll","rva":"0x1000","va":"0x180001000"}"#,
            r#"{"t":"label","name":"loc_1000","rva":"0x1000"}"#,
            r#"{"t":"insn","va":"0x180001000","rva":"0x1000","off":0,"len":2,"bytes":"40 53","mnem":"push","ops":"rbx","text":"push rbx","disp_off":0,"disp_len":0,"imm_off":0,"imm_len":0,"rip_rel":false,"is_reloc":false,"reloc_offs":[]}"#,
            r#"{"t":"insn","va":"0x180001002","rva":"0x1002","off":2,"len":7,"bytes":"48 8B 05 34 12 00 00","mnem":"mov","ops":"rax, qword ptr [rip + 0x1234]","text":"mov rax, qword ptr [rip + 0x1234]","disp_off":3,"disp_len":4,"imm_off":0,"imm_len":0,"rip_rel":true,"is_reloc":false,"reloc_offs":[],"comment":"-> .data"}"#,
            r#"{"t":"insn","va":"0x180001009","rva":"0x1009","off":9,"len":5,"bytes":"E8 F2 0F 00 00","mnem":"call","ops":"0x180002000","text":"call 0x180002000","disp_off":0,"disp_len":0,"imm_off":1,"imm_len":4,"rip_rel":false,"is_reloc":false,"reloc_offs":[],"target":"0x180002000"}"#,
            r#"{"t":"insn","va":"0x18000100E","rva":"0x100E","off":14,"len":10,"bytes":"48 B9 00 30 00 80 01 00 00 00","mnem":"movabs","ops":"rcx, 0x180003000","text":"mov rcx, 0x180003000","disp_off":0,"disp_len":0,"imm_off":2,"imm_len":8,"rip_rel":false,"is_reloc":true,"reloc_offs":[2]}"#,
            r#"{"t":"insn","va":"0x180001018","rva":"0x1018","off":24,"len":1,"bytes":"C3","mnem":"ret","ops":"","text":"ret","disp_off":0,"disp_len":0,"imm_off":0,"imm_len":0,"rip_rel":false,"is_reloc":false,"reloc_offs":[]}"#,
        ]
        .join("\n")
    }

    #[test]
    fn parses_encodings() {
        let t = parse(&sample()).unwrap();
        assert_eq!(t.insns.len(), 5);
        assert_eq!(t.image_base, 0x180000000);
        let m = t.get(0x1002).unwrap();
        assert!(m.rip_rel && m.disp_off == 3 && m.disp_len == 4);
        assert_eq!(m.bytes, vec![0x48, 0x8B, 5, 0x34, 0x12, 0, 0]);
        assert_eq!(m.comment, "-> .data");
        assert!(t.get(0x1009).unwrap().is_branch());
        assert_eq!(t.get(0x1009).unwrap().target, Some(0x180002000));
        assert!(t.get(0x100E).unwrap().is_reloc());
        assert_eq!(t.select(&[0x1018, 0x1000, 0x1018, 0x9999]).len(), 2);
    }
}
