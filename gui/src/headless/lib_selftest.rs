//! `reverseme-gui --self-test` (library part): detect / members / names / attribution against the real CLI in a scratch store,
//! then a real write of one `sdk:` name and its undo.
use crate::app::lib_apply::{unwrite_all, write_all};
use crate::app::lib_state::{BatchItem, NameBatch};
use crate::model::libs::*;
use crate::model::loaders;
use crate::rm::{Backend, Cancel, Env};

struct T {
    pass: usize,
    fail: usize,
}

impl T {
    fn check(&mut self, name: &str, ok: bool, info: impl std::fmt::Display) {
        if ok {
            self.pass += 1;
            println!("PASS  {name}");
        } else {
            self.fail += 1;
            println!("FAIL  {name}: {info}");
        }
    }
}

/// The shape the reference-transfer verb documents; a stub so the reader is gated without that verb.
const STUB: &str = r#"{"names":[{"rva":"0x1010","proposed_name":"EVP_CipherInit_ex","tier":"T3","confidence":0.9,"evidence":["matched reference function","error-string table"],"library":"openssl","ref_symbol":"EVP_CipherInit_ex"}]}"#;

pub fn run(sample: &str, exe_hint: &str) -> i32 {
    let mut t = T { pass: 0, fail: 0 };
    let base = super::scratch_base();
    let Some((exe, _)) = crate::rm::locate::find(exe_hint) else {
        println!("FAIL  locate reverseme");
        return 1;
    };
    let annot = base.join("annot-selftest-libs");
    std::fs::remove_dir_all(&annot).ok();
    let be = Backend::new(Env { exe, root: base.join("proj-selftest"), annot: Some(annot), timeout_secs: 300, extra: vec![] });
    let c = Cancel::new();
    let stub = parse_names(&serde_json::from_str(STUB).unwrap());
    t.check("stub names JSON (reference-transfer shape) parses", stub.len() == 1 && stub[0].tier == "T3" && stub[0].ref_symbol == "EVP_CipherInit_ex" && stub[0].rva == 0x1010 && (stub[0].conf - 0.9).abs() < 1e-6, format!("{stub:?}"));
    let r = (|| -> Result<(), crate::rm::RmError> {
        let name = loaders::register_module(&be, sample)?;
        loaders::build_index(&be, &name, &c)?;
        let md = loaders::load_module(&be, &name, &c)?;
        let det = be.cli_json(&["sdk", "detect", &name, "--json"], &c)?;
        let libs: Vec<String> = det["sdks"].as_array().map(|a| a.iter().filter_map(|s| s["sdk"].as_str().map(String::from)).collect()).unwrap_or_default();
        t.check("sdk detect lists libraries", !libs.is_empty(), det.to_string().chars().take(120).collect::<String>());
        let Some(lib) = libs.iter().find(|l| *l == "msvc-crt").or(libs.first()).cloned() else { return Ok(()) };
        let mem = Member::parse_all(&be.cli_json(&["sdk", "members", &name, &lib, "--json"], &c)?);
        t.check("sdk members parse with evidence", !mem.is_empty() && mem.iter().any(|m| !m.evidence.is_empty()), mem.len());
        let att = loaders::load_attribution(&be, &name, &md, &c)?;
        t.check("attribution carries each library's members", att.members.get(&lib).map(|m| !m.is_empty()).unwrap_or(false), att.libs.join(","));
        let props = parse_names(&be.cli_json(&["sdk", "names", &name, &lib, "--json"], &c)?);
        t.check("sdk names proposals parse (current shape)", !props.is_empty() && props.iter().all(|p| !p.name.is_empty() && p.conf > 0.0), props.len());
        let funcs: std::collections::HashSet<u64> = md.funcs.iter().map(|f| f.rva).collect();
        let Some(p) = props.iter().find(|p| funcs.contains(&p.rva) && p.existing.is_empty() && md.find(p.rva).map(|f| !f.named).unwrap_or(false)) else {
            t.check("a function proposal to write", false, "none unnamed");
            return Ok(());
        };
        let b = NameBatch { lib: lib.clone(), label: "selftest".into(), items: vec![BatchItem { rva: p.rva, old: md.name_of(p.rva), new: p.name.clone(), conf: p.conf, evidence: format!("{} {}", p.tier, p.evidence) }] };
        t.check("write a batch (tag --by sdk:<lib>)", write_all(&be, &name, &b, &c)? == vec![0], "");
        let listed = be.cli(&["names", &name, "list", "--by", &format!("sdk:{lib}")], &c)?;
        t.check("the name is in the store, tagged sdk:<lib>", listed.contains(&p.name), listed.chars().take(200).collect::<String>());
        unwrite_all(&be, &name, &b, &c)?;
        let after = be.cli(&["names", &name, "list", "--by", &format!("sdk:{lib}")], &c)?;
        t.check("undo removes it again", !after.contains(&p.name), after.chars().take(200).collect::<String>());
        Ok(())
    })();
    if let Err(e) = r {
        t.check("no unexpected backend error", false, e.report());
    }
    println!("\nlibraries: {} passed, {} failed", t.pass, t.fail);
    (t.fail > 0) as i32
}
