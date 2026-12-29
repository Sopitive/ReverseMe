//! "Infer classes": the CLI's automatic proposals as a list the user accepts or rejects.
use super::class_state::*;
use super::core::*;
use super::slot::Slot;
use crate::model::classes::ClassOp;
use crate::util::{hex, jnum};

impl Core {
    pub fn run_infer(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let m2 = module.clone();
        l.extra.classes.infer.open = true;
        let c = self.jobs.spawn(
            "Inferring classes",
            move |be, c| {
                let v = be.cli_json(&["class", "infer", &m2, "--json", "--max", "3000"], c)?;
                let ps: Vec<Proposal> = v["proposals"]
                    .as_array()
                    .cloned()
                    .unwrap_or_default()
                    .iter()
                    .filter(|p| p["kind"] == "member")
                    .filter_map(|p| {
                        Some(Proposal {
                            fn_rva: jnum(&p["fn"])?,
                            class: p["class"].as_str()?.to_string(),
                            role: p["role"].as_str().unwrap_or("").to_string(),
                            slot: p["slot"].as_i64().unwrap_or(-1) as i32,
                            source: p["source"].as_str().unwrap_or("").to_string(),
                            conf: p["confidence"].as_str().unwrap_or("").to_string(),
                            evidence: p["evidence"].as_str().unwrap_or("").to_string(),
                            status: p["status"].as_str().unwrap_or("").to_string(),
                        })
                    })
                    .collect();
                let sm = &v["summary"];
                let summary = format!("{} classes, {} member proposals ({} new)", sm["classes"], sm["members"], sm["status"]["new"]);
                Ok((ps, summary))
            },
            move |core, r| {
                if let Some(l) = core.module(&module) {
                    let st = &mut l.extra.classes.infer;
                    match r {
                        Ok((ps, s)) => {
                            st.summary = s;
                            st.proposals.set(Ok(ps));
                        }
                        Err(e) => st.proposals.set(Err(e)),
                    }
                }
            },
        );
        if let Screen::Main(l) = &mut self.screen {
            l.extra.classes.infer.proposals.start(c);
        }
    }

    /// Store every proposal (`class infer --apply`); your own records are never touched.
    pub fn apply_proposals(&mut self) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let op = ClassOp { label: "store all inferred classes".into(), forward: vec![vec!["class".into(), "infer".into(), module.clone(), "--apply".into(), "--json".into(), "--max".into(), "1".into()]], module, ..Default::default() };
        self.run_class_op(op, false);
        if let Some(l) = self.loaded() {
            l.extra.classes.infer.proposals = Slot::Empty;
            l.extra.classes.infer.open = false;
        }
    }

    /// Accept one proposal as your own decision (a user record), so later inference never changes it.
    pub fn accept_proposal(&mut self, f: u64, class: String, role: String, slot: i32) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        let mut cmd: Vec<String> = vec!["class".into(), "assign".into(), module.clone(), hex(f), class.clone()];
        if !role.is_empty() {
            cmd.push("--role".into());
            cmd.push(if role == "virtual" && slot >= 0 { format!("virtual:{slot}") } else { role });
        }
        cmd.push("--json".into());
        let op = ClassOp { label: format!("accept {class}"), forward: vec![cmd], module, class, ..Default::default() };
        self.run_class_op(op, true);
        if let Some(l) = self.loaded() {
            if let Slot::Ready(v) = &mut l.extra.classes.infer.proposals {
                v.retain(|p| !(p.fn_rva == f));
            }
        }
    }
}
