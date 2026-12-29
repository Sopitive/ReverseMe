//! YARA in the GUI (CLI `yara`): "Generate YARA rule" for functions (function list, disassembly) or from the
//! module's strings, shown in a window with Copy / Save; and "Scan with YARA rules..." whose results the Triage tab
//! shows.
use super::core::{Core, Screen};
use super::slot::Slot;

#[derive(Clone, Debug)]
pub enum YaraAct {
    /// a rule from these functions (rvas); empty = from the module's strings
    Gen(Vec<u64>),
    /// pick a rules file (or folder when `folder`), then scan the module with it
    Scan(bool),
    /// scan with this rules file / folder
    ScanWith(String),
    Save,
    Close,
}

#[derive(Default)]
pub struct YaraGen {
    pub open: bool,
    pub title: String,
    pub rule: Slot<(String, String)>,   // (rule text, verification lines)
}

impl Core {
    pub fn yara_act(&mut self, a: YaraAct) {
        let Screen::Main(l) = &mut self.screen else { return };
        let module = l.md.name.clone();
        match a {
            YaraAct::Gen(rvas) => {
                let title = if rvas.is_empty() { format!("YARA rule from the strings of {module}") } else if rvas.len() == 1 { format!("YARA rule for {}", l.md.name_of(rvas[0])) } else { format!("YARA rule for {} functions", rvas.len()) };
                let mut args = vec!["yara".to_string(), "gen".into(), module.clone()];
                if rvas.is_empty() { args.push("--strings".into()); } else { args.extend(rvas.iter().map(|r| format!("0x{r:X}"))); }
                let m2 = module.clone();
                let c = self.jobs.spawn("YARA rule", move |be, c| {
                    let refs: Vec<&str> = args.iter().map(|s| s.as_str()).collect();
                    let (out, err, code) = be.cli_status_err(&refs, c)?;
                    let notes: Vec<&str> = err.lines().filter(|l| !l.starts_with("[ReverseMe]")).collect();
                    if out.trim().is_empty() || (code != 0 && !out.contains("rule ")) {
                        return Err(crate::rm::RmError::new("reverseme yara gen", notes.join("\n").trim_start_matches("[ERROR] ").to_string()));
                    }
                    Ok((out, notes.join("\n")))
                }, move |core, r| { if let Some(l) = core.module(&m2) { l.extra.yara_gen.rule.set(r); } });
                if let Screen::Main(l) = &mut self.screen { l.extra.yara_gen = YaraGen { open: true, title, rule: Slot::Empty }; l.extra.yara_gen.rule.start(c); }
            }
            YaraAct::Scan(folder) => {
                let d = rfd::FileDialog::new().set_title(if folder { "Choose a folder of YARA rules" } else { "Choose a YARA rules file" });
                let pick = if folder { d.pick_folder() } else { d.add_filter("YARA rules", &["yar", "yara"]).add_filter("All files", &["*"]).pick_file() };
                let Some(rules) = pick.map(|p| p.to_string_lossy().into_owned()) else { return };
                self.yara_act(YaraAct::ScanWith(rules));
            }
            YaraAct::ScanWith(rules) => {
                let m2 = module.clone();
                let c = self.jobs.spawn("YARA scan", move |be, c| be.cli_json(&["yara", "scan", &m2, &rules, "--json"], c), move |core, r| {
                    if let Some(l) = core.module(&module) { l.extra.yara_scan.set(r); }
                });
                if let Screen::Main(l) = &mut self.screen { l.extra.yara_scan.start(c); }
            }
            YaraAct::Save => {
                let Some((rule, _)) = l.extra.yara_gen.rule.ready().cloned() else { return };
                let stem = module.split('.').next().unwrap_or("rule").to_string();
                if let Some(p) = rfd::FileDialog::new().set_title("Save the YARA rule").set_file_name(format!("{stem}.yar")).add_filter("YARA rules", &["yar"]).save_file() {
                    match std::fs::write(&p, rule) { Ok(_) => self.toast(format!("Saved {}", p.display())), Err(e) => self.toast(format!("Could not save: {e}")) }
                }
            }
            YaraAct::Close => l.extra.yara_gen.open = false,
        }
    }
}
