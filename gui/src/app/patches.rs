//! Byte patches (CLI `patch` / `patches`): the right-click Patch menu of the disassembly, the patch dialog
//! (assemble / bytes), the Patches window and "Apply patches to a file". Patches live in the store; the analysed file
//! is never changed, `patch apply` writes a copy.
use super::core::Core;
use std::collections::BTreeMap;
use std::sync::Arc;

#[derive(Clone, Debug, Default)]
pub struct PatchInfo {
    pub rva: u64,
    pub size: u64,
    pub old: String,
    pub new: String,
    pub old_asm: String,
    pub new_asm: String,
    pub kind: String,
    pub by: String,
    pub ts: String,
}
pub type Patches = BTreeMap<u64, PatchInfo>;

/// The patch that covers `rva` (its start rva and info).
pub fn covering(p: &Patches, rva: u64) -> Option<&PatchInfo> {
    p.range(..=rva).next_back().map(|(_, x)| x).filter(|x| rva < x.rva + x.size)
}

#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum PatchMode { Asm, Bytes }

#[derive(Clone, Debug)]
pub struct PatchDlg {
    pub rva: u64,
    pub mode: PatchMode,
    pub text: String,
    pub error: String,
    pub busy: bool,
}

#[derive(Clone, Debug)]
pub enum PatchAct {
    /// open the dialog at rva, prefilled with the instruction text / its bytes
    Begin(u64, PatchMode, String),
    Submit,
    Nop(u64),
    Undo(u64),
    ShowList,
    /// ask for an output file, then `patch apply --out`
    Apply,
}

fn parse(out: &str) -> Result<Patches, String> {
    let v: serde_json::Value = serde_json::from_str(out.trim()).map_err(|e| e.to_string())?;
    let mut m = Patches::new();
    for p in v["patches"].as_array().cloned().unwrap_or_default() {
        let rva = u64::from_str_radix(p["rva"].as_str().unwrap_or("0").trim_start_matches("0x"), 16).unwrap_or(0);
        let s = |k: &str| p[k].as_str().unwrap_or("").to_string();
        m.insert(rva, PatchInfo { rva, size: p["size"].as_f64().unwrap_or(0.0) as u64, old: s("old"), new: s("new"), old_asm: s("old_asm"), new_asm: s("new_asm"), kind: s("kind"), by: s("by"), ts: s("ts") });
    }
    Ok(m)
}

impl Core {
    pub fn load_patches(&mut self) {
        let Some(name) = self.loaded().map(|l| l.md.name.clone()) else { return };
        if !self.verbs.contains("patches") { return; }
        let n2 = name.clone();
        self.jobs.spawn("Patches", move |be, c| be.cli(&["patches", &n2, "--json"], c), move |core, r| {
            let Some(l) = core.module(&name) else { return };
            match r.map_err(|e| e.message).and_then(|out| parse(&out)) {
                Ok(p) => Arc::make_mut(&mut l.md).patches = p,
                Err(e) => core.log.push(format!("patches not loaded: {e}")),
            }
        });
    }

    fn run_patch(&mut self, args: Vec<String>, from_dialog: bool) {
        let Some(name) = self.loaded().map(|l| l.md.name.clone()) else { return };
        let mut a = vec!["patch".to_string(), name.clone()];
        a.extend(args);
        self.jobs.spawn("Patching", move |be, c| {
            let refs: Vec<&str> = a.iter().map(|s| s.as_str()).collect();
            be.cli_status_err(&refs, c)
        }, move |core, r| {
            let err = match r {
                Ok((_, _, 0)) => String::new(),
                Ok((_, e, _)) => e.lines().filter(|l| !l.starts_with("[ReverseMe]") && !l.starts_with("see `")).collect::<Vec<_>>().join(" ").trim_start_matches("[ERROR] ").to_string(),
                Err(e) => e.message,
            };
            if from_dialog {
                if let Some(d) = core.dialogs.patch.as_mut() { d.busy = false; d.error = err.clone(); }
                if err.is_empty() { core.dialogs.patch = None; }
            } else if !err.is_empty() { core.log.push(format!("patch: {err}")); core.toast(format!("Patch failed: {err}")); }
            if err.is_empty() { core.load_patches(); }
        });
    }

    pub fn patch_act(&mut self, a: PatchAct) {
        match a {
            PatchAct::Begin(rva, mode, text) => self.dialogs.patch = Some(PatchDlg { rva, mode, text, error: String::new(), busy: false }),
            PatchAct::Submit => {
                let Some(d) = self.dialogs.patch.as_mut() else { return };
                if d.busy || d.text.trim().is_empty() { return; }
                d.busy = true; d.error.clear();
                let args = vec![format!("0x{:X}", d.rva), if d.mode == PatchMode::Asm { "asm" } else { "bytes" }.to_string(), d.text.trim().to_string()];
                self.run_patch(args, true);
            }
            PatchAct::Nop(rva) => self.run_patch(vec![format!("0x{rva:X}"), "nop".into()], false),
            PatchAct::Undo(rva) => self.run_patch(vec![format!("0x{rva:X}"), "undo".into()], false),
            PatchAct::ShowList => { self.dialogs.patch_list = true; self.load_patches(); }
            PatchAct::Apply => {
                let Some(l) = self.loaded() else { return };
                let src = std::path::PathBuf::from(&l.md.open_path);
                let stem = src.file_stem().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "patched".into());
                let ext = src.extension().map(|s| s.to_string_lossy().into_owned()).unwrap_or_else(|| "exe".into());
                let mut dlg = rfd::FileDialog::new().set_title("Write the patched copy").set_file_name(format!("{stem}.patched.{ext}"));
                if let Some(dir) = src.parent() { dlg = dlg.set_directory(dir); }
                let Some(out) = dlg.save_file() else { return };
                let out = out.to_string_lossy().into_owned();
                let name = l.md.name.clone();
                self.jobs.spawn("Writing patched file", move |be, c| be.cli_status_err(&["patch", &name, "apply", "--out", &out, "--force"], c), move |core, r| {
                    match r {
                        Ok((o, _, 0)) => { let msg = o.lines().filter(|l| !l.starts_with("[ReverseMe]")).collect::<Vec<_>>().join("\n"); core.log.push(msg.clone()); core.toast(msg); }
                        Ok((_, e, _)) => core.toast(format!("Could not write the patched file: {}", e.lines().find(|l| l.starts_with("[ERROR]")).unwrap_or(e.trim()))),
                        Err(e) => core.toast(format!("Could not write the patched file: {}", e.message)),
                    }
                });
            }
        }
    }
}
