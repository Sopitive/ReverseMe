//! Addresses in every form, in and out: module+offset, the live address, the static VA (the module file's image base
//! + rva: what IDA and the static ReverseMe show, which differs from the live one when the module was relocated),
//! the RVA. Every address field accepts all of them (the server resolves a static VA that is not mapped to its live
//! address); the Copy menus give all of them; the address columns show the one the user picked.
use super::app::Live;

/// How address columns read: "module" (game.exe+1234), "live" (7FF6A0001234), "static" (140001234).
pub const STYLES: [(&str, &str); 3] = [("module", "module+offset"), ("live", "live address"), ("static", "static VA (IDA / ReverseMe)")];

pub enum Follow { Disasm(u64), Dump(u64), Memory(u64) }

impl Live {
    /// The module containing a live address: (name, live base, preferred base from its file).
    pub fn module_of(&self, a: u64) -> Option<(String, u64, u64)> {
        self.modules.iter().find(|m| a >= m.1 && a < m.2).map(|m| (m.0.clone(), m.1, self.module_pref.get(&m.0).copied().unwrap_or(0)))
    }

    /// Every way to write the address, for copying (label, text).
    pub fn addr_forms(&self, a: u64) -> Vec<(&'static str, String)> {
        let mut v = vec![];
        match self.module_of(a) {
            Some((n, b, pref)) => {
                let rva = a - b;
                v.push(("Module+offset", format!("{n}+{rva:X}")));
                v.push(("Live address", format!("0x{a:X}")));
                if pref != 0 { v.push(("Static VA (IDA / ReverseMe)", format!("0x{:X}", pref + rva))); }
                v.push(("RVA", format!("0x{rva:X}")));
            }
            None => v.push(("Live address", format!("0x{a:X}"))),
        }
        v
    }

    /// An address the way the address columns show it (the user's choice; module+offset by default).
    pub fn show_addr(&self, a: u64) -> String {
        match (self.settings.addr_style.as_str(), self.module_of(a)) {
            ("live", _) | (_, None) => format!("{a:X}"),
            ("static", Some((_, b, pref))) if pref != 0 => format!("{:X}", pref + (a - b)),
            (_, Some((n, b, _))) => format!("{n}+{:X}", a - b),
        }
    }
}

/// "Copy address" > each form. Returns true when something was copied.
pub fn copy_menu(ui: &mut egui::Ui, l: &Live, a: u64) -> bool {
    let mut copied = false;
    ui.menu_button("Copy address", |ui| {
        for (k, t) in l.addr_forms(a) {
            if ui.button(format!("{k}:  {t}")).clicked() { ui.ctx().copy_text(t); copied = true; ui.close_menu(); }
        }
        let all = l.addr_forms(a).iter().map(|(k, t)| format!("{k}: {t}")).collect::<Vec<_>>().join("\n");
        if ui.button("All of them").clicked() { ui.ctx().copy_text(all); copied = true; ui.close_menu(); }
    });
    copied
}

/// For a value that may be an address (a register, a stack slot): follow it, or copy it in every form.
pub fn value_menu(ui: &mut egui::Ui, l: &Live, v: u64) -> Option<Follow> {
    let mut f = None;
    if ui.button("Follow in disassembler").clicked() { f = Some(Follow::Disasm(v)); ui.close_menu(); }
    if ui.button("Follow in dump").clicked() { f = Some(Follow::Dump(v)); ui.close_menu(); }
    if ui.button("Follow in memory view").clicked() { f = Some(Follow::Memory(v)); ui.close_menu(); }
    ui.separator();
    if ui.button(format!("Copy value:  {v:X}")).clicked() { ui.ctx().copy_text(format!("{v:X}")); ui.close_menu(); }
    if l.module_of(v).is_some() { copy_menu(ui, l, v); }
    f
}

impl Live {
    pub fn follow(&mut self, f: Follow) {
        match f {
            Follow::Disasm(a) => self.goto_cpu(a),
            Follow::Dump(a) => { self.dbg.dump_addr = a; self.dbg.dump_text = format!("0x{a:X}"); self.read_dump(); self.tab = super::cpu::Tab::Cpu; }
            Follow::Memory(a) => self.open_mem(&format!("0x{a:X}")),
        }
    }
}
