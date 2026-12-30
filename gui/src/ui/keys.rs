//! The few single-key shortcuts that differ between ReverseMe, IDA Pro and Ghidra (Settings > Keys). One table, read
//! by the shortcut handler, the help window and the status-bar hints, so a key is never described one way and bound
//! another.
use crate::settings::Keymap;
use egui::{Key, Modifiers};

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Cmd { Xrefs, CallGraph, Rename, SetType }

/// The key for a command under a keymap.
pub fn binding(m: Keymap, c: Cmd) -> (Key, Modifiers) {
    let cs = Modifiers::COMMAND | Modifiers::SHIFT;
    match (m, c) {
        (Keymap::ReverseMe, Cmd::Xrefs) => (Key::X, Modifiers::SHIFT),
        (Keymap::ReverseMe, Cmd::CallGraph) => (Key::X, Modifiers::NONE),
        (Keymap::Ida, Cmd::Xrefs) => (Key::X, Modifiers::NONE),
        (Keymap::Ghidra, Cmd::Xrefs) => (Key::F, cs),
        (Keymap::Ida | Keymap::Ghidra, Cmd::CallGraph) => (Key::X, cs),
        (Keymap::Ghidra, Cmd::Rename) => (Key::L, Modifiers::NONE),
        (Keymap::Ghidra, Cmd::SetType) => (Key::L, Modifiers::COMMAND),
        (_, Cmd::Rename) => (Key::N, Modifiers::NONE),
        (_, Cmd::SetType) => (Key::Y, Modifiers::NONE),
    }
}

/// How a binding is written in menus, help and hints (`Shift+X`, `Ctrl+Shift+F`).
pub fn label(m: Keymap, c: Cmd) -> String {
    let (k, mods) = binding(m, c);
    let mut s = String::new();
    if mods.command || mods.ctrl { s += "Ctrl+"; }
    if mods.alt { s += "Alt+"; }
    if mods.shift { s += "Shift+"; }
    s + k.name()
}

/// One line for the Settings window.
pub fn summary(m: Keymap) -> String {
    format!("Xrefs {}   Call graph {}   Rename {}   Set type {}   (G, ;, Esc, Tab, Space are the same in all three)",
        label(m, Cmd::Xrefs), label(m, Cmd::CallGraph), label(m, Cmd::Rename), label(m, Cmd::SetType))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn no_clash_within_a_keymap() {
        for m in [Keymap::ReverseMe, Keymap::Ida, Keymap::Ghidra] {
            let all = [Cmd::Xrefs, Cmd::CallGraph, Cmd::Rename, Cmd::SetType].map(|c| binding(m, c));
            for i in 0..all.len() { for j in i + 1..all.len() { assert_ne!(all[i], all[j], "{:?}: two commands on one key", m); } }
        }
        assert_eq!(label(Keymap::Ida, Cmd::Xrefs), "X");
        assert_eq!(label(Keymap::Ghidra, Cmd::Xrefs), "Ctrl+Shift+F");
    }
}
