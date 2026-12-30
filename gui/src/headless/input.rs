//! Scripted pointer and key input for the offscreen window (egui events only - never the real desktop).
use super::shots::Harness;
use egui::{Event, Key, Modifiers, PointerButton, Pos2};

impl Harness {
    pub fn pointer_move(&mut self, p: Pos2) {
        self.pending.push(Event::PointerMoved(p));
        self.frame();
    }
    pub fn mouse_down(&mut self, p: Pos2) {
        self.pending.push(Event::PointerMoved(p));
        self.pending.push(Event::PointerButton { pos: p, button: PointerButton::Primary, pressed: true, modifiers: self.modifiers });
        self.frame();
    }
    pub fn mouse_up(&mut self, p: Pos2) {
        self.pending.push(Event::PointerMoved(p));
        self.pending.push(Event::PointerButton { pos: p, button: PointerButton::Primary, pressed: false, modifiers: self.modifiers });
        self.frame();
    }
    pub fn click(&mut self, p: Pos2) {
        self.mouse_down(p);
        self.mouse_up(p);
    }
    /// Click the last drawn thing with exactly this text.
    pub fn click_text(&mut self, text: &str) {
        let at = self.texts.iter().rev().find(|(t, _)| t == text).unwrap_or_else(|| panic!("{text:?} is not on screen")).1.center();
        self.click(at);
    }
    /// Press at `a`, move through a few points, release at `b`.
    pub fn drag(&mut self, a: Pos2, b: Pos2) {
        self.mouse_down(a);
        for i in 1..=4 {
            let t = i as f32 / 4.0;
            self.pointer_move(a + (b - a) * t);
        }
        self.mouse_up(b);
    }
    pub fn right_click(&mut self, p: Pos2) {
        self.pending.push(Event::PointerMoved(p));
        self.frame();
        for pressed in [true, false] {
            self.pending.push(Event::PointerButton { pos: p, button: PointerButton::Secondary, pressed, modifiers: self.modifiers });
            self.frame();
        }
        self.frame();
    }
    pub fn key(&mut self, key: Key, m: Modifiers) {
        for pressed in [true, false] {
            self.pending.push(Event::Key { key, physical_key: Some(key), pressed, repeat: false, modifiers: m });
            let old = self.modifiers;
            self.modifiers = m;
            self.frame();
            self.modifiers = old;
        }
    }
    /// Ctrl+C the way egui-winit delivers it: a Copy event plus the modifier state.
    pub fn copy_key(&mut self, shift: bool, alt: bool) {
        let m = Modifiers { ctrl: true, command: true, shift, alt, ..Default::default() };
        self.pending.push(Event::Copy);
        let old = self.modifiers;
        self.modifiers = m;
        self.frame();
        self.modifiers = old;
        self.frame();
    }
    pub fn with_mods<R>(&mut self, m: Modifiers, f: impl FnOnce(&mut Harness) -> R) -> R {
        let old = self.modifiers;
        self.modifiers = m;
        let r = f(self);
        self.modifiers = old;
        r
    }
    /// Let the offscreen clock move on (double-click windows are short).
    pub fn wait(&mut self, ms: u64) {
        std::thread::sleep(std::time::Duration::from_millis(ms));
        self.frame();
    }
}

#[allow(dead_code)]
impl Harness {
    /// For borrowing helpers in closures that already hold `&mut Harness`.
    pub fn clone_pos(&self) -> &Harness {
        self
    }
    pub fn toasts_text(&self) -> String {
        self.core.toasts.iter().map(|t| t.text.clone()).collect::<Vec<_>>().join("\n")
    }
}

impl Harness {
    /// A crude measure of how much is drawn (non-background pixels): used to notice that a submenu opened.
    pub fn ink(&self) -> usize {
        self.raster_ink()
    }
}
