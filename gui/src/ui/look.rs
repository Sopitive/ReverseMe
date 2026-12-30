//! What the user can change about the look (View > Appearance): a theme for dark and one for light, single colours on
//! top of it, corners, gaps and spacing. A theme is the standard palette with some colours replaced; the colours that
//! are not named (hover, selection, borders of raised things) follow from those that are.
use super::theme::{pal_for, Pal};
use egui::Color32;
use serde::{Deserialize, Serialize};
use std::collections::BTreeMap;

#[derive(Serialize, Deserialize, Clone, Copy, PartialEq, Eq, Debug, Hash)]
pub enum Corners { Square, Slight, Round, Rounder }

impl Corners {
    pub const ALL: [(Corners, &'static str); 4] = [(Corners::Square, "Square"), (Corners::Slight, "Slight"), (Corners::Round, "Round"), (Corners::Rounder, "Rounder")];
    fn scale(self) -> f32 { [0.0, 0.5, 1.0, 1.6][self as usize] }
}

/// A theme from a file.
#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Hash)]
pub struct Custom {
    pub name: String,
    pub dark: bool,
    /// Colour name (see COLORS) to "#rrggbb".
    pub colors: BTreeMap<String, String>,
}

#[derive(Serialize, Deserialize, Clone, PartialEq, Eq, Debug, Hash)]
#[serde(default)]
pub struct Look {
    pub dark: String,
    pub light: String,
    /// Colours changed by hand, for each theme.
    pub changed: BTreeMap<String, BTreeMap<String, String>>,
    pub custom: Vec<Custom>,
    pub corners: Corners,
    /// Panels stand apart; off: they share a line.
    pub gaps: bool,
    pub compact: bool,
}

impl Default for Look {
    fn default() -> Self {
        Look { dark: "Dark".into(), light: "Light".into(), changed: BTreeMap::new(), custom: vec![], corners: Corners::Round, gaps: true, compact: false }
    }
}

/// The colours that can be changed: name in files, what it is called, whether it is one of the code.
pub const COLORS: [(&str, &str, bool); 20] = [
    ("background", "Background", false), ("panel", "Bars and tabs", false), ("surface", "Windows and menus", false), ("control", "Buttons", false),
    ("border", "Lines", false), ("text", "Text", false), ("muted", "Quiet text", false), ("accent", "Accent", false),
    ("good", "Good", false), ("warning", "Warning", false), ("bad", "Error", false),
    ("keyword", "Keywords", true), ("type", "Types", true), ("local", "Variables", true), ("function", "Functions", true), ("library", "Library calls", true),
    ("global", "Globals", true), ("number", "Numbers", true), ("string", "Strings", true), ("comment", "Comments", true),
];

pub struct Preset { pub name: &'static str, pub dark: bool, colors: &'static str }

/// The colours in the order of COLORS; "-" keeps the standard one.
pub const PRESETS: [Preset; 11] = [
    Preset { name: "Dark", dark: true, colors: "" },
    Preset { name: "Visual Studio Dark", dark: true, colors: "1e1e1e 252526 2d2d30 3e3e42 4a4a50 dcdcdc a0a0a0 3a9ff0 - - - 569cd6 4ec9b0 9cdcfe dcdcaa c586c0 4fc1ff b5cea8 d69d85 57a64a" },
    Preset { name: "One Dark", dark: true, colors: "282c34 21252b 2f343e 3a404b 454b57 c5cbd6 939bab 61afef 98c379 e5c07b e88790 c678dd e5c07b e88790 61afef 56b6c2 d19a66 d19a66 98c379 7f8796" },
    Preset { name: "Nord", dark: true, colors: "2e3440 323846 3b4252 434c5e 4c566a dfe4ed a3aec0 88c0d0 a3be8c ebcb8b e08e96 81a1c1 8fbcbb dfe4ed 88c0d0 c39bbc ebcb8b b9a1d0 a3be8c 8492ab" },
    Preset { name: "Dracula", dark: true, colors: "282a36 21222c 343746 44475a 4b4e63 f8f8f2 a4aacb bd93f9 50fa7b ffb86c ff7b7b ff79c6 8be9fd f8f8f2 50fa7b ffb86c bd93f9 bd93f9 f1fa8c 7c8bbe" },
    Preset { name: "Gruvbox", dark: true, colors: "282828 1d2021 32302f 3c3836 504945 ebdbb2 a89984 83a598 b8bb26 fabd2f fb6a55 fb5f4c fabd2f 9dbfb0 b8bb26 d3869b fe8019 d3869b 8ec07c 928374" },
    Preset { name: "Solarized Dark", dark: true, colors: "002b36 073642 0b3f4c 134b59 23586a b8c4c4 93a4a6 3d9fe0 859900 c79a10 f0706c 95aa10 c79a10 b8c4c4 3d9fe0 e0609f e0703f 2aa198 2aa198 6f8a93" },
    Preset { name: "Light", dark: false, colors: "" },
    Preset { name: "Visual Studio Light", dark: false, colors: "ffffff f5f5f5 ffffff e9e9ec ccceda 1e1e1e 616161 0068b5 - - - 0000ff 2b7a93 1f377f 74531f af00db 0070c1 098658 a31515 008000" },
    Preset { name: "GitHub Light", dark: false, colors: "ffffff f6f8fa ffffff eaeef2 d0d7de 1f2328 59636e 0969da 1a7f37 9a6700 cf222e cf222e 953800 1f2328 8250df a0309a 0550ae 0550ae 0a3069 59636e" },
    Preset { name: "Solarized Light", dark: false, colors: "fdf6e3 eee8d5 fffbf0 e6dfc8 d5cdb4 3b4c53 5b6b73 1f78b8 657500 8f6b00 c8302c 657500 8f6b00 3b4c53 1f78b8 b82a6e b8420f 1e8078 1e8078 6f8085" },
];

pub fn hex(c: Color32) -> String { format!("#{:02x}{:02x}{:02x}", c.r(), c.g(), c.b()) }
pub fn parse(s: &str) -> Option<Color32> {
    let s = s.trim().trim_start_matches('#');
    if s.len() != 6 || !s.bytes().all(|b| b.is_ascii_hexdigit()) { return None; }
    let v = u32::from_str_radix(s, 16).ok()?;
    Some(Color32::from_rgb((v >> 16) as u8, (v >> 8) as u8, v as u8))
}
/// `a` with `t` of `b` in it.
pub fn mix(a: Color32, b: Color32, t: f32) -> Color32 {
    let f = |x: u8, y: u8| (x as f32 + (y as f32 - x as f32) * t).round() as u8;
    Color32::from_rgb(f(a.r(), b.r()), f(a.g(), b.g()), f(a.b(), b.b()))
}
pub fn luminance(c: Color32) -> f32 {
    let f = |x: u8| { let x = x as f32 / 255.0; if x <= 0.04045 { x / 12.92 } else { ((x + 0.055) / 1.055).powf(2.4) } };
    0.2126 * f(c.r()) + 0.7152 * f(c.g()) + 0.0722 * f(c.b())
}
pub fn contrast(a: Color32, b: Color32) -> f32 { let (x, y) = (luminance(a), luminance(b)); (x.max(y) + 0.05) / (x.min(y) + 0.05) }

fn slot<'a>(p: &'a mut Pal, key: &str) -> Option<&'a mut Color32> {
    Some(match key {
        "background" => &mut p.bg, "panel" => &mut p.panel, "surface" => &mut p.surface, "control" => &mut p.raised, "border" => &mut p.border,
        "text" => &mut p.text, "muted" => &mut p.muted, "accent" => &mut p.accent, "good" => &mut p.good, "warning" => &mut p.warn, "bad" => &mut p.bad,
        "keyword" => &mut p.keyword, "type" => &mut p.typ, "local" => &mut p.local, "function" => &mut p.func, "library" => &mut p.libfunc,
        "global" => &mut p.global, "number" => &mut p.number, "string" => &mut p.string, "comment" => &mut p.comment,
        _ => return None,
    })
}
pub fn color(p: &Pal, key: &str) -> Color32 { let mut p = *p; slot(&mut p, key).map(|c| *c).unwrap_or(Color32::TRANSPARENT) }

/// Replace the named colours, then work out those that follow from them.
fn paint<'a>(p: &mut Pal, colors: impl Iterator<Item = (&'a str, Color32)>) {
    let mut set: Vec<&str> = vec![];
    for (k, c) in colors { if let Some(x) = slot(p, k) { *x = c; set.push(k); } }
    let has = |k: &[&str]| k.iter().any(|k| set.contains(k));
    let edge = if p.dark { Color32::WHITE } else { Color32::BLACK };
    let see = |c: Color32, a: u8| Color32::from_rgba_unmultiplied(c.r(), c.g(), c.b(), a);
    if has(&["text"]) { p.text_strong = mix(p.text, edge, 0.5); }
    if has(&["text", "background"]) { p.punct = mix(p.text, p.bg, 0.2); }
    if has(&["muted", "background"]) { p.faint = mix(p.muted, p.bg, 0.4); p.hint = p.muted; p.addr = p.muted; }
    if has(&["border", "text"]) { p.border_strong = mix(p.border, p.text, 0.18); }
    if has(&["control", "text"]) { p.hover_bg = mix(p.raised, p.text, 0.04); }
    if has(&["accent"]) {
        p.accent_soft = see(p.accent, if p.dark { 46 } else { 30 });
        p.sel_text = see(p.accent, if p.dark { 96 } else { 70 });
        p.accent_text = if contrast(p.accent, Color32::WHITE) >= 3.0 { Color32::WHITE } else { Color32::from_rgb(16, 18, 22) };
    }
    if has(&["accent", "background"]) { p.sel_bg = mix(p.bg, p.accent, if p.dark { 0.32 } else { 0.22 }); }
}

impl Look {
    pub fn name(&self, dark: bool) -> &str { if dark { &self.dark } else { &self.light } }
    /// Every theme for that mode, the built-in ones first.
    pub fn themes(&self, dark: bool) -> Vec<String> {
        PRESETS.iter().filter(|p| p.dark == dark).map(|p| p.name.to_string()).chain(self.custom.iter().filter(|c| c.dark == dark).map(|c| c.name.clone())).collect()
    }
    /// The theme as it comes, without the colours changed by hand. An unknown name is the standard one.
    pub fn original(&self, name: &str, dark: bool) -> Pal {
        let mut p = pal_for(dark);
        if let Some(t) = PRESETS.iter().find(|t| t.name == name && t.dark == dark) {
            paint(&mut p, COLORS.iter().zip(t.colors.split_whitespace()).filter_map(|(k, c)| Some((k.0, parse(c)?))));
        } else if let Some(t) = self.custom.iter().find(|t| t.name == name && t.dark == dark) {
            paint(&mut p, t.colors.iter().filter_map(|(k, c)| Some((k.as_str(), parse(c)?))));
        }
        p.round = self.corners.scale();
        p.gap = if self.gaps { 6.0 } else { 1.0 };
        p
    }
    pub fn palette(&self, name: &str, dark: bool) -> Pal {
        let mut p = self.original(name, dark);
        if let Some(m) = self.changed.get(name) { paint(&mut p, m.iter().filter_map(|(k, c)| Some((k.as_str(), parse(c)?)))); }
        p
    }
    pub fn set(&mut self, dark: bool, key: &str, c: Color32) {
        let name = self.name(dark).to_string();
        let same = color(&self.original(&name, dark), key) == c;
        let m = self.changed.entry(name.clone()).or_default();
        if same { m.remove(key); } else { m.insert(key.into(), hex(c)); }
        if m.is_empty() { self.changed.remove(&name); }
    }
    pub fn is_changed(&self, dark: bool, key: &str) -> bool { self.changed.get(self.name(dark)).is_some_and(|m| m.contains_key(key)) }

    /// The theme in use with all its colours, for a file.
    pub fn to_file(&self, dark: bool, name: &str) -> String {
        let p = self.palette(self.name(dark), dark);
        let t = Custom { name: name.into(), dark, colors: COLORS.iter().map(|(k, ..)| (k.to_string(), hex(color(&p, k)))).collect() };
        serde_json::to_string_pretty(&t).unwrap_or_default()
    }
    /// Add a theme from a file and use it. Colours the file does not name stay the standard ones.
    pub fn add_file(&mut self, text: &str) -> Result<bool, String> {
        let mut t: Custom = serde_json::from_str(text).map_err(|e| format!("This is not a ReverseMe theme: {e}"))?;
        t.name = t.name.trim().chars().take(40).collect();
        if t.name.is_empty() { return Err("The theme has no name.".into()); }
        for (k, c) in &t.colors {
            if !COLORS.iter().any(|x| x.0 == k) { return Err(format!("Unknown colour name: {k}")); }
            if parse(c).is_none() { return Err(format!("{k}: \"{c}\" is not a colour like #1e1e1e")); }
        }
        if PRESETS.iter().any(|p| p.name == t.name) { t.name += " (file)"; }
        self.custom.retain(|x| x.name != t.name);
        self.changed.remove(&t.name);
        if t.dark { self.dark = t.name.clone(); } else { self.light = t.name.clone(); }
        let dark = t.dark;
        self.custom.push(t);
        Ok(dark)
    }
    pub fn remove(&mut self, name: &str) {
        self.custom.retain(|x| x.name != name);
        self.changed.remove(name);
        if self.dark == name { self.dark = Look::default().dark; }
        if self.light == name { self.light = Look::default().light; }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn every_theme_can_be_read() {
        let l = Look::default();
        for t in PRESETS {
            assert!(t.colors.is_empty() || t.colors.split_whitespace().count() == COLORS.len(), "{}", t.name);
            assert!(t.colors.split_whitespace().all(|c| c == "-" || parse(c).is_some()), "{}", t.name);
            let p = l.palette(t.name, t.dark);
            let mut low = vec![];
            for (k, on, want) in [(p.text, p.bg, 4.5), (p.text, p.panel, 4.5), (p.text, p.surface, 4.5), (p.text, p.raised, 4.5), (p.text_strong, p.hover_bg, 4.5), (p.text, p.sel_bg, 4.5),
                                  (p.muted, p.bg, 3.0), (p.muted, p.panel, 3.0), (p.muted, p.surface, 3.0), (p.accent, p.surface, 3.0), (p.accent_text, p.accent, 2.9), (p.bad, p.bg, 3.0)] {
                if contrast(k, on) < want { low.push(format!("{} on {}: {:.1}", hex(k), hex(on), contrast(k, on))); }
            }
            for (k, _, code) in COLORS { if code && contrast(color(&p, k), p.bg) < 3.0 { low.push(format!("{k}: {:.1}", contrast(color(&p, k), p.bg))); } }
            assert!(low.is_empty(), "{}: {low:?}", t.name);
        }
    }

    #[test]
    fn a_colour_is_changed_and_put_back() {
        let mut l = Look::default();
        let was = l.palette("Dark", true);
        l.set(true, "accent", Color32::from_rgb(255, 200, 0));
        let p = l.palette("Dark", true);
        assert_eq!((p.accent, p.accent_text), (Color32::from_rgb(255, 200, 0), Color32::from_rgb(16, 18, 22)));
        assert!(p.sel_bg != was.sel_bg && p.text == was.text && l.is_changed(true, "accent") && !l.is_changed(false, "accent"));
        l.set(true, "accent", was.accent);
        assert_eq!(l, Look::default());
    }

    #[test]
    fn a_theme_goes_to_a_file_and_back() {
        let mut l = Look { dark: "Nord".into(), ..Default::default() };
        l.set(true, "keyword", Color32::from_rgb(1, 2, 3));
        let file = l.to_file(true, "Mine");
        let mut other = Look::default();
        assert_eq!(other.add_file(&file), Ok(true));
        assert_eq!(other.dark, "Mine");
        let (a, b) = (l.palette("Nord", true), other.palette("Mine", true));
        for (k, ..) in COLORS { assert_eq!(color(&a, k), color(&b, k), "{k}"); }
        assert!(other.themes(true).contains(&"Mine".to_string()) && !other.themes(false).contains(&"Mine".to_string()));
        other.remove("Mine");
        assert_eq!(other, Look::default());
        for bad in ["", "{}", r##"{"name":"x","dark":true,"colors":{"nope":"#000000"}}"##, r##"{"name":"x","dark":true,"colors":{"text":"#00é0"}}"##, r#"{"name":" ","dark":true,"colors":{}}"#] {
            assert!(other.add_file(bad).is_err(), "{bad}");
        }
        assert_eq!(other, Look::default());
    }
}
