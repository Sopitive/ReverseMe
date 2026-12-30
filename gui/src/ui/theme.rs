//! The visual system: colour tokens (light / dark / follow system), fonts, widget styling, and the
//! zoomable code font. Every surface, border and accent in the UI comes from `Pal`, so the two themes
//! stay consistent and custom-painted widgets (ui/widgets.rs) match egui's own.
use super::look::mix;
use crate::model::lex::Kind;
use crate::settings::{Settings, ThemeChoice};
use egui::{Color32, Context, CornerRadius, FontData, FontDefinitions, FontFamily, FontId, Shadow, Stroke, TextStyle};
use std::sync::Arc;

#[derive(Clone, Copy)]
pub struct Pal {
    pub dark: bool,
    /// Corners: 0 square, 1 as designed (`r()`). And the gap between panels.
    pub round: f32,
    pub gap: f32,
    // ---- code (syntax) colours
    pub keyword: Color32,
    pub typ: Color32,
    pub local: Color32,
    pub func: Color32,
    /// C runtime / library calls (memset, memcpy, …): Ghidra-style pink.
    pub libfunc: Color32,
    pub global: Color32,
    pub number: Color32,
    pub string: Color32,
    pub comment: Color32,
    pub hint: Color32,
    pub punct: Color32,
    // ---- text
    pub text: Color32,
    /// Headings and the one thing on a row that matters most.
    pub text_strong: Color32,
    pub muted: Color32,
    /// Labels that should recede further than `muted` (line numbers, separators, counts).
    pub faint: Color32,
    // ---- surfaces, from the window background up to raised controls
    pub bg: Color32,
    pub panel: Color32,
    pub surface: Color32,
    pub raised: Color32,
    pub border: Color32,
    pub border_strong: Color32,
    // ---- accents and states
    pub accent: Color32,
    pub accent_text: Color32,
    pub accent_soft: Color32,
    pub sel_bg: Color32,
    pub hover_bg: Color32,
    pub lib: Color32,
    pub good: Color32,
    pub warn: Color32,
    pub bad: Color32,
    pub addr: Color32,
    /// Text selection (drawn under the glyphs).
    pub sel_text: Color32,
    /// Linked highlight in the other pane: the instruction / line a selection maps to (primary, secondary).
    pub link1: Color32,
    pub link2: Color32,
}

/// The palette `apply` worked out; before the first one, the standard one.
pub fn pal(ctx: &Context) -> Pal {
    ctx.data(|d| d.get_temp::<Pal>(egui::Id::new("rm-pal"))).unwrap_or_else(|| pal_for(ctx.style().visuals.dark_mode))
}

fn palette(dark: bool, s: &Settings) -> Pal {
    let mut p = s.look.palette(s.look.name(dark), dark);
    let contrast = s.high_contrast;
    if contrast {
        let (bg, panel, strong, text, muted, edge) = if dark {
            (Color32::BLACK, c(9,12,17), Color32::WHITE, c(246,248,252), c(197,207,224), c(112,130,154))
        } else {
            (c(239,243,249), Color32::WHITE, Color32::BLACK, c(8,15,24), c(46,57,73), c(104,119,137))
        };
        p.bg = bg; p.panel = panel; p.text_strong = strong; p.text = text;
        p.muted = muted; p.faint = muted; p.addr = muted; p.hint = muted;
        p.punct = text; p.border = edge; p.border_strong = muted;
        p.comment = if dark { c(162,212,149) } else { c(23,90,41) };
        p.accent = if dark { c(144,193,255) } else { c(0,67,174) };
        p.accent_text = if dark { Color32::BLACK } else { Color32::WHITE };
    }
    p
}

const fn c(r: u8, g: u8, b: u8) -> Color32 {
    Color32::from_rgb(r, g, b)
}
fn ca(r: u8, g: u8, b: u8, a: u8) -> Color32 {
    Color32::from_rgba_unmultiplied(r, g, b, a)
}

pub fn pal_for(dark: bool) -> Pal {
    if dark {
        Pal {
            dark, round: 1.0, gap: 6.0,
            keyword: c(198, 146, 233),
            typ: c(86, 200, 182),
            local: c(152, 205, 255),
            func: c(242, 128, 120),
            libfunc: c(226, 140, 205),
            global: c(94, 186, 255),
            number: c(184, 214, 160),
            string: c(230, 168, 120),
            comment: c(112, 160, 98),
            hint: c(128, 142, 168),
            punct: c(178, 184, 196),
            text: c(214, 219, 228),
            text_strong: c(240, 243, 248),
            muted: c(140, 148, 162),
            faint: c(92, 99, 112),
            bg: c(19, 21, 26),
            panel: c(24, 27, 33),
            surface: c(30, 34, 41),
            raised: c(39, 44, 53),
            border: c(45, 50, 60),
            border_strong: c(64, 71, 84),
            accent: c(92, 148, 255),
            accent_text: c(255, 255, 255),
            accent_soft: ca(92, 148, 255, 46),
            sel_bg: c(38, 64, 112),
            hover_bg: c(40, 45, 55),
            lib: c(214, 158, 72),
            good: c(98, 196, 128),
            warn: c(232, 184, 82),
            bad: c(240, 106, 106),
            addr: c(124, 132, 148),
            sel_text: ca(92, 148, 255, 96),
            link1: ca(224, 170, 70, 90),
            link2: ca(224, 170, 70, 40),
        }
    } else {
        Pal {
            dark, round: 1.0, gap: 6.0,
            keyword: c(150, 40, 190),
            typ: c(20, 120, 140),
            local: c(24, 52, 140),
            func: c(190, 40, 34),
            libfunc: c(160, 30, 130),
            global: c(0, 102, 180),
            number: c(16, 124, 76),
            string: c(168, 60, 20),
            comment: c(40, 120, 40),
            hint: c(96, 110, 134),
            punct: c(76, 82, 94),
            text: c(32, 36, 44),
            text_strong: c(12, 14, 18),
            muted: c(98, 106, 120),
            faint: c(150, 156, 168),
            bg: c(238, 240, 244),
            panel: c(246, 247, 250),
            surface: c(255, 255, 255),
            raised: c(234, 237, 242),
            border: c(218, 222, 230),
            border_strong: c(190, 196, 208),
            accent: c(37, 99, 235),
            accent_text: c(255, 255, 255),
            accent_soft: ca(37, 99, 235, 30),
            sel_bg: c(204, 222, 255),
            hover_bg: c(229, 233, 240),
            lib: c(176, 112, 16),
            good: c(22, 132, 64),
            warn: c(170, 120, 0),
            bad: c(200, 40, 40),
            addr: c(118, 124, 138),
            sel_text: ca(37, 99, 235, 70),
            link1: ca(230, 150, 20, 100),
            link2: ca(230, 150, 20, 46),
        }
    }
}

impl Pal {
    /// A corner radius, as round as the user wants them.
    pub fn r(&self, n: u8) -> CornerRadius { CornerRadius::same(self.r8(n)) }
    pub fn r8(&self, n: u8) -> u8 { (n as f32 * self.round).round() as u8 }

    pub fn kind(&self, k: Kind) -> Color32 {
        match k {
            Kind::Keyword => self.keyword,
            Kind::Type => self.typ,
            Kind::Local => self.local,
            Kind::Func => self.func,
            Kind::LibFunc => self.libfunc,
            Kind::Global => self.global,
            Kind::Number => self.number,
            Kind::Str => self.string,
            Kind::Comment => self.comment,
            Kind::Hint => self.hint,
            Kind::Punct | Kind::Space | Kind::Ident => self.text,
        }
    }
}

/// The interface font family for headings, tab titles and anything shown `strong`.
pub fn medium() -> FontFamily {
    FontFamily::Name("medium".into())
}

/// Noto Sans (bundled) for the interface; egui's Hack stays the code font so the column grid of the code,
/// disassembly and hex views is unchanged. Installed once per context.
pub fn install_fonts(ctx: &Context) {
    let id = egui::Id::new("rm-fonts-installed");
    if ctx.data(|d| d.get_temp::<bool>(id)).unwrap_or(false) {
        return;
    }
    let mut f = FontDefinitions::default();
    f.font_data.insert("noto".into(), Arc::new(FontData::from_static(include_bytes!("../../assets/fonts/NotoSans-Regular.ttf"))));
    f.font_data.insert("noto-medium".into(), Arc::new(FontData::from_static(include_bytes!("../../assets/fonts/NotoSans-Medium.ttf"))));
    // Proportional: Noto first, egui's defaults behind it for symbols and emoji it lacks.
    f.families.entry(FontFamily::Proportional).or_default().insert(0, "noto".into());
    // last resort for arrows and triangles (← → ↑ ↓ ▸ ▾): of the bundled fonts only Hack has them
    f.families.entry(FontFamily::Proportional).or_default().push("Hack".into());
    let mut med = vec!["noto-medium".to_string()];
    med.extend(f.families.get(&FontFamily::Proportional).cloned().unwrap_or_default().into_iter().filter(|n| n != "noto"));
    f.families.insert(medium(), med);
    ctx.set_fonts(f);
    ctx.data_mut(|d| d.insert_temp(id, true));
}

/// Width of one character of a monospace font as egui draws it: the text layout rounds the cursor to a whole pixel after
/// every glyph, so a grid built from `glyph_width` alone drifts away from the text (a `(` landing on the name before it).
pub fn char_w(ctx: &Context, font: &FontId) -> f32 {
    let (w, ppp) = (ctx.fonts(|f| f.glyph_width(font, 'M')), ctx.pixels_per_point());
    (w * ppp).round().max(1.0) / ppp
}

fn visuals(p: &Pal) -> egui::Visuals {
    let mut v = if p.dark { egui::Visuals::dark() } else { egui::Visuals::light() };
    let r4 = p.r(4);
    let r6 = p.r(6);
    v.panel_fill = p.panel;
    v.window_fill = p.surface;
    v.extreme_bg_color = if p.dark { p.bg } else { p.surface }; // text edits, scroll tracks
    v.faint_bg_color = mix(p.panel, p.text, 0.016); // striped rows
    v.code_bg_color = p.raised;
    v.hyperlink_color = p.accent;
    v.warn_fg_color = p.warn;
    v.error_fg_color = p.bad;
    v.window_stroke = Stroke::new(1.0, p.border);
    v.window_corner_radius = p.r(10);
    v.menu_corner_radius = p.r(8);
    v.window_shadow = Shadow { offset: [0, 8], blur: 24, spread: 0, color: Color32::from_black_alpha(if p.dark { 110 } else { 40 }) };
    v.popup_shadow = Shadow { offset: [0, 4], blur: 14, spread: 0, color: Color32::from_black_alpha(if p.dark { 100 } else { 34 }) };
    v.selection.bg_fill = p.sel_bg;
    v.selection.stroke = Stroke::new(1.0, p.accent);
    v.striped = true;
    v.indent_has_left_vline = false;
    v.collapsing_header_frame = false;
    v.handle_shape = egui::style::HandleShape::Circle;

    let w = &mut v.widgets;
    // non-interactive: labels, separators, frames
    w.noninteractive.bg_fill = p.panel;
    w.noninteractive.weak_bg_fill = p.panel;
    w.noninteractive.bg_stroke = Stroke::new(1.0, p.border);
    w.noninteractive.fg_stroke = Stroke::new(1.0, p.text);
    w.noninteractive.corner_radius = r4;
    // buttons at rest: a quiet raised fill, no outline
    w.inactive.bg_fill = p.raised;
    w.inactive.weak_bg_fill = p.raised;
    w.inactive.bg_stroke = Stroke::new(1.0, if p.dark { Color32::TRANSPARENT } else { p.border });
    w.inactive.fg_stroke = Stroke::new(1.0, p.text);
    w.inactive.corner_radius = r6;
    w.inactive.expansion = 0.0;
    // hovered
    w.hovered.bg_fill = mix(p.raised, p.text, 0.065);
    w.hovered.weak_bg_fill = w.hovered.bg_fill;
    w.hovered.bg_stroke = Stroke::new(1.0, p.border_strong);
    w.hovered.fg_stroke = Stroke::new(1.0, p.text_strong);
    w.hovered.corner_radius = r6;
    w.hovered.expansion = 0.0;
    // pressed / dragged
    w.active.bg_fill = mix(p.raised, p.text, 0.12);
    w.active.weak_bg_fill = w.active.bg_fill;
    w.active.bg_stroke = Stroke::new(1.0, p.accent);
    w.active.fg_stroke = Stroke::new(1.0, p.text_strong);
    w.active.corner_radius = r6;
    w.active.expansion = 0.0;
    // open (combo box / menu showing)
    w.open.bg_fill = p.raised;
    w.open.weak_bg_fill = p.raised;
    w.open.bg_stroke = Stroke::new(1.0, p.border_strong);
    w.open.fg_stroke = Stroke::new(1.0, p.text_strong);
    w.open.corner_radius = r6;
    v
}

pub fn apply(ctx: &Context, s: &Settings) {
    // Ctrl +/- and Ctrl+wheel are our own "text size" control (they drive `font_size`, see
    // shortcuts.rs). egui's built-in zoom binds the same keys to `zoom_factor`, so with it on every
    // keystroke zoomed twice -- and the resulting fractional pixels_per_point threw off the
    // monospace column grid in the code view (text "squished together"). Keep font_size the only
    // zoom so pixels_per_point stays on the display's native grid.
    ctx.options_mut(|o| { o.zoom_with_keyboard = false; });
    if (ctx.zoom_factor() - 1.0).abs() > f32::EPSILON { ctx.set_zoom_factor(1.0); } // clear any stale/persisted zoom
    install_fonts(ctx);
    let dark = match s.theme {
        ThemeChoice::Dark => true,
        ThemeChoice::Light => false,
        ThemeChoice::System => ctx.input(|i| i.raw.system_theme.map(|t| t == egui::Theme::Dark)).unwrap_or(ctx.style().visuals.dark_mode),
    };
    let z = s.font_size.clamp(8.0, 32.0);
    // Visuals and spacing only change with the theme or the text size; rebuilding them every frame is wasted work.
    let key = egui::Id::new("rm-style-key");
    let want = {
        use std::hash::{Hash, Hasher};
        let mut h = std::collections::hash_map::DefaultHasher::new();
        (dark, (z * 10.0) as i32, s.high_contrast, &s.look).hash(&mut h);
        h.finish()
    };
    if ctx.data(|d| d.get_temp::<u64>(key)) == Some(want) {
        return;
    }
    ctx.data_mut(|d| d.insert_temp(key, want));
    let p = palette(dark, s);
    ctx.data_mut(|d| d.insert_temp(egui::Id::new("rm-pal"), p));
    ctx.set_visuals(visuals(&p));
    ctx.style_mut(|st| {
        st.text_styles.insert(TextStyle::Body, FontId::proportional(z + 0.5));
        st.text_styles.insert(TextStyle::Button, FontId::proportional(z + 0.5));
        st.text_styles.insert(TextStyle::Small, FontId::proportional(z - 1.5));
        st.text_styles.insert(TextStyle::Heading, FontId::new(z + 8.0, medium()));
        st.text_styles.insert(TextStyle::Monospace, FontId::monospace(z));
        st.spacing.item_spacing = if s.look.compact { egui::vec2(6.0, 2.0) } else { egui::vec2(8.0, 5.0) };
        st.spacing.button_padding = if s.look.compact { egui::vec2(7.0, 2.0) } else { egui::vec2(10.0, 4.0) };
        st.spacing.interact_size.y = if s.look.compact { (z + 7.0).max(18.0) } else { (z + 12.0).max(22.0) };
        st.spacing.menu_margin = egui::Margin::same(6);
        st.spacing.window_margin = egui::Margin::same(14);
        st.spacing.indent = 16.0;
        st.spacing.combo_width = 120.0;
        // thin scroll bars that float over the content and widen under the pointer
        st.spacing.scroll = egui::style::ScrollStyle { bar_width: 8.0, floating: true, floating_width: 3.0, floating_allocated_width: 0.0, ..egui::style::ScrollStyle::floating() };
        st.interaction.tooltip_delay = 0.35;
        st.interaction.selectable_labels = true;
    });
}

pub fn mono(ctx: &Context) -> FontId {
    TextStyle::Monospace.resolve(&ctx.style())
}
