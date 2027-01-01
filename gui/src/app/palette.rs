//! Ctrl+K "search everywhere" state.
#[derive(Default)]
pub struct PaletteState {
    pub text: String,
    pub selected: usize,
    pub first_frame: bool,
}

/// A snapshot stays stable if the user changes module while reading.
pub struct Reader {
    pub title: String,
    pub body: String,
    pub focus: bool,
}

impl Reader {
    pub fn capture(l: &super::core::Loaded) -> Option<Self> {
        use super::core::{FnMode, Pane};
        use super::tabs::TabKind;
        use crate::model::textsel::SelDoc;
        let TabKind::Function(rva) = *l.tabs.get(l.active)? else {
            return None;
        };
        let st = l.fns.get(&rva)?;
        let asm = matches!(st.mode, FnMode::Asm | FnMode::Graph) || (st.mode == FnMode::Split && st.focus == Pane::Asm);
        let (label, body) = if asm {
            let view = super::seldocs::AsmSel::new(st.disasm.ready()?, &l.md, st.bytes_on);
            (
                "Assembly",
                view.doc.d.own.clone()
                    .map(|i| view.line(i).into_owned())
                    .collect::<Vec<_>>()
                    .join("\n"),
            )
        } else {
            let label = if st.opts.stage.is_empty() {
                "Pseudo-C"
            } else {
                st.opts.stage
            };
            (label, st.decomp.ready()?.text.clone())
        };
        let title = format!("{}  /  {}  /  {label}", l.md.name, l.md.name_of(rva));
        Some(Self {
            title,
            body,
            focus: true,
        })
    }
}
