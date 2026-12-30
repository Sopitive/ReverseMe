//! The hex editor driven the way a person does it: clicks, keys and the clipboard, on a real file.
use super::fixture;
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::FnMode;
use crate::app::hexed::{Ask, Geometry, HexAct, TEXT_AT};
use crate::model::hexdoc::Column;
use crate::settings::Settings;
use egui::{Event, Key, Modifiers, Pos2};
use std::path::PathBuf;

fn open(name: &str, bytes: &[u8], module: bool) -> (Harness, PathBuf) {
    let dir = dirs::cache_dir().unwrap_or_default().join("reverseme-gui2").join("unit-tests").join("hexed");
    std::fs::create_dir_all(&dir).unwrap();
    let f = dir.join(name);
    let _ = std::fs::remove_file(dir.join(format!("{name}.bak")));
    std::fs::write(&f, bytes).unwrap();
    let mut s = Settings::default();
    s.reverseme_path = "/nonexistent/reverseme".into();
    s.project_dir = dir.join("proj").to_string_lossy().into_owned();
    s.scratch_dir = dir.join("annot").to_string_lossy().into_owned();
    let mut h = Harness::new(dir.join("cfg"), s, (1300, 700));
    if module { fixture::install(&mut h, FnMode::Split); }
    h.core.dialogs.locate = false;
    h.do_actions(vec![Action::HexEd(HexAct::Open(f.clone()))]);
    for _ in 0..4 { h.frame(); }
    (h, f)
}

fn pos(h: &mut Harness, i: usize, text: bool) -> Pos2 {
    let f = h.core.hexed.file().unwrap();
    let (g, r) = (f.geo, i / 16 - f.top);
    let col = if text { TEXT_AT + (i % 16) as f32 + 0.5 } else { Geometry::hex_col(i % 16) + 1.0 };
    Pos2::new(g.x + col * g.cw, g.y + (r as f32 + 0.5) * g.rh)
}
fn text(h: &mut Harness, t: &str) {
    for c in t.chars() { h.pending.push(Event::Text(c.to_string())); h.frame(); }
}
fn data(h: &mut Harness) -> Vec<u8> { h.core.hexed.file().unwrap().doc.data().to_vec() }

const CTRL: Modifiers = Modifiers { ctrl: true, command: true, alt: false, shift: false, mac_cmd: false };

#[test]
fn click_type_undo_and_save() {
    let (mut h, f) = open("a.bin", &(0..64).collect::<Vec<u8>>(), false);
    // every byte of a row can be clicked, in both columns
    for i in 16..32 {
        for t in [false, true] {
            let p = pos(&mut h, i, t);
            h.click(p);
            let d = &h.core.hexed.file().unwrap().doc;
            assert_eq!((d.caret, d.column == Column::Text), (i, t));
        }
    }
    let p = pos(&mut h, 25, false);
    h.click(p);
    text(&mut h, "aBxC");   // x is no hex digit
    assert_eq!(data(&mut h)[24..28], [24, 0xAB, 0xCA, 27]);
    let p = pos(&mut h, 40, true);
    h.click(p);
    text(&mut h, "Hi");
    assert_eq!(data(&mut h)[40..42], *b"Hi");
    h.key(Key::Z, CTRL);
    assert_eq!(data(&mut h)[40..42], [b'H', 41]);
    assert_eq!(std::fs::read(&f).unwrap()[25], 25, "nothing is written before a save");
    h.key(Key::S, CTRL);
    h.frame();
    assert_eq!(std::fs::read(&f).unwrap(), data(&mut h));
    assert!(h.core.hexed.unsaved() == 0 && std::fs::read(f.with_extension("bin.bak")).unwrap()[25] == 25);
}

#[test]
fn drag_copy_paste_and_delete() {
    let (mut h, _) = open("b.bin", &(0..64).collect::<Vec<u8>>(), false);
    let (a, b) = (pos(&mut h, 6, false), pos(&mut h, 9, false));
    h.drag(a, b);
    assert_eq!(h.core.hexed.file().unwrap().doc.selection(), 6..10);
    h.copy_key(false, false);
    assert_eq!(h.copied.last().map(|s| s.as_str()), Some("06 07 08 09"));
    let p = pos(&mut h, 32, false);
    h.click(p);
    h.pending.push(Event::Paste("de ad ??".into()));
    h.frame();
    assert_eq!(data(&mut h)[32], 32, "a wildcard is refused");
    h.pending.push(Event::Paste("de ad".into()));
    h.frame();
    assert_eq!(data(&mut h)[32..35], [0xDE, 0xAD, 34]);
    let (a, b) = (pos(&mut h, 0, false), pos(&mut h, 15, false));
    h.drag(a, b);
    h.key(Key::Delete, Modifiers::NONE);
    assert_eq!((data(&mut h).len(), data(&mut h)[0]), (48, 16));
}

#[test]
fn keys_move_the_caret_and_scroll() {
    let (mut h, _) = open("c.bin", &vec![0; 0x4000], false);
    let p = pos(&mut h, 0, false);
    h.click(p);
    h.key(Key::ArrowDown, Modifiers::NONE);
    h.key(Key::ArrowRight, Modifiers::NONE);
    assert_eq!(h.core.hexed.file().unwrap().doc.caret, 17);
    h.key(Key::End, CTRL);
    h.frame();
    let f = h.core.hexed.file().unwrap();
    assert_eq!(f.doc.caret, 0x4000);
    assert!(f.top + f.geo.rows > 0x400 && f.top > 0x300, "scrolled to the end: {}", f.top);
    h.key(Key::Home, CTRL);
    h.frame();
    assert_eq!(h.core.hexed.file().unwrap().top, 0);
    h.key(Key::Tab, Modifiers::NONE);
    text(&mut h, "z");
    assert_eq!(data(&mut h)[0], b'z', "Tab goes to the text column");
}

#[test]
fn a_structure_is_outlined_and_clicking_bytes_picks_its_field() {
    let mut b = vec![0u8; 0x100];
    b[0x20..0x28].copy_from_slice(b"RIFF\x2a\0\0\0");
    let (mut h, _) = open("d.bin", &b, true);
    h.core.hexed.structs = true;
    h.core.hexed.typed_src = "struct Head { char magic[4]; u32 size; float f[2]; };".into();
    h.frame();
    let p = pos(&mut h, 0x20, false);
    h.click(p);
    h.do_actions(vec![Action::HexEd(HexAct::Place(None))]);
    h.frame();
    assert_eq!(h.core.hexed.message, "");
    let p = pos(&mut h, 0x26, false);
    h.click(p);
    h.frame();
    let f = h.core.hexed.file().unwrap();
    let l = f.layout.as_ref().unwrap();
    assert_eq!((f.layout_at, l.size, f.field), (0x20, 16, Some(1)));
    assert_eq!(crate::model::hexlayout::value(&l.fields[1], &f.doc.data()[0x20..]).unwrap(), "42 (0x2A)");
    if let Some(d) = std::env::var_os("RM_SHOT_DIR") { h.shot(std::path::Path::new(&d), "hexed-struct"); }
}

#[test]
fn unsaved_changes_are_asked_about_and_module_keys_stay_quiet() {
    let (mut h, f) = open("e.bin", &[1, 2, 3, 4], true);
    let p = pos(&mut h, 0, false);
    h.click(p);
    text(&mut h, "ff");
    h.key(Key::G, Modifiers::NONE);
    assert!(h.core.dialogs.goto.is_none(), "G is the module view's key");
    h.key(Key::W, CTRL);
    h.frame();
    assert_eq!(h.core.hexed.ask, Some(Ask::Close(0)));
    h.do_actions(vec![Action::HexEd(HexAct::Discard(0))]);
    h.frame();
    assert!(!h.core.hexed.show && h.core.hexed.files.is_empty());
    assert_eq!(std::fs::read(&f).unwrap(), [1, 2, 3, 4]);
}
