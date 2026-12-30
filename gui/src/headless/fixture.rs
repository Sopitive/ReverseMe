//! A small synthetic module (one function, its C, its line map, its instruction table) for UI tests and screenshots
//! that need no command line.
use super::shots::Harness;
use crate::app::core::{DecompDoc, DisasmDoc, FnMode, FnState, Loaded, Screen};
use crate::app::slot::Slot;
use crate::model::funcs::{Chips, Func, ModuleData, Sort};
use crate::model::lex::{self, Symbols};
use crate::model::{disasm, graph, insnjson, linemap};
use std::collections::HashMap;
use std::sync::Arc;

pub const BASE: u64 = 0x1_8000_0000;
pub const FN_RVA: u64 = 0x1000;
pub const HELPER_RVA: u64 = 0x2000;

/// (bytes, text, label before it)
const PROG: &[(&str, &str, Option<&str>)] = &[
    ("40 53", "push rbx", None),
    ("48 83 ec 20", "sub rsp, 0x20", None),
    ("8b da", "mov ebx, edx", None),
    ("e8 f3 0f 00 00", "call 0x180002000", None),
    ("48 85 c0", "test rax, rax", None),
    ("74 0c", "je 0x18000101e", None),
    ("48 8b 00", "mov rax, qword ptr [rax]", Some("loc_1012")),
    ("48 03 05 e4 1f 00 00", "add rax, qword ptr [rip + 0x1fe4]", None),
    ("eb 02", "jmp 0x180001020", None),
    ("33 c0", "xor eax, eax", Some("loc_101e")),
    ("48 83 c4 20", "add rsp, 0x20", Some("loc_1020")),
    ("5b", "pop rbx", None),
    ("c3", "ret", None),
];

pub const C_TEXT: &str = "__int64 __fastcall f(__int64 a1, int a2)\n{\n  __int64 v2;\n\n  v2 = helper(a1, a2);\n  if ( v2 == 0 )\n    return 0;\n  return *(_QWORD *)v2 + qword_180003000; // sum\n}\n";

/// Offsets of PROG's instructions from the function start.
pub fn offsets() -> Vec<u64> {
    let mut o = 0;
    PROG.iter().map(|(b, _, _)| { let at = o; o += b.split(' ').count() as u64; at }).collect()
}

fn raw_listing() -> String {
    let offs = offsets();
    let mut s = String::from("// decompile-native fixture\n__int64 f()\n{\n");
    for (i, (b, t, l)) in PROG.iter().enumerate() {
        if let Some(l) = l {
            s.push_str(&format!("\nloc_{}:   // +0x{:X}\n", &l[4..], offs[i]));
        } else if i == 0 {
            s.push_str("\nloc_1000:   // +0x0\n");
        }
        s.push_str(&format!("  +0x{:04X}  {:<20} {}\n", offs[i], b, t));
    }
    s
}

fn insn_json() -> String {
    let offs = offsets();
    let mut v = vec![format!(r#"{{"t":"fn","module":"m.dll","rva":"0x{:X}","va":"0x{:X}"}}"#, FN_RVA, BASE + FN_RVA)];
    for (i, (b, t, _)) in PROG.iter().enumerate() {
        let mut parts = t.splitn(2, ' ');
        let (m, ops) = (parts.next().unwrap(), parts.next().unwrap_or(""));
        let n = b.split(' ').count();
        let (mut doff, mut dlen, mut ioff, mut ilen, mut rip, mut target) = (0, 0, 0, 0, false, String::new());
        match m {
            "call" => { ioff = 1; ilen = 4; target = format!(",\"target\":\"{}\"", ops.replace("0x", "0x").to_uppercase().replace("0X", "0x")); }
            "je" | "jmp" => { ioff = 1; ilen = 1; target = format!(",\"target\":\"{}\"", ops.to_uppercase().replace("0X", "0x")); }
            "add" if ops.contains("rip") => { doff = 3; dlen = 4; rip = true; }
            "sub" | "add" if ops.starts_with("rsp") => { ioff = 3; ilen = 1; }
            _ => {}
        }
        v.push(format!(
            r#"{{"t":"insn","va":"0x{:X}","rva":"0x{:X}","off":{},"len":{},"bytes":"{}","mnem":"{}","ops":"{}","text":"{}","disp_off":{},"disp_len":{},"imm_off":{},"imm_len":{},"rip_rel":{},"is_reloc":false,"reloc_offs":[]{}}}"#,
            BASE + FN_RVA + offs[i], FN_RVA + offs[i], offs[i], n, b.to_uppercase(), m, ops, t, doff, dlen, ioff, ilen, rip, target
        ));
    }
    v.insert(1, format!(r#"{{"t":"label","name":"loc_1000","rva":"0x{:X}"}}"#, FN_RVA));
    v.insert(2, format!(r#"{{"t":"label","name":"loc_1012","rva":"0x{:X}"}}"#, FN_RVA + offs[6]));
    v.insert(3, format!(r#"{{"t":"label","name":"loc_101e","rva":"0x{:X}"}}"#, FN_RVA + offs[9]));
    v.insert(4, format!(r#"{{"t":"label","name":"loc_1020","rva":"0x{:X}"}}"#, FN_RVA + offs[10]));
    v.join("\n")
}

fn linemap_json() -> String {
    let o = offsets();
    let va = |i: usize| format!("\"0x{:X}\"", BASE + FN_RVA + o[i]);
    let line = |n: usize, text: &str, kind: &str, ins: &[usize], primary: usize| {
        if ins.is_empty() {
            format!(r#"{{"t":"line","n":{},"text":"{}","kind":"-"}}"#, n, text)
        } else {
            format!(r#"{{"t":"line","n":{},"text":"{}","kind":"{}","primary":{},"insns":[{}]}}"#, n, text, kind, va(primary), ins.iter().map(|&i| va(i)).collect::<Vec<_>>().join(","))
        }
    };
    let mut v = vec![format!(r#"{{"t":"fn","module":"m.dll","rva":"0x{:X}","va":"0x{:X}","lines":9,"offset":0,"ranges":[["0x{:X}","0x{:X}"]],"stats":{{"code_lines":4,"mapped_lines":4,"exact_lines":0,"insns":13,"insns_mapped":9,"insns_near":4}}}}"#, FN_RVA, BASE + FN_RVA, BASE + FN_RVA, BASE + FN_RVA + 0x26)];
    v.push(line(1, "__int64 __fastcall f(__int64 a1, int a2)", "s", &[0], 0));
    v.push(line(2, "{", "-", &[], 0));
    v.push(line(3, "  __int64 v2;", "-", &[], 0));
    v.push(line(4, "", "-", &[], 0));
    v.push(line(5, "  v2 = helper(a1, a2);", "m", &[2, 3], 3));
    v.push(line(6, "  if ( v2 == 0 )", "m", &[4, 5], 5));
    v.push(line(7, "    return 0;", "e", &[9], 9));
    v.push(line(8, "  return *(_QWORD *)v2 + qword_180003000; // sum", "m", &[6, 7, 8], 7));
    v.push(line(9, "}", "-", &[], 0));
    let rev = |i: usize, p: usize, k: &str| format!(r#"{{"va":{},"p":{},"l":[{}],"k":"{}"}}"#, va(i), p, p, k);
    let near = |i: usize, p: usize| format!(r#"{{"va":{},"p":{},"l":[{}],"k":"n"}}"#, va(i), p, p);
    v.push(format!(r#"{{"t":"rev","map":[{}]}}"#, [rev(2, 5, "m"), rev(3, 5, "m"), rev(4, 6, "m"), rev(5, 6, "m"), rev(6, 8, "m"), rev(7, 8, "m"), rev(8, 8, "m"), rev(9, 7, "e"), near(0, 1), near(1, 1), near(10, 9), near(11, 9), near(12, 9)].join(",")));
    v.join("\n")
}

/// A long synthetic C text (no line map): many more rows than fit on screen.
pub fn big_c(n: usize) -> String {
    let mut s = String::from("__int64 __fastcall f(__int64 a1)\n{\n");
    for i in 0..n {
        s.push_str(&format!("  v{} = a1 + {}; // row {}\n", i % 7, i, i));
    }
    s.push_str("  return 0;\n}\n");
    s
}

/// Replace the function's C by `text` (the line map is dropped).
pub fn set_c(h: &mut Harness, text: &str) {
    let l = h.core.loaded().unwrap();
    let names = l.names.clone();
    let md = l.md.clone();
    let sym = Symbols { image_base: BASE, names: &names, image_size: 0x10000, lib_rvas: None };
    let doc = DecompDoc::new(text.to_string(), lex::lex_text(text, &sym));
    let st = l.fns.get_mut(&FN_RVA).unwrap();
    st.decomp = Slot::Ready(Arc::new(doc));
    st.collapsed.clear();
    st.code_sel.clear();
    let _ = md;
}

/// Open the synthetic module in `h` with the function in the given mode, everything loaded.
pub fn install(h: &mut Harness, mode: FnMode) {
    let mut md = ModuleData { name: "m.dll".into(), path: "/fixture/m.dll".into(), image_base: BASE, image_size: 0x10000, ..Default::default() };
    md.funcs.push(Func { rva: FN_RVA, size: 0x26, name: "f".into(), named: true, fan_in: 1, lib: 0 });
    md.funcs.push(Func { rva: HELPER_RVA, size: 0x40, name: "helper".into(), named: true, fan_in: 3, lib: 0 });
    let names: HashMap<String, u64> = md.funcs.iter().map(|f| (f.name.clone(), f.rva)).collect();
    let sym = Symbols { image_base: BASE, names: &names, image_size: 0x10000, lib_rvas: None };
    let lm = linemap::parse(&linemap_json(), BASE).expect("fixture line map");
    let doc = DecompDoc::new(C_TEXT.to_string(), lex::lex_text(C_TEXT, &sym)).with_linemap(Some(lm));
    let d = disasm::parse(&raw_listing(), FN_RVA, 0x26, BASE);
    let cfg = graph::build_cfg(&d);
    let mut st = FnState::new();
    st.mode = mode;
    st.decomp_key = st.opts.key();
    st.decomp = Slot::Ready(Arc::new(doc));
    st.disasm = Slot::Ready(Arc::new(DisasmDoc { d, cfg }));
    st.insns = Slot::Ready(Arc::new(insnjson::parse(&insn_json()).expect("fixture insns")));
    st.annot = Slot::Ready(None);
    let mut fns = HashMap::new();
    fns.insert(FN_RVA, st);
    let md = Arc::new(md);
    let l = Loaded {
        md: md.clone(),
        names: Arc::new(names),
        list: crate::app::core::FuncListState { text: String::new(), chips: Chips::default(), sort: Sort::Address, desc: false, visible: vec![], dirty: true, scroll_to: None, last_range: 0..0, grouped: vec![], collapsed_libs: Default::default(), collapsed_ns: Default::default() },
        tabs: vec![crate::app::tabs::TabKind::Function(FN_RVA)],
        in_view: vec![], beside: None, find: Default::default(),
            active: 0,
        fns,
        history: Default::default(),
        current: Some(FN_RVA),
        tables: HashMap::new(),
        undo: vec![],
        redo: vec![],
        attribution: Slot::Empty,
        overview: Slot::Empty,
        extra: Default::default(),
        last_opts: Default::default(),
    };
    h.core.screen = Screen::Main(Box::new(l));
    h.core.settings.show_left = false;
    h.core.settings.show_right = false;
    h.core.jobs.be = None;
}
