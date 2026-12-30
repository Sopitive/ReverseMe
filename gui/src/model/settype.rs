//! Set type (IDA `Y`): what the token under the pointer in the C view is -- a local, an argument, the function's
//! return or a global -- and the type it is declared with now. Written through `types <m> set-local | set-arg |
//! set-ret | set-global` (docs/TYPES.md section 8); this file only reads the decompiled text.
use super::lex::Kind;
use crate::app::core::DecompDoc;

#[derive(Clone, Debug, PartialEq, Eq)]
pub enum TypeWhat {
    /// a local variable, by the name the C view prints (the CLI maps a renamed one back to its vN key)
    Local(String),
    /// an argument, 1-based position in the signature
    Arg(usize),
    Ret,
    Global(u64),
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct TypeTarget {
    pub fn_rva: u64,
    pub what: TypeWhat,
    /// what the user clicked (`v8`, `a2`, the function's or the global's name)
    pub name: String,
    /// the type the C view declares it with now ("" when the text does not say: a global)
    pub current: String,
}

impl TypeTarget {
    /// The `types` sub-command and its operands (after the module).
    pub fn set_args(&self, fn_hex: &str, ty: &str) -> Vec<String> {
        match &self.what {
            TypeWhat::Local(v) => vec!["set-local".into(), fn_hex.into(), v.clone(), ty.into()],
            TypeWhat::Arg(i) => vec!["set-arg".into(), fn_hex.into(), i.to_string(), ty.into()],
            TypeWhat::Ret => vec!["set-ret".into(), fn_hex.into(), ty.into()],
            TypeWhat::Global(g) => vec!["set-global".into(), crate::util::hex(*g), ty.into()],
        }
    }

    /// `types <m> unset ...` operands that take this target's user type away.
    pub fn unset_args(&self, fn_hex: &str, applied: &serde_json::Value) -> Vec<String> {
        match &self.what {
            TypeWhat::Local(v) => vec!["unset".into(), fn_hex.into(), local_key(applied, self.fn_rva, v)],
            TypeWhat::Arg(i) => vec!["unset".into(), fn_hex.into(), format!("a{}", i)],
            TypeWhat::Ret => vec!["unset".into(), fn_hex.into(), "ret".into()],
            TypeWhat::Global(g) => vec!["unset".into(), "global".into(), crate::util::hex(*g)],
        }
    }

    /// The user type stored for this target now (`types <m> applied --json`); None when it has only the inferred one.
    pub fn applied_type(&self, applied: &serde_json::Value) -> Option<String> {
        let rv = |v: &serde_json::Value, k: &str| v.get(k).and_then(|x| x.as_str()).and_then(crate::util::parse_num);
        let list = |k: &str| applied.get(k).and_then(|x| x.as_array()).cloned().unwrap_or_default();
        let ty = |v: &serde_json::Value| v.get("type").and_then(|x| x.as_str()).map(str::to_string);
        match &self.what {
            TypeWhat::Local(v) => {
                let key = local_key(applied, self.fn_rva, v);
                list("locals").iter().find(|e| rv(e, "fn") == Some(self.fn_rva) && e.get("var").and_then(|x| x.as_str()) == Some(key.as_str())).and_then(ty)
            }
            TypeWhat::Arg(i) => list("args").iter().find(|e| rv(e, "fn") == Some(self.fn_rva) && e.get("arg").and_then(|x| x.as_str()) == Some(format!("a{}", i).as_str())).and_then(ty),
            TypeWhat::Ret => list("rets").iter().find(|e| rv(e, "fn") == Some(self.fn_rva)).and_then(ty),
            TypeWhat::Global(g) => list("globals").iter().find(|e| rv(e, "rva") == Some(*g)).and_then(ty),
        }
    }

    /// What the dialog title says: "local v8", "argument 2 (a2)", "return of sub_X", "global dword_X".
    pub fn describe(&self) -> String {
        match &self.what {
            TypeWhat::Local(v) => format!("local {}", v),
            TypeWhat::Arg(i) => format!("argument {} ({})", i, self.name),
            TypeWhat::Ret => format!("return type of {}", self.name),
            TypeWhat::Global(_) => format!("global {}", self.name),
        }
    }
}

/// What the Set type job does: read the user type it replaces, then `types <m> set-*` (or `unset` for an empty type).
/// Returns the replaced user type, for undo. Shared by the GUI job (app/edit.rs) and the self-test.
pub fn apply(be: &crate::rm::backend::Backend, module: &str, t: &TypeTarget, ty: &str, c: &crate::rm::Cancel) -> Result<Option<String>, crate::rm::RmError> {
    let fn_hex = crate::util::hex(t.fn_rva);
    let applied = be.cli_json(&["types", module, "applied", "--json"], c)?;
    let before = t.applied_type(&applied);
    let ops = if ty.trim().is_empty() { t.unset_args(&fn_hex, &applied) } else { t.set_args(&fn_hex, ty.trim()) };
    let mut a: Vec<&str> = vec!["types", module];
    a.extend(ops.iter().map(|s| s.as_str()));
    be.cli(&a, c)?;
    Ok(before)
}

/// The stable key (`v3`) of a local the user renamed (`localname`), else the name itself.
fn local_key(applied: &serde_json::Value, fn_rva: u64, name: &str) -> String {
    applied.get("localnames").and_then(|x| x.as_array()).and_then(|a| {
        a.iter().find(|e| e.get("fn").and_then(|x| x.as_str()).and_then(crate::util::parse_num) == Some(fn_rva) && e.get("name").and_then(|x| x.as_str()) == Some(name))
            .and_then(|e| e.get("var").and_then(|x| x.as_str()).map(str::to_string))
    }).unwrap_or_else(|| name.to_string())
}

/// The signature line: the first line that is not a comment and has a parameter list.
fn signature_line(doc: &DecompDoc) -> Option<usize> {
    doc.plain.iter().position(|l| {
        let t = l.trim_start();
        !t.is_empty() && !t.starts_with("//") && !t.starts_with("/*") && t.contains('(')
    })
}

/// The parameter names of the signature, in order (`(int a1, float *a2)` -> ["a1", "a2"]).
fn params(sig: &str) -> Vec<String> {
    let (Some(o), Some(c)) = (sig.find('('), sig.rfind(')')) else { return vec![] };
    if c <= o { return vec![]; }
    sig[o + 1..c]
        .split(',')
        .filter_map(|p| {
            let p = p.trim();
            if p.is_empty() || p == "void" || p == "..." { return None; }
            let id: String = p.chars().rev().take_while(|c| c.is_alphanumeric() || *c == '_').collect::<Vec<_>>().into_iter().rev().collect();
            (!id.is_empty()).then_some(id)
        })
        .collect()
}

/// The declared type of `name` in the signature or the local declarations (`float *v8;` -> "float *").
pub fn declared_type(doc: &DecompDoc, name: &str) -> String {
    let strip = |decl: &str| -> Option<String> {
        let d = decl.trim().trim_end_matches(';').trim_end();
        let base = d.strip_suffix(name)?;
        if base.ends_with(|c: char| c.is_alphanumeric() || c == '_') { return None; }   // `xv8` is not `v8`
        let t = base.trim_end();
        (!t.is_empty()).then(|| t.to_string())
    };
    if let Some(sl) = signature_line(doc) {
        let sig = &doc.plain[sl];
        if let (Some(o), Some(c)) = (sig.find('('), sig.rfind(')')) {
            for p in sig[o + 1..c].split(',') {
                if let Some(t) = strip(p) { return t; }
            }
        }
        for l in doc.plain.iter().skip(sl + 1) {
            let t = l.trim();
            if t == "{" { continue; }
            if t.is_empty() { break; }   // the declarations end at the first blank line
            if let Some(ty) = strip(t) { return ty; }
        }
    }
    String::new()
}

/// The function's return type as the signature spells it (calling convention and the name removed).
fn return_type(doc: &DecompDoc, fn_name: &str) -> String {
    let Some(sl) = signature_line(doc) else { return String::new() };
    let sig = &doc.plain[sl];
    let head = sig.split('(').next().unwrap_or("");
    let head = head.trim_end().strip_suffix(fn_name).unwrap_or(head);
    head.split_whitespace().filter(|w| !w.starts_with("__") || *w == "__int64" || w.starts_with("__m128") || *w == "__int128")
        .collect::<Vec<_>>().join(" ")
}

/// What Set type would change for the token at (line, tok) of the function `fn_rva`; None when it is nothing typeable.
pub fn target_at(doc: &DecompDoc, fn_rva: u64, line: usize, tok: usize, is_function: impl Fn(u64) -> bool) -> Option<TypeTarget> {
    let t = doc.lines.get(line)?.toks.get(tok)?;
    let sl = signature_line(doc);
    let name = t.text.trim_start_matches('&').to_string();
    if let Some(tg) = t.target {
        if tg == fn_rva && Some(line) == sl {
            return Some(TypeTarget { fn_rva, what: TypeWhat::Ret, current: return_type(doc, &name), name });
        }
        if !is_function(tg) && matches!(t.kind, Kind::Global | Kind::Number) {
            return Some(TypeTarget { fn_rva, what: TypeWhat::Global(tg), name, current: String::new() });
        }
        return None;
    }
    if !matches!(t.kind, Kind::Local | Kind::Ident) || name.is_empty() { return None; }
    let ps = sl.map(|l| params(&doc.plain[l])).unwrap_or_default();
    let current = declared_type(doc, &name);
    if let Some(i) = ps.iter().position(|p| *p == name) {
        return Some(TypeTarget { fn_rva, what: TypeWhat::Arg(i + 1), name, current });
    }
    if current.is_empty() { return None; }   // not declared in this function: a field, a keyword, a macro
    Some(TypeTarget { fn_rva, what: TypeWhat::Local(name.clone()), name, current })
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::model::lex::{Line, Tok};

    fn doc(src: &str, toks: Vec<(usize, &str, Kind, Option<u64>)>) -> DecompDoc {
        let plain: Vec<String> = src.lines().map(|s| s.to_string()).collect();
        let mut lines: Vec<Line> = plain.iter().map(|_| Line::default()).collect();
        for (li, text, kind, target) in toks { lines[li].toks.push(Tok { text: text.into(), kind, target }); }
        DecompDoc { lines, plain, ..Default::default() }
    }

    const SRC: &str = "// library: none\nfloat __fastcall sub_180001000(int a1, float *speed)\n{\n  _QWORD *v8;\n  unsigned int v9;\n\n  v8 = 0;\n}\n";

    #[test]
    fn local_arg_ret_global() {
        let d = doc(SRC, vec![
            (1, "sub_180001000", Kind::Func, Some(0x1000)), (1, "speed", Kind::Local, None),
            (6, "v8", Kind::Local, None), (6, "dword_180002000", Kind::Global, Some(0x2000)), (4, "v9", Kind::Local, None),
        ]);
        let f = |_| false;
        let r = target_at(&d, 0x1000, 1, 0, f).unwrap();
        assert_eq!(r.what, TypeWhat::Ret);
        assert_eq!(r.current, "float");
        let a = target_at(&d, 0x1000, 1, 1, f).unwrap();
        assert_eq!((a.what.clone(), a.current.as_str()), (TypeWhat::Arg(2), "float *"));
        let l = target_at(&d, 0x1000, 6, 0, f).unwrap();
        assert_eq!((l.what.clone(), l.current.as_str()), (TypeWhat::Local("v8".into()), "_QWORD *"));
        assert_eq!(target_at(&d, 0x1000, 4, 0, f).unwrap().current, "unsigned int");
        let g = target_at(&d, 0x1000, 6, 1, f).unwrap();
        assert_eq!(g.what, TypeWhat::Global(0x2000));
        assert_eq!(a.set_args("0x1000", "struct s_x *"), vec!["set-arg", "0x1000", "2", "struct s_x *"]);
    }

    #[test]
    fn applied_and_unset() {
        let j: serde_json::Value = serde_json::from_str(r#"{"args":[{"arg":"a2","fn":"0x1000","type":"float *"}],"globals":[{"rva":"0x2000","type":"unsigned int"}],
            "localnames":[{"fn":"0x1000","name":"speed_cur","var":"v1"}],"locals":[{"fn":"0x1000","type":"double","var":"v1"}],"rets":[]}"#).unwrap();
        let t = |what, name: &str| TypeTarget { fn_rva: 0x1000, what, name: name.into(), current: String::new() };
        assert_eq!(t(TypeWhat::Arg(2), "a2").applied_type(&j).as_deref(), Some("float *"));
        assert_eq!(t(TypeWhat::Local("speed_cur".into()), "speed_cur").applied_type(&j).as_deref(), Some("double"));
        assert_eq!(t(TypeWhat::Local("speed_cur".into()), "speed_cur").unset_args("0x1000", &j), vec!["unset", "0x1000", "v1"]);
        assert_eq!(t(TypeWhat::Ret, "f").applied_type(&j), None);
        assert_eq!(t(TypeWhat::Global(0x2000), "g").applied_type(&j).as_deref(), Some("unsigned int"));
        assert_eq!(t(TypeWhat::Global(0x2000), "g").unset_args("0x1000", &j), vec!["unset", "global", "0x2000"]);
    }

    #[test]
    fn not_typeable() {
        let d = doc(SRC, vec![(6, "field", Kind::Ident, None), (6, "sub_180003000", Kind::Func, Some(0x3000))]);
        assert!(target_at(&d, 0x1000, 6, 0, |_| false).is_none());   // never declared here
        assert!(target_at(&d, 0x1000, 6, 1, |_| true).is_none());    // another function: rename, not type
    }
}
