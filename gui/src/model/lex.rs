//! Tokeniser for the decompiler's pseudo-C: turns text into coloured, clickable pieces.
use std::collections::HashMap;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub enum Kind {
    Keyword,
    Type,
    Local,
    Func,
    /// A call to a C runtime / library function (memset, memcpy, …) or any function the
    /// attribution pass flagged as library code. Coloured distinctly (Ghidra-style pink).
    LibFunc,
    Global,
    Number,
    Str,
    Comment,
    /// Decompiler hint comments: inlined / devirt / may be.
    Hint,
    Punct,
    Space,
    Ident,
}

#[derive(Clone, Debug)]
pub struct Tok {
    pub text: String,
    pub kind: Kind,
    /// RVA this token jumps to when clicked (function or data address).
    pub target: Option<u64>,
}

#[derive(Clone, Debug, Default)]
pub struct Line {
    pub toks: Vec<Tok>,
    pub indent: usize,
}

const KEYWORDS: &[&str] = &["if", "else", "while", "for", "do", "return", "switch", "case", "default", "break", "continue", "goto", "sizeof", "struct", "union", "enum", "typedef", "const", "volatile", "static", "extern", "inline"];
const TYPES: &[&str] = &["void", "char", "short", "int", "long", "float", "double", "unsigned", "signed", "bool", "_BYTE", "_WORD", "_DWORD", "_QWORD", "__int8", "__int16", "__int32", "__int64", "__int128", "int8_t", "int16_t", "int32_t", "int64_t", "uint8_t", "uint16_t", "uint32_t", "uint64_t", "size_t", "BOOL", "BYTE", "WORD", "DWORD", "QWORD", "HANDLE", "LPVOID", "wchar_t", "__fastcall", "__stdcall", "__cdecl", "__vectorcall", "__thiscall", "__m128i", "__m128", "__m128d", "__m256", "__m256i", "__m256d", "_OWORD", "_UOWORD", "__rm_hva2", "__rm_hva3", "__rm_hva4", "undefined"];

/// Symbol lookup used to make identifiers clickable.
pub struct Symbols<'a> {
    pub image_base: u64,
    pub names: &'a HashMap<String, u64>,
    pub image_size: u64,
    /// RVAs the attribution pass classified as library code (any `Func.lib != 0`). A call to one
    /// renders as `Kind::LibFunc`. `None` (e.g. in tests) falls back to the runtime-name set only.
    pub lib_rvas: Option<&'a std::collections::HashSet<u64>>,
}

/// Well-known C runtime / libc functions. A call to one is always `Kind::LibFunc`, even in a
/// stripped binary where the attribution pass never tagged it as a library (the common case for
/// `memset`/`memcpy`). Matched against the base name after stripping decoration (see `runtime_base`).
const RUNTIME: &[&str] = &[
    "memset", "memcpy", "memmove", "memcmp", "memchr", "memset_s", "memcpy_s",
    "strlen", "strcpy", "strncpy", "strcpy_s", "strcmp", "strncmp", "stricmp", "strcasecmp",
    "strcat", "strncat", "strchr", "strrchr", "strstr", "strtok", "strdup", "strnlen",
    "wcslen", "wcscpy", "wcscmp", "wcscat", "wcschr", "wmemcpy", "wmemset", "wmemcmp",
    "malloc", "calloc", "realloc", "free", "aligned_alloc", "_aligned_malloc", "_aligned_free",
    "printf", "fprintf", "sprintf", "snprintf", "vsprintf", "vsnprintf", "vprintf", "vfprintf",
    "sscanf", "scanf", "fscanf", "puts", "putchar", "fputs", "fwrite", "fread", "fopen", "fclose",
    "fseek", "ftell", "fflush", "atoi", "atol", "atoll", "atof", "strtol", "strtoul", "strtoll", "strtod",
    "qsort", "bsearch", "abort", "exit", "_exit", "atexit", "rand", "srand", "abs", "labs",
    "RtlCopyMemory", "RtlMoveMemory", "RtlZeroMemory", "RtlFillMemory",
];

/// Strip common linker/compiler decoration so `_memcpy`, `j_memcpy` (thunk), `__imp_memcpy`
/// (import), `memcpy@8` (stdcall) all reduce to `memcpy`.
fn runtime_base(id: &str) -> &str {
    let mut s = id;
    for p in ["__imp_", "j_", "__", "_"] {
        if let Some(r) = s.strip_prefix(p) {
            s = r;
            break;
        }
    }
    if let Some(at) = s.find('@') {
        s = &s[..at];
    }
    s
}

/// A resolved call that is a C runtime function (by name) or a library function (by attribution)
/// is `Kind::LibFunc`; anything else is a plain `Kind::Func`.
fn func_kind(id: &str, rva: u64, s: &Symbols) -> Kind {
    if RUNTIME.contains(&runtime_base(id)) || s.lib_rvas.is_some_and(|set| set.contains(&rva)) {
        Kind::LibFunc
    } else {
        Kind::Func
    }
}

fn is_ident_start(c: char) -> bool {
    c.is_ascii_alphabetic() || c == '_' || c == '?' || c == '@' || c == '$'
}
fn is_ident(c: char) -> bool {
    c.is_ascii_alphanumeric() || matches!(c, '_' | '?' | '@' | '$' | '`' | '\'')
}

/// `sub_180001A30`, `qword_1800117A0`, `loc_...`: the trailing hex VA, if any.
pub fn va_suffix(id: &str) -> Option<u64> {
    let (_, hexpart) = id.rsplit_once('_')?;
    if hexpart.len() >= 6 && hexpart.chars().all(|c| c.is_ascii_hexdigit()) {
        u64::from_str_radix(hexpart, 16).ok()
    } else {
        None
    }
}

fn classify_ident(id: &str, s: &Symbols) -> (Kind, Option<u64>) {
    if KEYWORDS.contains(&id) {
        return (Kind::Keyword, None);
    }
    if TYPES.contains(&id) {
        return (Kind::Type, None);
    }
    if let Some(&rva) = s.names.get(id) {
        return (func_kind(id, rva, s), Some(rva));
    }
    if let Some(va) = va_suffix(id) {
        if va >= s.image_base && va < s.image_base + s.image_size {
            let rva = va - s.image_base;
            let data = ["qword_", "dword_", "word_", "byte_", "off_", "unk_", "stru_", "flt_", "dbl_", "asc_", "str_", "xmmword_", "data_"];
            if data.iter().any(|p| id.starts_with(p)) {
                return (Kind::Global, Some(rva));
            }
            return (func_kind(id, rva, s), Some(rva));
        }
    }
    let b = id.as_bytes();
    if b.len() >= 2 && matches!(b[0], b'v' | b'a' | b'p') && id[1..].chars().all(|c| c.is_ascii_digit()) {
        return (Kind::Local, None);
    }
    (Kind::Ident, None)
}

pub fn lex_line(src: &str, sym: &Symbols) -> Line {
    let indent = src.len() - src.trim_start().len();
    let mut toks: Vec<Tok> = vec![];
    let cs: Vec<char> = src.trim_start().chars().collect();
    let mut i = 0;
    let push = |toks: &mut Vec<Tok>, text: String, kind: Kind, target: Option<u64>| toks.push(Tok { text, kind, target });
    while i < cs.len() {
        let c = cs[i];
        if c == '/' && cs.get(i + 1) == Some(&'/') {
            let t: String = cs[i..].iter().collect();
            let hint = t.contains("inlined:") || t.contains("devirt") || t.contains("may be");
            push(&mut toks, t, if hint { Kind::Hint } else { Kind::Comment }, None);
            break;
        } else if c == '/' && cs.get(i + 1) == Some(&'*') {
            let mut j = i + 2;
            while j + 1 < cs.len() && !(cs[j] == '*' && cs[j + 1] == '/') {
                j += 1;
            }
            j = (j + 2).min(cs.len());
            let t: String = cs[i..j].iter().collect();
            let hint = t.contains("devirt") || t.contains("may be") || t.contains("inlined");
            let kind = if hint { Kind::Hint } else if t.starts_with("/* \"") { Kind::Str } else { Kind::Comment };
            push(&mut toks, t, kind, None);
            i = j;
        } else if c == '"' {
            let mut j = i + 1;
            while j < cs.len() && cs[j] != '"' {
                if cs[j] == '\\' {
                    j += 1;
                }
                j += 1;
            }
            j = (j + 1).min(cs.len());
            push(&mut toks, cs[i..j].iter().collect(), Kind::Str, None);
            i = j;
        } else if c.is_whitespace() {
            let mut j = i;
            while j < cs.len() && cs[j].is_whitespace() {
                j += 1;
            }
            push(&mut toks, cs[i..j].iter().collect(), Kind::Space, None);
            i = j;
        } else if c.is_ascii_digit() {
            let mut j = i;
            while j < cs.len() && (cs[j].is_ascii_alphanumeric() || cs[j] == '.') {
                j += 1;
            }
            let t: String = cs[i..j].iter().collect();
            let target = crate::util::parse_num(t.trim_end_matches(|c| c == 'u' || c == 'U' || c == 'l' || c == 'L'))
                .filter(|&v| v >= sym.image_base && v < sym.image_base + sym.image_size)
                .map(|v| v - sym.image_base);
            push(&mut toks, t, Kind::Number, target);
            i = j;
        } else if is_ident_start(c) {
            let mut j = i;
            while j < cs.len() && is_ident(cs[j]) {
                j += 1;
            }
            let t: String = cs[i..j].iter().collect();
            let (k, tg) = classify_ident(&t, sym);
            push(&mut toks, t, k, tg);
            i = j;
        } else {
            push(&mut toks, c.to_string(), Kind::Punct, None);
            i += 1;
        }
    }
    Line { toks, indent }
}

pub fn lex_text(text: &str, sym: &Symbols) -> Vec<Line> {
    text.lines().map(|l| lex_line(l, sym)).collect()
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn lexes_calls_and_hints() {
        let mut names = HashMap::new();
        names.insert("memchr".to_string(), 0x1170u64);
        let s = Symbols { image_base: 0x180000000, names: &names, image_size: 0x20000, lib_rvas: None };
        let l = lex_line("  v1 = sub_180001060(a1, memchr); // inlined: x", &s);
        let f: Vec<_> = l.toks.iter().filter(|t| t.target.is_some()).collect();
        assert_eq!(f.len(), 2);
        assert_eq!(f[0].target, Some(0x1060));
        assert_eq!(l.toks.last().unwrap().kind, Kind::Hint);
        assert_eq!(l.indent, 2);
    }

    #[test]
    fn runtime_calls_are_libfunc_others_are_func() {
        let mut names = HashMap::new();
        names.insert("memcpy".to_string(), 0x1100u64);
        names.insert("_memset".to_string(), 0x1200u64); // decorated runtime name
        names.insert("Player_SetUnit".to_string(), 0x1300u64); // game code
        names.insert("deflate".to_string(), 0x1400u64); // zlib: library by attribution, not by name
        let lib: std::collections::HashSet<u64> = [0x1400u64].into_iter().collect();
        let s = Symbols { image_base: 0x180000000, names: &names, image_size: 0x20000, lib_rvas: Some(&lib) };
        let kind_of = |src: &str, want: &str| {
            let l = lex_line(src, &s);
            l.toks.iter().find(|t| t.text == want).unwrap().kind
        };
        assert_eq!(kind_of("memcpy(a, b, 4);", "memcpy"), Kind::LibFunc);
        assert_eq!(kind_of("_memset(a, 0, 4);", "_memset"), Kind::LibFunc);
        assert_eq!(kind_of("deflate(z);", "deflate"), Kind::LibFunc); // via lib_rvas
        assert_eq!(kind_of("Player_SetUnit(p, u);", "Player_SetUnit"), Kind::Func);
    }
}
