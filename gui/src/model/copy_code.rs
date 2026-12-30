//! Copy special, decompiled C: plain C, line numbers, signature, Markdown; tokens: names and string literals.

/// Remove comments (`// ...`, `/* ... */`, the `/*@ip*/` marks) outside string literals; comment-only lines disappear.
pub fn plain_c(lines: &[&str]) -> String {
    let mut out: Vec<String> = vec![];
    let mut in_block = false;
    for l in lines {
        let cs: Vec<char> = l.chars().collect();
        let mut s = String::new();
        let mut i = 0;
        let mut had_comment = false;
        while i < cs.len() {
            if in_block {
                if cs[i] == '*' && cs.get(i + 1) == Some(&'/') {
                    in_block = false;
                    i += 2;
                } else {
                    i += 1;
                }
            } else if cs[i] == '"' {
                s.push('"');
                i += 1;
                while i < cs.len() {
                    s.push(cs[i]);
                    if cs[i] == '\\' && i + 1 < cs.len() {
                        s.push(cs[i + 1]);
                        i += 2;
                        continue;
                    }
                    i += 1;
                    if cs[i - 1] == '"' {
                        break;
                    }
                }
            } else if cs[i] == '/' && cs.get(i + 1) == Some(&'/') {
                had_comment = true;
                break;
            } else if cs[i] == '/' && cs.get(i + 1) == Some(&'*') {
                in_block = true;
                had_comment = true;
                i += 2;
            } else {
                s.push(cs[i]);
                i += 1;
            }
        }
        let t = s.trim_end().to_string();
        if t.trim().is_empty() && had_comment {
            continue; // a line that was only a comment
        }
        out.push(t);
    }
    out.join("\n")
}

/// `  12  text` with the numbers of the original lines (1-based), right-aligned to the widest.
#[allow(dead_code)]
pub fn with_line_numbers(first_line: usize, lines: &[&str]) -> String {
    let w = (first_line + lines.len()).to_string().len().max(3);
    lines.iter().enumerate().map(|(i, l)| format!("{:>w$}  {}", first_line + i + 1, l, w = w)).collect::<Vec<_>>().join("\n")
}

/// Numbered variant for lines that are not contiguous (folded away in between).
pub fn with_numbers(lines: &[(usize, &str)]) -> String {
    let w = lines.iter().map(|l| l.0 + 1).max().unwrap_or(0).to_string().len().max(3);
    lines.iter().map(|(n, l)| format!("{:>w$}  {}", n + 1, l, w = w)).collect::<Vec<_>>().join("\n")
}

/// The prototype: everything before the line that is just `{`.
pub fn signature(lines: &[&str]) -> String {
    let mut v: Vec<&str> = vec![];
    for l in lines {
        let t = l.trim();
        if t == "{" || t.ends_with('{') && !v.is_empty() {
            break;
        }
        if t.starts_with("//") || t.starts_with("/*") {
            continue;
        }
        v.push(l);
        if t.ends_with('{') {
            break;
        }
    }
    v.iter().map(|l| l.trim_end().trim_end_matches('{').trim_end()).collect::<Vec<_>>().join("\n")
}

/// The function's own name out of its prototype line: the identifier before the first `(`.
pub fn function_name(sig: &str) -> Option<String> {
    let head = sig.split('(').next()?;
    let w: String = head.chars().rev().take_while(|c| c.is_alphanumeric() || matches!(c, '_' | '?' | '@' | '$' | ':' | '~' | '<' | '>' | ',')).collect::<Vec<_>>().into_iter().rev().collect();
    (!w.is_empty()).then_some(w)
}

pub fn markdown(code: &str, lang: &str) -> String {
    let fence = if code.contains("```") { "````" } else { "```" };
    format!("{fence}{lang}\n{}\n{fence}", code.trim_end_matches('\n'))
}

/// The value of a C string literal token (`"a\n\x41"` -> a, newline, A); None when it is not one.
pub fn string_value(tok: &str) -> Option<String> {
    let t = tok.trim();
    // `/* "text" */` annotations carry a literal too
    let t = t.strip_prefix("/*").and_then(|x| x.strip_suffix("*/")).map(|x| x.trim()).unwrap_or(t);
    let t = t.strip_prefix('L').unwrap_or(t);
    let inner = t.strip_prefix('"')?.strip_suffix('"')?;
    let cs: Vec<char> = inner.chars().collect();
    let mut s = String::new();
    let mut i = 0;
    while i < cs.len() {
        if cs[i] != '\\' || i + 1 >= cs.len() {
            s.push(cs[i]);
            i += 1;
            continue;
        }
        i += 1;
        match cs[i] {
            'n' => s.push('\n'),
            'r' => s.push('\r'),
            't' => s.push('\t'),
            '0' => s.push('\0'),
            'x' => {
                let h: String = cs[i + 1..].iter().take_while(|c| c.is_ascii_hexdigit()).take(2).collect();
                i += h.len();
                if let Some(c) = u32::from_str_radix(&h, 16).ok().and_then(char::from_u32) {
                    s.push(c);
                }
            }
            c => s.push(c),
        }
        i += 1;
    }
    Some(s)
}

/// A shorter spelling of a name: template arguments elided, namespaces cut to the last two components.
pub fn compact_name(name: &str) -> String {
    let mut depth = 0usize;
    let mut s = String::new();
    for c in name.chars() {
        match c {
            '<' => {
                if depth == 0 {
                    s.push_str("<..>");
                }
                depth += 1;
            }
            '>' => depth = depth.saturating_sub(1),
            _ if depth == 0 => s.push(c),
            _ => {}
        }
    }
    let parts: Vec<&str> = s.split("::").collect();
    if parts.len() > 2 { parts[parts.len() - 2..].join("::") } else { s }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plain_c_drops_comments_not_strings() {
        let src = ["  // inlined: sub_1 (4 insns)", "  v1 = sub_1(a1); // note", "  puts(\"a // b\"); /* \"x\" */", "  x = 1; /* start", "  still comment */ y = 2;", "}"];
        assert_eq!(plain_c(&src), "  v1 = sub_1(a1);\n  puts(\"a // b\");\n  x = 1;\n y = 2;\n}");
    }

    #[test]
    fn numbering_signature_markdown() {
        let src = ["int __fastcall f(int a1,", "                int a2)", "{", "  return 0;", "}"];
        assert_eq!(signature(&src), "int __fastcall f(int a1,\n                int a2)");
        assert_eq!(function_name("int __fastcall sub_180001000(int a1)").as_deref(), Some("sub_180001000"));
        assert_eq!(with_line_numbers(2, &["  return 0;", "}"]), "  3    return 0;\n  4  }");
        assert_eq!(with_numbers(&[(0, "int f()"), (4, "}")]), "  1  int f()\n  5  }");
        assert_eq!(markdown("a\nb\n", "c"), "```c\na\nb\n```");
        assert_eq!(markdown("x ``` y", "c").lines().next(), Some("````c"));
    }

    #[test]
    fn string_literals_and_names() {
        assert_eq!(string_value("\"a\\n\\x41b\"").as_deref(), Some("a\nAb"));
        assert_eq!(string_value("/* \"hi\" */").as_deref(), Some("hi"));
        assert_eq!(string_value("L\"w\"").as_deref(), Some("w"));
        assert_eq!(string_value("name"), None);
        assert_eq!(compact_name("std::vector<int, std::allocator<int>>::push_back"), "vector<..>::push_back");
        assert_eq!(compact_name("object_create"), "object_create");
    }
}
