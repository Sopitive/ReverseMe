//! Small text heuristics over evidence: the source file a library function came from, a library version, the group of a name.

/// A source path (`crypto/evp/evp_enc.c`) mentioned in evidence text, if any.
pub fn source_hint<'a>(texts: impl IntoIterator<Item = &'a str>) -> Option<String> {
    for t in texts {
        for w in t.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | ',' | ';')) {
            let w = w.trim_matches(|c: char| c == ':' || c == '.');
            let lower = w.to_ascii_lowercase();
            let ext = [".c", ".cc", ".cpp", ".cxx", ".h", ".hpp", ".inl", ".asm"].iter().any(|e| lower.ends_with(e));
            if ext && w.len() > 3 && w.chars().all(|c| c.is_ascii_alphanumeric() || matches!(c, '/' | '\\' | '_' | '.' | '-' | ':' | '+')) {
                return Some(w.replace('\\', "/"));
            }
        }
    }
    None
}

/// A version number (`1.1.1c`, `2.8.0`, `1.2.11`) in text, preferring one that follows a word like "version" or the library name.
pub fn version_hint<'a>(lib: &str, texts: impl IntoIterator<Item = &'a str>) -> Option<String> {
    let lib = lib.to_ascii_lowercase();
    let mut fallback = None;
    for t in texts {
        let low = t.to_ascii_lowercase();
        for (i, w) in t.split(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '(' | ')' | ',' | ';' | '/' | '-' | '_')).enumerate() {
            let w = w.trim_matches(|c: char| c == ':' || c == '.');
            let mut parts = w.split('.');
            let (a, b) = (parts.next().unwrap_or(""), parts.next().unwrap_or(""));
            let numeric = |x: &str| !x.is_empty() && x.len() < 5 && x.chars().all(|c| c.is_ascii_digit());
            if numeric(a) && !b.is_empty() && b.chars().next().is_some_and(|c| c.is_ascii_digit()) && w.chars().all(|c| c.is_ascii_alphanumeric() || c == '.') && w.len() <= 12 {
                if low.contains("version") || low.contains(&lib) || low.contains("ver ") {
                    return Some(w.to_string());
                }
                if i > 0 && fallback.is_none() {
                    fallback = Some(w.to_string());
                }
            }
        }
    }
    fallback
}

/// The class / subsystem a library function name belongs to: `hkpWorld::step` -> hkpWorld, `EVP_CipherInit_ex` -> EVP,
/// `hkBaseObject_classInit` -> hkBaseObject. Auto names (`sub_...`) have none.
pub fn group_of(name: &str) -> Option<String> {
    if name.is_empty() || name.starts_with("sub_") || name.starts_with("loc_") {
        return None;
    }
    let n = name.trim_end_matches('?');
    if let Some((c, _)) = n.rsplit_once("::") {
        return Some(c.to_string());
    }
    let (head, rest) = n.split_once('_')?;
    if head.is_empty() || rest.is_empty() || head.len() > 40 {
        return None;
    }
    Some(head.to_string())
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn hints() {
        assert_eq!(source_hint(["assert path crypto\\evp\\evp_enc.c line 3"]).as_deref(), Some("crypto/evp/evp_enc.c"));
        assert_eq!(source_hint(["3 callers"]), None);
        assert_eq!(version_hint("openssl", ["OpenSSL 1.1.1c  28 May 2019"]).as_deref(), Some("1.1.1c"));
        assert_eq!(version_hint("zlib", ["inflate 1.2.11 Copyright 1995-2017 Mark Adler"]).as_deref(), Some("1.2.11"));
        assert_eq!(group_of("hkpWorld::stepDeltaTime").as_deref(), Some("hkpWorld"));
        assert_eq!(group_of("EVP_CipherInit_ex").as_deref(), Some("EVP"));
        assert_eq!(group_of("sub_1800"), None);
        assert_eq!(group_of("memcpy"), None);
    }
}
