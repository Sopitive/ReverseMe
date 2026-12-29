//! Cheat Engine tables (.CT): import into the address list (entries, pointers with offsets, groups, auto-assembler
//! scripts) and export back. What this app does not run (a table's Lua script, custom types) is kept and reported.
//!
//! CE writes a pointer as <Address> plus <Offsets>, the offsets listed last-applied first: address [[[A]+o1]+o2]+o3 is
//! stored as <Offset>o3</Offset><Offset>o2</Offset><Offset>o1</Offset>.
use super::app::Entry;

#[derive(Default)]
pub struct CtTable { pub entries: Vec<Entry>, pub lua: String, pub notes: Vec<String> }

fn ty_from_ce(v: &str, unicode: bool) -> Option<&'static str> {
    Some(match v {
        "Byte" => "byte", "2 Bytes" => "2bytes", "4 Bytes" => "4bytes", "8 Bytes" => "8bytes", "Float" => "float", "Double" => "double",
        "String" => if unicode { "wstring" } else { "string" }, "Array of byte" => "aob",
        _ => return None,
    })
}
fn ty_to_ce(t: &str) -> &'static str {
    match t { "byte" => "Byte", "2bytes" => "2 Bytes", "8bytes" => "8 Bytes", "float" => "Float", "double" => "Double", "string" | "wstring" => "String", "aob" => "Array of byte", _ => "4 Bytes" }
}

fn child_text<'a>(n: roxmltree::Node<'a, 'a>, name: &str) -> Option<String> {
    n.children().find(|c| c.has_tag_name(name)).map(|c| c.text().unwrap_or("").to_string())
}

/// A CE address and its offsets as one expression of this app ([[A]+o1]+o2).
pub fn pointer_expr(addr: &str, offsets_last_first: &[String]) -> String {
    let mut e = addr.trim().to_string();
    for o in offsets_last_first.iter().rev() {
        let o = o.trim();
        let o = if o.is_empty() { "0" } else { o };
        e = if o.starts_with('-') { format!("[{e}]{o}") } else { format!("[{e}]+{o}") };
    }
    e
}

pub fn parse(xml: &str) -> Result<CtTable, String> {
    let doc = roxmltree::Document::parse(xml).map_err(|e| format!("not a Cheat Engine table (XML): {e}"))?;
    let root = doc.root_element();
    if !root.has_tag_name("CheatTable") { return Err("not a Cheat Engine table: the root is not <CheatTable>".into()); }
    let mut t = CtTable::default();
    if let Some(l) = child_text(root, "LuaScript") { if !l.trim().is_empty() { t.lua = l; t.notes.push("the table has a Lua script: kept (and exported again), not run -- this app has no Lua".into()); } }
    let mut unknown = 0;
    fn walk(n: roxmltree::Node, depth: u8, t: &mut CtTable, unknown: &mut usize) {
        for ce in n.children().filter(|c| c.has_tag_name("CheatEntry")) {
            let desc = child_text(ce, "Description").unwrap_or_default().trim().trim_matches('"').to_string();
            let vt = child_text(ce, "VariableType").unwrap_or_default();
            let group_header = child_text(ce, "GroupHeader").map(|g| g.trim() == "1").unwrap_or(false);
            let unicode = child_text(ce, "Unicode").map(|u| u.trim() == "1").unwrap_or(false);
            let hex = child_text(ce, "ShowAsHex").map(|u| u.trim() == "1").unwrap_or(false);
            let children = ce.children().find(|c| c.has_tag_name("CheatEntries"));
            let mut e = Entry { description: if desc.is_empty() { "No description".into() } else { desc }, depth, hex, ..Default::default() };
            if vt == "Auto Assembler Script" {
                e.ty = "script".into();
                e.script = child_text(ce, "AssemblerScript").unwrap_or_default();
                if e.script.trim().is_empty() { e.script = "[ENABLE]\n\n[DISABLE]\n".into(); }
            } else if group_header || (vt.is_empty() && children.is_some()) {
                e.group = true; e.ty = "group".into();
            } else {
                let addr = child_text(ce, "Address").unwrap_or_default();
                let offs: Vec<String> = ce.children().find(|c| c.has_tag_name("Offsets"))
                    .map(|o| o.children().filter(|x| x.has_tag_name("Offset")).map(|x| x.text().unwrap_or("0").to_string()).collect()).unwrap_or_default();
                e.addr = pointer_expr(&addr, &offs);
                match ty_from_ce(&vt, unicode) {
                    Some(k) => e.ty = k.into(),
                    None => { e.ty = "4bytes".into(); *unknown += 1; e.description = format!("{} [CE type {vt}]", e.description); }
                }
                let len = child_text(ce, if e.ty == "aob" { "ByteLength" } else { "Length" }).and_then(|l| l.trim().parse::<u32>().ok()).unwrap_or(0);
                e.len = len;
            }
            t.entries.push(e);
            if let Some(ch) = children { walk(ch, depth.saturating_add(1), t, unknown); }
        }
    }
    let entries = root.children().find(|c| c.has_tag_name("CheatEntries"));
    if let Some(ce) = entries { walk(ce, 0, &mut t, &mut unknown); }
    if unknown > 0 { t.notes.push(format!("{unknown} entr(ies) with a type this app does not have (custom / binary): read as 4 Bytes, marked in the description")); }
    if t.entries.is_empty() && t.lua.is_empty() { return Err("the table has no entries".into()); }
    Ok(t)
}

fn esc(s: &str) -> String { s.replace('&', "&amp;").replace('<', "&lt;").replace('>', "&gt;").replace('"', "&quot;") }

/// The address list (and a kept Lua script) as a Cheat Engine table. A pointer expression of this app is written as
/// CE's address + offsets when it has that shape ([[A]+o1]+o2), else as the address as written.
pub fn export(entries: &[Entry], lua: &str) -> String {
    let mut o = String::from("<?xml version=\"1.0\" encoding=\"utf-8\"?>\n<CheatTable CheatEngineTableVersion=\"45\">\n  <CheatEntries>\n");
    let mut id = 0;
    let mut stack: Vec<u8> = vec![];   // open groups' depths
    let pad = |d: usize| "  ".repeat(d + 2);
    for (i, e) in entries.iter().enumerate() {
        while let Some(&d) = stack.last() { if e.depth <= d { stack.pop(); let p = pad(stack.len() * 2 + 1); o += &format!("{p}  </CheatEntries>\n{p}</CheatEntry>\n"); } else { break; } }
        let p = pad(stack.len() * 2);
        o += &format!("{p}<CheatEntry>\n{p}  <ID>{id}</ID>\n{p}  <Description>\"{}\"</Description>\n", esc(&e.description));
        id += 1;
        if e.group {
            o += &format!("{p}  <GroupHeader>1</GroupHeader>\n");
        } else if e.is_script() {
            o += &format!("{p}  <VariableType>Auto Assembler Script</VariableType>\n{p}  <AssemblerScript>{}</AssemblerScript>\n", esc(&e.script));
        } else {
            if e.hex { o += &format!("{p}  <ShowAsHex>1</ShowAsHex>\n"); }
            o += &format!("{p}  <VariableType>{}</VariableType>\n", ty_to_ce(&e.ty));
            if e.ty == "string" || e.ty == "wstring" { o += &format!("{p}  <Length>{}</Length>\n{p}  <Unicode>{}</Unicode>\n", e.len.max(1), if e.ty == "wstring" { 1 } else { 0 }); }
            if e.ty == "aob" { o += &format!("{p}  <ByteLength>{}</ByteLength>\n", e.len.max(1)); }
            let (base, offs) = split_pointer(&e.addr);
            o += &format!("{p}  <Address>{}</Address>\n", esc(&base));
            if !offs.is_empty() {
                o += &format!("{p}  <Offsets>\n");
                for off in offs.iter().rev() { o += &format!("{p}    <Offset>{}</Offset>\n", esc(off)); }
                o += &format!("{p}  </Offsets>\n");
            }
        }
        let has_children = entries.get(i + 1).map(|n| n.depth > e.depth).unwrap_or(false);
        if has_children { o += &format!("{p}  <CheatEntries>\n"); stack.push(e.depth); } else { o += &format!("{p}</CheatEntry>\n"); }
    }
    while !stack.is_empty() { stack.pop(); let p = pad(stack.len() * 2 + 1); o += &format!("{p}  </CheatEntries>\n{p}</CheatEntry>\n"); }
    o += "  </CheatEntries>\n";
    if !lua.trim().is_empty() { o += &format!("  <LuaScript>{}</LuaScript>\n", esc(lua)); }
    o += "</CheatTable>\n";
    o
}

/// "[[A]+o1]+o2" -> ("A", ["o1", "o2"]) when the expression is exactly that shape; else (expr, []).
pub fn split_pointer(expr: &str) -> (String, Vec<String>) {
    let mut e = expr.trim().to_string();
    let mut offs = vec![];
    loop {
        if !e.starts_with('[') { break; }
        // the matching ] of the leading [
        let mut depth = 0; let mut close = None;
        for (i, c) in e.char_indices() { if c == '[' { depth += 1; } else if c == ']' { depth -= 1; if depth == 0 { close = Some(i); break; } } }
        let Some(c) = close else { break };
        let rest = e[c + 1..].trim();
        let off = if rest.is_empty() { "0".to_string() } else if let Some(x) = rest.strip_prefix('+') { x.trim().to_string() } else if rest.starts_with('-') { rest.to_string() } else { break };
        if off.contains('[') || off.contains(']') { break; }
        offs.push(off);
        e = e[1..c].to_string();
    }
    if offs.is_empty() { return (expr.trim().to_string(), vec![]); }
    offs.reverse();
    (e, offs)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn pointers_round_trip() {
        let offs = vec!["10".to_string(), "8".to_string()];   // CE order: last applied first
        let e = pointer_expr("game.exe+1234", &offs);
        assert_eq!(e, "[[game.exe+1234]+8]+10");
        let (b, o) = split_pointer(&e);
        assert_eq!(b, "game.exe+1234");
        assert_eq!(o, vec!["8".to_string(), "10".to_string()]);
        assert_eq!(split_pointer("game.exe+10"), ("game.exe+10".to_string(), vec![]));
    }
    #[test]
    fn parse_and_export() {
        let xml = r#"<?xml version="1.0"?><CheatTable><CheatEntries>
          <CheatEntry><ID>0</ID><Description>"Player"</Description><GroupHeader>1</GroupHeader><CheatEntries>
            <CheatEntry><ID>1</ID><Description>"Health"</Description><VariableType>Float</VariableType><Address>game.exe+100</Address><Offsets><Offset>1C</Offset><Offset>48</Offset></Offsets></CheatEntry>
            <CheatEntry><ID>2</ID><Description>"God mode"</Description><VariableType>Auto Assembler Script</VariableType><AssemblerScript>[ENABLE]
nop
[DISABLE]
</AssemblerScript></CheatEntry>
          </CheatEntries></CheatEntry>
          <CheatEntry><ID>3</ID><Description>"Name"</Description><VariableType>String</VariableType><Length>16</Length><Unicode>1</Unicode><Address>12345678</Address></CheatEntry>
        </CheatEntries><LuaScript>print(1)</LuaScript></CheatTable>"#;
        let t = parse(xml).unwrap();
        assert_eq!(t.entries.len(), 4);
        assert!(t.entries[0].group && t.entries[0].depth == 0);
        assert_eq!(t.entries[1].addr, "[[game.exe+100]+48]+1C");
        assert_eq!((t.entries[1].ty.as_str(), t.entries[1].depth), ("float", 1));
        assert!(t.entries[2].is_script() && t.entries[2].script.contains("nop"));
        assert_eq!((t.entries[3].ty.as_str(), t.entries[3].len, t.entries[3].depth), ("wstring", 16, 0));
        assert_eq!(t.lua, "print(1)");
        let back = parse(&export(&t.entries, &t.lua)).unwrap();
        assert_eq!(back.entries.len(), 4);
        assert_eq!(back.entries[1].addr, t.entries[1].addr);
        assert_eq!(back.entries[1].depth, 1);
        assert!(back.entries[2].is_script());
        assert_eq!(back.lua, "print(1)");
    }
}
