//! The functions before and after the one on screen, added to its disassembly as you scroll towards them: one list,
//! in address order, with a row where a function starts and one for the bytes between two functions.
use super::disasm::{self, Disasm, Item};
use super::funcs::{Func, ModuleData};
use crate::rm::RmError;

/// Rows one step adds (whole functions), and how many functions at most.
const STEP_ROWS: usize = 600;
const STEP_FNS: usize = 32;
/// More rows than this are not kept: a click on an instruction goes on from there with `KEEP` rows on each side.
const LIMIT: usize = 120_000;
const KEEP: usize = 20_000;

/// What the list needs from outside: a function's `--raw` text, and bytes of the file.
pub struct Source<'a> {
    pub raw: &'a dyn Fn(u64) -> Result<String, RmError>,
    pub bytes: &'a dyn Fn(u64, u64) -> Option<Vec<u8>>,
}

fn note(t: &str) -> Item { Item::Gap { rva: 0, len: 0, text: t.into() } }
fn is_note(i: &Item) -> bool { matches!(i, Item::Gap { len: 0, .. }) }

fn end_of(md: &ModuleData, i: usize) -> u64 {
    let f = &md.funcs[i];
    let next = md.funcs.get(i + 1).map(|n| n.rva).unwrap_or(u64::MAX);
    (f.rva + (f.size as u64).max(1)).min(next)
}

fn between(src: &Source, lo: u64, hi: u64) -> Option<Item> {
    if hi <= lo { return None; }
    let n = hi - lo;
    let pad = if n <= 4096 { (src.bytes)(lo, n).filter(|b| b.len() as u64 == n && [0xCC, 0x90, 0].iter().any(|p| b.iter().all(|x| x == p))) } else { None };
    let s = if n == 1 { "" } else { "s" };
    Some(Item::Gap { rva: lo, len: n, text: if pad.is_some() { format!("{n} byte{s} of padding") } else { format!("{n} byte{s} that belong to no function") } })
}

/// A neighbour's rows: its start, its instructions, and what was not decoded in it.
fn rows_of(md: &ModuleData, f: &Func, end: u64, src: &Source) -> Result<Vec<Item>, RmError> {
    let mut out = vec![Item::Head(f.rva)];
    let text = match (src.raw)(f.rva) {
        Ok(t) => t,
        Err(e) if e.cancelled => return Err(e),
        Err(_) => { out.push(Item::Gap { rva: f.rva, len: end - f.rva, text: format!("{} bytes that could not be disassembled", end - f.rva) }); return Ok(out); }
    };
    let hole = |lo: u64, hi: u64| Item::Gap { rva: lo, len: hi - lo, text: format!("{} bytes not reached by the code (a jump table, data or padding)", hi - lo) };
    let mut next = Some(f.rva);   // None: the listing cut the last instruction's bytes short, its length is not known
    let mut label: Option<Item> = None;
    for it in disasm::parse_items(&text, f.rva, md.image_base) {
        match it {
            Item::Label(_, r) => if r >= f.rva && r < end { label = Some(it); },
            Item::Insn(ref x) => {
                if x.rva < f.rva || x.rva >= end { label = None; continue; }   // a part of it that lies elsewhere
                if let Some(n) = next { if x.rva > n { out.push(hole(n, x.rva)); } }
                next = (!x.bytes.ends_with("..")).then(|| x.rva + x.bytes.split_whitespace().count() as u64);
                out.extend(label.take());
                out.push(it);
            }
            _ => {}
        }
    }
    if let Some(n) = next { if n < end { out.push(hole(n, end)); } }
    Ok(out)
}

/// `doc` with the functions before (`up`) or after it. The second value: how many rows came in front of the old ones.
pub fn grow(doc: &Disasm, md: &ModuleData, up: bool, src: &Source) -> Result<(Disasm, usize), RmError> {
    let base = md.image_base;
    let (Some(a), Some(b)) = (md.index_of(doc.first), md.index_of(doc.last)) else {
        let mut d = doc.clone(); d.at_start = true; d.at_end = true; return Ok((d, 0));
    };
    if up {
        let mut parts: Vec<Vec<Item>> = vec![];
        let (mut i, mut rows) = (a, 0);
        while i > 0 && rows < STEP_ROWS && parts.len() < STEP_FNS {
            i -= 1;
            let end = end_of(md, i);
            let mut v = rows_of(md, &md.funcs[i], end, src)?;
            v.extend(between(src, end, md.funcs[i + 1].rva));
            rows += v.len();
            parts.push(v);
        }
        let mut items: Vec<Item> = parts.into_iter().rev().flatten().collect();
        if !matches!(doc.items.first(), Some(Item::Head(_))) { items.push(Item::Head(doc.first)); }
        let full = i > 0 && doc.items.len() + items.len() > LIMIT;
        if full { items.insert(0, note("Click an instruction to scroll on from it")); }
        let k = items.len();
        let mut d = Disasm::from_items(items, base);
        d.append(doc);
        d.own = doc.own.start + k..doc.own.end + k;
        (d.start_rva, d.size, d.header, d.signature) = (doc.start_rva, doc.size, doc.header.clone(), doc.signature.clone());
        (d.first, d.last, d.lanes) = (md.funcs[i].rva, doc.last, doc.lanes);
        (d.at_start, d.at_end) = (i == 0 || full, doc.at_end);
        return Ok((d, k));
    }
    let (mut j, mut items, mut n) = (b, vec![], 0);
    while j + 1 < md.funcs.len() && items.len() < STEP_ROWS && n < STEP_FNS {
        items.extend(between(src, end_of(md, j), md.funcs[j + 1].rva));
        j += 1; n += 1;
        items.extend(rows_of(md, &md.funcs[j], end_of(md, j), src)?);
    }
    let end = j + 1 >= md.funcs.len();
    let full = !end && doc.items.len() + items.len() > LIMIT;
    if full { items.push(note("Click an instruction to scroll on from it")); }
    let mut d = doc.clone();
    d.append(&Disasm::from_items(items, base));
    d.last = md.funcs[j].rva;
    d.at_end = end || full;
    Ok((d, 0))
}

/// The same list as seen from another function in it. The second value: how many rows were dropped in front.
pub fn enter(doc: &Disasm, md: &ModuleData, rva: u64) -> Option<(Disasm, usize)> {
    let head = doc.items.iter().position(|i| matches!(i, Item::Head(r) if *r == rva))?;
    let f = md.find(rva)?;
    let is_head = |i: &Item| matches!(i, Item::Head(_));
    let mut end = doc.items[head + 1..].iter().position(|i| is_head(i) || is_note(i)).map_or(doc.items.len(), |n| head + 1 + n);
    let fend = f.rva + f.size as u64;
    while end > head + 1 && matches!(&doc.items[end - 1], Item::Gap { rva, .. } if *rva >= fend) { end -= 1; }
    let (mut lo, mut hi) = (0, doc.items.len());
    while lo < hi && is_note(&doc.items[lo]) { lo += 1; }
    while hi > lo && is_note(&doc.items[hi - 1]) { hi -= 1; }
    if head > lo + KEEP { lo = (lo..=head - KEEP).rev().find(|&i| is_head(&doc.items[i])).unwrap_or(lo); }
    if hi > end + KEEP {
        if let Some(h) = (end + KEEP..hi).find(|&i| is_head(&doc.items[i])) {
            hi = h;
            // the bytes before the next function come again with it
            if matches!(&doc.items[hi - 1], Item::Gap { rva, .. } if md.containing(*rva).is_none()) { hi -= 1; }
        }
    }
    let head_of = |mut it: Box<dyn Iterator<Item = &Item> + '_>| it.find_map(|i| if let Item::Head(r) = i { Some(*r) } else { None });
    // without a start row in front the list begins with the function it was opened for
    let first = if matches!(doc.items.get(lo), Some(Item::Head(_))) { head_of(Box::new(doc.items[lo..hi].iter()))? } else { doc.first };
    let last = head_of(Box::new(doc.items[lo..hi].iter().rev()))?;
    let mut d = if (lo, hi) == (0, doc.items.len()) { doc.clone() } else { Disasm::from_items(doc.items[lo..hi].to_vec(), md.image_base) };
    d.own = head + 1 - lo..end - lo;
    (d.start_rva, d.size, d.first, d.last) = (rva, f.size as u64, first, last);
    (d.at_start, d.at_end) = (false, false);
    d.lanes = d.lanes_in(d.own.clone());
    Some((d, lo))
}

#[cfg(test)]
mod tests {
    use super::*;
    const B: u64 = 0x180000000;
    fn md(n: u64) -> ModuleData {
        let mut m = ModuleData { name: "m".into(), image_base: B, image_size: 0x100000, ..Default::default() };
        for i in 0..n { m.funcs.push(Func { rva: 0x1000 + i * 0x10, size: 6, name: format!("f{i}"), named: true, fan_in: 0, lib: 0 }); }
        m
    }
    /// jmp to the ret; two bytes never reached; a label and the ret
    fn raw(r: u64) -> Result<String, RmError> {
        Ok(format!("// x\nint f()\n{{\n\nloc_a:   // +0x0\n  +0x0000  90   nop\n  +0x0001  eb 02   jmp 0x{:x}\n\nloc_b:   // +0x5\n  +0x0005  c3   ret\n}}\n", B + r + 5))
    }
    fn src<'a>() -> Source<'a> { Source { raw: &raw, bytes: &|_, n| Some(vec![0xCC; n as usize]) } }
    fn own(d: &Disasm) -> Vec<u64> { d.items[d.own.clone()].iter().filter_map(|i| if let Item::Insn(x) = i { Some(x.rva) } else { None }).collect() }
    fn sound(d: &Disasm) {
        let v: Vec<u64> = d.insns().map(|x| x.rva).collect();
        assert!(v.windows(2).all(|w| w[0] < w[1]), "in address order, none twice: {v:X?}");
        for (i, it) in d.items.iter().enumerate() {
            if let Item::Insn(x) = it {
                assert_eq!(d.by_rva[&x.rva], i);
                if x.mnem == "jmp" { assert!(matches!(&d.items[x.local_to.unwrap()], Item::Label(n, r) if n == "loc_b" && *r == x.rva + 4)); }
            }
        }
        assert!(d.arrows.iter().all(|&(a, b, _)| matches!(&d.items[a], Item::Insn(x) if x.local_to == Some(b)) && d.incoming[&b] == 1));
        assert_eq!(d.arrows.len(), d.insns().filter(|x| x.mnem == "jmp").count());
    }

    #[test]
    fn grows_both_ways_to_the_ends() {
        let m = md(100);
        let mut d = disasm::parse(&raw(0x1320).unwrap(), 0x1320, 6, B);
        assert_eq!((d.first, d.last, d.own.clone()), (0x1320, 0x1320, 0..5));
        let (e, k) = grow(&d, &m, true, &src()).unwrap();
        assert_eq!(e.own, k..k + 5);
        assert!(matches!(e.items[k - 1], Item::Head(0x1320)) && matches!(&e.items[k - 2], Item::Gap { rva: 0x1316, len: 10, text } if text.contains("padding")));
        sound(&e);
        d = e;
        for _ in 0..20 { for up in [true, false] { if !(if up { d.at_start } else { d.at_end }) { d = grow(&d, &m, up, &src()).unwrap().0; sound(&d); } } }
        assert!(d.at_start && d.at_end);
        assert_eq!(d.insns().count(), 300);
        assert_eq!(own(&d), [0x1320, 0x1321, 0x1325]);
        assert_eq!(d.items.iter().filter(|i| matches!(i, Item::Gap { len: 2, .. })).count(), 99, "the two bytes no code reaches, in every neighbour");
    }

    #[test]
    fn another_function_of_the_list_becomes_the_own_one() {
        let m = md(100);
        let d = disasm::parse(&raw(0x1320).unwrap(), 0x1320, 6, B);
        let d = grow(&d, &m, false, &src()).unwrap().0;
        let (e, cut) = enter(&d, &m, 0x1350).unwrap();
        assert_eq!((cut, own(&e), e.first), (0, vec![0x1350, 0x1351, 0x1355], 0x1320));
        // and grows on in both directions from there
        let (e, _) = grow(&e, &m, true, &src()).unwrap();
        let (e, _) = grow(&e, &m, false, &src()).unwrap();
        sound(&e);
        assert_eq!(own(&e), [0x1350, 0x1351, 0x1355]);
        assert!(enter(&d, &m, 0x1000).is_none(), "not in the list");
    }

    #[test]
    fn a_long_list_is_cut_around_the_entered_function() {
        let m = md(30_000);
        let mut d = disasm::parse(&raw(0x1000).unwrap(), 0x1000, 6, B);
        // one big step instead of hundreds
        let items: Vec<Item> = (1..14_000).flat_map(|i| { let mut v = vec![Item::Gap { rva: 0x1006 + (i - 1) * 16, len: 10, text: "10 bytes of padding".into() }]; v.extend(rows_of(&m, &m.funcs[i as usize], end_of(&m, i as usize), &src()).unwrap()); v }).collect();
        d.append(&Disasm::from_items(items, B)); d.last = m.funcs[13_999].rva;
        while !d.at_end { d = grow(&d, &m, false, &src()).unwrap().0; }
        assert!(d.items.len() > LIMIT && is_note(d.items.last().unwrap()));
        let at = m.funcs[10_000].rva;
        let (e, cut) = enter(&d, &m, at).unwrap();
        assert!(cut > 0 && e.items.len() < 2 * KEEP + 100 && !e.items.iter().any(is_note), "{} {}", cut, e.items.len());
        assert!(matches!((&d.items[cut + e.own.start], &e.items[e.own.start]), (Item::Label(_, a), Item::Label(_, b)) if a == b));
        let e = grow(&e, &m, true, &src()).unwrap().0;
        let e = grow(&e, &m, false, &src()).unwrap().0;
        sound(&e);
        assert!(e.items.windows(2).all(|w| !matches!((&w[0], &w[1]), (Item::Gap { rva: a, .. }, Item::Gap { rva: b, .. }) if a == b)));
    }
}
