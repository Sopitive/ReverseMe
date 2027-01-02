// tests/dwarf.sh: Rust enums with data, traits and generics
use std::collections::HashMap;
#[derive(Debug, Clone)] pub enum Shape { Empty, Circle(f32), Rect { w: u32, h: u64 }, Named(String) }
pub trait Area { fn area(&self) -> f64; }
impl Area for Shape { #[inline(never)] fn area(&self) -> f64 { match self { Shape::Circle(r) => (*r * *r) as f64, Shape::Rect { w, h } => (*w as u64 * *h) as f64, _ => 0.0 } } }
#[repr(C)] pub struct Plain { pub a: u8, pub b: u32, pub c: [u16; 3], pub p: *const u8 }
#[inline(never)] fn sum(v: &[i32], k: i64) -> i64 { v.iter().map(|x| *x as i64).sum::<i64>() + k }
#[no_mangle] #[inline(never)] pub extern "C" fn plain_b(p: &Plain, n: u32) -> u32 { p.b + n }
fn main() { let n = std::env::args().count(); let s = vec![Shape::Empty, Shape::Circle(2.0), Shape::Rect { w: 3, h: 4 }, Shape::Named("n".into())]; let mut m = HashMap::new(); m.insert(n, s.clone());
    let p = Plain { a: 1, b: n as u32, c: [1, 2, 3], p: std::ptr::null() }; let o: Option<Box<Plain>> = Some(Box::new(p)); println!("{:?} {} {} {}", m, s.iter().map(|x| x.area()).sum::<f64>(), sum(&[1, 2, n as i32], 4), plain_b(o.as_ref().unwrap(), 2)); }
