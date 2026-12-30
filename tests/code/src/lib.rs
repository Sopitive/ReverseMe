//! lib.rs -- Rust fixture
pub const MAX_ITEMS: usize = 32;

pub struct Inventory { items: Vec<u32> }

impl Inventory {
    pub fn new() -> Self { Inventory { items: Vec::new() } }
    pub fn add(&mut self, id: u32) -> bool {
        if self.items.len() >= MAX_ITEMS { return false; }
        self.items.push(id);
        true
    }
}

pub trait Describe { fn describe(&self) -> String; }

impl Describe for Inventory {
    fn describe(&self) -> String { format!("{} items", self.items.len()) }
}

pub fn free_function_rust(x: i32) -> i32 { x + 1 }
