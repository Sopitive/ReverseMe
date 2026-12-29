//! Browser-like back/forward history of visited functions.
#[derive(Clone, Debug, Default)]
pub struct History {
    stack: Vec<u64>,
    pos: usize,
}

impl History {
    pub fn push(&mut self, rva: u64) {
        if self.stack.get(self.pos) == Some(&rva) {
            return;
        }
        if !self.stack.is_empty() {
            self.stack.truncate(self.pos + 1);
        }
        self.stack.push(rva);
        self.pos = self.stack.len() - 1;
        if self.stack.len() > 500 {
            self.stack.remove(0);
            self.pos -= 1;
        }
    }
    pub fn can_back(&self) -> bool {
        self.pos > 0
    }
    pub fn can_forward(&self) -> bool {
        self.pos + 1 < self.stack.len()
    }
    pub fn back(&mut self) -> Option<u64> {
        self.can_back().then(|| {
            self.pos -= 1;
            self.stack[self.pos]
        })
    }
    pub fn forward(&mut self) -> Option<u64> {
        self.can_forward().then(|| {
            self.pos += 1;
            self.stack[self.pos]
        })
    }
    pub fn current(&self) -> Option<u64> {
        self.stack.get(self.pos).copied()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn back_forward() {
        let mut h = History::default();
        h.push(1);
        h.push(2);
        h.push(3);
        assert_eq!(h.back(), Some(2));
        assert_eq!(h.back(), Some(1));
        assert_eq!(h.back(), None);
        assert_eq!(h.forward(), Some(2));
        h.push(9); // drops 3
        assert!(!h.can_forward());
        assert_eq!(h.back(), Some(2));
    }
}
