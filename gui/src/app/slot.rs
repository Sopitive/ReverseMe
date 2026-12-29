//! A value that is loaded in the background: the UI shows each state differently.
use crate::rm::{Cancel, RmError};
use std::time::Instant;

#[derive(Default)]
pub enum Slot<T> {
    #[default]
    Empty,
    Loading { cancel: Cancel, since: Instant },
    Ready(T),
    Failed(RmError),
}

impl<T> Slot<T> {
    pub fn ready(&self) -> Option<&T> {
        if let Slot::Ready(v) = self { Some(v) } else { None }
    }
    pub fn is_empty(&self) -> bool {
        matches!(self, Slot::Empty)
    }
    pub fn is_loading(&self) -> bool {
        matches!(self, Slot::Loading { .. })
    }
    pub fn set(&mut self, r: Result<T, RmError>) {
        *self = match r {
            Ok(v) => Slot::Ready(v),
            Err(e) if e.cancelled => Slot::Empty,
            Err(e) => Slot::Failed(e),
        };
    }
    pub fn start(&mut self, cancel: Cancel) {
        *self = Slot::Loading { cancel, since: Instant::now() };
    }
    pub fn cancel(&mut self) {
        if let Slot::Loading { cancel, .. } = self {
            cancel.cancel();
        }
        if self.is_loading() {
            *self = Slot::Empty;
        }
    }
}
