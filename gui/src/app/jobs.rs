//! Runs backend work on worker threads and hands results back to the UI thread.
use super::core::Core;
use crate::rm::{Backend, Cancel, RmError};
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::mpsc::Sender;
use std::sync::{Arc, Mutex};
use std::time::Instant;

pub type UiTask = Box<dyn FnOnce(&mut Core) + Send>;

#[derive(Clone)]
pub struct ActiveJob {
    pub id: u64,
    pub label: String,
    pub cancel: Cancel,
    pub since: Instant,
}

#[derive(Clone)]
pub struct Jobs {
    tx: Sender<UiTask>,
    ctx: egui::Context,
    pub be: Option<Arc<Backend>>,
    pub active: Arc<Mutex<Vec<ActiveJob>>>,
    next: Arc<AtomicU64>,
}

impl Jobs {
    pub fn new(tx: Sender<UiTask>, ctx: egui::Context, be: Option<Arc<Backend>>) -> Jobs {
        Jobs { tx, ctx, be, active: Arc::new(Mutex::new(vec![])), next: Arc::new(AtomicU64::new(1)) }
    }

    /// Run `work` off-thread; `done` runs on the UI thread with its result. Returns the cancel handle.
    pub fn spawn<T: Send + 'static>(
        &self,
        label: impl Into<String>,
        work: impl FnOnce(&Backend, &Cancel) -> Result<T, RmError> + Send + 'static,
        done: impl FnOnce(&mut Core, Result<T, RmError>) + Send + 'static,
    ) -> Cancel {
        let cancel = Cancel::new();
        let Some(be) = self.be.clone() else {
            let c = cancel.clone();
            let e = RmError::new("(none)", "ReverseMe command line not found. Set its location in Settings.");
            let _ = self.tx.send(Box::new(move |core| done(core, Err(e))));
            return c;
        };
        let id = self.next.fetch_add(1, Ordering::SeqCst);
        let job = ActiveJob { id, label: label.into(), cancel: cancel.clone(), since: Instant::now() };
        self.active.lock().unwrap().push(job);
        let (tx, ctx, active, c2) = (self.tx.clone(), self.ctx.clone(), self.active.clone(), cancel.clone());
        std::thread::spawn(move || {
            let r = work(&be, &c2);
            active.lock().unwrap().retain(|j| j.id != id);
            let _ = tx.send(Box::new(move |core| done(core, r)));
            ctx.request_repaint();
        });
        cancel
    }

    /// Something for the window's own thread, from any other.
    pub fn post(&self, f: impl FnOnce(&mut Core) + Send + 'static) {
        if self.tx.send(Box::new(f)).is_ok() { self.ctx.request_repaint(); }
    }

    pub fn busy(&self) -> Vec<ActiveJob> {
        self.active.lock().unwrap().clone()
    }

    pub fn cancel_all(&self) {
        for j in self.active.lock().unwrap().iter() {
            j.cancel.cancel();
        }
    }
}
