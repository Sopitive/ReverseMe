//! One local dump analyzer process per GUI session. It emits one JSON report per dump.
use super::core::Core;
use serde_json::Value;
use std::io::{BufRead, BufReader};
use std::path::PathBuf;
use std::process::{Child, Command, Stdio};
use std::sync::mpsc::{self, Receiver};

struct Worker {
    tab: Option<u64>, // None for the folder watcher
    child: Child,
    events: Receiver<String>,
}
impl Drop for Worker {
    fn drop(&mut self) {
        let _ = self.child.kill();
        let _ = self.child.wait();
    }
}

#[derive(Default)]
pub struct CrashWatch {
    workers: Vec<Worker>,
    next_id: u64,
    pub tabs: Vec<(u64, Value)>,
    pub active: Option<u64>,
    pub latest_watched: Option<Value>,
    pub cases: Option<PathBuf>,
    pub modules: Option<PathBuf>,
}

impl CrashWatch {
    pub fn open(&mut self, report: Value) -> u64 {
        self.next_id += 1;
        self.active = Some(self.next_id);
        self.tabs.push((self.next_id, report));
        self.next_id
    }

    pub fn close(&mut self, id: u64) {
        self.tabs.retain(|(key, _)| *key != id);
        self.workers.retain(|w| w.tab != Some(id));
        if self.active == Some(id) { self.active = None; }
    }
}

impl Core {
    pub fn crash_running(&self) -> bool { self.crash_watch.workers.iter().any(|w| w.tab.is_none()) }

    pub fn stop_crash_watch(&mut self) {
        self.crash_watch.workers.retain(|w| w.tab.is_some());
    }

    fn crash_event(&mut self, tab: Option<u64>, value: Value) {
        if let Some(id) = tab {
            if let Some((_, report)) = self.crash_watch.tabs.iter_mut().find(|(key, _)| *key == id) {
                let path = report["dump"].clone();
                *report = value;
                if report["dump"].is_null() { report["dump"] = path; }
            }
        } else {
            let msg = value["notification"].as_str().or(value["summary"].as_str())
                .or(value["error"].as_str()).unwrap_or("Crash analyzer stopped");
            let name = value["dump"].as_str().map(crate::util::file_name).unwrap_or_default();
            let text = if name.is_empty() { msg.to_owned() } else { format!("{name}: {msg}") };
            self.log.push(text.clone());
            self.toast(text);
            self.crash_watch.latest_watched = Some(value);
        }
    }

    pub fn launch_crash(&mut self, path: PathBuf, watch: bool, ctx: &egui::Context) {
        let tab = if watch { None } else {
            Some(self.crash_watch.open(serde_json::json!({"dump":path,"pending":true})))
        };
        let Some(be) = self.jobs.be.as_ref() else {
            self.crash_event(tab, serde_json::json!({"error":"Select the ReverseMe executable in Settings first"}));
            return;
        };
        let mut cmd = Command::new(if cfg!(windows) { "python" } else { "python3" });
        crate::rm::proc::configure(&mut cmd, &be.env);
        cmd.args(["-u", "-c", include_str!("../../../tools/crash/describe.py"), "--rm"])
            .arg(&be.env.exe).arg(if watch { "--watch" } else { "--dump" }).arg(&path)
            .stdout(Stdio::piped()).stderr(Stdio::piped());
        if let Some(dir) = &self.crash_watch.modules { cmd.arg("--modules").arg(dir); }
        if watch && cfg!(target_os = "linux") { cmd.arg("--notify"); }
        if let Some(cases) = &self.crash_watch.cases { cmd.arg("--cases").arg(cases); }
        match cmd.spawn() {
            Err(e) => self.crash_event(tab, serde_json::json!({"error":format!("Could not start the Python 3 dump analyzer: {e}")})),
            Ok(mut child) => {
                let (tx, events) = mpsc::channel();
                let stdout = child.stdout.take().unwrap();
                let stderr = child.stderr.take().unwrap();
                let repaint = ctx.clone();
                let errors = tx.clone();
                std::thread::spawn(move || {
                    for msg in BufReader::new(stderr).lines().map_while(Result::ok) {
                        if errors.send(serde_json::json!({"error":msg}).to_string()).is_err() { break; }
                        repaint.request_repaint();
                    }
                });
                let repaint = ctx.clone();
                std::thread::spawn(move || {
                    for msg in BufReader::new(stdout).lines().map_while(Result::ok) {
                        if tx.send(msg).is_err() { break; }
                        repaint.request_repaint();
                    }
                });
                self.crash_watch.workers.push(Worker { tab, child, events });
            }
        }
    }

    pub fn poll_crashes(&mut self, ctx: &egui::Context) {
        let mut received = vec![];
        self.crash_watch.workers.retain(|worker| loop {
            match worker.events.try_recv() {
                Ok(text) => {
                    let value = serde_json::from_str(&text).unwrap_or_else(|e| serde_json::json!({"error":format!("Unreadable crash report: {e}")}));
                    received.push((worker.tab, value));
                }
                Err(mpsc::TryRecvError::Empty) => return true,
                Err(mpsc::TryRecvError::Disconnected) => return false,
            }
        });
        for (tab, value) in received { self.crash_event(tab, value); }
        for (id, report) in &mut self.crash_watch.tabs {
            if report["pending"] == true && !self.crash_watch.workers.iter().any(|w| w.tab == Some(*id)) {
                report["pending"] = false.into();
                report["error"] = "The analyzer exited before it returned a report.".into();
            }
        }
        if !self.crash_watch.workers.is_empty() { ctx.request_repaint_after(std::time::Duration::from_secs(1)); }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::headless::shots::Harness;

    #[test]
    fn manual_and_watched_results_have_distinct_destinations() {
        let mut h = Harness::new(std::env::temp_dir().join("rm-crash-tab-test"), Default::default(), (900, 600));
        h.core.jobs.be = None;
        h.core.toasts.clear();
        h.core.launch_crash("first.dmp".into(), false, &h.ctx);
        let tab = h.core.crash_watch.active.unwrap();
        assert!(h.core.crash_watch.tabs[0].1["error"].is_string());
        h.core.crash_event(Some(tab), serde_json::json!({"summary":"Manual result"}));
        assert!(h.core.toasts.is_empty());
        h.core.crash_event(None, serde_json::json!({"dump":"second.dmp", "notification":"Watched result"}));
        assert_eq!(h.core.toasts.len(), 1);
        assert_eq!(h.core.crash_watch.active, Some(tab));
        assert_eq!(h.core.crash_watch.tabs[0].1["summary"], "Manual result");
        assert_eq!(h.core.crash_watch.latest_watched.as_ref().unwrap()["dump"], "second.dmp");
        h.frame();
        h.core.crash_watch.close(tab);
        assert!(h.core.crash_watch.active.is_none());
    }
}
