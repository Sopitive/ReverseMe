//! Team menu: share the open module's names, comments and number formats through the team's self-hosted
//! `team-server` (the command line does the sync: `reverseme team <module> sync`, src/TeamVerb.h). Connect once with
//! the token the server's administrator gave you; then Sync now, or let it sync every minute while a module is open.
//! Drawn in `ui/team.rs`.
use super::core::Core;
use crate::rm::RmError;
use std::time::{Duration, Instant};

#[derive(Clone, Debug, Default, PartialEq)]
pub struct TeamStatus {
    pub server: String,
    pub user: String,
    pub role: String,
    pub reachable: bool,
    pub error: String,
}

#[derive(Clone, Debug)]
pub enum TeamAct {
    ShowConnect,
    Connect,
    CloseConnect,
    Sync,
    Who,
    ToggleAuto,
}

pub struct TeamState {
    pub connect_open: bool,
    pub server: String,
    pub token: String,
    /// `team status --json`; None = not connected (or not read yet).
    pub status: Option<TeamStatus>,
    pub busy: bool,
    pub message: String,
    pub message_bad: bool,
    pub auto: bool,
    pub last_sync: Option<Instant>,
    pub last_summary: String,
    pub online: Vec<String>,
}

impl Default for TeamState {
    fn default() -> Self {
        TeamState { connect_open: false, server: String::new(), token: String::new(), status: None, busy: false, message: String::new(),
                    message_bad: false, auto: true, last_sync: None, last_summary: String::new(), online: vec![] }
    }
}

/// `team status --json` (pure: tested below).
pub fn parse_status(json: &str) -> Option<TeamStatus> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).ok()?;
    let s = |k: &str| v.get(k).and_then(|x| x.as_str()).unwrap_or("").to_string();
    Some(TeamStatus { server: s("server"), user: s("user"), role: s("role"), reachable: v.get("reachable").and_then(|x| x.as_bool()).unwrap_or(false), error: s("error") })
}

/// `team <m> sync --json` -> (received from others, a one-line summary)
pub fn parse_sync(json: &str) -> Result<(u64, String), String> {
    let v: serde_json::Value = serde_json::from_str(json.trim()).map_err(|e| format!("team sync: unexpected output ({e})"))?;
    let n = |k: &str| v.get(k).and_then(|x| x.as_u64()).unwrap_or(0);
    let from: Vec<String> = v.get("from").and_then(|x| x.as_object()).map(|o| o.iter().map(|(a, c)| format!("{a} {}", c.as_u64().unwrap_or(0))).collect()).unwrap_or_default();
    let mut s = format!("sent {}, received {}", n("pushed"), n("pulled"));
    if !from.is_empty() { s += &format!(" ({})", from.join(", ")); }
    if v.get("viewer").and_then(|x| x.as_bool()).unwrap_or(false) { s += "; viewer: your changes stay local"; }
    Ok((n("pulled"), s))
}

impl Core {
    pub fn load_team(&mut self) {
        self.jobs.spawn("Checking the team server", |be, c| {
            let (out, code) = be.cli_status(&["team", "status", "--json"], c)?;
            Ok((out, code))
        }, |core, r: Result<(String, i32), RmError>| {
            core.team.status = r.ok().and_then(|(o, _)| parse_status(&o)).filter(|s| !s.server.is_empty());
        });
    }

    pub fn team_act(&mut self, act: TeamAct) {
        match act {
            TeamAct::ShowConnect => {
                if let Some(s) = &self.team.status { if self.team.server.is_empty() { self.team.server = s.server.clone(); } }
                self.team.connect_open = true; self.team.message.clear();
            }
            TeamAct::CloseConnect => self.team.connect_open = false,
            TeamAct::ToggleAuto => self.team.auto = !self.team.auto,
            TeamAct::Connect => {
                let (server, token) = (self.team.server.trim().to_string(), self.team.token.trim().to_string());
                if server.is_empty() || token.is_empty() { self.team.message = "Enter the server address and your token.".into(); self.team.message_bad = true; return; }
                self.team.busy = true;
                self.jobs.spawn("Connecting to the team server", move |be, c| {
                    be.cli_status_err(&["team", "connect", "--server", &server, "--token", &token], c)
                }, |core, r: Result<(String, String, i32), RmError>| {
                    core.team.busy = false;
                    match r {
                        Ok((out, _, 0)) => { core.team.message = out.trim().to_string(); core.team.message_bad = false; core.team.token.clear(); core.team.connect_open = false; core.toast(out.trim().to_string()); core.load_team(); }
                        Ok((_, err, _)) => { core.team.message = err.lines().rev().find(|l| !l.trim().is_empty()).unwrap_or("could not connect").trim_start_matches("[ReverseMe] ").to_string(); core.team.message_bad = true; }
                        Err(e) => { core.team.message = e.message; core.team.message_bad = true; }
                    }
                });
            }
            TeamAct::Sync => {
                let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
                if self.team.status.is_none() || self.team.busy { return; }
                self.team.busy = true;
                self.team.last_sync = Some(Instant::now());   // (a failed sync waits a minute too, rather than retry every frame)
                self.jobs.spawn("Syncing with the team", move |be, c| {
                    let out = be.cli(&["team", &module, "sync", "--json"], c)?;
                    parse_sync(&out).map_err(|m| RmError::new("team sync", &m))
                }, |core, r| {
                    core.team.busy = false;
                    match r {
                        Ok((pulled, summary)) => {
                            core.team.last_summary = summary; core.team.message_bad = false;
                            if pulled > 0 { core.toast(format!("Team: {pulled} change(s) received")); core.reload_module(); }
                        }
                        Err(e) => { core.team.last_summary = e.message.clone(); core.team.message_bad = true; }
                    }
                });
                self.team_act(TeamAct::Who);
            }
            TeamAct::Who => {
                let Some(module) = self.loaded().map(|l| l.md.name.clone()) else { return };
                self.jobs.spawn("Who is online", move |be, c| be.cli_json(&["team", &module, "who", "--json"], c), |core, r| {
                    if let Ok(v) = r {
                        core.team.online = v.get("online").and_then(|x| x.as_array()).map(|a| a.iter().filter_map(|e| e.get("user").and_then(|u| u.as_str()).map(String::from)).collect()).unwrap_or_default();
                    }
                });
            }
        }
    }

    /// Called every frame: an automatic sync once a minute while connected and a module is open.
    pub fn team_tick(&mut self) {
        if !self.team.auto || self.team.busy || self.team.status.as_ref().map(|s| !s.reachable).unwrap_or(true) { return; }
        if !matches!(self.screen, super::core::Screen::Main(_)) { return; }
        if self.team.last_sync.map(|t| t.elapsed() < Duration::from_secs(60)).unwrap_or(false) { return; }
        self.team_act(TeamAct::Sync);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn parses() {
        let s = parse_status(r#"{"server":"http://t:7778","user":"alice","role":"editor","reachable":true,"error":""}"#).unwrap();
        assert_eq!((s.user.as_str(), s.reachable), ("alice", true));
        let (n, t) = parse_sync(r#"{"module":"m.dll","pushed":2,"pulled":3,"files":1,"last":9,"viewer":false,"from":{"bob":3}}"#).unwrap();
        assert_eq!((n, t.as_str()), (3, "sent 2, received 3 (bob 3)"));
        assert!(parse_sync("oops").is_err());
    }
}
