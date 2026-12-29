//! The AI tab (CLI `reverseme ai`): chat with an agent that uses the analysis tools, explain a function, the model
//! picker and the provider setup (Claude with the user's own key, or any OpenAI-compatible endpoint). AI is off until the user turns it on here (or `reverseme ai enable`); each chat turn
//! is one `ai chat --jsonl --session FILE --prompt TEXT` run, so the conversation lives in a file per module.
use super::core::{Core, Screen};
use super::slot::Slot;
use serde_json::Value;

#[derive(Clone, Debug)]
pub enum Entry {
    User(String),
    Text(String),
    Thinking(String),
    ToolCall(String, String),
    ToolResult(String, String, bool, u64),
    /// tokens in, tokens out, US$ when the price is known
    Usage(f64, f64, Option<f64>),
    Error(String),
}

#[derive(Clone, Debug, Default)]
pub struct ModelInfo { pub id: String, pub label: String, /// US$ per million tokens, when known
    pub price: Option<(f64, f64)>, pub note: String }

#[derive(Clone, Debug, Default)]
pub struct Explained { pub rva: u64, pub name: String, pub confidence: String, pub summary: String, pub variables: Vec<(String, String, String)>, pub tags: Vec<String>, pub tokens: f64, pub usd: Option<f64> }

#[derive(Default)]
pub struct AiState {
    pub status: Slot<Value>,
    pub models: Slot<Vec<ModelInfo>>,
    /// The setup form (provider, endpoint, model, key) is open.
    pub setup: bool,
    pub form_local: bool,
    pub form_url: String,
    pub form_model: String,
    /// Typed here, sent to `ai key` on its standard input, then cleared: never written by the GUI.
    pub form_key: String,
    pub form_msg: String,
    pub model: String,
    pub input: String,
    pub transcript: Vec<Entry>,
    pub busy: bool,
    pub explain: Slot<Explained>,
    pub preview: Option<String>,
}

#[derive(Clone, Debug)]
pub enum AiAct {
    Load,
    Enable(bool),
    ShowSetup(bool),
    SaveSetup,
    Send,
    NewChat,
    Explain(u64),
    Preview(u64),
    UseName(u64, String),
}

fn session_path(module: &str) -> std::path::PathBuf {
    let safe: String = module.chars().map(|c| if c.is_ascii_alphanumeric() || c == '.' || c == '-' { c } else { '_' }).collect();
    crate::settings::config_dir_default().join("ai-sessions").join(format!("{safe}.json"))
}

fn parse_models(v: &Value) -> Vec<ModelInfo> {
    v["models"].as_array().into_iter().flatten().map(|m| ModelInfo {
        id: m["id"].as_str().unwrap_or("").into(), label: m["label"].as_str().unwrap_or("").into(), price: m["usd_per_mtok_in"].as_f64().zip(m["usd_per_mtok_out"].as_f64()),
        note: m["note"].as_str().unwrap_or("").into(),
    }).collect()
}

/// `ai chat --jsonl` lines -> transcript entries
pub fn parse_events(out: &str) -> Vec<Entry> {
    let mut v = vec![];
    for line in out.lines() {
        let Ok(e) = serde_json::from_str::<Value>(line) else { continue };
        let s = |k: &str| e[k].as_str().unwrap_or("").to_string();
        match e["type"].as_str().unwrap_or("") {
            "text" => v.push(Entry::Text(s("text"))),
            "thinking" => v.push(Entry::Thinking(s("text"))),
            "tool_call" => v.push(Entry::ToolCall(s("name"), e["input"].to_string())),
            "tool_result" => v.push(Entry::ToolResult(s("name"), s("text"), e["is_error"].as_bool().unwrap_or(false), e["chars"].as_f64().unwrap_or(0.0) as u64)),
            "usage" => { let u = &e["usage"]; let n = |k: &str| u[k].as_f64().unwrap_or(0.0); v.push(Entry::Usage(n("input") + n("cache_read") + n("cache_write"), n("output"), e["usd"].as_f64())); }
            "error" => v.push(Entry::Error(s("error"))),
            _ => {}
        }
    }
    v
}

impl Core {
    fn ai_module(&self) -> Option<String> { if let Screen::Main(l) = &self.screen { Some(l.md.name.clone()) } else { None } }

    pub fn ai_act(&mut self, a: AiAct) {
        let Some(module) = self.ai_module() else { return };
        match a {
            AiAct::Load => {
                let m = module.clone();
                let c = self.jobs.spawn("AI status", |be, c| be.cli_json(&["ai", "status", "--json"], c), move |core, r| { if let Some(l) = core.module(&m) { l.extra.ai.status.set(r); } });
                if let Screen::Main(l) = &mut self.screen { l.extra.ai.status.start(c); }
                let m = module.clone();
                let c = self.jobs.spawn("AI models", |be, c| be.cli_json(&["ai", "models", "--json"], c).map(|v| (v["default"].as_str().unwrap_or("").to_string(), parse_models(&v))), move |core, r| {
                    if let Some(l) = core.module(&m) {
                        // keep the picked model while the provider still has it
                        if let Ok((def, v)) = &r { if !v.iter().any(|x| x.id == l.extra.ai.model) { l.extra.ai.model = def.clone(); } }
                        l.extra.ai.models.set(r.map(|x| x.1));
                    }
                });
                if let Screen::Main(l) = &mut self.screen { l.extra.ai.models.start(c); }
                // the saved conversation for this module
                if let Ok(t) = std::fs::read_to_string(session_path(&module)) {
                    if let (Ok(v), Screen::Main(l)) = (serde_json::from_str::<Value>(&t), &mut self.screen) {
                        if l.extra.ai.transcript.is_empty() {
                            for m in v["messages"].as_array().into_iter().flatten() {
                                let role = m["role"].as_str().unwrap_or("");
                                if let Some(text) = m["content"].as_str() { if role == "user" { l.extra.ai.transcript.push(Entry::User(text.into())); } continue; }
                                for b in m["content"].as_array().into_iter().flatten() {
                                    match (role, b["type"].as_str().unwrap_or("")) {
                                        ("assistant", "text") => l.extra.ai.transcript.push(Entry::Text(b["text"].as_str().unwrap_or("").into())),
                                        ("assistant", "tool_use") => l.extra.ai.transcript.push(Entry::ToolCall(b["name"].as_str().unwrap_or("").into(), b["input"].to_string())),
                                        _ => {}
                                    }
                                }
                            }
                        }
                    }
                }
            }
            AiAct::Enable(on) => {
                let m = module.clone();
                self.jobs.spawn("AI setting", move |be, c| be.cli(&["ai", if on { "enable" } else { "disable" }], c), move |core, _| { let _ = &m; core.ai_act(AiAct::Load); });
            }
            AiAct::ShowSetup(on) => {
                let Screen::Main(l) = &mut self.screen else { return };
                let ai = &mut l.extra.ai;
                ai.setup = on; ai.form_key.clear(); ai.form_msg.clear();
                if let (true, Some(st)) = (on, ai.status.ready()) {
                    ai.form_local = st["provider"].as_str() == Some("openai");
                    if ai.form_local { ai.form_url = st["endpoint"].as_str().unwrap_or("").to_string(); ai.form_model = st["model"].as_str().unwrap_or("").to_string(); }
                }
            }
            AiAct::SaveSetup => {
                let Screen::Main(l) = &mut self.screen else { return };
                let ai = &mut l.extra.ai;
                let (own, url, model, key) = (ai.form_local, ai.form_url.trim().to_string(), ai.form_model.trim().to_string(), std::mem::take(&mut ai.form_key).trim().to_string());
                if own && (url.is_empty() || model.is_empty()) { ai.form_msg = "Enter the endpoint's address and a model name.".into(); return; }
                let switch = own != (ai.status.ready().and_then(|s| s["provider"].as_str()) == Some("openai"));
                ai.form_msg.clear();
                let m = module.clone();
                self.jobs.spawn("AI setup", move |be, c| {
                    if own { be.cli(&["ai", "use", "openai", "--url", &url, "--model", &model], c)?; } else if switch { be.cli(&["ai", "use", "anthropic"], c)?; }
                    if !key.is_empty() { be.cli_input(&["ai", "key"], &format!("{key}\n"), c)?; }
                    Ok(())
                }, move |core, r: Result<(), crate::rm::RmError>| {
                    if let Some(l) = core.module(&m) { match &r { Ok(()) => l.extra.ai.setup = false, Err(e) => l.extra.ai.form_msg = e.message.clone() } }
                    core.ai_act(AiAct::Load);
                });
            }
            AiAct::NewChat => {
                let _ = std::fs::remove_file(session_path(&module));
                if let Screen::Main(l) = &mut self.screen { l.extra.ai.transcript.clear(); }
            }
            AiAct::Send => {
                let Screen::Main(l) = &mut self.screen else { return };
                let text = l.extra.ai.input.trim().to_string();
                if text.is_empty() || l.extra.ai.busy { return; }
                l.extra.ai.input.clear(); l.extra.ai.busy = true;
                l.extra.ai.transcript.push(Entry::User(text.clone()));
                let model = l.extra.ai.model.clone();
                let sess = session_path(&module);
                let _ = std::fs::create_dir_all(sess.parent().unwrap());
                let (m, m2) = (module.clone(), module.clone());
                self.jobs.spawn("AI chat", move |be, c| {
                    let sp = sess.to_string_lossy().into_owned();
                    let mut args = vec!["ai", "chat", &m2, "--jsonl", "--session", &sp, "--prompt", &text];
                    if !model.is_empty() { args.push("--model"); args.push(&model); }
                    be.cli_status_err(&args, c).map(|(o, e, _)| (o, e))
                }, move |core, r| {
                    if let Some(l) = core.module(&m) {
                        l.extra.ai.busy = false;
                        match r {
                            Ok((out, err)) => {
                                let ev = parse_events(&out);
                                if ev.is_empty() { l.extra.ai.transcript.push(Entry::Error(err.lines().find(|x| x.contains("ERROR")).unwrap_or("no reply").trim_start_matches("[ERROR] ").to_string())); }
                                l.extra.ai.transcript.extend(ev);
                            }
                            Err(e) => l.extra.ai.transcript.push(Entry::Error(e.message)),
                        }
                    }
                });
            }
            AiAct::Explain(rva) | AiAct::Preview(rva) => {
                let preview = matches!(a, AiAct::Preview(_));
                let Screen::Main(l) = &mut self.screen else { return };
                let model = l.extra.ai.model.clone();
                let (m, m2) = (module.clone(), module.clone());
                let addr = format!("0x{rva:X}");
                if preview {
                    self.jobs.spawn("AI preview", move |be, c| { let mut a = vec!["ai", "explain", &m2, &addr, "--dry-run"]; if !model.is_empty() { a.push("--model"); a.push(&model); } be.cli(&a, c) },
                        move |core, r| { if let Some(l) = core.module(&m) { l.extra.ai.preview = Some(r.unwrap_or_else(|e| e.message)); } });
                    return;
                }
                let c = self.jobs.spawn("AI explain", move |be, c| {
                    let mut a = vec!["ai", "explain", &m2, &addr, "--json"]; if !model.is_empty() { a.push("--model"); a.push(&model); }
                    let v = be.cli_json(&a, c)?;
                    let an = &v["answer"];
                    Ok(Explained { rva, name: an["name"].as_str().unwrap_or("").into(), confidence: an["confidence"].as_str().unwrap_or("").into(), summary: an["summary"].as_str().unwrap_or("").into(),
                        variables: an["variables"].as_array().into_iter().flatten().map(|x| (x["old"].as_str().unwrap_or("").into(), x["new"].as_str().unwrap_or("").into(), x["why"].as_str().unwrap_or("").into())).collect(),
                        tags: an["tags"].as_array().into_iter().flatten().filter_map(|t| t.as_str().map(String::from)).collect(), tokens: ["input", "cache_read", "cache_write", "output"].iter().map(|k| v["usage"][*k].as_f64().unwrap_or(0.0)).sum(), usd: v["usd"].as_f64() })
                }, move |core, r| { if let Some(l) = core.module(&m) { l.extra.ai.explain.set(r); } });
                if let Screen::Main(l) = &mut self.screen { l.extra.ai.explain.start(c); l.extra.ai.preview = None; }
            }
            AiAct::UseName(rva, name) => self.rename(rva, name, true),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn chat_events() {
        let v = parse_events("{\"type\":\"tool_call\",\"name\":\"xrefs\",\"input\":{\"a\":1}}\nnot json\n{\"type\":\"text\",\"text\":\"hi\"}\n{\"type\":\"usage\",\"usage\":{\"input\":10,\"cache_read\":5,\"cache_write\":0,\"output\":7},\"usd\":0.25}\n");
        assert_eq!(v.len(), 3);
        assert!(matches!(&v[0], Entry::ToolCall(n, _) if n == "xrefs"));
        assert!(matches!(v[2], Entry::Usage(i, o, Some(u)) if i == 15.0 && o == 7.0 && u == 0.25));
    }

    #[test]
    fn models_without_a_price() {
        let v = parse_models(&serde_json::json!({"models": [{"id": "a", "label": "A", "usd_per_mtok_in": 4.0, "usd_per_mtok_out": 20.0}, {"id": "b"}]}));
        assert_eq!((v[0].price, v[1].price), (Some((4.0, 20.0)), None));
    }
}
