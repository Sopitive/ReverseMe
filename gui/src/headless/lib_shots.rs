//! `reverseme-gui --lib-shots DIR [--library NAME]`: offscreen screenshots of the Libraries tab against the real CLI
//! (never opens a window). When the library has too few real proposals for a useful picture, a clearly marked stub set in the
//! reference-transfer shape is merged in for the screenshots only.
use super::shots::Harness;
use crate::app::action::Action;
use crate::app::core::Screen;
use crate::app::lib_state::LibAct;
use crate::app::tabs::TabKind;
use crate::model::libs::*;
use crate::settings::{Settings, ThemeChoice};
use serde_json::json;

const STUB_NAMES: &[&str] = &["EVP_CipherInit_ex", "EVP_EncryptUpdate", "EVP_DecryptFinal_ex", "BN_mod_exp", "BN_new", "BN_free", "RSA_public_encrypt", "SHA256_Update", "SHA256_Final", "HMAC_Init_ex", "CRYPTO_malloc", "CRYPTO_free", "ERR_put_error", "OBJ_nid2sn", "X509_verify_cert", "SSL_read", "SSL_write", "SSL_do_handshake", "ASN1_item_d2i", "BIO_new_mem_buf"];

fn stub_proposals(lib: &str, rvas: &[u64]) -> Vec<Proposal> {
    let v: Vec<_> = rvas
        .iter()
        .enumerate()
        .map(|(i, r)| {
            let n = STUB_NAMES[i % STUB_NAMES.len()];
            let name = if i < STUB_NAMES.len() { n.to_string() } else { format!("{n}_{}", i / STUB_NAMES.len()) };
            let tier = ["T1", "T2", "T3", "T4"][i % 4];
            let conf = 0.97 - (i % 9) as f64 * 0.07;
            json!({"rva": r, "proposed_name": name, "tier": tier, "confidence": conf,
                "evidence": [format!("matched reference function {n} by tier {tier}"), "error-string table code 0x6c", "neighbour propagation: 3 callers are already named"], "library": lib, "ref_symbol": n})
        })
        .collect();
    parse_names(&json!({"names": v}))
}

pub fn run(out: &std::path::Path, module: &str, library: &str, exe: &str, reference: &str) -> i32 {
    std::fs::create_dir_all(out).ok();
    let base = super::scratch_base();
    let mut s = Settings::default();
    s.project_dir = base.join("proj-lib-shots").to_string_lossy().into_owned();
    s.scratch_dir = base.join("annot-lib-shots").to_string_lossy().into_owned();
    std::fs::remove_dir_all(&s.scratch_dir).ok();
    s.font_size = 13.0;
    s.reverseme_path = exe.to_string();
    let mut h = Harness::new(base.join("cfg-lib-shots"), s, (1500, 900));
    h.core.settings.theme = ThemeChoice::Dark;
    h.core.open_path(module.to_string());
    // 120s, not the 900s this used to wait: a module that fails to open (bad path/name, backend
    // not found) returns to `Screen::Welcome` within one job round-trip (see open.rs), so there is
    // nothing to gain from a long timeout here -- it only delays the "FAIL" message.
    if !h.settle(120, |c| matches!(c.screen, Screen::Main(_))) {
        println!("FAIL: module did not open");
        return 1;
    }
    h.settle(300, |c| c.loaded().map(|l| l.md.attribution_ready).unwrap_or(false));
    h.core.loaded().map(|l| l.active = 0);
    h.shot(out, "l00-start-page");
    h.do_actions(vec![Action::OpenTab(TabKind::Sdk), Action::LoadSdk]);
    h.settle(120, |c| c.loaded().map(|l| l.extra.sdk.runs.ready().is_some()).unwrap_or(false));
    let stats = h.core.loaded().map(|l| stats(&l.md, &crate::ui::libs::meta_of(l))).unwrap_or_default();
    let lib = if library.is_empty() { stats.iter().find(|s| s.name == "havok").or(stats.first()).map(|s| s.name.clone()).unwrap_or_default() } else { library.to_string() };
    println!("library for the shots: {lib} ({} libraries)", stats.len());
    h.do_actions(vec![Action::Lib(LibAct::Select(lib.clone()))]);
    h.settle(300, |c| c.loaded().and_then(|l| l.extra.libs.members.get(&lib)).map(|m| m.ready().is_some()).unwrap_or(false));
    h.shot(out, "l01-libraries-overview");
    if !reference.is_empty() {
        // the same thing a person does: type a reference build directory into the toolbar field
        // before pressing "Propose names" (ui/libs/toolbar.rs), so this run takes the real --ref
        // path instead of the anchors-only default.
        if let Some(l) = h.core.loaded() {
            l.extra.libs.props.entry(lib.clone()).or_default().reference = reference.to_string();
        }
    }
    h.do_actions(vec![Action::Lib(LibAct::Propose(lib.clone()))]);
    h.settle(600, |c| c.loaded().and_then(|l| l.extra.libs.props.get(&lib)).map(|p| p.slot.ready().is_some()).unwrap_or(false));
    let real = h.core.loaded().and_then(|l| l.extra.libs.props.get(&lib).and_then(|p| p.slot.ready().map(|v| v.len()))).unwrap_or(0);
    println!("real proposals: {real}");
    if real < 12 {
        println!("too few real proposals: merging a STUB set (reference-transfer shape) for the pictures");
        if let Some(l) = h.core.loaded() {
            let md = l.md.clone();
            let m = l.extra.libs.members.get(&lib).and_then(|s| s.ready()).cloned();
            let rv: Vec<u64> = m.iter().flat_map(|m| m.iter()).filter(|m| md.find(m.rva).map(|f| !f.named).unwrap_or(false)).take(45).map(|m| m.rva).collect();
            let lp = l.extra.libs.props.entry(lib.clone()).or_default();
            for p in stub_proposals(&lib, &rv) {
                lp.by_rva.insert(p.rva, p);
            }
            l.extra.libs.refresh_proposed();
        }
    }
    if let Some(l) = h.core.loaded() {
        l.extra.libs.q.show = Show::Proposed;
        l.extra.libs.q.sort = Col::Conf;
        l.extra.libs.q.desc = true;
        l.extra.libs.dirty = true;
    }
    h.shot(out, "l02-member-table-with-proposals");
    let first = h.core.loaded().and_then(|l| l.extra.libs.rows.first().map(|r| r.rva));
    if let Some(f) = first {
        h.core.loaded().map(|l| {
            l.extra.libs.focus = Some(f);
            l.extra.libs.sel.insert(f);
        });
        h.shot(out, "l03-evidence-panel");
    }
    // The low-friction "who calls this" path: sort by Callers so the affordance (the fan-in
    // badge / "Show callers" context menu and evidence-panel button, table.rs + evidence.rs) is
    // on screen, then exercise it the way a click would -- one action, not open-then-switch-tab.
    if let Some(l) = h.core.loaded() {
        l.extra.libs.q.show = Show::All;
        l.extra.libs.q.sort = Col::FanIn;
        l.extra.libs.q.desc = true;
        l.extra.libs.dirty = true;
    }
    h.frame(); // apply the new sort (table.rs rebuilds `rows` from `dirty` lazily) before reading it
    let busiest = h.core.loaded().and_then(|l| l.extra.libs.rows.first().map(|r| (r.rva, r.fan_in)));
    if let Some((rva, fan_in)) = busiest {
        h.core.loaded().map(|l| l.extra.libs.focus = Some(rva));
        println!("busiest {lib} member: {} caller(s)", fan_in);
        h.shot(out, "l08-callers-before-click");
        h.show_callers(rva);
        h.settle(120, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| !s.callers.is_empty()).unwrap_or(false));
        h.shot(out, "l09-callers-after-click");
    }
    if let Some(l) = h.core.loaded() {
        l.extra.libs.q.group = true;
        l.extra.libs.q.show = Show::All;
        l.extra.libs.q.sort = Col::Address;
        l.extra.libs.q.desc = false;
        l.extra.libs.dirty = true;
    }
    h.shot(out, "l04-grouped-by-class");
    // function list: the library chip and the muted proposed names
    let idx = h.core.loaded().and_then(|l| l.md.libs.iter().position(|x| *x == lib)).map(|i| (i + 1) as u8).unwrap_or(0);
    let target = first.or_else(|| h.core.loaded().and_then(|l| l.md.funcs.iter().find(|f| f.lib == idx && !f.named).map(|f| f.rva)));
    if let Some(rva) = target {
        h.do_actions(vec![Action::Goto(rva)]);
        h.settle(120, |c| c.loaded().and_then(|l| l.fns.get(&rva)).map(|s| s.decomp.ready().is_some()).unwrap_or(false));
        if let Some(l) = h.core.loaded() {
            l.list.chips = Default::default();
            l.list.chips.lib_only = idx;
            l.list.chips.unnamed = true;
            l.list.dirty = true;
            l.list.scroll_to = Some(rva);
        }
        h.shot(out, "l05-function-list-and-decompile-header");
    }
    // accept three proposals into the scratch store, check the names, undo them
    let three: Vec<u64> = h.core.loaded().map(|l| l.extra.libs.rows.iter().filter(|r| r.proposal.is_some() && !r.named).take(3).map(|r| r.rva).collect()).unwrap_or_default();
    if three.len() == 3 {
        h.do_actions(vec![Action::Lib(LibAct::Accept(lib.clone(), three.clone()))]);
        let ok = h.settle(120, |c| c.loaded().map(|l| l.extra.libs.undo.len() == 1).unwrap_or(false));
        let named = h.core.loaded().map(|l| three.iter().all(|r| l.md.find(*r).map(|f| f.named).unwrap_or(false))).unwrap_or(false);
        println!("{}  accept 3 proposals (one batch, scratch store)", if ok && named { "PASS" } else { "FAIL" });
        h.core.loaded().map(|l| l.extra.libs.q.show = Show::Named);
        h.core.loaded().map(|l| l.extra.libs.dirty = true);
        h.shot(out, "l06-after-accept");
        h.do_actions(vec![Action::Undo]);
        let ok = h.settle(120, |c| c.loaded().map(|l| three.iter().all(|r| l.md.find(*r).map(|f| !f.named).unwrap_or(false))).unwrap_or(false));
        println!("{}  one undo takes the whole batch back", if ok { "PASS" } else { "FAIL" });
    }
    h.core.settings.theme = ThemeChoice::Light;
    h.core.loaded().map(|l| {
        l.extra.libs.q = TableQuery { show: Show::Proposed, ..Default::default() };
        l.extra.libs.dirty = true;
    });
    h.shot(out, "l07-light");
    0
}
