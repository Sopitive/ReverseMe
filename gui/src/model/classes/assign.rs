//! The "Assign to class..." dialog logic: validation, the CLI commands, the preview text, and the undo plan. Pure functions.
use super::index::ClassIndex;
use crate::util::hex;
use serde_json::Value;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum RoleChoice {
    /// Keep whatever role the analysis found, or `method` for a new assignment.
    #[default]
    Keep,
    Method,
    Ctor,
    Dtor,
    DeletingDtor,
    Virtual,
    Static,
    Operator,
}

impl RoleChoice {
    pub const ALL: [RoleChoice; 8] = [RoleChoice::Keep, RoleChoice::Method, RoleChoice::Ctor, RoleChoice::Dtor, RoleChoice::DeletingDtor, RoleChoice::Virtual, RoleChoice::Static, RoleChoice::Operator];
    pub fn title(self) -> &'static str {
        match self {
            RoleChoice::Keep => "(automatic)",
            RoleChoice::Method => "method",
            RoleChoice::Ctor => "constructor",
            RoleChoice::Dtor => "destructor",
            RoleChoice::DeletingDtor => "deleting destructor",
            RoleChoice::Virtual => "virtual method",
            RoleChoice::Static => "static function",
            RoleChoice::Operator => "operator",
        }
    }
    pub fn cli(self) -> Option<&'static str> {
        match self {
            RoleChoice::Keep => None,
            RoleChoice::Method => Some("method"),
            RoleChoice::Ctor => Some("ctor"),
            RoleChoice::Dtor => Some("dtor"),
            RoleChoice::DeletingDtor => Some("deleting-dtor"),
            RoleChoice::Virtual => Some("virtual"),
            RoleChoice::Static => Some("static"),
            RoleChoice::Operator => Some("operator"),
        }
    }
    pub fn from_cli(s: &str) -> RoleChoice {
        RoleChoice::ALL.iter().copied().find(|r| r.cli() == Some(s)).unwrap_or(RoleChoice::Keep)
    }
}

#[derive(Clone, Debug, Default)]
pub struct AssignForm {
    pub fns: Vec<u64>,
    pub class: String,
    /// The class does not exist yet: `bases`, `vtable` and `size` define it.
    pub bases: String,
    pub vtable: String,
    pub size: String,
    pub role: RoleChoice,
    pub slot: String,
    pub rename: bool,
    pub name: String,
}

#[derive(Clone, Debug, Default)]
pub struct AssignPlan {
    /// `class define ...` first, when the class is new.
    pub define: Option<Vec<String>>,
    pub assign: Vec<String>,
    pub preview: Vec<String>,
    pub new_class: bool,
}

fn class_ok(n: &str) -> bool {
    !n.is_empty() && n.len() < 400 && !n.chars().any(|c| c.is_control() || c == '"' || c == '\\')
}

/// Validate the form and build the CLI invocations (arguments after the executable).
pub fn plan(form: &AssignForm, ix: &ClassIndex, module: &str, name_of: &dyn Fn(u64) -> String) -> Result<AssignPlan, String> {
    let class = form.class.trim();
    if form.fns.is_empty() {
        return Err("No function selected.".into());
    }
    if !class_ok(class) {
        return Err("Type a class name (it may contain ::, <> and _).".into());
    }
    let new_class = ix.get(class).is_none();
    let mut p = AssignPlan { new_class, ..Default::default() };
    if new_class {
        let mut d: Vec<String> = vec!["class".into(), "define".into(), module.into(), class.into()];
        for b in form.bases.split(|c| c == ',' || c == ';').map(str::trim).filter(|b| !b.is_empty()) {
            if !class_ok(b) {
                return Err(format!("'{b}' is not a usable base class name."));
            }
            d.push("--base".into());
            d.push(b.into());
        }
        let vt = form.vtable.trim();
        if !vt.is_empty() {
            if crate::util::parse_num(vt).is_none() {
                return Err(format!("'{vt}' is not an address."));
            }
            d.push("--vtable".into());
            d.push(vt.into());
        }
        let sz = form.size.trim();
        if !sz.is_empty() {
            if crate::util::parse_num(sz).is_none() {
                return Err(format!("'{sz}' is not a size."));
            }
            d.push("--size".into());
            d.push(sz.into());
        }
        d.push("--json".into());
        p.define = Some(d);
    }
    let fl: Vec<String> = form.fns.iter().map(|f| hex(*f)).collect();
    let mut a: Vec<String> = vec!["class".into(), "assign".into(), module.into(), fl.join(","), class.into()];
    if let Some(r) = form.role.cli() {
        a.push("--role".into());
        let slot = form.slot.trim();
        if form.role == RoleChoice::Virtual && !slot.is_empty() {
            let n: i32 = slot.parse().map_err(|_| format!("'{slot}' is not a slot number."))?;
            a.push(format!("virtual:{n}"));
        } else {
            a.push(r.into());
        }
    }
    if form.rename {
        a.push("--rename".into());
        let nm = form.name.trim();
        if !nm.is_empty() {
            if form.fns.len() > 1 {
                return Err("A single name can only be given for one function.".into());
            }
            a.push("--name".into());
            a.push(nm.into());
        }
    }
    a.push("--json".into());
    p.assign = a;
    let role = if form.role == RoleChoice::Keep { "its automatic role (method when unknown)".to_string() } else { form.role.title().to_string() };
    if new_class {
        let mut d = format!("Create class {class}");
        if !form.bases.trim().is_empty() {
            d += &format!(" : {}", form.bases.trim());
        }
        p.preview.push(d + ".");
    }
    if form.fns.len() == 1 {
        p.preview.push(format!("{} becomes a member of {class}, as {role}.", name_of(form.fns[0])));
    } else {
        p.preview.push(format!("{} functions become members of {class}, as {role}.", form.fns.len()));
    }
    if form.rename {
        let nm = form.name.trim();
        p.preview.push(if nm.is_empty() { format!("Each is renamed {class}::<member> (a name it has is kept and prefixed; constructors and destructors are named after the class).") } else { format!("It is renamed {class}::{nm}.") });
    }
    p.preview.push("Your choice always wins over the automatic guess. Ctrl+Z undoes it.".into());
    Ok(p)
}

/// What an assign / unassign did, as the CLI reported it: enough to undo and redo it.
#[derive(Clone, Debug, Default)]
pub struct ClassOp {
    pub label: String,
    /// Commands that perform the operation (define first, then assign, or unassign).
    pub forward: Vec<Vec<String>>,
    /// Per function, the class memberships the user had before (re-created on undo); a guess is restored by --forget.
    pub before: Vec<(u64, Vec<(String, String, i32)>)>,
    pub module: String,
    pub class: String,
    pub unassign: bool,
    pub renamed: Vec<(u64, String)>,
    /// A redo re-running the operation: kept on the class stack, not logged as a new edit (app/extra.rs EditKind).
    pub replay: bool,
}

impl ClassOp {
    /// Fill `before` / `renamed` from the JSON the write verb printed.
    pub fn learn(&mut self, v: &Value) {
        for key in ["assigned", "unassigned"] {
            for e in v[key].as_array().cloned().unwrap_or_default() {
                let Some(f) = crate::util::jnum(&e["fn"]) else { continue };
                let prev: Vec<(String, String, i32)> = e["previous"]
                    .as_array()
                    .map(|a| a.iter().filter(|p| p["user"].as_bool().unwrap_or(false)).map(|p| (p["class"].as_str().unwrap_or("").to_string(), p["role"].as_str().unwrap_or("").to_string(), p["slot"].as_i64().unwrap_or(-1) as i32)).collect())
                    .unwrap_or_default();
                self.before.push((f, prev));
            }
        }
        for r in v["renamed"].as_array().cloned().unwrap_or_default() {
            if let Some(f) = crate::util::jnum(&r["fn"]) {
                self.renamed.push((f, r["previous"].as_str().unwrap_or("").to_string()));
            }
        }
    }

    /// The commands that take the operation back. A function's own earlier records are re-created; the automatic guess needs nothing.
    /// Renames (`renamed`: function, previous name) are undone by the caller through the name store.
    pub fn undo_commands(&self) -> Vec<Vec<String>> {
        let mut out: Vec<Vec<String>> = vec![];
        for (f, prev) in &self.before {
            if !self.unassign {
                out.push(vec!["class".into(), "unassign".into(), self.module.clone(), hex(*f), self.class.clone(), "--forget".into(), "--json".into()]);
            }
            for (cls, role, slot) in prev {
                let mut c: Vec<String> = vec!["class".into(), "assign".into(), self.module.clone(), hex(*f), cls.clone()];
                if !role.is_empty() {
                    c.push("--role".into());
                    c.push(if role == "virtual" && *slot >= 0 { format!("virtual:{slot}") } else { role.clone() });
                }
                c.push("--json".into());
                out.push(c);
            }
        }
        out
    }
}
