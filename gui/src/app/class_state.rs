//! State of the class association views (the Classes tab, the assign dialog, the function-list class column).
use super::slot::Slot;
use crate::model::classes::{AssignForm, ClassDetail, ClassIndex, ClassOp, ListFilter, MethodSort};
use crate::model::classes::detail::FieldRow;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

#[derive(Clone, Copy, PartialEq, Eq, Debug, Default)]
pub enum DetailTab {
    #[default]
    Methods,
    Layout,
    Hierarchy,
}

/// What the user can do with a class from a button, a menu or a key.
#[derive(Clone, Debug)]
pub enum ClassAct {
    Open(String),
    GotoCtor(String),
    GotoDtor(String),
    BeginAssign(Vec<u64>),
    Assign(AssignForm),
    Unassign(Vec<u64>, Option<String>),
    Reload,
    LoadIndex,
    Prefetch(String),
    Layout(String),
    Infer,
    ApplyAllProposals,
    Accept(u64, String, String, i32),
    ClearSelection,
}

#[derive(Clone, Debug)]
pub struct Proposal {
    pub fn_rva: u64,
    pub class: String,
    pub role: String,
    pub slot: i32,
    pub source: String,
    pub conf: String,
    pub evidence: String,
    pub status: String,
}

#[derive(Default)]
pub struct InferState {
    pub open: bool,
    pub proposals: Slot<Vec<Proposal>>,
    pub summary: String,
    pub min_conf: u8,
}

/// The assign dialog's own state; `None` = closed.
pub struct AssignDialog {
    pub form: AssignForm,
    pub error: String,
    pub busy: bool,
}

#[derive(Default)]
pub struct ClassesState {
    pub index: Slot<Arc<ClassIndex>>,
    pub filter: ListFilter,
    pub visible: Vec<usize>,
    pub visible_key: (String, u8, bool, bool, u8, bool, usize),
    pub selected: Option<String>,
    pub details: HashMap<String, Slot<Arc<ClassDetail>>>,
    pub layouts: HashMap<String, Slot<Arc<Vec<FieldRow>>>>,
    pub tab: DetailTab,
    pub method_filter: String,
    pub method_role: Option<String>,
    pub method_sort: MethodSort,
    pub method_desc: bool,
    pub method_sel: Option<u64>,
    pub assign: Option<AssignDialog>,
    pub multi: BTreeSet<u64>,
    pub multi_anchor: Option<u64>,
    pub undo: Vec<ClassOp>,
    pub redo: Vec<ClassOp>,
    /// `Loaded::undo.len()` when each class operation was recorded: Ctrl+Z takes the newest of the two kinds.
    pub undo_marks: Vec<usize>,
    pub redo_marks: Vec<usize>,
    pub infer: InferState,
    /// After the detail of this class arrives: jump to its (true) constructor / (false) destructor.
    pub pending_goto: Option<(String, bool)>,
    pub chooser: Option<(String, bool, Vec<(u64, String, String)>)>,
    pub list_in_class: u8, // 0 any, 1 only functions in a class, 2 only functions without one
    pub group_by_class: bool,
    pub mini_open: bool,
}
