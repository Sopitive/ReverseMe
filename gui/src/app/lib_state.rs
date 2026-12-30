//! State of the Libraries tab: members, name proposals and the decisions on them, the table view, undo of name batches.
use super::slot::Slot;
use crate::model::libs::*;
use std::collections::{BTreeSet, HashMap};
use std::sync::Arc;

/// What the user can do in the Libraries tab.
#[derive(Clone, Debug)]
pub enum LibAct {
    Select(String),
    LoadMembers(String),
    Propose(String),
    CancelPropose(String),
    /// Write these proposals now (one undo step).
    Accept(String, Vec<u64>),
    /// Write every pending proposal at or above this confidence.
    AcceptAbove(String, f32),
    Reject(String, Vec<u64>),
    Restore(String, Vec<u64>),
    /// Accept under a name the user typed.
    Edit(String, u64, String),
    /// Show only this library in the function list.
    FilterList(String),
}

#[derive(Clone, Debug, PartialEq)]
pub struct BatchItem {
    pub rva: u64,
    pub old: String,
    pub new: String,
    pub conf: f32,
    pub evidence: String,
}

/// One undo step: every name written by one Accept.
#[derive(Clone, Debug, PartialEq)]
pub struct NameBatch {
    pub lib: String,
    pub label: String,
    pub items: Vec<BatchItem>,
}

#[derive(Default)]
pub struct LibProps {
    pub slot: Slot<Arc<Vec<Proposal>>>,
    pub by_rva: HashMap<u64, Proposal>,
    pub decisions: HashMap<u64, Decision>,
    /// Proposals for addresses that are not functions (vtables, data) or not members.
    pub other: usize,
    /// Reference build to transfer names from (`--from` / `--ref`); empty = the library's own tables.
    pub reference: String,
    pub summary: String,
}

pub struct LibsState {
    pub selected: Option<String>,
    pub members: HashMap<String, Slot<Arc<Vec<Member>>>>,
    pub props: HashMap<String, LibProps>,
    pub q: TableQuery,
    pub rows: Vec<Row>,
    pub dirty: bool,
    pub sel: BTreeSet<u64>,
    pub anchor: Option<u64>,
    pub focus: Option<u64>,
    pub edit: Option<(u64, String)>,
    pub accept_min: f32,
    pub undo: Vec<NameBatch>,
    pub redo: Vec<NameBatch>,
    /// `Loaded::undo.len()` when each batch was recorded (Ctrl+Z takes the newest of the kinds).
    pub undo_marks: Vec<usize>,
    pub redo_marks: Vec<usize>,
    /// Every pending proposal of every library, for the function list and the function header.
    pub proposed: HashMap<u64, Proposal>,
    pub saving: bool,
    pub last_note: String,
    /// Version text per library (from `sdk detect`, else read out of the evidence).
    pub versions: HashMap<String, String>,
    /// What "Group by..." clusters each library by (`model::libs::group_kind`), set when its
    /// member table is built: real classes, else source object file, else address region.
    pub group_kind: HashMap<String, GroupKind>,
}

impl Default for LibsState {
    fn default() -> Self {
        LibsState {
            selected: None,
            members: Default::default(),
            props: Default::default(),
            q: TableQuery::default(),
            rows: vec![],
            dirty: true,
            sel: Default::default(),
            anchor: None,
            focus: None,
            edit: None,
            accept_min: 0.8,
            undo: vec![],
            redo: vec![],
            undo_marks: vec![],
            redo_marks: vec![],
            proposed: Default::default(),
            saving: false,
            last_note: String::new(),
            versions: Default::default(),
            group_kind: Default::default(),
        }
    }
}

impl LibsState {
    /// The library whose proposals include this function.
    pub fn owner_of(&self, rva: u64) -> Option<&String> {
        self.props.iter().find(|(_, p)| p.by_rva.contains_key(&rva)).map(|(k, _)| k)
    }

    /// Recompute the all-libraries proposal map (pending ones only).
    pub fn refresh_proposed(&mut self) {
        self.proposed.clear();
        for lp in self.props.values() {
            for (r, p) in &lp.by_rva {
                if lp.decisions.get(r) != Some(&Decision::Rejected) {
                    self.proposed.insert(*r, p.clone());
                }
            }
        }
        self.dirty = true;
    }
}
