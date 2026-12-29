//! The class association layer as the GUI sees it: pure data + view-model logic (no drawing, no I/O), so tests can drive it.
//! The CLI is the source of truth (`classes --members --functions --json`, `class <C> --methods --json`, `class assign ...`).
pub mod assign;
pub mod detail;
pub mod index;
#[cfg(test)]
mod tests;

pub use assign::{plan, AssignForm, ClassOp, RoleChoice};
pub use detail::{ClassDetail, MethodSort};
pub use index::{ClassIndex, ClassSort, ListFilter, SourceChip};
