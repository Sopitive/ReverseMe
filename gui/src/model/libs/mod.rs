//! Library (SDK) naming: members, name proposals, and the member table's filter / sort / grouping. Plain data, unit-tested.
pub mod members;
pub mod names;
pub mod stats;
pub mod table;
pub mod hints;

pub use members::Member;
pub use names::{parse_names, Proposal};
pub use stats::{stats, summary, LibMeta, LibStat};
pub use table::{group_kind, region_of, Col, Decision, GroupKind, Inputs, Row, Show, Status, TableQuery};
