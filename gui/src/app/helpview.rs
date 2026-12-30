//! State for the in-app Help browser (`reverseme help` topics).
use super::slot::Slot;

#[derive(Default)]
pub struct HelpState {
    pub topics: Slot<Vec<(String, String)>>,
    pub filter: String,
    pub current: String,
    pub body: Slot<String>,
}
