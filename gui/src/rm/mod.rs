//! The ReverseMe driver: locates the CLI and talks to it (MCP + short CLI calls).
pub mod backend;
pub mod error;
pub mod locate;
pub mod mcp;
pub mod proc;
pub mod warm;

pub use backend::{Backend, Cancel, Env};
pub use error::RmError;
