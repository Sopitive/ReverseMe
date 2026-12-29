//! One error type that always carries the failing command, for the "copy details" button.
use std::fmt;

#[derive(Clone, Debug)]
pub struct RmError {
    /// Short, plain-language summary.
    pub message: String,
    /// The exact command or tool call that failed.
    pub command: String,
    /// Raw output (stderr / server text) if any.
    pub detail: String,
    pub cancelled: bool,
}

impl RmError {
    pub fn new(command: impl Into<String>, message: impl Into<String>) -> Self {
        RmError { message: message.into(), command: command.into(), detail: String::new(), cancelled: false }
    }
    pub fn with_detail(mut self, d: impl Into<String>) -> Self {
        self.detail = d.into();
        self
    }
    pub fn cancelled(command: impl Into<String>) -> Self {
        RmError { message: "Cancelled".into(), command: command.into(), detail: String::new(), cancelled: true }
    }
    /// Everything a user would paste into a bug report.
    pub fn report(&self) -> String {
        format!("Command: {}\nProblem: {}\n{}", self.command, self.message, self.detail)
    }
}

impl fmt::Display for RmError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "{}", self.message)
    }
}
impl std::error::Error for RmError {}
