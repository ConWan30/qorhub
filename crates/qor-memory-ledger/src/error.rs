use core::fmt;

/// Fail-closed Memory Ledger error with a stable machine code.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LedgerError {
    pub code: &'static str,
    pub detail: String,
}

impl LedgerError {
    pub fn new(code: &'static str, detail: impl Into<String>) -> Self {
        Self {
            code,
            detail: detail.into(),
        }
    }
}

impl fmt::Display for LedgerError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.detail.is_empty() {
            write!(f, "{}", self.code)
        } else {
            write!(f, "{}: {}", self.code, self.detail)
        }
    }
}

impl std::error::Error for LedgerError {}

pub type Result<T> = std::result::Result<T, LedgerError>;

pub fn schema(detail: impl Into<String>) -> LedgerError {
    LedgerError::new("SCHEMA_ERROR", detail)
}

pub fn io(detail: impl Into<String>) -> LedgerError {
    LedgerError::new("IO_ERROR", detail)
}
