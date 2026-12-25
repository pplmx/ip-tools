//! Error types for the network diagnostics toolkit.

use thiserror::Error;

/// Error returned by shared library parsers.
#[derive(Debug, Error)]
pub enum DiagError {
    /// Invalid target string provided on the CLI or library boundary.
    #[error("invalid target {input:?}: {reason}")]
    InvalidTarget {
        /// The invalid input as written.
        input: String,
        /// Why it is invalid.
        reason: String,
    },
}

pub(crate) type Result<T> = std::result::Result<T, DiagError>;
