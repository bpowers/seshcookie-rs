//! Error types surfaced to callers when constructing crate primitives.
//!
//! pattern: Functional Core
//!
//! This module is part of the Functional Core: it contains pure type definitions
//! and `Display` implementations only, with no I/O or runtime side effects.

/// Errors returned when constructing a [`crate::SessionKeys`] or (in later phases) a
/// `SessionLayer`.
///
/// All variants indicate caller misuse at construction time and never occur on the
/// request-handling path.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum BuildError {
    /// The caller provided an empty secret. At least 16 bytes of high-entropy keying
    /// material are required.
    #[error("secret key must not be empty")]
    EmptyKey,

    /// The caller provided a secret shorter than 16 bytes. The actual length is included
    /// to aid diagnostics.
    #[error("secret must be at least 16 bytes, got {len}")]
    ShortKey {
        /// Number of bytes in the offending secret.
        len: usize,
    },
}
