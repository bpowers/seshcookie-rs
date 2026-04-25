//! Axum extractor for the typed session handle.
//!
//! pattern: Imperative Shell
//!
//! This module is a placeholder stub for Phase 4 Task 3. The full
//! `Session<T>` implementation — including `FromRequestParts` /
//! `OptionalFromRequestParts` impls and the async method surface — lands in
//! Task 3. The stub exists only so the crate compiles after Task 2 introduces
//! `SessionRejection` (which is referenced from `lib.rs` re-exports).
//!
//! The full type signature here intentionally matches the final shape so
//! Task 3 only needs to add behavior, not change the public surface.

use std::marker::PhantomData;

/// Typed session handle (placeholder stub — full implementation in Task 3).
pub struct Session<T> {
    _marker: PhantomData<T>,
}
