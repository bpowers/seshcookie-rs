//! Tower [`Layer`] and [`Service`] wiring (stub for Task 2).
//!
//! pattern: Imperative Shell
//!
//! This is a minimal placeholder that lets `mod layer;` resolve while Task 2
//! lands `src/config.rs`. The real implementation lands in Task 3.

use std::marker::PhantomData;

/// Placeholder layer type. Replaced by the full implementation in Task 3.
#[doc(hidden)]
pub struct SessionLayer<T> {
    _phantom: PhantomData<fn() -> T>,
}

/// Placeholder service type. Replaced by the full implementation in Task 3.
#[doc(hidden)]
pub struct SessionService<S, T> {
    _inner: S,
    _phantom: PhantomData<fn() -> T>,
}
