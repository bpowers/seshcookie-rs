# seshcookie-rs Phase 4: Axum extractor

**Goal:** Expose the session to Axum handlers as a typed `Session<T>` extractor with ergonomic async methods (`get`, `insert`, `take`, `clear`, `modify`). Handlers that don't need a session can opt in to `Option<Session<T>>` (returns `None` gracefully when no `SessionLayer<T>` is mounted). Handlers that require a session but get a missing layer receive a clean HTTP 500 via `SessionRejection::NotMounted`.

**Architecture:**

- `src/extract.rs` — the public `Session<T>` handle type (a newtype over `Arc<tokio::sync::Mutex<SessionState<T>>>`), its async method surface, and two trait impls: `FromRequestParts<S>` (required extraction, `Rejection = SessionRejection`) and `OptionalFromRequestParts<S>` (bridges `Option<Session<T>>`, `Rejection = Infallible`).
- `src/error.rs` (extended) — adds `SessionRejection::NotMounted` with `impl axum_core::response::IntoResponse` producing HTTP 500.
- `examples/axum_login.rs` — a 100-line demonstration of login/me/logout with an in-memory user store.
- `tests/axum_integration.rs` — a full-stack integration test suite covering AC5.1-5 (extractor ergonomics) and AC9.1-3 (async discipline under multi-threaded tokio).

Phase 4 touches only crates consumers of seshcookie-rs care about. All of Phase 1-3's internals remain untouched. No wire-format changes.

**Tech Stack (added this phase):** `axum-core 0.5.6` as a runtime dep (provides `FromRequestParts`, `OptionalFromRequestParts`, `IntoResponse`, `Response`). `axum 0.8.9` as a dev-dep (for the integration tests and the example — the library proper never imports `axum`). `http-body-util 0.1` as a dev-dep for collecting response bodies in tests.

**Scope:** Phase 4 of 5.

**Codebase verified:** 2026-04-24. Start-of-phase expectation: Phases 1-3 are complete. `src/layer.rs` inserts `Arc<tokio::sync::Mutex<SessionState<T>>>` into request extensions (exact type Phase 4's extractor retrieves). `SessionState<T>` and its fields (`payload`, `mutated`) are `pub(crate)` — accessible from `src/extract.rs` which also lives inside the crate. `BuildError` and `SessionRejection` are independent public error types (Phase 4 adds the second). No existing `src/extract.rs`, no `examples/`, no `tests/axum_integration.rs`.

---

## Acceptance Criteria Coverage

This phase implements and tests:

### seshcookie-rs.AC5: Axum extractor
- **seshcookie-rs.AC5.1 Success:** A handler declaring `session: Session<T>` receives a working handle when `SessionLayer<T>` is mounted.
- **seshcookie-rs.AC5.2 Success:** Two `SessionLayer<A>` and `SessionLayer<B>` with distinct `A ≠ B` and distinct cookie names coexist; each cookie is independent.
- **seshcookie-rs.AC5.3 Success:** A handler declaring `session: Option<Session<T>>` receives `None` when no matching layer is mounted.
- **seshcookie-rs.AC5.4 Failure:** A handler declaring `session: Session<T>` without a mounted `SessionLayer<T>` returns `SessionRejection::NotMounted` mapping to HTTP 500.
- **seshcookie-rs.AC5.5 Edge:** Extracting `Session<T>` twice in one handler returns handles sharing underlying state (Arc-clone semantics); mutation through one is visible in the other within the same request.

### seshcookie-rs.AC9: Concurrency and async discipline
- **seshcookie-rs.AC9.1 Success:** All `Session<T>` handle methods (`get`, `insert`, `take`, `clear`, `modify`) are `async` — verified at compile time by doc-tests that `.await` them.
- **seshcookie-rs.AC9.2 Success:** 100 concurrent requests via `tokio::join!` on a multi-threaded runtime, each with its own cookie, complete correctly without cross-request state bleed or deadlock.
- **seshcookie-rs.AC9.3 Edge:** The full test suite passes under `#[tokio::test(flavor = "multi_thread", worker_threads = 4)]`.

---

<!-- START_TASK_1 -->
### Task 1: Add Phase 4 dependencies and module declarations

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/Cargo.toml` — add `axum-core` as a runtime dep, `axum` and `http-body-util` as dev-deps.
- Modify: `/home/bpowers/src/seshcookie-rs/src/lib.rs` — add `mod extract;` and re-export `Session` at the crate root. Extend the `pub use error::...` to also re-export `SessionRejection`.

**Implementation:**

Append to `[dependencies]` in `Cargo.toml`:

```toml
axum-core = "0.5"
```

Append to `[dev-dependencies]` in `Cargo.toml` (adding `axum` and `http-body-util` only — `tokio` is already present in `[dev-dependencies]` from Phase 3 Task 4 with the `["macros", "rt-multi-thread", "sync"]` feature set, which is exactly what Phase 4's integration tests also need):

```toml
axum = { version = "0.8", default-features = false, features = ["json", "tokio", "http1"] }
http-body-util = "0.1"
```

(The runtime-dep `tokio` in `[dependencies]` stays `features = ["sync"]` only — we do not want the runtime pulled into the library. The dev-dep `tokio` entry from Phase 3 is the one integration tests use; confirm it's present and leave it unchanged.)

Engineer notes:
- `axum` `default-features = false` prevents the full HTTP server stack from coming in. `"json"` enables `axum::Json`, `"tokio"` brings `tokio::io::AsyncRead` for request bodies, `"http1"` lets `axum::serve` speak HTTP/1.1 (used in the example but NOT needed for `ServiceExt::oneshot` unit tests — it's fine to keep it anyway for example compilation).
- Do not add `axum` as a runtime dep. The library targets `axum-core` only; consumers bring their own axum version. This is the same separation the axum ecosystem uses (e.g., `axum-extra`'s extractors depend on `axum-core`, not `axum`).
- `http-body-util` gives `BodyExt::collect` for reading response bodies in tests.

In `src/lib.rs`, append the new module declaration (keep the list sorted: `aead`, `codec`, `config`, `envelope`, `error`, `extract`, `keys`, `layer`, `state`):

```rust
mod extract;
```

Extend the existing `pub use error::...` line to also export `SessionRejection`:

```rust
pub use error::{BuildError, SessionRejection};
```

And add a re-export for the extractor type:

```rust
pub use extract::Session;
```

**Verifies: None** (infrastructure only).

**Verification:**

```bash
cargo tree --depth 1
```

Expected: `axum-core` appears in the dep tree as a direct dependency. Dev-deps (`axum`, `http-body-util`) appear under dev-dependencies.

After Tasks 2 and 3 land, the crate compiles cleanly:

```bash
cargo build
cargo build --features tracing
```

**Commit:** `chore: add Phase 4 dependencies and declare extract module`
<!-- END_TASK_1 -->

<!-- START_SUBCOMPONENT_A (tasks 2) -->
<!-- START_TASK_2 -->
### Task 2: SessionRejection with IntoResponse (HTTP 500)

**Verifies:** seshcookie-rs.AC5.4

**Files:**
- Modify: `/home/bpowers/src/seshcookie-rs/src/error.rs` — add `SessionRejection` enum and `impl IntoResponse`.
- Tests: inline `#[cfg(test)] mod tests { ... }` in `error.rs`.

**Implementation:**

Append to `src/error.rs`:

```rust
use axum_core::response::{IntoResponse, Response};
use http::StatusCode;

/// Error returned when a [`crate::Session<T>`] extractor cannot find a matching
/// [`crate::SessionLayer<T>`] on the request. This indicates a server-side configuration
/// error — the handler required a session but no middleware was mounted to provide one.
/// The response body is a plain-text message; status code is 500.
///
/// # Example
///
/// ```
/// use seshcookie::SessionRejection;
/// use axum_core::response::IntoResponse;
///
/// let response = SessionRejection::NotMounted.into_response();
/// assert_eq!(response.status(), http::StatusCode::INTERNAL_SERVER_ERROR);
/// ```
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
pub enum SessionRejection {
    /// No `SessionLayer<T>` was mounted for the requested payload type.
    #[error("SessionLayer<T> is not mounted for this request")]
    NotMounted,
}

impl IntoResponse for SessionRejection {
    fn into_response(self) -> Response {
        match self {
            Self::NotMounted => (
                StatusCode::INTERNAL_SERVER_ERROR,
                "session layer not mounted for this request",
            )
                .into_response(),
        }
    }
}
```

**Testing:**

Inline `#[cfg(test)] mod tests { ... }` in `error.rs`. Tests verify the AC:

- **seshcookie-rs.AC5.4 (rejection → HTTP 500):** `SessionRejection::NotMounted.into_response()` produces a `Response` with `status() == StatusCode::INTERNAL_SERVER_ERROR`. To sanity-check the body text, use `http_body_util::BodyExt::collect().await.to_bytes()` and assert the bytes contain a useful substring like `"not mounted"`.
- **Debug, Clone, PartialEq derives compile:** trivial `let _ = format!("{:?}", SessionRejection::NotMounted); let _ = SessionRejection::NotMounted.clone(); assert_eq!(SessionRejection::NotMounted, SessionRejection::NotMounted);`.

Follow project testing patterns. `http-body-util` is a dev-dep so the body-collect test is fine here.

**Verification:**

```bash
cargo build
cargo test --lib error::
cargo clippy --all-targets --all-features -- -D warnings
cargo test --doc error::
```

Expected: build clean, unit tests pass, clippy clean, doc example in `SessionRejection` compiles and runs.

**Commit:** `feat: add SessionRejection with IntoResponse for HTTP 500 on missing layer`
<!-- END_TASK_2 -->
<!-- END_SUBCOMPONENT_A -->

<!-- START_SUBCOMPONENT_B (tasks 3) -->
<!-- START_TASK_3 -->
### Task 3: Session handle and extractor trait impls

**Verifies:** seshcookie-rs.AC5.1, seshcookie-rs.AC5.3, seshcookie-rs.AC5.5, seshcookie-rs.AC9.1

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/src/extract.rs`
- Inline tests in the new file under `#[cfg(test)] mod tests { ... }`.

**Implementation:**

Layout:

```rust
//! Axum extractor for the typed session handle.
//!
//! # Usage
//!
//! In an Axum handler, declare `session: Session<T>` (required — HTTP 500 if the layer is
//! missing) or `session: Option<Session<T>>` (optional — `None` if the layer is missing).
//! Both forms work with the same `SessionLayer<T>` mounted via `Router::layer`.
//!
//! ```ignore
//! use axum::routing::{get, post};
//! use axum::Router;
//! use seshcookie::{Session, SessionConfig, SessionKeys, SessionLayer};
//!
//! #[derive(Clone, serde::Serialize, serde::Deserialize)]
//! struct User { id: u64, name: String }
//!
//! async fn whoami(session: Option<Session<User>>) -> String {
//!     match session {
//!         Some(s) => match s.get().await {
//!             Some(u) => format!("hello, {}", u.name),
//!             None => "hello, stranger".into(),
//!         },
//!         None => "hello, anon".into(),
//!     }
//! }
//! ```

use std::convert::Infallible;
use std::sync::Arc;

use axum_core::extract::{FromRequestParts, OptionalFromRequestParts};
use http::request::Parts;
use tokio::sync::Mutex;

use crate::error::SessionRejection;
use crate::state::SessionState;

/// Typed session handle.
///
/// A `Session<T>` is a cheap reference-counted handle into per-request session state
/// produced by [`crate::SessionLayer<T>`]. All methods are `async` — they briefly take an
/// internal [`tokio::sync::Mutex`] guard.
///
/// Cloning a `Session<T>` produces a second handle over the same underlying state
/// (Arc-clone semantics); mutations through one clone are visible through the other
/// within the same request. This is the documented behavior for AC5.5.
///
/// # Notes on `T`
///
/// The response path suppresses no-op cookie rewrites by SHA-256-comparing the candidate
/// serialized payload against the incoming one. For this to work reliably, `serde_json`
/// must produce byte-identical output for equal `T` values on every serialization. For
/// standard `T` (structs, `Vec`, `Option`, nested enums) this is true by construction.
/// **For `T` containing a `HashMap<K, V>` or `HashSet<V>`, field-iteration order is
/// non-deterministic across process restarts**, which can cause the hash-compare to miss
/// and produce spurious `Set-Cookie` emissions on read-only handlers. Prefer `BTreeMap`
/// / `BTreeSet` in session payloads, or derive `Serialize` with a deterministic-order
/// implementation.
pub struct Session<T>(Arc<Mutex<SessionState<T>>>);

impl<T> Clone for Session<T> {
    fn clone(&self) -> Self {
        Self(Arc::clone(&self.0))
    }
}

impl<T> std::fmt::Debug for Session<T> {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        // Don't deref the Mutex (avoid async lock in Debug). Report the arc's pointer for
        // traceability but not the payload (which may be sensitive).
        f.debug_struct("Session")
            .field("state", &Arc::as_ptr(&self.0))
            .finish()
    }
}

impl<T> Session<T> {
    /// Return a clone of the current payload, or `None` if no session is active
    /// (handler didn't call `insert`, or `clear` was invoked, or the incoming cookie
    /// was absent / malformed / expired).
    ///
    /// ```
    /// # use seshcookie::Session;
    /// # async fn example<T: Clone + Send + 'static>(session: Session<T>) -> Option<T> {
    /// session.get().await
    /// # }
    /// ```
    pub async fn get(&self) -> Option<T>
    where
        T: Clone,
    {
        self.0.lock().await.payload.clone()
    }

    /// Replace the session payload. Marks the state as mutated. If the new value
    /// serializes to the same JSON bytes as the incoming cookie's payload, no
    /// `Set-Cookie` is emitted (hash-compare suppression).
    ///
    /// ```
    /// # use seshcookie::Session;
    /// # async fn example<T: Send + 'static>(session: Session<T>, value: T) {
    /// session.insert(value).await
    /// # }
    /// ```
    pub async fn insert(&self, value: T) {
        let mut guard = self.0.lock().await;
        guard.payload = Some(value);
        guard.mutated = true;
    }

    /// Remove the current payload, leaving `None`, and return the prior value if any.
    /// If a cookie was present on the request, the response emits a cookie-delete.
    ///
    /// ```
    /// # use seshcookie::Session;
    /// # async fn example<T: Send + 'static>(session: Session<T>) -> Option<T> {
    /// session.take().await
    /// # }
    /// ```
    pub async fn take(&self) -> Option<T> {
        let mut guard = self.0.lock().await;
        guard.mutated = true;
        guard.payload.take()
    }

    /// Clear the session. Equivalent to `take().await` but discards the return value.
    ///
    /// ```
    /// # use seshcookie::Session;
    /// # async fn example<T: Send + 'static>(session: Session<T>) {
    /// session.clear().await
    /// # }
    /// ```
    pub async fn clear(&self) {
        let mut guard = self.0.lock().await;
        guard.mutated = true;
        guard.payload = None;
    }

    /// Run `f` with mutable access to the payload. The closure can return a value of
    /// any type; this method returns whatever `f` returned. The state is always marked
    /// as mutated — hash-compare suppression in the response path catches no-op
    /// mutations without the caller needing to track them.
    ///
    /// ```
    /// # use seshcookie::Session;
    /// # #[derive(Default)] struct Counter(u32);
    /// # async fn example(session: Session<Counter>) -> u32 {
    /// session
    ///     .modify(|p| {
    ///         let c = p.get_or_insert_with(Counter::default);
    ///         c.0 += 1;
    ///         c.0
    ///     })
    ///     .await
    /// # }
    /// ```
    pub async fn modify<R>(&self, f: impl FnOnce(&mut Option<T>) -> R) -> R {
        let mut guard = self.0.lock().await;
        let r = f(&mut guard.payload);
        guard.mutated = true;
        r
    }
}

/// Required-extraction impl. Handlers declaring `session: Session<T>` get this.
impl<S, T> FromRequestParts<S> for Session<T>
where
    S: Send + Sync,
    T: Send + 'static,
{
    type Rejection = SessionRejection;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Self, Self::Rejection> {
        parts
            .extensions
            .get::<Arc<Mutex<SessionState<T>>>>()
            .cloned()
            .map(Session)
            .ok_or(SessionRejection::NotMounted)
    }
}

/// Optional-extraction impl. Handlers declaring `session: Option<Session<T>>` get this.
/// Axum's blanket `FromRequestParts` for `Option<T>` delegates to this trait.
impl<S, T> OptionalFromRequestParts<S> for Session<T>
where
    S: Send + Sync,
    T: Send + 'static,
{
    type Rejection = Infallible;

    async fn from_request_parts(
        parts: &mut Parts,
        _state: &S,
    ) -> Result<Option<Self>, Self::Rejection> {
        Ok(parts
            .extensions
            .get::<Arc<Mutex<SessionState<T>>>>()
            .cloned()
            .map(Session))
    }
}
```

**Key implementation notes for the engineer:**

- **`T: Send + 'static` is required for `Arc<Mutex<SessionState<T>>>` to satisfy the extension-extraction machinery.** `Extensions::get::<V>()` needs `V: Send + Sync + 'static`, and our `V = Arc<Mutex<SessionState<T>>>` is `Send + Sync` iff `T: Send`. Combined with the `'static` TypeId requirement, the bound is exactly `T: Send + 'static`.
- **`T: Clone` appears only on `get()`**, not on the type itself, so handlers that only `insert`/`take`/`clear`/`modify` don't pay the Clone bound.
- **`Session<T>` is `!Default`, `!Copy`**, and has a custom `Debug` that avoids dereferencing the Mutex (both for performance and to avoid leaking payload contents into trace logs).
- **`Session<T>` is `Send + Sync` when `T: Send`.** (`Arc<Mutex<X>>: Send + Sync` iff `X: Send`; `Mutex<SessionState<T>>: Send` iff `SessionState<T>: Send` iff `T: Send`.) Axum handlers require all extractors to be `Send`.
- **Doc examples for async methods** use `ignore` where a fully-runnable example would need significant test scaffolding; an `async fn` within a doc example is sufficient to prove the method is `async` at compile time (satisfies AC9.1). The `get_or_insert_with` example for `modify` is fully runnable because it doesn't need a real `Arc<Mutex<...>>` — the doc-test uses the actual `Session<T>` type from the crate. See the AC9.1 test below for the direct compile-time check.

**Testing:**

Tests must verify each AC case listed in "Verifies" above. Inline `#[cfg(test)] mod tests { ... }`.

- **seshcookie-rs.AC9.1 (async method surface):** Five named tests — `session_get_is_async`, `session_insert_is_async`, `session_take_is_async`, `session_clear_is_async`, `session_modify_is_async`. Each test body is a `#[tokio::test] async fn` that constructs a `Session<UserPayload>` directly from an `Arc<Mutex<SessionState<UserPayload>>>` (build the state via the same test helper as Phase 2 uses), then calls `session.METHOD(...).await` — the `.await` is the compile-time proof of `async`. One representative concrete behavior per method:
  - `get_is_async`: state with `payload = Some(u)`; `assert_eq!(session.get().await, Some(u))`.
  - `insert_is_async`: state with `payload = None`; `session.insert(u).await`; assert the internal state now has `payload = Some(u)` and `mutated == true` (access the internal `state` via a test-only helper or by constructing a second `Session` clone and reading via `get`).
  - `take_is_async`: state with `payload = Some(u)`; `assert_eq!(session.take().await, Some(u))`; a second `get().await` returns `None`.
  - `clear_is_async`: state with `payload = Some(u)`; `session.clear().await`; second `get().await` returns `None`.
  - `modify_is_async`: state with `payload = Some(counter)`; `let r = session.modify(|p| { p.as_mut().map(|c| { c.n += 1; c.n }) }).await; assert_eq!(r, Some(expected));`.

- **seshcookie-rs.AC5.1 (FromRequestParts success):** Build a `http::request::Parts` with an `Arc<Mutex<SessionState<UserPayload>>>` inserted into extensions. Call `Session::<UserPayload>::from_request_parts(&mut parts, &()).await`. Assert the returned `Ok(session)` is a valid handle; reading it returns the prepopulated payload.

- **seshcookie-rs.AC5.3 (Option returns None on missing):** Build empty `Parts`. Call `<Session<UserPayload> as OptionalFromRequestParts<()>>::from_request_parts(&mut parts, &()).await`. Assert `Ok(None)`.

- **seshcookie-rs.AC5.5 (two clones share state):** Build `Parts` with session inserted. Extract once: `let s1 = Session::<UserPayload>::from_request_parts(&mut parts, &()).await?;`. Extract again (in the same request parts): `let s2 = Session::<UserPayload>::from_request_parts(&mut parts, &()).await?;`. Confirm they share state: `s1.insert(u1).await; assert_eq!(s2.get().await, Some(u1));`. Do the reverse: `s2.take().await; assert_eq!(s1.get().await, None);`.

- **`Debug` avoids locking the mutex:** Call `format!("{session:?}")` on a session whose mutex is currently locked by a different handle. Assert the format call returns (does not deadlock). The safer way to write this test: verify `format!("{session:?}")` does not contain payload data.

- **`Clone` produces a shared-state handle:** `let s2 = s1.clone(); s1.insert(u).await; assert_eq!(s2.get().await, Some(u));`.

Follow project testing patterns.

**Verification:**

```bash
cargo build
cargo build --features tracing
cargo test --lib extract::
cargo test --doc extract::
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: all tests pass, doc examples compile, clippy/fmt clean.

**Commit:** `feat: add Session<T> handle with async methods and FromRequestParts impls`
<!-- END_TASK_3 -->
<!-- END_SUBCOMPONENT_B -->

<!-- START_SUBCOMPONENT_C (tasks 4) -->
<!-- START_TASK_4 -->
### Task 4: axum integration tests and login example

**Verifies:** seshcookie-rs.AC5.1, seshcookie-rs.AC5.2, seshcookie-rs.AC5.3, seshcookie-rs.AC5.4, seshcookie-rs.AC5.5, seshcookie-rs.AC9.2, seshcookie-rs.AC9.3

**Files:**
- Create: `/home/bpowers/src/seshcookie-rs/tests/axum_integration.rs`
- Create: `/home/bpowers/src/seshcookie-rs/examples/axum_login.rs`

**Implementation:**

**`examples/axum_login.rs`** — minimal login / me / logout demo. Compiles against `axum` (dev-dep) so `cargo build --examples` requires `--all-features` or is gated behind `#[cfg(all(feature = "...", ...))]` — or simply run `cargo build --example axum_login`, which does not enforce crate features. Since `axum` is dev-only, the example must live in `examples/` and be driven via `cargo build --example axum_login`.

```rust
//! Minimal login / me / logout flow against an in-memory user store.
//! Run with: cargo run --example axum_login

use axum::{
    extract::Json,
    http::StatusCode,
    response::IntoResponse,
    routing::{get, post},
    Router,
};
use seshcookie::{SameSite, Session, SessionConfig, SessionKeys, SessionLayer};
use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize, PartialEq)]
struct User {
    id: u64,
    name: String,
}

#[derive(Deserialize)]
struct LoginRequest {
    name: String,
}

async fn login(session: Session<User>, Json(req): Json<LoginRequest>) -> impl IntoResponse {
    // In a real app you'd validate credentials here. This example trusts the request.
    let user = User { id: 1, name: req.name };
    session.insert(user).await;
    StatusCode::NO_CONTENT
}

async fn me(session: Option<Session<User>>) -> impl IntoResponse {
    match session {
        Some(s) => match s.get().await {
            Some(u) => (StatusCode::OK, Json(u)).into_response(),
            None => StatusCode::UNAUTHORIZED.into_response(),
        },
        None => StatusCode::UNAUTHORIZED.into_response(),
    }
}

async fn logout(session: Session<User>) -> impl IntoResponse {
    session.clear().await;
    StatusCode::NO_CONTENT
}

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // In production, load the secret from env or a KMS. DO NOT hard-code.
    let secret = b"0123456789abcdef0123456789abcdef";
    let keys = SessionKeys::new(secret)?;
    let config = SessionConfig::default()
        .secure(false)  // example runs over plain HTTP on localhost
        .same_site(SameSite::Lax);
    let layer = SessionLayer::<User>::new(keys, config)?;

    let app = Router::new()
        .route("/login", post(login))
        .route("/me", get(me))
        .route("/logout", post(logout))
        .layer(layer);

    let listener = tokio::net::TcpListener::bind("127.0.0.1:3000").await?;
    println!("listening on http://127.0.0.1:3000");
    axum::serve(listener, app).await?;
    Ok(())
}
```

**`tests/axum_integration.rs`** — full-stack tests spinning up a `Router` and invoking it via `tower::ServiceExt::oneshot`.

Test harness shape:

```rust
use std::sync::Arc;
use std::time::Duration;

use axum::{body::Body, response::IntoResponse, routing::{get, post}, Router};
use http::{header::SET_COOKIE, Request, StatusCode};
use http_body_util::BodyExt;
use seshcookie::{SameSite, Session, SessionConfig, SessionKeys, SessionLayer};
use serde::{Deserialize, Serialize};
use tokio::sync::Mutex;
use tower::ServiceExt;

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
struct AppSession {
    user_id: u64,
    role: String,
}

fn build_keys() -> SessionKeys {
    SessionKeys::new(b"fedcba9876543210fedcba9876543210").unwrap()
}

fn build_app() -> Router {
    let layer = SessionLayer::<AppSession>::new(build_keys(), SessionConfig::default()).unwrap();
    Router::new()
        .route("/insert", post(insert_handler))
        .route("/get", get(get_handler))
        .route("/optional", get(optional_handler))
        .route("/required", get(required_handler))
        .route("/two-handles", get(two_handles_handler))
        .layer(layer)
}

async fn insert_handler(session: Session<AppSession>) -> &'static str {
    session.insert(AppSession { user_id: 1, role: "admin".into() }).await;
    "inserted"
}

async fn get_handler(session: Session<AppSession>) -> String {
    match session.get().await {
        Some(s) => format!("{}:{}", s.user_id, s.role),
        None => "none".into(),
    }
}

async fn optional_handler(session: Option<Session<AppSession>>) -> &'static str {
    if session.is_some() { "some" } else { "none" }
}

async fn required_handler(_session: Session<AppSession>) -> &'static str {
    "required-ok"
}

async fn two_handles_handler(s1: Session<AppSession>, s2: Session<AppSession>) -> String {
    // AC5.5: mutate through s1, read through s2.
    s1.insert(AppSession { user_id: 99, role: "q".into() }).await;
    let seen = s2.get().await.unwrap();
    format!("{}:{}", seen.user_id, seen.role)
}
```

**Test cases:**

- **`axum_handler_without_layer_returns_http_500_seshcookie_rs_ac5_4`:** Build a `Router` with `required_handler` but **without** the `SessionLayer`. Issue a GET to `/required`. Assert response status is `StatusCode::INTERNAL_SERVER_ERROR`. Assert body bytes contain `"not mounted"` (or the configured rejection message).
- **`axum_handler_with_layer_extracts_successfully_seshcookie_rs_ac5_1`:** Build `build_app()` (with layer). First request: POST to `/insert` (no cookie yet). Response 200. Extract the `Set-Cookie` from the response. Second request: GET to `/get` with that cookie. Response body is `"1:admin"`.
- **`axum_handler_with_option_extractor_gets_none_when_layer_missing_seshcookie_rs_ac5_3`:** Build a `Router` with `optional_handler` but **without** the `SessionLayer`. GET to `/optional`. Response body is `"none"`. Status 200 (optional handler succeeds).
- **`axum_handler_with_option_extractor_gets_some_when_layer_present_seshcookie_rs_ac5_3`:** Build `build_app()`. GET `/optional` with no cookie. Response body is `"some"` (the layer mounted an empty `Session<T>` handle; the option extracts successfully even when the payload is `None`).
- **`axum_two_handles_share_underlying_state_seshcookie_rs_ac5_5`:** GET `/two-handles`. Response body is `"99:q"`. Proves the two extractions in one handler share state.
- **`axum_two_layers_with_distinct_types_coexist_seshcookie_rs_ac5_2`:** Define a second payload type `struct AppSessionB { page: u32 }`. Build two `SessionLayer`s with distinct types AND distinct `cookie_name`s (`"session_a"` and `"session_b"`). Mount both on the same `Router` (Router::layer stacks). Add two handlers: one extracts `Session<AppSession>`, the other extracts `Session<AppSessionB>`. Issue a pair of requests each hitting one handler, inserting a value; extract both Set-Cookies (two cookies returned). Issue a third request with both cookies in its `Cookie` header. Handlers see their own typed payloads intact; no crossover.

Note: Requires that Phase 3's `SessionService::call` only looks at the configured cookie name, which it does. The two layers don't interfere because their extensions-keys differ (keyed by `Arc<Mutex<SessionState<T>>>` with different `T`s).

**Concurrency tests (AC9.2, AC9.3):**

- **`axum_100_concurrent_requests_multi_thread_runtime_seshcookie_rs_ac9_2_ac9_3`:** Test annotated `#[tokio::test(flavor = "multi_thread", worker_threads = 4)]`. Build `app = build_app()`. Spawn 100 tokio tasks, each cloning `app` and issuing a GET `/get` with its own distinct cookie (pre-computed via the Phase 3 encode helper). Await all 100 via `futures::future::join_all` or by collecting `JoinHandle`s and awaiting each. Assert each response has status 200 and a body that matches the cookie's encoded user. No two requests see each other's state.

For building 100 distinct cookies, use a crate-internal test helper exposed from `src/layer.rs` (already added in Phase 3 for the layer's own tests — re-expose it at `pub(crate)` if needed) or construct them via a dedicated `SessionLayer<_>::testing_encode_cookie` helper added under `#[cfg(test)]`. If re-exposing is tricky across the test boundary (integration tests are "external"), re-derive the encode via the public `SessionLayer<T>::new` + a private `pub(crate)` testing helper behind `#[doc(hidden)] pub mod __testing`. Choose the approach that adds the least public surface; `#[doc(hidden)] pub mod __testing { pub fn encode_cookie<T: Serialize>(layer: &SessionLayer<T>, payload: &T) -> String { ... } }` is acceptable because it's clearly marked as not-for-public-use.

- **`axum_all_integration_tests_run_on_multi_thread_runtime_seshcookie_rs_ac9_3`:** Every `#[tokio::test]` in `tests/axum_integration.rs` uses `flavor = "multi_thread", worker_threads = 4`. Grep the file to confirm no bare `#[tokio::test]` remains. The multi-threaded runtime catches `!Send` futures that would pass a single-threaded runtime.

**Helper for multi-cookie requests in the concurrency test:**

```rust
async fn call_with_cookie(app: &Router, cookie_value: &str) -> http::Response<Body> {
    let req = Request::builder()
        .method("GET")
        .uri("/get")
        .header(http::header::COOKIE, format!("session={}", cookie_value))
        .body(Body::empty())
        .unwrap();
    app.clone().oneshot(req).await.unwrap()
}
```

Follow project testing patterns. Integration tests in `tests/` have no access to crate internals other than via the public API plus any `#[doc(hidden)] pub mod __testing` exports.

**Verification:**

```bash
cargo build --example axum_login
cargo run --example axum_login --quiet &  # (background; kill before next cmd)
# The example listens on 127.0.0.1:3000. A quick smoke test:
# curl -c /tmp/jar -X POST http://127.0.0.1:3000/login -H 'content-type: application/json' -d '{"name":"alice"}'
# curl -b /tmp/jar http://127.0.0.1:3000/me
# curl -b /tmp/jar -X POST http://127.0.0.1:3000/logout
# The smoke test is informational only — not part of automated CI.

cargo test --test axum_integration
cargo test --doc
cargo clippy --all-targets --all-features -- -D warnings
cargo fmt --check
```

Expected: example compiles, all integration tests pass, clippy and fmt clean.

**Commit:** `test: add axum integration tests and login example`
<!-- END_TASK_4 -->
<!-- END_SUBCOMPONENT_C -->

---

## Phase 4 completion checklist

- [ ] `cargo build` and `cargo build --features tracing` both succeed.
- [ ] `cargo build --example axum_login` succeeds.
- [ ] `cargo test --lib` passes.
- [ ] `cargo test --test axum_integration` passes — all AC5 and AC9 cases.
- [ ] `cargo test --doc` compiles and runs all doc examples, including the `.await` proofs for AC9.1.
- [ ] `cargo clippy --all-targets --all-features -- -D warnings` clean.
- [ ] `cargo fmt --check` clean.
- [ ] Every AC identifier in the coverage header appears in at least one test name or doc comment.
- [ ] No `std::sync::Mutex` or `parking_lot` appears anywhere in the crate.
- [ ] No `async_trait` is used (grep for it — should return zero matches).
- [ ] Every public item has at least one doc comment; async methods have at least one doc example that `.await`s them.
- [ ] The two-handles test demonstrates Arc-clone shared-state semantics.
- [ ] 100 concurrent requests complete correctly under `flavor = "multi_thread", worker_threads = 4`.

When all boxes check, Phase 4 is done and Phase 5 can begin.
